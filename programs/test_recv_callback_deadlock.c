/*
 * Copyright (C) 2026 Espressif Systems (Shanghai) Co., Ltd.
 *
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the project nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE PROJECT AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.	IN NO EVENT SHALL THE PROJECT OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * Thread B passes in the second message of an association while the receive
 * callback of the first message runs on thread A, and the callback waits for
 * thread B. When the callback held the read lock, thread B waited for it, and
 * thread A then waited for the TCB lock held by thread B (#719).
 */

#include "pthread_helper.h"
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <usrsctp.h>

#define MAX_PACKETS 16
#define TIMEOUT_SECONDS 5

struct packets {
	int count;
	size_t length[MAX_PACKETS];
	char data[MAX_PACKETS][1500];
};

/* Only the addresses of these are used. */
static int client_addr, server_addr;
static struct packets to_server, to_client;

static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static int messages, in_callback, done_a, done_b;
static char received[2];
static struct socket *callback_sock;
static struct socket *client_sock;

static void
fail(const char *what)
{
	perror(what);
	exit(EXIT_FAILURE);
}

static int
conn_output(void *addr, void *buf, size_t length, uint8_t tos, uint8_t set_df)
{
	struct packets *q = (addr == &client_addr) ? &to_server : &to_client;

	(void)tos;
	(void)set_df;
	pthread_mutex_lock(&mutex);
	if ((q->count < MAX_PACKETS) && (length <= sizeof(q->data[0]))) {
		memcpy(q->data[q->count], buf, length);
		q->length[q->count++] = length;
	}
	pthread_mutex_unlock(&mutex);
	return (0);
}

/* Passes in the queued packets in both directions until there are none. */
static void
pump(void)
{
	static char buf[1500];
	struct packets *q;
	size_t length;

	for (;;) {
		pthread_mutex_lock(&mutex);
		q = (to_server.count > 0) ? &to_server : &to_client;
		if (q->count == 0) {
			pthread_mutex_unlock(&mutex);
			return;
		}
		length = q->length[0];
		memcpy(buf, q->data[0], length);
		q->count--;
		memmove(q->length, q->length + 1, q->count * sizeof(q->length[0]));
		memmove(q->data, q->data + 1, q->count * sizeof(q->data[0]));
		pthread_mutex_unlock(&mutex);
		usrsctp_conninput(q == &to_server ? &server_addr : &client_addr, buf, length, 0);
	}
}

/* Waits, with the mutex held, until *flag is set or the time is up. */
static void
wait_for(int *flag, int seconds)
{
	struct timespec deadline;

	sctp_test_clock_gettime(CLOCK_REALTIME, &deadline);
	deadline.tv_sec += seconds;
	while (!*flag && (pthread_cond_timedwait(&cond, &mutex, &deadline) != ETIMEDOUT));
}

static int
receive_cb(struct socket *sock, union sctp_sockstore addr, void *data,
           size_t datalen, struct sctp_rcvinfo rcv, int flags, void *ulp_info)
{
	(void)addr;
	(void)rcv;
	(void)ulp_info;
	if ((data == NULL) || (flags & MSG_NOTIFICATION)) {
		free(data);
		return (1);
	}
	{
		char first_byte = (datalen > 0) ? ((char *)data)[0] : '\0';

		free(data);
		pthread_mutex_lock(&mutex);
		if (messages < 2) {
			received[messages] = first_byte;
		}
	}
	callback_sock = sock;
	if (messages++ == 0) {
		/* Thread B must enter SCTP and close this socket while we wait. */
		in_callback = 1;
		pthread_cond_broadcast(&cond);
		wait_for(&done_b, TIMEOUT_SECONDS);
	}
	pthread_mutex_unlock(&mutex);
	return (1);
}

/* Thread A passes in the first packet, thread B the second one. */
static void *
deliver(void *arg)
{
	int i = (int)(intptr_t)arg;

	pthread_mutex_lock(&mutex);
	if (i == 1) {
		wait_for(&in_callback, TIMEOUT_SECONDS);
	}
	pthread_mutex_unlock(&mutex);
	usrsctp_conninput(&server_addr, to_server.data[i], to_server.length[i], 0);
	if (i == 1) {
		struct socket *sock;

		pthread_mutex_lock(&mutex);
		sock = callback_sock;
		pthread_mutex_unlock(&mutex);
		if (sock != NULL) {
			char packet[1500];
			size_t length;

			/* The callback's socket reference must keep this safe. */
			usrsctp_close(sock);
			/*
			 * A packet arriving after close is requested must not start
			 * another callback on the closing socket.
			 */
			if (usrsctp_sendv(client_sock, "3", 1, NULL, 0, NULL, 0,
			                  SCTP_SENDV_NOINFO, 0) < 0) {
				fail("send after close");
			}
			pthread_mutex_lock(&mutex);
			if (to_server.count != 3) {
				pthread_mutex_unlock(&mutex);
				fail("unexpected packet count after close");
			}
			length = to_server.length[2];
			memcpy(packet, to_server.data[2], length);
			pthread_mutex_unlock(&mutex);
			usrsctp_conninput(&server_addr, packet, length, 0);
		}
	}
	pthread_mutex_lock(&mutex);
	*(i == 1 ? &done_b : &done_a) = 1;
	pthread_cond_broadcast(&cond);
	pthread_mutex_unlock(&mutex);
	return (NULL);
}

static struct socket *
create_socket(int *addr)
{
	struct socket *s;
	struct sockaddr_conn sconn;

	if ((s = usrsctp_socket(AF_CONN, SOCK_STREAM, IPPROTO_SCTP, receive_cb, NULL, 0, NULL)) == NULL) {
		fail("usrsctp_socket");
	}
	memset(&sconn, 0, sizeof(struct sockaddr_conn));
	sconn.sconn_family = AF_CONN;
#ifdef HAVE_SCONN_LEN
	sconn.sconn_len = sizeof(struct sockaddr_conn);
#endif
	sconn.sconn_port = htons(5001);
	sconn.sconn_addr = addr;
	if ((usrsctp_set_non_blocking(s, 1) < 0) ||
	    (usrsctp_bind(s, (struct sockaddr *)&sconn, sizeof(struct sockaddr_conn)) < 0)) {
		fail("usrsctp_bind");
	}
	return (s);
}

int
main(void)
{
	struct socket *s_c, *s_l;
	struct sockaddr_conn sconn;
	pthread_t a, b;
	const int on = 1;
	int ok;

	usrsctp_init_nothreads(0, conn_output, NULL);
	usrsctp_register_address(&client_addr);
	usrsctp_register_address(&server_addr);
	s_c = create_socket(&client_addr);
	client_sock = s_c;
	s_l = create_socket(&server_addr);
	if (usrsctp_listen(s_l, 1) < 0) {
		fail("usrsctp_listen");
	}
	memset(&sconn, 0, sizeof(struct sockaddr_conn));
	sconn.sconn_family = AF_CONN;
#ifdef HAVE_SCONN_LEN
	sconn.sconn_len = sizeof(struct sockaddr_conn);
#endif
	sconn.sconn_port = htons(5001);
	sconn.sconn_addr = &client_addr;
	if ((usrsctp_connect(s_c, (struct sockaddr *)&sconn, sizeof(struct sockaddr_conn)) < 0) &&
	    (errno != EINPROGRESS)) {
		fail("usrsctp_connect");
	}
	pump();
	if (usrsctp_accept(s_l, NULL, NULL) == NULL) {
		fail("usrsctp_accept");
	}
	/* Two messages, one packet each, held back for threads A and B */
	if ((usrsctp_setsockopt(s_c, IPPROTO_SCTP, SCTP_NODELAY, &on, sizeof(on)) < 0) ||
	    (usrsctp_sendv(s_c, "1", 1, NULL, 0, NULL, 0, SCTP_SENDV_NOINFO, 0) < 0) ||
	    (usrsctp_sendv(s_c, "2", 1, NULL, 0, NULL, 0, SCTP_SENDV_NOINFO, 0) < 0) ||
	    (to_server.count != 2)) {
		fail("usrsctp_sendv");
	}
	if ((pthread_create(&a, NULL, deliver, (void *)(intptr_t)0) != 0) ||
	    (pthread_create(&b, NULL, deliver, (void *)(intptr_t)1) != 0)) {
		fail("pthread_create");
	}
	pthread_mutex_lock(&mutex);
	wait_for(&done_a, 2 * TIMEOUT_SECONDS);
	wait_for(&done_b, 2 * TIMEOUT_SECONDS);
	ok = done_a && done_b && (messages == 1) &&
	     (received[0] == '1');
	printf("%s: %d callback delivered; pending callback suppressed after close%s\n",
	       ok ? "Passed" : "Failed", messages,
	       (done_a && done_b) ? "" : ", usrsctp_conninput() did not return (deadlock)");
	pthread_mutex_unlock(&mutex);
	/* After a deadlock the threads are stuck in usrsctp, so exit without them. */
	if (done_a && done_b) {
		pthread_join(a, NULL);
		pthread_join(b, NULL);
	}
	return (ok ? 0 : 1);
}
