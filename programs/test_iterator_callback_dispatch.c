/*
 * Copyright (C) 2026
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
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDER AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES ARE DISCLAIMED.
 */

/*
 * Exercise receive-callback dispatch from the iterator worker using the
 * public SOCK_SEQPACKET SCTP_SENDALL | SCTP_ABORT path.
 *
 * The association-change callback is queued by sctp_abort_an_association()
 * while sctp_sendall_iterator() is running on the iterator worker. It must
 * be delivered by that same worker, not left pending until another API call
 * happens to dispatch callbacks on the worker's behalf.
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

#define PORT 5001
#define MAX_PACKETS 256
#define MAX_PACKET_SIZE 65536
#define ASSOCIATION_TIMEOUT_MS 10000
#define CALLBACK_TIMEOUT_MS 5000
#define FINISH_TIMEOUT_MS 10000

struct packet {
	size_t length;
	uint8_t data[MAX_PACKET_SIZE];
};

struct endpoint {
	struct endpoint *peer;
	struct socket *sock;
	pthread_mutex_t mutex;
	struct packet packets[MAX_PACKETS];
	unsigned int count;
};

static struct endpoint endpoint_a, endpoint_b;
static pthread_mutex_t callback_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t callback_cond = PTHREAD_COND_INITIALIZER;
static unsigned int association_callbacks;
static int callback_error;
static int reabort_result = -1;
static pthread_t callback_thread;
static pthread_t send_thread;

static int
conn_output(void *addr, void *buffer, size_t length, uint8_t tos, uint8_t set_df)
{
	/* AF_CONN addr is the path handle; peer identifies the receiving endpoint. */
	struct endpoint *to = ((struct endpoint *)addr)->peer;
	struct packet *packet;

	(void)tos;
	(void)set_df;
	if ((to == NULL) || (length > MAX_PACKET_SIZE)) {
		return (EINVAL);
	}
	pthread_mutex_lock(&to->mutex);
	if (to->count == MAX_PACKETS) {
		pthread_mutex_unlock(&to->mutex);
		return (ENOBUFS);
	}
	packet = &to->packets[to->count++];
	packet->length = length;
	memcpy(packet->data, buffer, length);
	pthread_mutex_unlock(&to->mutex);
	return (0);
}

static void
deliver_all(struct endpoint *ep)
{
	struct packet packet;

	for (;;) {
		pthread_mutex_lock(&ep->mutex);
		if (ep->count == 0) {
			pthread_mutex_unlock(&ep->mutex);
			return;
		}
		packet = ep->packets[0];
		memmove(ep->packets, ep->packets + 1,
		        (ep->count - 1) * sizeof(struct packet));
		ep->count--;
		pthread_mutex_unlock(&ep->mutex);
		usrsctp_conninput(ep, packet.data, packet.length, 0);
	}
}

static void
fail(const char *what)
{
	perror(what);
	exit(EXIT_FAILURE);
}

static struct socket *
open_socket(struct endpoint *ep, int (*callback)(struct socket *, union sctp_sockstore, void *, size_t, struct sctp_rcvinfo, int, void *))
{
	struct socket *sock;
	struct sockaddr_conn address;

	sock = usrsctp_socket(AF_CONN, SOCK_SEQPACKET, IPPROTO_SCTP,
	                      callback, NULL, 0, NULL);
	if (sock == NULL) {
		fail("usrsctp_socket");
	}
	if (usrsctp_set_non_blocking(sock, 1) < 0) {
		fail("usrsctp_set_non_blocking");
	}
	memset(&address, 0, sizeof(address));
	address.sconn_family = AF_CONN;
#ifdef HAVE_SCONN_LEN
	address.sconn_len = sizeof(address);
#endif
	address.sconn_port = htons(PORT);
	address.sconn_addr = ep;
	if (usrsctp_bind(sock, (struct sockaddr *)&address,
	                 sizeof(address)) < 0) {
		fail("usrsctp_bind");
	}
	return (sock);
}

static int
is_established(struct socket *sock)
{
	struct sockaddr_conn address;
	struct sctp_status status;
	sctp_assoc_t assoc_id;
	socklen_t length = sizeof(status);

	memset(&address, 0, sizeof(address));
	address.sconn_family = AF_CONN;
#ifdef HAVE_SCONN_LEN
	address.sconn_len = sizeof(address);
#endif
	address.sconn_port = htons(PORT);
	/* Match the AF_CONN path handle supplied to usrsctp_connect(). */
	address.sconn_addr = &endpoint_a;
	assoc_id = usrsctp_getassocid(sock, (struct sockaddr *)&address);
	if (assoc_id == 0) {
		return (0);
	}
	memset(&status, 0, sizeof(status));
	status.sstat_assoc_id = assoc_id;
	return ((usrsctp_getsockopt(sock, IPPROTO_SCTP, SCTP_STATUS,
	                            &status, &length) == 0) &&
	        (status.sstat_state == SCTP_ESTABLISHED));
}

static int
receive_callback(struct socket *sock, union sctp_sockstore addr, void *data,
                 size_t length, struct sctp_rcvinfo rcv, int flags,
                 void *ulp_info)
{
	(void)sock;
	(void)addr;
	(void)rcv;
	(void)ulp_info;
	pthread_mutex_lock(&callback_mutex);
	if ((flags & MSG_NOTIFICATION) == 0) {
		callback_error = 1;
	} else if ((length < sizeof(struct sctp_assoc_change)) ||
	           (((struct sctp_assoc_change *)data)->sac_type != SCTP_ASSOC_CHANGE) ||
	           (((struct sctp_assoc_change *)data)->sac_state != SCTP_COMM_LOST)) {
		callback_error = 1;
	}
	callback_thread = pthread_self();
	{
		struct sctp_sendv_spa spa;

		memset(&spa, 0, sizeof(spa));
		spa.sendv_flags = SCTP_SEND_SNDINFO_VALID;
		spa.sendv_sndinfo.snd_flags = SCTP_ABORT | SCTP_SENDALL;
		reabort_result = (int)usrsctp_sendv(sock, "x", 1, NULL, 0, &spa,
		                                    sizeof(spa), SCTP_SENDV_SPA, 0);
	}
	association_callbacks++;
	pthread_cond_broadcast(&callback_cond);
	pthread_mutex_unlock(&callback_mutex);
	free(data);
	return (1);
}

static int
wait_for_callback(void)
{
	struct timespec deadline;
	unsigned int delivered;
	int rc = 0;

	sctp_test_clock_gettime(CLOCK_REALTIME, &deadline);
	deadline.tv_sec += CALLBACK_TIMEOUT_MS / 1000;
	deadline.tv_nsec += (CALLBACK_TIMEOUT_MS % 1000) * 1000000L;
	if (deadline.tv_nsec >= 1000000000L) {
		deadline.tv_sec++;
		deadline.tv_nsec -= 1000000000L;
	}
	pthread_mutex_lock(&callback_mutex);
	while ((association_callbacks == 0) && (rc == 0)) {
		rc = pthread_cond_timedwait(&callback_cond, &callback_mutex,
		                            &deadline);
	}
	delivered = association_callbacks;
	pthread_mutex_unlock(&callback_mutex);
	return (delivered != 0);
}

int
main(void)
{
	struct sockaddr_conn address;
	struct sctp_event event;
	struct sctp_sendv_spa spa;
	unsigned int elapsed;
	int finish_ms;

	if ((pthread_mutex_init(&endpoint_a.mutex, NULL) != 0) ||
	    (pthread_mutex_init(&endpoint_b.mutex, NULL) != 0)) {
		fprintf(stderr, "pthread_mutex_init failed\n");
		return (EXIT_FAILURE);
	}
	endpoint_a.peer = &endpoint_b;
	endpoint_b.peer = &endpoint_a;
	send_thread = pthread_self();

	usrsctp_init(0, conn_output, NULL);
	usrsctp_register_address(&endpoint_a);
	usrsctp_register_address(&endpoint_b);
	endpoint_a.sock = open_socket(&endpoint_a, receive_callback);
	endpoint_b.sock = open_socket(&endpoint_b, NULL);

	memset(&address, 0, sizeof(address));
	address.sconn_family = AF_CONN;
#ifdef HAVE_SCONN_LEN
	address.sconn_len = sizeof(address);
#endif
	if (usrsctp_listen(endpoint_b.sock, 1) < 0) {
		fail("usrsctp_listen");
	}
	address.sconn_port = htons(PORT);
	address.sconn_addr = &endpoint_a;
	if ((usrsctp_connect(endpoint_a.sock, (struct sockaddr *)&address,
	                     sizeof(address)) < 0) && (errno != EINPROGRESS)) {
		fail("usrsctp_connect");
	}

	for (elapsed = 0; elapsed < ASSOCIATION_TIMEOUT_MS; elapsed++) {
		deliver_all(&endpoint_a);
		deliver_all(&endpoint_b);
		if (is_established(endpoint_a.sock)) {
			break;
		}
		sctp_test_usleep(1000);
	}
	if (elapsed == ASSOCIATION_TIMEOUT_MS) {
		fprintf(stderr, "Association was not established\\n");
		return (EXIT_FAILURE);
	}

	memset(&event, 0, sizeof(event));
	event.se_assoc_id = SCTP_CURRENT_ASSOC;
	event.se_type = SCTP_ASSOC_CHANGE;
	event.se_on = 1;
	if (usrsctp_setsockopt(endpoint_a.sock, IPPROTO_SCTP, SCTP_EVENT,
	                       &event, sizeof(event)) < 0) {
		fail("SCTP_EVENT");
	}

	memset(&spa, 0, sizeof(spa));
	spa.sendv_flags = SCTP_SEND_SNDINFO_VALID;
	spa.sendv_sndinfo.snd_flags = SCTP_ABORT | SCTP_SENDALL;
	if (usrsctp_sendv(endpoint_a.sock, "x", 1, NULL, 0, &spa, sizeof(spa),
	                  SCTP_SENDV_SPA, 0) < 0) {
		fail("SCTP_SENDALL | SCTP_ABORT");
	}

	if (!wait_for_callback()) {
		fprintf(stderr,
		        "R3 reproduced: iterator-thread association-change callback was not dispatched\n");
		return (EXIT_FAILURE);
	}
	pthread_mutex_lock(&callback_mutex);
	if (callback_error || pthread_equal(callback_thread, send_thread) ||
	    (reabort_result < 0)) {
		fprintf(stderr,
		        "Callback ran with unexpected notification or on the send caller thread\n");
		pthread_mutex_unlock(&callback_mutex);
		return (EXIT_FAILURE);
	}
	printf("Passed: iterator-thread association-change callback dispatched on worker thread\n");
	pthread_mutex_unlock(&callback_mutex);

	/* The callback reissued SENDALL | ABORT; it must not be delivered again. */
	sctp_test_usleep(500000);
	pthread_mutex_lock(&callback_mutex);
	if (association_callbacks != 1) {
		fprintf(stderr, "Repeated SENDALL | ABORT generated %u callbacks\\n",
		        association_callbacks);
		pthread_mutex_unlock(&callback_mutex);
		return (EXIT_FAILURE);
	}
	pthread_mutex_unlock(&callback_mutex);

	deliver_all(&endpoint_a);
	deliver_all(&endpoint_b);
	usrsctp_close(endpoint_a.sock);
	usrsctp_close(endpoint_b.sock);
	usrsctp_deregister_address(&endpoint_a);
	usrsctp_deregister_address(&endpoint_b);
	for (finish_ms = 0; usrsctp_finish() != 0; finish_ms += 100) {
		if (finish_ms >= FINISH_TIMEOUT_MS) {
			fprintf(stderr, "usrsctp_finish() did not complete\n");
			return (EXIT_FAILURE);
		}
		sctp_test_usleep(100000);
	}
	return (EXIT_SUCCESS);
}
