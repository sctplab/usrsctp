/*
 * Copyright (C) 2026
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
 * THIS SOFTWARE IS PROVIDED BY THE PROJECT AND CONTRIBUTORS ``AS IS''
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO,
 * THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE PROJECT OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
 * BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
 * WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE
 * OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN
 * IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Verify that an association-change receive callback inherited by a
 * one-to-one child socket is delivered while the child is still on the
 * listener's accept queue. The callback must not depend on accept() having
 * installed the application's socket reference first.
 *
 * AF_CONN output is looped directly into the peer with init_nothreads(),
 * making the COOKIE-ECHO processing and callback dispatch deterministic.
 */

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
#else
#include <arpa/inet.h>
#endif
#include <usrsctp.h>

#define PORT 5002

struct endpoint {
	struct endpoint *peer;
	struct socket *sock;
};

static struct endpoint endpoint_a, endpoint_b;
static struct socket *callback_socket;
static unsigned int assoc_change_count;
static uint16_t assoc_change_state;
static unsigned int packets_output;

static int
conn_output(void *addr, void *buffer, size_t length, uint8_t tos, uint8_t set_df)
{
	struct endpoint *to = ((struct endpoint *)addr)->peer;

	(void)tos;
	(void)set_df;
	if (to == NULL) {
		fprintf(stderr, "conn_output received an unknown endpoint\n");
		return (EINVAL);
	}
	packets_output++;
	usrsctp_conninput(to, buffer, length, 0);
	return (0);
}

static int
receive_cb(struct socket *sock, union sctp_sockstore addr, void *data,
           size_t datalen, struct sctp_rcvinfo rcv, int flags, void *ulp_info)
{
	struct sctp_assoc_change *sac;

	(void)addr;
	(void)rcv;
	(void)ulp_info;
	if ((flags & MSG_NOTIFICATION) != 0 &&
	    datalen >= sizeof(struct sctp_assoc_change)) {
		sac = (struct sctp_assoc_change *)data;
		if (sac->sac_type == SCTP_ASSOC_CHANGE) {
			callback_socket = sock;
			assoc_change_state = sac->sac_state;
			assoc_change_count++;
		}
	}
	free(data);
	return (1);
}

static void
fail(const char *what)
{
	perror(what);
	exit(EXIT_FAILURE);
}

static struct socket *
create_socket(struct endpoint *ep,
              int (*callback)(struct socket *, union sctp_sockstore,
                              void *, size_t, struct sctp_rcvinfo, int, void *))
{
	struct socket *sock;
	struct sockaddr_conn address;

	sock = usrsctp_socket(AF_CONN, SOCK_STREAM, IPPROTO_SCTP,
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

int
main(void)
{
	struct socket *accepted;
	struct sockaddr_conn address;
	struct sctp_event event;
	int result;

	endpoint_a.peer = &endpoint_b;
	endpoint_b.peer = &endpoint_a;
	usrsctp_init_nothreads(0, conn_output, NULL);
	usrsctp_register_address(&endpoint_a);
	usrsctp_register_address(&endpoint_b);

	endpoint_b.sock = create_socket(&endpoint_b, receive_cb);
	memset(&event, 0, sizeof(event));
	event.se_assoc_id = SCTP_ALL_ASSOC;
	event.se_type = SCTP_ASSOC_CHANGE;
	event.se_on = 1;
	if (usrsctp_setsockopt(endpoint_b.sock, IPPROTO_SCTP, SCTP_EVENT,
	                       &event, sizeof(event)) < 0) {
		fail("SCTP_EVENT");
	}
	if (usrsctp_listen(endpoint_b.sock, 1) < 0) {
		fail("usrsctp_listen");
	}
	endpoint_a.sock = create_socket(&endpoint_a, NULL);

	memset(&address, 0, sizeof(address));
	address.sconn_family = AF_CONN;
#ifdef HAVE_SCONN_LEN
	address.sconn_len = sizeof(address);
#endif
	address.sconn_port = htons(PORT);
	address.sconn_addr = &endpoint_a;

	result = usrsctp_connect(endpoint_a.sock, (struct sockaddr *)&address,
	                         sizeof(address));
	if ((result < 0) && (errno != EINPROGRESS)) {
		fail("usrsctp_connect");
	}

	/*
	 * Accept unconditionally for diagnostics. A successful accept proves
	 * that COOKIE-ECHO processing created and promoted the child socket,
	 * independently of whether the inherited callback was queued/delivered.
	 */
	errno = 0;
	accepted = usrsctp_accept(endpoint_b.sock, NULL, NULL);
	if (accepted == NULL) {
		fprintf(stderr,
		        "accept queue is empty (errno=%d packets=%u callbacks=%u)\n",
		        errno, packets_output, assoc_change_count);
		return (EXIT_FAILURE);
	}
	{
		struct sctp_status status;
		socklen_t status_len = sizeof(status);

		memset(&status, 0, sizeof(status));
		if (usrsctp_getsockopt(accepted, IPPROTO_SCTP, SCTP_STATUS,
		                       &status, &status_len) == 0) {
			fprintf(stderr,
			        "accepted child=%p state=%u in_streams=%u "
			        "out_streams=%u\n",
			        (void *)accepted, (unsigned int)status.sstat_state,
			        (unsigned int)status.sstat_instrms, (unsigned int)status.sstat_outstrms);
		} else {
			fprintf(stderr, "SCTP_STATUS failed on accepted child: %d\n",
			        errno);
		}
	}
	fprintf(stderr,
	        "pre-accept callback diagnostic: count=%u state=%u "
	        "callback_socket=%p accepted=%p packets=%u\n",
	        assoc_change_count, assoc_change_state, (void *)callback_socket,
	        (void *)accepted, packets_output);

	if (assoc_change_count != 1 ||
	    assoc_change_state != SCTP_COMM_UP ||
	    callback_socket != accepted) {
		fprintf(stderr,
		        "Association callback missing or not associated with "
		        "accepted child\n");
		return (EXIT_FAILURE);
	}

	usrsctp_close(endpoint_a.sock);
	usrsctp_close(accepted);
	usrsctp_close(endpoint_b.sock);
	usrsctp_deregister_address(&endpoint_a);
	usrsctp_deregister_address(&endpoint_b);
	printf("Passed: association callback delivered before accept\n");
	return (EXIT_SUCCESS);
}
