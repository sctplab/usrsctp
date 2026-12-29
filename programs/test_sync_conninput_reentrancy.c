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
 * THIS SOFTWARE IS PROVIDED BY THE PROJECT AND CONTRIBUTORS ``AS IS`` AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE PROJECT OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * Exercise synchronous packet loopback through the AF_CONN output callback.
 *
 * Unlike the other in-process tests, conn_output() immediately calls
 * usrsctp_conninput() on the peer. The INIT/INIT-ACK/COOKIE exchange therefore
 * nests packet input inside the public connect call. Build with
 * SCTP_PROCESS_LEVEL_LOCKS to exercise re-entry while the association mutex
 * is held. The test runner must impose a timeout because a deadlock prevents
 * this program from returning.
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

#define PORT 5001

struct endpoint {
	struct endpoint *peer;
	struct socket *sock;
};

static struct endpoint endpoint_a, endpoint_b;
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

static void
fail(const char *what)
{
	perror(what);
	exit(EXIT_FAILURE);
}

static struct socket *
create_socket(struct endpoint *ep)
{
	struct socket *sock;
	struct sockaddr_conn address;

	sock = usrsctp_socket(AF_CONN, SOCK_STREAM, IPPROTO_SCTP,
	                      NULL, NULL, 0, NULL);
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
	struct sctp_status status;
	socklen_t length = sizeof(status);

	return ((usrsctp_getsockopt(sock, IPPROTO_SCTP, SCTP_STATUS,
	                            &status, &length) == 0) &&
	        (status.sstat_state == SCTP_ESTABLISHED));
}

int
main(void)
{
	struct socket *accepted;
	struct sockaddr_conn address;
	int result;

	endpoint_a.peer = &endpoint_b;
	endpoint_b.peer = &endpoint_a;
	usrsctp_init_nothreads(0, conn_output, NULL);
	usrsctp_register_address(&endpoint_a);
	usrsctp_register_address(&endpoint_b);

	/* Create both endpoints before starting the synchronous handshake. */
	endpoint_b.sock = create_socket(&endpoint_b);
	if (usrsctp_listen(endpoint_b.sock, 1) < 0) {
		fail("usrsctp_listen");
	}
	endpoint_a.sock = create_socket(&endpoint_a);

	memset(&address, 0, sizeof(address));
	address.sconn_family = AF_CONN;
#ifdef HAVE_SCONN_LEN
	address.sconn_len = sizeof(address);
#endif
	address.sconn_port = htons(PORT);
	address.sconn_addr = &endpoint_a;

	printf("Starting synchronous AF_CONN connect\n");
	fflush(stdout);
	result = usrsctp_connect(endpoint_a.sock, (struct sockaddr *)&address,
	                         sizeof(address));
	if ((result < 0) && (errno != EINPROGRESS)) {
		fail("usrsctp_connect");
	}

	accepted = usrsctp_accept(endpoint_b.sock, NULL, NULL);
	if (accepted == NULL) {
		fail("usrsctp_accept");
	}
	if (!is_established(endpoint_a.sock) || !is_established(accepted)) {
		fprintf(stderr, "Synchronous packet exchange did not establish both endpoints\n");
		return (EXIT_FAILURE);
	}

	usrsctp_close(endpoint_a.sock);
	usrsctp_close(accepted);
	usrsctp_close(endpoint_b.sock);

	/*
	 * This short-lived test verifies that close returns after deferring
	 * synchronous AF_CONN input. Do not wait for graceful shutdown timers
	 * to expire before exiting the test process.
	 */
	printf("Passed: synchronous AF_CONN connect and close completed (%u output packets)\n",
	       packets_output);
	return (EXIT_SUCCESS);
}
