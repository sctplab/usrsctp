/*
 * Copyright (c) 2026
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
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDER AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR
 * CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
 * EXEMPLARY, OR CONSEQUENTIAL DAMAGES.
 */

/*
 * Hold a partial unordered message in the receive callback while a second
 * thread delivers a FORWARD-TSN that abandons the remaining fragments.
 * The callback must not retain pointers into the stream/reassembly queues,
 * and the second input thread must be able to return while the callback waits.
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
#include "programs_helper.h"

#define MAX_PACKETS 64
#define MAX_PACKET_SIZE 2048
#define PORT 5001
#define MESSAGE_SIZE 8192
#define FORWARD_TSN_CHUNK 192
#define TIMEOUT_SECONDS 10
#define FINISH_TIMEOUT_MS 30000

struct packet {
	size_t length;
	char data[MAX_PACKET_SIZE];
};

struct endpoint {
	struct socket *sock;
	struct endpoint *peer;
	pthread_mutex_t mutex;
	struct packet queue[MAX_PACKETS];
	int count;
};

typedef int (*recv_callback_fn)(struct socket *, union sctp_sockstore,
                                void *, size_t, struct sctp_rcvinfo, int, void *);

static struct endpoint endpoint_a, endpoint_b;
static pthread_mutex_t state_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t state_cond = PTHREAD_COND_INITIALIZER;
static int in_callback, done_b, done_a, got_forward_tsn, data_callbacks;
static int failed;
static uint32_t first_tsn, last_data_tsn, forward_cum_tsn;

static void
wait_for(int *flag)
{
	struct timespec deadline;

	sctp_test_clock_gettime(CLOCK_REALTIME, &deadline);
	deadline.tv_sec += TIMEOUT_SECONDS;
	while (!*flag) {
		if (pthread_cond_timedwait(&state_cond, &state_mutex, &deadline) == ETIMEDOUT) {
			failed = 1;
			break;
		}
	}
}

static int
packet_has_chunk(const struct packet *packet, uint8_t wanted)
{
	size_t offset = 12;

	while (offset + 4 <= packet->length) {
		uint16_t chunk_length;
		if ((uint8_t)packet->data[offset] == wanted) {
			return (1);
		}
		chunk_length = (uint16_t)(((uint8_t)packet->data[offset + 2] << 8) |
		                          (uint8_t)packet->data[offset + 3]);
		if (chunk_length < 4) {
			return (0);
		}
		offset += (chunk_length + 3U) & ~3U;
	}
	return (0);
}

static int
packet_chunk_tsn(const struct packet *packet, uint8_t wanted, uint32_t *tsn)
{
	size_t offset = 12;

	while (offset + 8 <= packet->length) {
		uint16_t chunk_length;
		if ((uint8_t)packet->data[offset] == wanted) {
			uint32_t value;
			memcpy(&value, &packet->data[offset + 4], sizeof(value));
			*tsn = ntohl(value);
			return (1);
		}
		chunk_length = (uint16_t)(((uint8_t)packet->data[offset + 2] << 8) |
		                          (uint8_t)packet->data[offset + 3]);
		if (chunk_length < 4) {
			return (0);
		}
		offset += (chunk_length + 3U) & ~3U;
	}
	return (0);
}

static int
packet_chunk_count(const struct packet *packet, uint8_t wanted)
{
	size_t offset = 12;
	int count = 0;

	while (offset + 4 <= packet->length) {
		uint16_t chunk_length;
		if ((uint8_t)packet->data[offset] == wanted) {
			count++;
		}
		chunk_length = (uint16_t)(((uint8_t)packet->data[offset + 2] << 8) |
		                          (uint8_t)packet->data[offset + 3]);
		if (chunk_length < 4) {
			break;
		}
		offset += (chunk_length + 3U) & ~3U;
	}
	return (count);
}

static int
find_last_data_tsn(struct endpoint *ep, uint32_t initial_tsn, uint32_t *last_tsn)
{
	int i, found = 0;

	pthread_mutex_lock(&ep->mutex);
	for (i = 0; i < ep->count; i++) {
		uint32_t tsn;
		if (packet_chunk_tsn(&ep->queue[i], 0, &tsn) &&
		    ((int32_t)(tsn - initial_tsn) > 0) &&
		    (!found || ((int32_t)(tsn - initial_tsn) > (int32_t)(*last_tsn - initial_tsn)))) {
			*last_tsn = tsn;
			found = 1;
		}
	}
	pthread_mutex_unlock(&ep->mutex);
	return (found);
}

static int
conn_output(void *addr, void *buf, size_t length, uint8_t tos, uint8_t set_df)
{
	struct endpoint *to = ((struct endpoint *)addr)->peer;

	(void)tos;
	(void)set_df;
	pthread_mutex_lock(&to->mutex);
	if ((to->count >= MAX_PACKETS) || (length > MAX_PACKET_SIZE)) {
		pthread_mutex_unlock(&to->mutex);
		return (-1);
	}
	memcpy(to->queue[to->count].data, buf, length);
	to->queue[to->count].length = length;
	to->count++;
	pthread_mutex_unlock(&to->mutex);
	return (0);
}

static int
pop_chunk_packet(struct endpoint *ep, uint8_t chunk_type, struct packet *packet)
{
	int i, ret = 0;

	pthread_mutex_lock(&ep->mutex);
	for (i = 0; i < ep->count; i++) {
		if (packet_has_chunk(&ep->queue[i], chunk_type)) {
			*packet = ep->queue[i];
			memmove(&ep->queue[i], &ep->queue[i + 1],
			        (size_t)(ep->count - i - 1) * sizeof(struct packet));
			ep->count--;
			ret = 1;
			break;
		}
	}
	pthread_mutex_unlock(&ep->mutex);
	return (ret);
}

static int
pop_first_packet(struct endpoint *ep, struct packet *packet)
{
	int ret = 0;

	pthread_mutex_lock(&ep->mutex);
	if (ep->count > 0) {
		*packet = ep->queue[0];
		memmove(ep->queue, ep->queue + 1,
		        (size_t)(ep->count - 1) * sizeof(struct packet));
		ep->count--;
		ret = 1;
	}
	pthread_mutex_unlock(&ep->mutex);
	return (ret);
}

static int
deliver_all(struct endpoint *ep)
{
	struct packet packet;
	int count = 0;

	while (pop_first_packet(ep, &packet)) {
		usrsctp_conninput(ep, packet.data, packet.length, 0);
		count++;
	}
	return (count);
}

static int
receive_cb(struct socket *sock, union sctp_sockstore addr, void *data,
           size_t length, struct sctp_rcvinfo rcv, int flags, void *ulp_info)
{
	(void)sock;
	(void)addr;
	(void)rcv;
	(void)ulp_info;
	if (flags & MSG_NOTIFICATION) {
		free(data);
		return (1);
	}
	if (length == 0 || data == NULL || ((char *)data)[0] != 'A') {
		pthread_mutex_lock(&state_mutex);
		failed = 1;
		pthread_mutex_unlock(&state_mutex);
		free(data);
		return (1);
	}
	pthread_mutex_lock(&state_mutex);
	data_callbacks++;
	if (data_callbacks >= 1) {
		in_callback = 1;
		pthread_cond_broadcast(&state_cond);
		/* Thread B must deliver FORWARD-TSN and return before we continue. */
		wait_for(&done_b);
	}
	pthread_mutex_unlock(&state_mutex);
	free(data);
	return (1);
}

static struct socket *
open_socket(struct endpoint *ep, recv_callback_fn callback)
{
	struct socket *sock;
	struct sockaddr_conn sconn;
	struct linger linger;
	int interleave = 0;

	sock = usrsctp_socket(AF_CONN, SOCK_STREAM, IPPROTO_SCTP,
	                      callback, NULL, 0, NULL);
	if (sock == NULL) {
		perror("usrsctp_socket");
		exit(EXIT_FAILURE);
	}
	usrsctp_set_non_blocking(sock, 1);
	linger.l_onoff = 1;
	linger.l_linger = 0;
	usrsctp_setsockopt(sock, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger));
	if (usrsctp_setsockopt(sock, IPPROTO_SCTP, SCTP_FRAGMENT_INTERLEAVE,
	                       &interleave, sizeof(interleave)) < 0) {
		perror("SCTP_FRAGMENT_INTERLEAVE");
		exit(EXIT_FAILURE);
	}
	memset(&sconn, 0, sizeof(sconn));
	sconn.sconn_family = AF_CONN;
#ifdef HAVE_SCONN_LEN
	sconn.sconn_len = sizeof(sconn);
#endif
	sconn.sconn_port = htons(PORT);
	sconn.sconn_addr = ep;
	if (usrsctp_bind(sock, (struct sockaddr *)&sconn, sizeof(sconn)) < 0) {
		perror("usrsctp_bind");
		exit(EXIT_FAILURE);
	}
	if (usrsctp_connect(sock, (struct sockaddr *)&sconn, sizeof(sconn)) < 0 &&
	    errno != EINPROGRESS) {
		perror("usrsctp_connect");
		exit(EXIT_FAILURE);
	}
	return (sock);
}

static int
established(struct socket *sock)
{
	struct sctp_status status;
	socklen_t length = (socklen_t)sizeof(status);

	return ((usrsctp_getsockopt(sock, IPPROTO_SCTP, SCTP_STATUS,
	                            &status, &length) == 0) &&
	        (status.sstat_state == SCTP_ESTABLISHED));
}

static void *
deliver_partial_message(void *arg)
{
	struct packet packet;

	(void)arg;
	if (!pop_chunk_packet(&endpoint_b, 0, &packet) ||
	    (packet_chunk_count(&packet, 0) == 0) ||
	    !packet_chunk_tsn(&packet, 0, &first_tsn)) {
		pthread_mutex_lock(&state_mutex);
		failed = 1;
		done_a = 1;
		pthread_cond_broadcast(&state_cond);
		pthread_mutex_unlock(&state_mutex);
		return (NULL);
	}
	usrsctp_conninput(&endpoint_b, packet.data, packet.length, 0);
	pthread_mutex_lock(&state_mutex);
	done_a = 1;
	pthread_cond_broadcast(&state_cond);
	pthread_mutex_unlock(&state_mutex);
	return (NULL);
}

static void *
deliver_forward_tsn(void *arg)
{
	struct packet packet;
	int i;

	(void)arg;
	pthread_mutex_lock(&state_mutex);
	wait_for(&in_callback);
	pthread_mutex_unlock(&state_mutex);

	/* Deliver the SACK for the first fragment so the sender can transmit the rest. */
	deliver_all(&endpoint_a);
	for (i = 0; i < 500; i++) {
		usrsctp_handle_timers(10);
		if (pop_chunk_packet(&endpoint_b, FORWARD_TSN_CHUNK, &packet)) {
			if (!find_last_data_tsn(&endpoint_b, first_tsn, &last_data_tsn) ||
			    !packet_chunk_tsn(&packet, FORWARD_TSN_CHUNK, &forward_cum_tsn) ||
			    ((int32_t)(forward_cum_tsn - last_data_tsn) < 0)) {
				pthread_mutex_lock(&state_mutex);
				failed = 1;
				done_b = 1;
				pthread_cond_broadcast(&state_cond);
				pthread_mutex_unlock(&state_mutex);
				return (NULL);
			}
			usrsctp_conninput(&endpoint_b, packet.data, packet.length, 0);
			pthread_mutex_lock(&state_mutex);
			got_forward_tsn = 1;
			done_b = 1;
			pthread_cond_broadcast(&state_cond);
			pthread_mutex_unlock(&state_mutex);
			return (NULL);
		}
		sctp_test_usleep(10000);
	}
	pthread_mutex_lock(&state_mutex);
	failed = 1;
	done_b = 1;
	pthread_cond_broadcast(&state_cond);
	pthread_mutex_unlock(&state_mutex);
	return (NULL);
}

int
main(void)
{
	pthread_t input_a, input_b;
	struct sctp_sendv_spa spa;
	unsigned char message[MESSAGE_SIZE];
	uint32_t partial_point = 1;
	int nodelay = 1, round, rc;
	unsigned long finish_ms;

	// cppcheck-suppress invalidFunctionArg ; MinGW defines _IONBF as 4, a valid CRT mode.
	setvbuf(stdout, NULL, _IONBF, 0);
	endpoint_a.peer = &endpoint_b;
	endpoint_b.peer = &endpoint_a;
	if ((rc = pthread_mutex_init(&endpoint_a.mutex, NULL)) != 0 ||
	    (rc = pthread_mutex_init(&endpoint_b.mutex, NULL)) != 0) {
		fprintf(stderr, "pthread_mutex_init: %s\n", strerror(rc));
		return (EXIT_FAILURE);
	}

	usrsctp_init_nothreads(0, conn_output, debug_printf_stack);
	usrsctp_sysctl_set_sctp_ecn_enable(0);
	usrsctp_register_address(&endpoint_a);
	usrsctp_register_address(&endpoint_b);
	endpoint_a.sock = open_socket(&endpoint_a, NULL);
	endpoint_b.sock = open_socket(&endpoint_b, receive_cb);
	if (usrsctp_setsockopt(endpoint_a.sock, IPPROTO_SCTP, SCTP_NODELAY,
	                       &nodelay, sizeof(nodelay)) < 0 ||
	    usrsctp_setsockopt(endpoint_b.sock, IPPROTO_SCTP, SCTP_PARTIAL_DELIVERY_POINT,
	                       &partial_point, sizeof(partial_point)) < 0) {
		perror("SCTP socket option");
		return (EXIT_FAILURE);
	}

	for (round = 0; round < 10000; round++) {
		deliver_all(&endpoint_a);
		deliver_all(&endpoint_b);
		if (established(endpoint_a.sock) && established(endpoint_b.sock)) {
			break;
		}
		usrsctp_handle_timers(10);
		sctp_test_usleep(1000);
	}
	if (!established(endpoint_a.sock) || !established(endpoint_b.sock)) {
		fprintf(stderr, "Association not established\n");
		return (EXIT_FAILURE);
	}

	memset(message, 'A', sizeof(message));
	memset(&spa, 0, sizeof(spa));
	spa.sendv_flags = SCTP_SEND_SNDINFO_VALID | SCTP_SEND_PRINFO_VALID;
	spa.sendv_sndinfo.snd_sid = 0;
	spa.sendv_sndinfo.snd_flags = SCTP_UNORDERED;
	spa.sendv_prinfo.pr_policy = SCTP_PR_SCTP_TTL;
	spa.sendv_prinfo.pr_value = 1;
	if (usrsctp_sendv(endpoint_a.sock, message, sizeof(message), NULL, 0,
	                  &spa, sizeof(spa), SCTP_SENDV_SPA, 0) < 0) {
		perror("send partial message");
		return (EXIT_FAILURE);
	}


	if ((rc = pthread_create(&input_a, NULL, deliver_partial_message, NULL)) != 0 ||
	    (rc = pthread_create(&input_b, NULL, deliver_forward_tsn, NULL)) != 0) {
		fprintf(stderr, "pthread_create: %s\n", strerror(rc));
		return (EXIT_FAILURE);
	}
	pthread_join(input_a, NULL);
	pthread_join(input_b, NULL);

	pthread_mutex_lock(&state_mutex);
	rc = (!failed && done_a && done_b && got_forward_tsn && (data_callbacks == 1));
	printf("%s: FORWARD-TSN covered the missing unordered fragment while callback was blocked; "
	       "data TSN %u, FORWARD-TSN cumulative TSN %u\n",
	       rc ? "Passed" : "Failed", last_data_tsn, forward_cum_tsn);
	pthread_mutex_unlock(&state_mutex);

	usrsctp_close(endpoint_a.sock);
	usrsctp_close(endpoint_b.sock);
	usrsctp_deregister_address(&endpoint_a);
	usrsctp_deregister_address(&endpoint_b);
	for (finish_ms = 0; usrsctp_finish() != 0; finish_ms += 100) {
		if (finish_ms >= FINISH_TIMEOUT_MS) {
			fprintf(stderr, "usrsctp_finish() did not complete\n");
			return (EXIT_FAILURE);
		}
		usrsctp_handle_timers(100);
		sctp_test_usleep(100000);
	}
	return (rc ? EXIT_SUCCESS : EXIT_FAILURE);
}
