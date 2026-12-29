/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Deterministic PR-SCTP Forward-TSN accounting regression reproducer.
 *
 * TEST_IDATA=0: legacy DATA R1 accounting case.
 * TEST_IDATA=1: I-DATA R2 partial-delivery accounting case (separate streams).
 * TEST_IDATA=2: I-DATA R1 ordered/unordered MID-collision case (same stream).
 *
 * The sender first transmits a small ordered message whose DATA packet
 * is dropped, then an unordered fragmented message. The R2 variant puts the
 * messages on separate streams; the R1 I-DATA collision variant uses the
 * same stream so their independent MID spaces collide. The transport shim
 * delivers only the latter message's first DATA packet and drops its
 * remaining DATA packets, while allowing FORWARD-TSN control packets through.
 * The receiver's
 * partial-delivery point is deliberately low so the first fragment places
 * the message on the read queue before the message is abandoned.
 *
 * Run with SCTP invariants enabled. On the unfixed candidate, the relevant
 * accounting underflow is expected to trigger an invariant panic when
 * FORWARD-TSN is processed. A fixed build must receive FORWARD-TSN and exit
 * successfully.
 */

#include "pthread_helper.h"
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <usrsctp.h>
#include "programs_helper.h"

#ifndef TEST_IDATA
#define TEST_IDATA 0
#endif

#define PORT 5000
#define MAX_PACKETS 256
#define MAX_PACKET_SIZE 2048
#define MESSAGE_SIZE 8192
#define PARTIAL_DELIVERY_POINT 1024
#define FORWARD_TIMEOUT_S 20

struct packet {
	size_t length;
	uint8_t data[MAX_PACKET_SIZE];
};

struct endpoint {
	struct socket *sock;
	struct endpoint *peer;
	pthread_mutex_t mutex;
	struct packet packets[MAX_PACKETS];
	unsigned int count;
};

static struct endpoint endpoint_a, endpoint_b;
static atomic_int stop_input;
static atomic_int data_packets_seen;
static atomic_int forward_packets_seen;
static atomic_int forward_packets_delivered;
static atomic_int drop_data;

static int
packet_has_chunk(const uint8_t *packet, size_t length, uint8_t wanted)
{
	size_t offset = 12;

	if (length < offset) {
		return (0);
	}
	while (offset + 4 <= length) {
		uint16_t chunk_length = (uint16_t)((packet[offset + 2] << 8) |
		                                   packet[offset + 3]);
		if (chunk_length < 4 || offset + chunk_length > length) {
			return (0);
		}
		if (packet[offset] == wanted) {
			return (1);
		}
		offset += (chunk_length + 3) & ~(size_t)3;
	}
	return (0);
}

static int
is_data_packet(const uint8_t *packet, size_t length)
{
	return (packet_has_chunk(packet, length, 0) ||
	        packet_has_chunk(packet, length, 64));
}

static int
is_forward_packet(const uint8_t *packet, size_t length)
{
#if TEST_IDATA
	return (packet_has_chunk(packet, length, 194));
#else
	return (packet_has_chunk(packet, length, 192));
#endif
}

static int
conn_output(void *addr, void *buffer, size_t length, uint8_t tos, uint8_t set_df)
{
	/* AF_CONN addr is the path handle; peer identifies the receiving endpoint. */
	struct endpoint *from = (struct endpoint *)addr;
	struct endpoint *to = from->peer;
	struct packet *packet;
	int data_packet;

	(void)tos;
	(void)set_df;
	data_packet = is_data_packet(buffer, length);
	if (atomic_load(&drop_data) && data_packet) {
		if (atomic_fetch_add(&data_packets_seen, 1) != 1) {
			/* Drop the preceding TSN, preserve this message's first fragment,
			 * and lose its remaining fragments. The gap keeps the partial
			 * message on the unordered stream queue during FORWARD-TSN. */
			return (0);
		}
	}
	if (is_forward_packet(buffer, length)) {
		atomic_fetch_add(&forward_packets_seen, 1);
	}
	pthread_mutex_lock(&to->mutex);
	if (to->count == MAX_PACKETS || length > MAX_PACKET_SIZE) {
		pthread_mutex_unlock(&to->mutex);
		return (0);
	}
	packet = &to->packets[to->count++];
	memcpy(packet->data, buffer, length);
	packet->length = length;
	pthread_mutex_unlock(&to->mutex);
	return (0);
}

static int
pop_packet(struct endpoint *endpoint, struct packet *packet)
{
	int found = 0;

	pthread_mutex_lock(&endpoint->mutex);
	if (endpoint->count != 0) {
		*packet = endpoint->packets[0];
		memmove(endpoint->packets, endpoint->packets + 1,
		        (endpoint->count - 1) * sizeof(struct packet));
		endpoint->count--;
		found = 1;
	}
	pthread_mutex_unlock(&endpoint->mutex);
	return (found);
}

static int
deliver(struct endpoint *endpoint)
{
	struct packet packet;
	int count = 0;

	while (pop_packet(endpoint, &packet)) {
		if (is_forward_packet(packet.data, packet.length)) {
			atomic_fetch_add(&forward_packets_delivered, 1);
		}
		usrsctp_conninput(endpoint, packet.data, packet.length, 0);
		count++;
	}
	return (count);
}

static void *
input_thread(void *arg)
{
	(void)arg;
	while (!atomic_load(&stop_input)) {
		if (deliver(&endpoint_a) + deliver(&endpoint_b) == 0) {
			sctp_test_sched_yield();
		}
	}
	(void)deliver(&endpoint_a);
	(void)deliver(&endpoint_b);
	return (NULL);
}

static struct socket *
open_socket(struct endpoint *endpoint, struct endpoint *peer, int passive)
{
	struct socket *sock;
	struct sockaddr_conn address;
	struct linger linger;
	int fragment_interleave = TEST_IDATA ? 2 : 0;

	sock = usrsctp_socket(AF_CONN, SOCK_STREAM, IPPROTO_SCTP,
	                      NULL, NULL, 0, NULL);
	if (sock == NULL) {
		perror("usrsctp_socket");
		exit(EXIT_FAILURE);
	}
	usrsctp_set_non_blocking(sock, 1);
	linger.l_onoff = 1;
	linger.l_linger = 0;
	if (usrsctp_setsockopt(sock, SOL_SOCKET, SO_LINGER,
	                       &linger, sizeof(linger)) < 0) {
		perror("SO_LINGER");
		exit(EXIT_FAILURE);
	}
	if (usrsctp_setsockopt(sock, IPPROTO_SCTP, SCTP_FRAGMENT_INTERLEAVE,
	                       &fragment_interleave, sizeof(fragment_interleave)) < 0) {
		perror("SCTP_FRAGMENT_INTERLEAVE");
		exit(EXIT_FAILURE);
	}
#if TEST_IDATA
	{
		struct sctp_assoc_value value;

		memset(&value, 0, sizeof(value));
		value.assoc_value = 1;
		if (usrsctp_setsockopt(sock, IPPROTO_SCTP,
		                       SCTP_INTERLEAVING_SUPPORTED,
		                       &value, sizeof(value)) < 0) {
			perror("SCTP_INTERLEAVING_SUPPORTED");
			exit(EXIT_FAILURE);
		}
	}
#endif
	memset(&address, 0, sizeof(address));
	address.sconn_family = AF_CONN;
#ifdef HAVE_SCONN_LEN
	address.sconn_len = sizeof(address);
#endif
	address.sconn_port = htons(PORT);
	address.sconn_addr = endpoint;
	if (usrsctp_bind(sock, (struct sockaddr *)&address, sizeof(address)) < 0) {
		perror("usrsctp_bind");
		exit(EXIT_FAILURE);
	}
	if (passive) {
		if (usrsctp_listen(sock, 1) < 0) {
			perror("usrsctp_listen");
			exit(EXIT_FAILURE);
		}
	} else {
		address.sconn_addr = endpoint;
		if (usrsctp_connect(sock, (struct sockaddr *)&address, sizeof(address)) < 0 &&
		    errno != EINPROGRESS) {
			perror("usrsctp_connect");
			exit(EXIT_FAILURE);
		}
	}
	return (sock);
}

static int
established(struct socket *sock)
{
	struct sctp_status status;
	socklen_t length = sizeof(status);

	return (usrsctp_getsockopt(sock, IPPROTO_SCTP, SCTP_STATUS,
	                           &status, &length) == 0 &&
	        status.sstat_state == SCTP_ESTABLISHED);
}

static void
send_message(struct socket *sock, uint16_t sid, int unordered, size_t length)
{
	struct sctp_sendv_spa spa;
	uint8_t data[MESSAGE_SIZE];
	ssize_t result;

	memset(data, 0x5a, sizeof(data));
	memset(&spa, 0, sizeof(spa));
	spa.sendv_flags = SCTP_SEND_SNDINFO_VALID | SCTP_SEND_PRINFO_VALID;
	spa.sendv_sndinfo.snd_sid = sid;
	spa.sendv_sndinfo.snd_flags = unordered ? SCTP_UNORDERED : 0;
	spa.sendv_prinfo.pr_policy = SCTP_PR_SCTP_RTX;
	spa.sendv_prinfo.pr_value = 0;
	do {
		result = usrsctp_sendv(sock, data, length, NULL, 0,
		                       &spa, sizeof(spa), SCTP_SENDV_SPA, 0);
		if (result < 0 && (errno == EWOULDBLOCK || errno == EAGAIN)) {
			sctp_test_sched_yield();
		}
	} while (result < 0 && (errno == EWOULDBLOCK || errno == EAGAIN));
	if (result != (ssize_t)length) {
		perror("usrsctp_sendv");
		exit(EXIT_FAILURE);
	}
}

int
main(void)
{
	pthread_t input;
	uint32_t partial_delivery_point = PARTIAL_DELIVERY_POINT;
	int round;
	int finish_wait;

	endpoint_a.peer = &endpoint_b;
	endpoint_b.peer = &endpoint_a;
	if (pthread_mutex_init(&endpoint_a.mutex, NULL) != 0 ||
	    pthread_mutex_init(&endpoint_b.mutex, NULL) != 0) {
		fprintf(stderr, "pthread_mutex_init failed\n");
		return (EXIT_FAILURE);
	}
	usrsctp_init(0, conn_output, debug_printf_stack);
	usrsctp_sysctl_set_sctp_ecn_enable(0);
	usrsctp_register_address(&endpoint_a);
	usrsctp_register_address(&endpoint_b);
	if (pthread_create(&input, NULL, input_thread, NULL) != 0) {
		fprintf(stderr, "pthread_create failed\n");
		return (EXIT_FAILURE);
	}
	/* Establish a conventional AF_CONN listener/client association. */
	endpoint_b.sock = open_socket(&endpoint_b, &endpoint_a, 1);
	endpoint_a.sock = open_socket(&endpoint_a, &endpoint_b, 0);
	{
		struct socket *listener = endpoint_b.sock;

		for (round = 0; round < 10000; round++) {
			endpoint_b.sock = usrsctp_accept(listener, NULL, NULL);
			if (endpoint_b.sock != NULL) {
				break;
			}
			if (errno != EWOULDBLOCK && errno != EAGAIN) {
				perror("usrsctp_accept");
				exit(EXIT_FAILURE);
			}
			sctp_test_usleep(1000);
		}
		if (endpoint_b.sock == NULL) {
			fprintf(stderr, "Timed out waiting for accepted association\\n");
			exit(EXIT_FAILURE);
		}
		usrsctp_close(listener);
	}
	if (usrsctp_setsockopt(endpoint_b.sock, IPPROTO_SCTP,
	                       SCTP_PARTIAL_DELIVERY_POINT,
	                       &partial_delivery_point,
	                       sizeof(partial_delivery_point)) < 0) {
		perror("SCTP_PARTIAL_DELIVERY_POINT");
		return (EXIT_FAILURE);
	}
	for (round = 0; round < 10000; round++) {
		if (established(endpoint_a.sock) && established(endpoint_b.sock)) {
			break;
		}
		sctp_test_usleep(1000);
	}
	if (!established(endpoint_a.sock) || !established(endpoint_b.sock)) {
		fprintf(stderr, "Association not established\n");
		return (EXIT_FAILURE);
	}

	atomic_store(&drop_data, 1);
	/*
	 * First create a missing TSN, then deliver only the first fragment of
	 * the following unordered message. This keeps its first TSN above the
	 * cumulative TSN when FORWARD-TSN arrives, so the legacy cleanup leaves
	 * the partial message linked on the unordered stream queue.
	 */
	send_message(endpoint_a.sock, 0, 0, 64);
	for (round = 0; round < 5000 && atomic_load(&data_packets_seen) == 0; round++) {
		sctp_test_usleep(1000);
	}
	if (atomic_load(&data_packets_seen) == 0) {
		fprintf(stderr, "The initial TSN was not emitted\\n");
		return (EXIT_FAILURE);
	}
	send_message(endpoint_a.sock, TEST_IDATA == 2 ? 0 : 1, 1, MESSAGE_SIZE);

	for (round = 0; round < FORWARD_TIMEOUT_S * 1000; round++) {
		if (atomic_load(&forward_packets_delivered) != 0) {
			break;
		}
		sctp_test_usleep(1000);
	}
	atomic_store(&stop_input, 1);
	pthread_join(input, NULL);

	if (atomic_load(&forward_packets_seen) == 0 ||
	    atomic_load(&forward_packets_delivered) == 0) {
		fprintf(stderr, "No FORWARD-TSN reached the receiver (seen=%d delivered=%d)\n",
		        atomic_load(&forward_packets_seen),
		        atomic_load(&forward_packets_delivered));
		return (EXIT_FAILURE);
	}
	printf("Received %sFORWARD-TSN after partial delivery; data packets observed=%d\n",
#if TEST_IDATA
	       "I-",
#else
	       "",
#endif
	       atomic_load(&data_packets_seen));

	usrsctp_close(endpoint_a.sock);
	usrsctp_close(endpoint_b.sock);
	usrsctp_deregister_address(&endpoint_a);
	usrsctp_deregister_address(&endpoint_b);
	for (finish_wait = 0; usrsctp_finish() != 0; finish_wait += 100) {
		if (finish_wait >= 30000) {
			fprintf(stderr, "usrsctp_finish() did not complete\n");
			return (EXIT_FAILURE);
		}
		sctp_test_usleep(100000);
	}
	return (EXIT_SUCCESS);
}
