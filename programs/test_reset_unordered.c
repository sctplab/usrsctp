// Unordered DATA held on pending_reply_queue during an incoming stream reset is
// queued as ordered when the reset is performed.
//
// Two associations over AF_CONN, without threads; packets go through a queue,
// so one of A's packets can be held back. For N = 0, 1, 2 ordered messages
// before, and the second unordered message sent before or after the reset:
//   1. A -> B, stream 1: N ordered messages
//   2. A -> B, stream 5: one ordered message; stream 2: one ordered message
//      whose packets are held back
//   3. A resets its outgoing stream 5: B's reset waits for the held TSN
//   4. A -> B, stream 1: unordered, 500 bytes (B holds it: pending_reply_queue)
//   5. A -> B, stream 1: unordered, 3000 bytes (fragmented), before or after 6
//   6. the held packets given to B: the reset is performed
//   7. A -> B, stream 1: ordered, 60 bytes
// Expected: B gets each message once and whole, the association stays up.
// The tags printed: D E (streams 5, 2), N M (unordered), O (ordered), each
// with its length as received.
//
//   cc -o reset_unordered reset_unordered.c -I<prefix>/include -L<prefix>/lib -lusrsctp
#ifdef _WIN32
#include <winsock2.h>
#else
#include <arpa/inet.h>
#endif
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <usrsctp.h>

#define PORT 5000
#define MTU 1160
#define QSIZE 1024

struct packet {
	int to; // 0: A, 1: B
	size_t len;
	uint8_t data[2048];
};

static struct packet queue[QSIZE];
static int qhead, qtail;
static struct packet held[16];
static int nheld;
static int hold_stream = -1; // A's packets with DATA on this stream are held back

struct message {
	uint16_t sid;
	uint8_t tag; // the first byte: the message's tag
	size_t len;
	int unordered;
};

static struct {
	struct socket* sock;
	int up, lost, resets;
	struct message msgs[64];
	int nmsg;
	uint8_t partial[65536]; // a message delivered in parts
	size_t npartial;
} ep[2];

static int carries_data_on(const uint8_t* p, size_t len, int sid) {
	size_t off, n;
	for (off = 12; off + 16 <= len; off += (n + 3) & ~(size_t)3) {
		n = ((size_t)p[off + 2] << 8) | p[off + 3];
		if (n < 4) {
			break;
		}
		if (0 == p[off] && sid == ((p[off + 8] << 8) | p[off + 9])) {
			return 1;
		}
	}
	return 0;
}

static void fail(const char* what);

static int conn_output(void* addr, void* buf, size_t len, uint8_t tos, uint8_t set_df) {
	int from = (int)(intptr_t)addr - 1;
	struct packet* p;
	(void)tos, (void)set_df;
	if (len > sizeof(queue[0].data)) {
		fail("packet too big");
	}
	if (0 == from && hold_stream >= 0 && carries_data_on(buf, len, hold_stream) && nheld < 16) {
		p = &held[nheld++];
	} else {
		if (qtail - qhead >= QSIZE) {
			return 0;
		}
		p = &queue[qtail++ % QSIZE];
	}
	p->to = 1 - from;
	p->len = len;
	memcpy(p->data, buf, len);
	return 0;
}

static void deliver(const struct packet* p) {
	usrsctp_conninput((void*)(intptr_t)(p->to + 1), p->data, p->len, 0);
}

// packets delivered, timers driven in 10 ms ticks
static void run(int ms) {
	int t;
	for (t = 0; t <= ms; t += 10) {
		while (qhead < qtail) {
			struct packet p = queue[qhead++ % QSIZE];
			deliver(&p);
		}
		usrsctp_handle_timers(10);
	}
}

static int on_receive(struct socket* sock, union sctp_sockstore addr, void* data, size_t len,
                      struct sctp_rcvinfo rcv, int flags, void* ulp_info) {
	int i = (int)(intptr_t)ulp_info;
	(void)sock, (void)addr;
	if (NULL == data) {
		return 1;
	}
	if (flags & MSG_NOTIFICATION) {
		union sctp_notification* n = (union sctp_notification*)data;
		if (SCTP_ASSOC_CHANGE == n->sn_header.sn_type) {
			if (SCTP_COMM_UP == n->sn_assoc_change.sac_state) {
				ep[i].up++;
			} else if (SCTP_COMM_LOST == n->sn_assoc_change.sac_state
			           || SCTP_SHUTDOWN_COMP == n->sn_assoc_change.sac_state) {
				ep[i].lost++;
			}
		} else if (SCTP_STREAM_RESET_EVENT == n->sn_header.sn_type) {
			ep[i].resets++;
		}
	} else {
		if (ep[i].npartial + len <= sizeof(ep[i].partial)) {
			memcpy(ep[i].partial + ep[i].npartial, data, len);
		}
		ep[i].npartial += len;
		if ((flags & MSG_EOR) && ep[i].nmsg < 64) {
			struct message* m = &ep[i].msgs[ep[i].nmsg++];
			m->sid = rcv.rcv_sid;
			m->tag = ep[i].partial[0];
			m->len = ep[i].npartial;
			m->unordered = (rcv.rcv_flags & SCTP_UNORDERED) ? 1 : 0;
			ep[i].npartial = 0;
		}
	}
	free(data);
	return 1;
}

static void fail(const char* what) {
	fprintf(stderr, "%s\n", what);
	exit(2);
}

static struct socket* open_socket(int i) {
	struct socket* s;
	struct sockaddr_conn sconn;
	struct sctp_assoc_value av;
	struct sctp_initmsg init;
	struct sctp_event ev;
	uint16_t types[] = {SCTP_ASSOC_CHANGE, SCTP_STREAM_RESET_EVENT};
	struct sctp_paddrparams pp;
	struct linger lg;
	int on = 1;
	size_t k;

	s = usrsctp_socket(AF_CONN, SOCK_STREAM, IPPROTO_SCTP, on_receive, NULL, 0, (void*)(intptr_t)i);
	if (NULL == s) {
		fail("usrsctp_socket");
	}
	usrsctp_set_non_blocking(s, 1);
	lg.l_onoff = 1; // close: abort
	lg.l_linger = 0;
	if (usrsctp_setsockopt(s, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg)) < 0) {
		fail("SO_LINGER");
	}
	if (usrsctp_setsockopt(s, IPPROTO_SCTP, SCTP_NODELAY, &on, sizeof(on)) < 0
	    || usrsctp_setsockopt(s, IPPROTO_SCTP, SCTP_RECVRCVINFO, &on, sizeof(on)) < 0) {
		fail("setsockopt");
	}
	memset(&av, 0, sizeof(av));
	av.assoc_id = SCTP_ALL_ASSOC;
	av.assoc_value = SCTP_ENABLE_RESET_STREAM_REQ;
	if (usrsctp_setsockopt(s, IPPROTO_SCTP, SCTP_ENABLE_STREAM_RESET, &av, sizeof(av)) < 0) {
		fail("SCTP_ENABLE_STREAM_RESET");
	}
	memset(&init, 0, sizeof(init));
	init.sinit_num_ostreams = 16;
	init.sinit_max_instreams = 16;
	if (usrsctp_setsockopt(s, IPPROTO_SCTP, SCTP_INITMSG, &init, sizeof(init)) < 0) {
		fail("SCTP_INITMSG");
	}
	memset(&ev, 0, sizeof(ev));
	ev.se_assoc_id = SCTP_ALL_ASSOC;
	ev.se_on = 1;
	for (k = 0; k < sizeof(types) / sizeof(types[0]); k++) {
		ev.se_type = types[k];
		if (usrsctp_setsockopt(s, IPPROTO_SCTP, SCTP_EVENT, &ev, sizeof(ev)) < 0) {
			fail("SCTP_EVENT");
		}
	}

	memset(&sconn, 0, sizeof(sconn));
	sconn.sconn_family = AF_CONN;
#if defined(__APPLE__) || defined(__Bitrig__) || defined(__DragonFly__) || defined(__FreeBSD__) \
    || defined(__OpenBSD__) || defined(__NetBSD__)
	sconn.sconn_len = sizeof(sconn); // (usrsctp.h: the BSDs' layout)
#endif
	sconn.sconn_port = htons(PORT);
	sconn.sconn_addr = (void*)(intptr_t)(i + 1);
	if (usrsctp_bind(s, (struct sockaddr*)&sconn, sizeof(sconn)) < 0) {
		fail("usrsctp_bind");
	}
	// the peer: our own address too (usrsctp_conninput gives the receiver's address as both ends)
	if (usrsctp_connect(s, (struct sockaddr*)&sconn, sizeof(sconn)) < 0 && EINPROGRESS != errno) {
		fail("usrsctp_connect");
	}
	memset(&pp, 0, sizeof(pp)); // a fixed path MTU, as over DTLS
	memcpy(&pp.spp_address, &sconn, sizeof(sconn));
	pp.spp_flags = SPP_PMTUD_DISABLE;
	pp.spp_pathmtu = MTU - 12;
	if (usrsctp_setsockopt(s, IPPROTO_SCTP, SCTP_PEER_ADDR_PARAMS, &pp, sizeof(pp)) < 0) {
		fail("SCTP_PEER_ADDR_PARAMS");
	}
	return s;
}

static void send_msg(int i, uint16_t sid, int unordered, uint8_t tag, size_t len) {
	static uint8_t buf[65536];
	struct sctp_sndinfo snd;
	memset(buf, tag, len);
	memset(&snd, 0, sizeof(snd));
	snd.snd_sid = sid;
	snd.snd_flags = unordered ? SCTP_UNORDERED : 0;
	snd.snd_ppid = htonl(53); // WebRTC Binary
	if (usrsctp_sendv(ep[i].sock, buf, len, NULL, 0, &snd, sizeof(snd), SCTP_SENDV_SNDINFO, 0) < 0) {
		printf("    sending %c failed: errno %d\n", tag, errno);
	}
}

static void reset_stream(int i, uint16_t sid) {
	size_t len = sizeof(struct sctp_reset_streams) + sizeof(uint16_t);
	struct sctp_reset_streams* srs = calloc(1, len);
	if (srs == NULL) {
		fail("calloc");
	}
	srs->srs_assoc_id = SCTP_ALL_ASSOC;
	srs->srs_flags = SCTP_STREAM_RESET_OUTGOING;
	srs->srs_number_streams = 1;
	srs->srs_stream_list[0] = sid;
	if (usrsctp_setsockopt(ep[i].sock, IPPROTO_SCTP, SCTP_RESET_STREAMS, srs, (socklen_t)len) < 0) {
		fail("SCTP_RESET_STREAMS");
	}
	free(srs);
}

// one case: returns 0 when B got every message once and whole, the association up
static int run_case(int ordered_before, int late) {
	static const struct {
		uint16_t sid;
		uint8_t tag;
		size_t len;
	} expected[] = {
	    {5, 'D', 100}, // stream 5, then reset
	    {2, 'E', 100}, // held back: the reset waits for its TSN
	    {1, 'N', 500}, // unordered, complete: on pending_reply_queue
	    {1, 'M', 3000}, // unordered, fragmented
	    {1, 'O', 60}, // ordered, last
	};
	int i, j, base, ok = 1;

	printf("%d ordered before, the second unordered message %s the reset:\n", ordered_before, late ? "after" : "before");
	memset(ep, 0, sizeof(ep));
	qhead = qtail = nheld = 0;
	hold_stream = -1;
	for (i = 0; i < 2; i++) {
		usrsctp_register_address((void*)(intptr_t)(i + 1));
	}
	ep[0].sock = open_socket(0);
	ep[1].sock = open_socket(1);
	run(500);
	if (1 != ep[0].up || 1 != ep[1].up) {
		fail("association not up");
	}

	for (i = 0; i < ordered_before; i++) {
		send_msg(0, 1, 0, 'a', 50);
	}
	run(300);
	base = ep[1].nmsg;

	hold_stream = 2;
	send_msg(0, 5, 0, 'D', 100);
	send_msg(0, 2, 0, 'E', 100); // held back
	run(300);
	reset_stream(0, 5);
	run(100);
	send_msg(0, 1, 1, 'N', 500);
	run(100);
	if (!late) {
		send_msg(0, 1, 1, 'M', 3000);
		run(100);
	}
	hold_stream = -1;
	for (i = 0; i < nheld; i++) {
		deliver(&held[i]); // the reset performed
	}
	nheld = 0;
	run(100);
	if (late) {
		send_msg(0, 1, 1, 'M', 3000);
	}
	send_msg(0, 1, 0, 'O', 60);
	run(1000);

	printf("    B got");
	for (i = base; i < ep[1].nmsg; i++) {
		printf(" %c:%zu", ep[1].msgs[i].tag, ep[1].msgs[i].len);
	}
	printf("; resets %d, association %s\n", ep[1].resets, ep[1].lost ? "LOST" : "up");

	for (j = 0; j < (int)(sizeof(expected) / sizeof(expected[0])); j++) {
		int n = 0;
		for (i = base; i < ep[1].nmsg; i++) {
			n += ep[1].msgs[i].sid == expected[j].sid && ep[1].msgs[i].tag == expected[j].tag
			     && ep[1].msgs[i].len == expected[j].len;
		}
		if (1 != n) {
			printf("    FAIL: message %c (%zu bytes, stream %u) received whole %d times\n", expected[j].tag,
			       expected[j].len, expected[j].sid, n);
			ok = 0;
		}
	}
	if (ep[1].nmsg - base != (int)(sizeof(expected) / sizeof(expected[0]))) {
		ok = 0;
	}
	if (ep[1].lost || ep[0].lost) {
		printf("    FAIL: association lost\n");
		ok = 0;
	}

	usrsctp_close(ep[0].sock);
	usrsctp_close(ep[1].sock);
	run(100);
	for (i = 0; i < 2; i++) {
		usrsctp_deregister_address((void*)(intptr_t)(i + 1));
	}
	return ok ? 0 : 1;
}

int main(void) {
	int late, ordered, failed = 0;
	usrsctp_init_nothreads(0, conn_output, NULL);
	usrsctp_sysctl_set_sctp_ecn_enable(0);
	for (late = 0; late < 2; late++) {
		for (ordered = 0; ordered < 3; ordered++) {
			failed += run_case(ordered, late);
		}
	}
	while (usrsctp_finish() != 0) {
		usrsctp_handle_timers(10);
	}
	printf("%s: %d of 6 cases failed\n", failed ? "FAIL" : "PASS", failed);
	return failed ? 1 : 0;
}
