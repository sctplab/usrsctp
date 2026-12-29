/*
 * Copyright (C) 2026
 * All rights reserved.
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met: source redistributions retain this notice; binary redistributions
 * reproduce it in documentation/materials; contributor names may not endorse
 * derived products without prior written permission.
 * THIS SOFTWARE IS PROVIDED "AS IS", WITHOUT EXPRESS OR IMPLIED WARRANTIES.
 */

/*
 * Keep an unaccepted child's association callback active while closing its
 * listener. The callback reference must outlive removal/abort from so_comp.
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

#define PORT 5003
#define FINISH_TIMEOUT_MS 10000

struct endpoint { struct endpoint *peer; struct socket *sock; };
static struct endpoint a, b;
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static int entered, release_callback, callback_count;
static int close_child_in_callback, close_unaccepted_child, close_listener_before_child;
static int callback_closed_child;

static int
output(void *addr, void *buf, size_t len, uint8_t tos, uint8_t set_df)
{
	/* AF_CONN addr is the path handle; peer identifies the receiving endpoint. */
	struct endpoint *to = ((struct endpoint *)addr)->peer;
	(void)tos;
	(void)set_df;
	if (to == NULL)
		return (EINVAL);
	usrsctp_conninput(to, buf, len, 0);
	return (0);
}

static int
receive_cb(struct socket *sock, union sctp_sockstore addr, void *data,
           size_t len, struct sctp_rcvinfo rcv, int flags, void *ulp)
{
	struct sctp_assoc_change *sac;
	(void)addr;
	(void)rcv;
	(void)ulp;
	if (!(flags & MSG_NOTIFICATION) || len < sizeof(*sac)) {
		free(data);
		return (1);
	}
	sac = data;
	if (sac->sac_type != SCTP_ASSOC_CHANGE || sac->sac_state != SCTP_COMM_UP) {
		free(data);
		return (1);
	}
	pthread_mutex_lock(&mutex);
	callback_count++;
	entered = 1;
	pthread_cond_broadcast(&cond);
	while (!release_callback)
		pthread_cond_wait(&cond, &mutex);
	pthread_mutex_unlock(&mutex);
	if (close_child_in_callback) {
		/* The unaccepted variant closes while the listener queue still owns the child. */
		fprintf(stderr, "R4 close-child: callback closing child after %s\\n",
		        close_listener_before_child ? "listener close" :
		        (close_unaccepted_child ? "no accept" : "accept"));
		fflush(stderr);
		usrsctp_close(sock);
		fprintf(stderr, "R4 close-child: child close returned\\n");
		fflush(stderr);
		pthread_mutex_lock(&mutex);
		callback_closed_child = 1;
		pthread_cond_broadcast(&cond);
		pthread_mutex_unlock(&mutex);
	}
	free(data);
	return (1);
}

static struct socket *
create_socket(struct endpoint *ep, int callback)
{
	struct socket *so;
	struct sockaddr_conn addr;
	so = usrsctp_socket(AF_CONN, SOCK_STREAM, IPPROTO_SCTP,
	                    callback ? receive_cb : NULL, NULL, 0, NULL);
	if (so == NULL || usrsctp_set_non_blocking(so, 1) < 0) {
		perror("socket setup");
		exit(EXIT_FAILURE);
	}
	memset(&addr, 0, sizeof(addr));
	addr.sconn_family = AF_CONN;
#ifdef HAVE_SCONN_LEN
	addr.sconn_len = sizeof(addr);
#endif
	addr.sconn_port = htons(PORT);
	addr.sconn_addr = ep;
	if (usrsctp_bind(so, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		perror("usrsctp_bind");
		exit(EXIT_FAILURE);
	}
	return (so);
}

static void *
connect_client(void *unused)
{
	struct sockaddr_conn addr;
	(void)unused;
	memset(&addr, 0, sizeof(addr));
	addr.sconn_family = AF_CONN;
#ifdef HAVE_SCONN_LEN
	addr.sconn_len = sizeof(addr);
#endif
	addr.sconn_port = htons(PORT);
	addr.sconn_addr = &a;
	(void)usrsctp_connect(a.sock, (struct sockaddr *)&addr, sizeof(addr));
	return (NULL);
}

int
main(int argc, char **argv)
{
	pthread_t thread;
	struct sctp_event event;
	struct timespec deadline;
	int rc, elapsed;
	int timer_thread = 0;
	int argi;

	for (argi = 1; argi < argc; argi++) {
		if (strcmp(argv[argi], "threaded") == 0)
			timer_thread = 1;
		if (strcmp(argv[argi], "close-child") == 0)
			close_child_in_callback = 1;
		if (strcmp(argv[argi], "close-unaccepted-child") == 0) {
			close_child_in_callback = 1;
			close_unaccepted_child = 1;
		}
		if (strcmp(argv[argi], "listener-close-then-child-close") == 0) {
			close_child_in_callback = 1;
			close_listener_before_child = 1;
		}
	}

	a.peer = &b;
	b.peer = &a;
	if (timer_thread) {
		usrsctp_init(0, output, NULL);
	} else {
		usrsctp_init_nothreads(0, output, NULL);
	}
	usrsctp_register_address(&a);
	usrsctp_register_address(&b);
	b.sock = create_socket(&b, 1);
	memset(&event, 0, sizeof(event));
	event.se_assoc_id = SCTP_ALL_ASSOC;
	event.se_type = SCTP_ASSOC_CHANGE;
	event.se_on = 1;
	if (usrsctp_setsockopt(b.sock, IPPROTO_SCTP, SCTP_EVENT, &event, sizeof(event)) < 0 ||
	    usrsctp_listen(b.sock, 1) < 0) {
		perror("listener setup");
		return (EXIT_FAILURE);
	}
	a.sock = create_socket(&a, 0);
	rc = pthread_create(&thread, NULL, connect_client, NULL);
	if (rc != 0) {
		fprintf(stderr, "pthread_create: %s\n", strerror(rc));
		return (EXIT_FAILURE);
	}

	sctp_test_clock_gettime(CLOCK_REALTIME, &deadline);
	deadline.tv_sec += 10;
	pthread_mutex_lock(&mutex);
	while (!entered && (rc = pthread_cond_timedwait(&cond, &mutex, &deadline)) == 0)
		;
	pthread_mutex_unlock(&mutex);
	if (!entered) {
		fprintf(stderr, "unaccepted child callback did not enter (wait=%d)\n", rc);
		pthread_mutex_lock(&mutex);
		release_callback = 1;
		pthread_cond_broadcast(&cond);
		pthread_mutex_unlock(&mutex);
		pthread_join(thread, NULL);
		return (EXIT_FAILURE);
	}

	if (close_listener_before_child) {
		/* Remove and abort the child while its callback is still blocked. */
		usrsctp_close(b.sock);
		b.sock = NULL;
	}
	if (close_child_in_callback) {
		if (!close_unaccepted_child && !close_listener_before_child) {
			struct socket *accepted_child = NULL;

			/* Retain coverage for closing after the child has been accepted. */
			for (elapsed = 0; elapsed < 10000; elapsed++) {
				accepted_child = usrsctp_accept(b.sock, NULL, NULL);
				if (accepted_child != NULL)
					break;
				if (errno != EWOULDBLOCK && errno != EAGAIN) {
					perror("usrsctp_accept");
					return (EXIT_FAILURE);
				}
				sctp_test_usleep(1000);
			}
			if (accepted_child == NULL) {
				fprintf(stderr, "timed out accepting child before callback close\\n");
				return (EXIT_FAILURE);
			}
		}
		pthread_mutex_lock(&mutex);
		release_callback = 1;
		pthread_cond_broadcast(&cond);
		sctp_test_clock_gettime(CLOCK_REALTIME, &deadline);
		deadline.tv_sec += 10;
		while (!callback_closed_child &&
		       (rc = pthread_cond_timedwait(&cond, &mutex, &deadline)) == 0)
			;
		pthread_mutex_unlock(&mutex);
		if (!callback_closed_child) {
			fprintf(stderr, "callback did not close its child (wait=%d)\\n", rc);
			return (EXIT_FAILURE);
		}
	} else {
		/* The callback is holding its child reference while the listener closes. */
		usrsctp_close(b.sock);
		b.sock = NULL;
		pthread_mutex_lock(&mutex);
		release_callback = 1;
		pthread_cond_broadcast(&cond);
		pthread_mutex_unlock(&mutex);
	}
	pthread_join(thread, NULL);
	if (close_child_in_callback && !close_listener_before_child) {
		fprintf(stderr, "R4 close-child: main closing listener socket\\n");
		fflush(stderr);
		usrsctp_close(b.sock);
		fprintf(stderr, "R4 close-child: listener close returned\\n");
		fflush(stderr);
		b.sock = NULL;
	}

	if (callback_count != 1) {
		fprintf(stderr, "callback count mismatch: %d\n", callback_count);
		return (EXIT_FAILURE);
	}
	usrsctp_close(a.sock);
	usrsctp_deregister_address(&a);
	usrsctp_deregister_address(&b);
	for (elapsed = 0; usrsctp_finish() != 0; elapsed += 100) {
		if (!timer_thread) {
			usrsctp_handle_timers(100);
		}
		if (elapsed >= FINISH_TIMEOUT_MS) {
			fprintf(stderr, "usrsctp_finish() did not complete; reference leaked\n");
			return (EXIT_FAILURE);
		}
		sctp_test_usleep(100000);
	}
	printf("Passed: callback child-close lifetime scenario\n");
	return (EXIT_SUCCESS);
}
