/*
 * Test-only portability helpers for pthread regression tests.
 *
 * Keep the POSIX implementations on Unix. MinGW uses Win32 timing and
 * scheduling primitives together with Winsock for the socket byte-order
 * functions used by these tests.
 */

#ifndef PTHREAD_HELPER_H
#define PTHREAD_HELPER_H

#include <time.h>

#ifdef _WIN32

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#ifndef CLOCK_REALTIME
#define CLOCK_REALTIME 0
#endif
#ifndef CLOCK_MONOTONIC
#define CLOCK_MONOTONIC 1
#endif

static inline int
sctp_test_clock_gettime(int clock_id, struct timespec *ts)
{
	if (clock_id == CLOCK_REALTIME) {
		FILETIME file_time;
		ULARGE_INTEGER ticks;

		GetSystemTimeAsFileTime(&file_time);
		ticks.LowPart = file_time.dwLowDateTime;
		ticks.HighPart = file_time.dwHighDateTime;
		ticks.QuadPart -= 116444736000000000ULL;
		ts->tv_sec = (long)(ticks.QuadPart / 10000000ULL);
		ts->tv_nsec = (long)((ticks.QuadPart % 10000000ULL) * 100ULL);
		return (0);
	} else {
		LARGE_INTEGER frequency, counter;

		if (!QueryPerformanceFrequency(&frequency) ||
		    !QueryPerformanceCounter(&counter)) {
			return (-1);
		}
		ts->tv_sec = (long)(counter.QuadPart / frequency.QuadPart);
		ts->tv_nsec = (long)(((counter.QuadPart % frequency.QuadPart) *
		                      1000000000LL) / frequency.QuadPart);
		return (0);
	}
}

static inline int
sctp_test_usleep(unsigned int usec)
{
	Sleep((DWORD)((usec + 999U) / 1000U));
	return (0);
}

static inline int
sctp_test_sched_yield(void)
{
	SwitchToThread();
	return (0);
}

#else

#include <arpa/inet.h>
#include <sched.h>
#include <unistd.h>

static inline int
sctp_test_clock_gettime(clockid_t clock_id, struct timespec *ts)
{
	return (clock_gettime(clock_id, ts));
}

static inline int
sctp_test_usleep(unsigned int usec)
{
	return (usleep(usec));
}

static inline int
sctp_test_sched_yield(void)
{
	return (sched_yield());
}

#endif

#endif /* PTHREAD_HELPER_H */
