/*
 * Local SCTP integration-test peer used by test_integration_runner.
 *
 * It provides two loopback server modes:
 *   --af-conn <local-udp-port> <remote-udp-port> <sctp-port>
 *   --ip4|--ip6 <sctp-port> <local-udp-encaps-port> <remote-udp-encaps-port>
 *
 * The AF_CONN mode exchanges SCTP packets over a connected UDP socket, matching
 * the transport used by st_client. The IP modes use usrsctp's UDP encapsulation
 * and return a minimal HTTP/SCTP response to http_client and
 * http_client_upcall.
 */

#include <sys/types.h>

#ifdef _WIN32
#define _CRT_SECURE_NO_WARNINGS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef SOCKET integration_socket_t;
#else
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <unistd.h>
#include <errno.h>
typedef int integration_socket_t;
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include <usrsctp.h>
#include "programs_helper.h"

#define RECEIVE_BUFFER_SIZE 65536
#define FINISH_ATTEMPTS 60

static volatile int packet_reader_running = 0;

static void
sleep_milliseconds(unsigned int milliseconds)
{
#ifdef _WIN32
    Sleep(milliseconds);
#else
    struct timeval delay;

    delay.tv_sec = milliseconds / 1000;
    delay.tv_usec = (milliseconds % 1000) * 1000;
    select(0, NULL, NULL, NULL, &delay);
#endif
}

static int
finish_stack(void)
{
    unsigned int attempt;

    for (attempt = 0; attempt < FINISH_ATTEMPTS; attempt++) {
        if (usrsctp_finish() == 0) {
            return (0);
        }
        sleep_milliseconds(100);
    }
    fprintf(stderr, "usrsctp_finish did not complete\n");
    return (-1);
}

static int
parse_port(const char *text, uint16_t *port)
{
    char *end = NULL;
    long value;

    value = strtol(text, &end, 10);
    if ((end == text) || (*end != '\0') || (value < 1) || (value > 65535)) {
        return (-1);
    }
    *port = (uint16_t)value;
    return (0);
}

static int
conn_output(void *address, void *buffer, size_t length, uint8_t tos, uint8_t set_df)
{
    (void)tos;
    (void)set_df;
#ifdef _WIN32
    {
        integration_socket_t *fd = (integration_socket_t *)address;
        if (send(*fd, (const char *)buffer, (int)length, 0) == SOCKET_ERROR) {
            return (WSAGetLastError());
        }
    }
#else
    {
        integration_socket_t *fd = (integration_socket_t *)address;
        if (send(*fd, buffer, length, 0) < 0) {
            return (errno);
        }
    }
#endif
    return (0);
}

#ifdef _WIN32
static DWORD WINAPI
packet_reader(void *argument)
#else
static void *
packet_reader(void *argument)
#endif
{
    integration_socket_t *fd = (integration_socket_t *)argument;
    char buffer[RECEIVE_BUFFER_SIZE];

    while (packet_reader_running) {
        fd_set readfds;
        struct timeval timeout;
        int selected;

        FD_ZERO(&readfds);
        FD_SET(*fd, &readfds);
        timeout.tv_sec = 0;
        timeout.tv_usec = 100000;
#ifdef _WIN32
        selected = select(0, &readfds, NULL, NULL, &timeout);
#else
        selected = select(*fd + 1, &readfds, NULL, NULL, &timeout);
#endif
        if (selected < 0) {
            continue;
        }
        if (selected == 0) {
            continue;
        }
#ifdef _WIN32
        {
            int length = recv(*fd, buffer, sizeof(buffer), 0);
            if (length <= 0) {
                break;
            }
            usrsctp_conninput((void *)fd, buffer, (size_t)length, 0);
        }
#else
        {
            ssize_t length = recv(*fd, buffer, sizeof(buffer), 0);
            if (length <= 0) {
                break;
            }
            usrsctp_conninput((void *)fd, buffer, (size_t)length, 0);
        }
#endif
    }
#ifdef _WIN32
    return (0);
#else
    return (NULL);
#endif
}

static int
start_packet_reader(integration_socket_t *fd,
#ifdef _WIN32
                    HANDLE *thread
#else
                    pthread_t *thread
#endif
)
{
    packet_reader_running = 1;
#ifdef _WIN32
    *thread = CreateThread(NULL, 0, packet_reader, fd, 0, NULL);
    return (*thread == NULL ? -1 : 0);
#else
    return (pthread_create(thread, NULL, packet_reader, fd));
#endif
}

static void
stop_packet_reader(integration_socket_t fd,
#ifdef _WIN32
                   HANDLE thread
#else
                   pthread_t thread
#endif
)
{
    packet_reader_running = 0;
#ifdef _WIN32
    shutdown(fd, SD_BOTH);
    closesocket(fd);
    WaitForSingleObject(thread, 5000);
    CloseHandle(thread);
#else
    shutdown(fd, SHUT_RDWR);
    close(fd);
    pthread_join(thread, NULL);
#endif
}

static int
af_conn_server(uint16_t local_udp_port, uint16_t remote_udp_port, uint16_t sctp_port)
{
    integration_socket_t fd;
    struct sockaddr_in local_address, remote_address;
    struct sockaddr_conn local_sctp_address;
    struct socket *listener = NULL, *connection = NULL;
#ifdef _WIN32
    WSADATA winsock_data;
    HANDLE reader_thread = NULL;
#else
    pthread_t reader_thread;
#endif
    char buffer[RECEIVE_BUFFER_SIZE];
    struct sctp_rcvinfo receive_info;
    socklen_t info_length;
    unsigned int info_type;
    int message_flags;
    ssize_t received;
    struct sctp_sndinfo send_info;
    static const char response[] = "AF_CONN integration response";
    int result = 1;

#ifdef _WIN32
    if (WSAStartup(MAKEWORD(2, 2), &winsock_data) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return (1);
    }
#endif

    fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
#ifdef _WIN32
    if (fd == INVALID_SOCKET) {
#else
    if (fd < 0) {
#endif
        perror("UDP socket");
        goto out_winsock;
    }

    memset(&local_address, 0, sizeof(local_address));
    local_address.sin_family = AF_INET;
#ifdef HAVE_SIN_LEN
    local_address.sin_len = sizeof(local_address);
#endif
    local_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    local_address.sin_port = htons(local_udp_port);
    if (bind(fd, (struct sockaddr *)&local_address, sizeof(local_address)) < 0) {
        perror("UDP bind");
        goto out_socket;
    }

    memset(&remote_address, 0, sizeof(remote_address));
    remote_address.sin_family = AF_INET;
#ifdef HAVE_SIN_LEN
    remote_address.sin_len = sizeof(remote_address);
#endif
    remote_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    remote_address.sin_port = htons(remote_udp_port);
    if (connect(fd, (struct sockaddr *)&remote_address, sizeof(remote_address)) < 0) {
        perror("UDP connect");
        goto out_socket;
    }

    usrsctp_init(0, conn_output, debug_printf_stack);
#ifdef SCTP_DEBUG
    usrsctp_sysctl_set_sctp_debug_on(SCTP_DEBUG_NONE);
#endif
    usrsctp_register_address((void *)&fd);
    if (start_packet_reader(&fd, &reader_thread) != 0) {
        fprintf(stderr, "Could not start AF_CONN UDP receive thread\n");
        usrsctp_deregister_address((void *)&fd);
#ifdef _WIN32
        closesocket(fd);
#else
        close(fd);
#endif
        goto out_stack;
    }

    listener = usrsctp_socket(AF_CONN, SOCK_STREAM, IPPROTO_SCTP, NULL, NULL, 0, NULL);
    if (listener == NULL) {
        perror("AF_CONN usrsctp_socket");
        goto out_reader;
    }
    memset(&local_sctp_address, 0, sizeof(local_sctp_address));
    local_sctp_address.sconn_family = AF_CONN;
#ifdef HAVE_SCONN_LEN
    local_sctp_address.sconn_len = sizeof(local_sctp_address);
#endif
    local_sctp_address.sconn_port = htons(sctp_port);
    local_sctp_address.sconn_addr = (void *)&fd;
    if (usrsctp_bind(listener, (struct sockaddr *)&local_sctp_address,
                     sizeof(local_sctp_address)) < 0) {
        perror("AF_CONN usrsctp_bind");
        goto out_listener;
    }
    if (usrsctp_listen(listener, 1) < 0) {
        perror("AF_CONN usrsctp_listen");
        goto out_listener;
    }

    printf("READY AF_CONN %u\n", sctp_port);
    fflush(stdout);
    connection = usrsctp_accept(listener, NULL, NULL);
    if (connection == NULL) {
        perror("AF_CONN usrsctp_accept");
        goto out_listener;
    }

    do {
        union sctp_sockstore from;
        socklen_t from_length = sizeof(from);

        info_length = sizeof(receive_info);
        info_type = 0;
        message_flags = 0;
        received = usrsctp_recvv(connection, buffer, sizeof(buffer),
                                 (struct sockaddr *)&from, &from_length,
                                 &receive_info, &info_length, &info_type,
                                 &message_flags);
        if ((received > 0) && (message_flags & MSG_NOTIFICATION)) {
            continue;
        }
        break;
    } while (1);

    if (received <= 0) {
        fprintf(stderr, "AF_CONN peer closed before sending data\n");
        goto out_connection;
    }

    memset(&send_info, 0, sizeof(send_info));
    send_info.snd_ppid = htonl(39);
    if (usrsctp_sendv(connection, response, sizeof(response) - 1, NULL, 0,
                      &send_info, sizeof(send_info), SCTP_SENDV_SNDINFO, 0) < 0) {
        perror("AF_CONN usrsctp_sendv");
        goto out_connection;
    }
    result = 0;

out_connection:
    if (connection != NULL) {
        usrsctp_close(connection);
    }
out_listener:
    if (listener != NULL) {
        usrsctp_close(listener);
    }
    /* Keep processing the peer's shutdown acknowledgement before stopping UDP input. */
    sleep_milliseconds(1000);
out_reader:
    usrsctp_deregister_address((void *)&fd);
    stop_packet_reader(fd, reader_thread);
out_stack:
    if (finish_stack() != 0) {
        result = 1;
    }
    goto out_winsock;
out_socket:
#ifdef _WIN32
    closesocket(fd);
#else
    close(fd);
#endif
out_winsock:
#ifdef _WIN32
    WSACleanup();
#endif
    return (result);
}

static int
ip_server(int family, uint16_t sctp_port, uint16_t local_udp_port, uint16_t remote_udp_port)
{
    struct socket *listener = NULL, *connection = NULL;
    struct sctp_udpencaps encapsulation;
    struct sctp_sndinfo send_info;
    char buffer[RECEIVE_BUFFER_SIZE];
    struct sctp_rcvinfo receive_info;
    socklen_t info_length;
    unsigned int info_type;
    int message_flags;
    ssize_t received;
    int result = 1;
    static const char response[] =
        "HTTP/1.0 200 OK\r\n"
        "Content-Type: text/plain\r\n"
        "Content-Length: 14\r\n"
        "Connection: close\r\n"
        "\r\n"
        "local usrsctp\n";

#ifdef _WIN32
    {
        WSADATA winsock_data;
        if (WSAStartup(MAKEWORD(2, 2), &winsock_data) != 0) {
            fprintf(stderr, "WSAStartup failed\n");
            return (1);
        }
    }
#endif
    usrsctp_init(local_udp_port, NULL, debug_printf_stack);
#ifdef SCTP_DEBUG
#ifdef SCTP_INTEGRATION_TRACE
    usrsctp_sysctl_set_sctp_debug_on(SCTP_DEBUG_ALL);
#else
    usrsctp_sysctl_set_sctp_debug_on(SCTP_DEBUG_NONE);
#endif
#endif
#ifdef SCTP_INTEGRATION_TRACE
    fprintf(stderr,
            "INTEGRATION TRACE: family=%s local_udp_encapsulation_port=%u "
            "remote_udp_encapsulation_port=%u local_sctp_port=%u "
            "expected_peer_address=%s\n",
            family == AF_INET ? "IPv4" : "IPv6", local_udp_port,
            remote_udp_port, sctp_port,
            family == AF_INET ? "127.0.0.1" : "::1");
    fflush(stderr);
#endif
    usrsctp_sysctl_set_sctp_blackhole(2);
    listener = usrsctp_socket(family, SOCK_STREAM, IPPROTO_SCTP, NULL, NULL, 0, NULL);
    if (listener == NULL) {
        perror("IP usrsctp_socket");
        goto out;
    }

    memset(&encapsulation, 0, sizeof(encapsulation));
    encapsulation.sue_address.ss_family = family;
    encapsulation.sue_port = htons(remote_udp_port);
    if (usrsctp_setsockopt(listener, IPPROTO_SCTP, SCTP_REMOTE_UDP_ENCAPS_PORT,
                           &encapsulation, sizeof(encapsulation)) < 0) {
        perror("SCTP_REMOTE_UDP_ENCAPS_PORT");
        goto out;
    }

    /*
     * The SCTP endpoint must accept traffic addressed to the local host without
     * requiring the userspace stack to register loopback as a local address.
     * The integration clients still send UDP-encapsulated SCTP over loopback.
     */
    if (family == AF_INET) {
        struct sockaddr_in address;

        memset(&address, 0, sizeof(address));
#ifdef HAVE_SIN_LEN
        address.sin_len = sizeof(address);
#endif
        address.sin_family = AF_INET;
        address.sin_port = htons(sctp_port);
        address.sin_addr.s_addr = htonl(INADDR_ANY);
        if (usrsctp_bind(listener, (struct sockaddr *)&address, sizeof(address)) < 0) {
            perror("IPv4 usrsctp_bind");
            goto out;
        }
    } else {
        struct sockaddr_in6 address;

        memset(&address, 0, sizeof(address));
#ifdef HAVE_SIN6_LEN
        address.sin6_len = sizeof(address);
#endif
        address.sin6_family = AF_INET6;
        address.sin6_port = htons(sctp_port);
        address.sin6_addr = in6addr_any;
        if (usrsctp_bind(listener, (struct sockaddr *)&address, sizeof(address)) < 0) {
            perror("IPv6 usrsctp_bind");
            goto out;
        }
    }

    if (usrsctp_listen(listener, 1) < 0) {
        perror("IP usrsctp_listen");
        goto out;
    }
    printf("READY IP %u\n", sctp_port);
    fflush(stdout);

    connection = usrsctp_accept(listener, NULL, NULL);
    if (connection == NULL) {
        perror("IP usrsctp_accept");
        goto out;
    }

    do {
        union sctp_sockstore from;
        socklen_t from_length = sizeof(from);

        info_length = sizeof(receive_info);
        info_type = 0;
        message_flags = 0;
        received = usrsctp_recvv(connection, buffer, sizeof(buffer),
                                 (struct sockaddr *)&from, &from_length,
                                 &receive_info, &info_length, &info_type,
                                 &message_flags);
        if ((received > 0) && (message_flags & MSG_NOTIFICATION)) {
            continue;
        }
        break;
    } while (1);

    if (received <= 0) {
        fprintf(stderr, "IP peer closed before sending a request\n");
        goto out;
    }

    memset(&send_info, 0, sizeof(send_info));
    send_info.snd_ppid = htonl(63);
    if (usrsctp_sendv(connection, response, sizeof(response) - 1, NULL, 0,
                      &send_info, sizeof(send_info), SCTP_SENDV_SNDINFO, 0) < 0) {
        perror("IP usrsctp_sendv");
        goto out;
    }
    result = 0;

out:
    if (connection != NULL) {
        usrsctp_close(connection);
    }
    if (listener != NULL) {
        usrsctp_close(listener);
    }
    if (finish_stack() != 0) {
        result = 1;
    }
#ifdef _WIN32
    WSACleanup();
#endif
    return (result);
}

int
main(int argc, char *argv[])
{
    uint16_t first_port, second_port, third_port;

    if (argc == 5 && strcmp(argv[1], "--af-conn") == 0) {
        if (parse_port(argv[2], &first_port) != 0 ||
            parse_port(argv[3], &second_port) != 0 ||
            parse_port(argv[4], &third_port) != 0) {
            fprintf(stderr, "Invalid AF_CONN port argument\n");
            return (2);
        }
        return (af_conn_server(first_port, second_port, third_port));
    }
    if (argc == 5 && (strcmp(argv[1], "--ip4") == 0 ||
                      strcmp(argv[1], "--ip6") == 0)) {
        int family = strcmp(argv[1], "--ip4") == 0 ? AF_INET : AF_INET6;

        if (parse_port(argv[2], &first_port) != 0 ||
            parse_port(argv[3], &second_port) != 0 ||
            parse_port(argv[4], &third_port) != 0) {
            fprintf(stderr, "Invalid IP server port argument\n");
            return (2);
        }
        return (ip_server(family, first_port, second_port, third_port));
    }

    fprintf(stderr,
            "Usage: %s --af-conn local-udp-port remote-udp-port sctp-port\n"
            "       %s --ip4|--ip6 sctp-port local-udp-port remote-udp-port\n",
            argv[0], argv[0]);
    return (2);
}
