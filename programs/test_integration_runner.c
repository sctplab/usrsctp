/*
 * Cross-platform process harness for the local SCTP integration tests.
 *
 * Starts a loopback peer, runs one of the existing client examples, and
 * requires both processes to exit successfully. The scenarios cover AF_CONN
 * over UDP (st_client) and UDP-encapsulated SCTP over IPv4/IPv6
 * (http_client and http_client_upcall).
 */

#ifdef _WIN32
#include <windows.h>
#else
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/time.h>
#include <signal.h>
#include <unistd.h>
#include <errno.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define POSITIVE_CLIENT_TIMEOUT_MS 30000
#define NEGATIVE_CLIENT_TIMEOUT_MS 90000
#define SERVER_TIMEOUT_MS 10000
#define SERVER_STARTUP_MS 500

#ifdef _WIN32
typedef struct integration_child {
    HANDLE handle;
    DWORD process_id;
    int finished;
    int exit_code;
} integration_child_t;
#else
typedef struct integration_child {
    pid_t process_id;
    int finished;
    int exit_code;
} integration_child_t;
#endif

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

#ifdef _WIN32
/*
 * Append one argument using the quoting rules expected by the Windows C
 * runtime. CreateProcess receives a single command-line string rather than
 * an argv array.
 */
static int
append_windows_argument(char *command_line, size_t capacity, size_t *length,
                        const char *argument)
{
    const char *cursor = argument;
    size_t backslashes = 0;

#define APPEND_CHAR(value) do { \
    if (*length + 1 >= capacity) { \
        return (-1); \
    } \
    command_line[(*length)++] = (value); \
} while (0)

    APPEND_CHAR('"');
    while (*cursor != '\0') {
        if (*cursor == '\\') {
            backslashes++;
            cursor++;
            continue;
        }
        if (*cursor == '"') {
            while (backslashes > 0) {
                APPEND_CHAR('\\');
                APPEND_CHAR('\\');
                backslashes--;
            }
            APPEND_CHAR('\\');
            APPEND_CHAR('"');
            cursor++;
            continue;
        }
        while (backslashes > 0) {
            APPEND_CHAR('\\');
            backslashes--;
        }
        APPEND_CHAR(*cursor++);
    }
    while (backslashes > 0) {
        APPEND_CHAR('\\');
        APPEND_CHAR('\\');
        backslashes--;
    }
    APPEND_CHAR('"');
#undef APPEND_CHAR
    return (0);
}
#endif

static int
start_child(const char *executable, const char *const arguments[],
#ifdef _WIN32
            integration_child_t *child
#else
            integration_child_t *child
#endif
)
{
    char *argv[12];
    size_t index = 0;
#ifdef _WIN32
    STARTUPINFOA startup_info;
    PROCESS_INFORMATION process_info;
    char command_line[32767];
    size_t command_line_length = 0;
    size_t argument_index;
#endif

    argv[index++] = (char *)executable;
    while (arguments[index - 1] != NULL) {
        if (index >= (sizeof(argv) / sizeof(argv[0])) - 1) {
            fprintf(stderr, "Too many arguments for %s\n", executable);
            return (-1);
        }
        argv[index] = (char *)arguments[index - 1];
        index++;
    }
    argv[index] = NULL;

#ifdef SCTP_INTEGRATION_TRACE
    {
        size_t i;

        fprintf(stderr, "INTEGRATION TRACE: launching");
        for (i = 0; argv[i] != NULL; i++) {
            fprintf(stderr, " [%s]", argv[i]);
        }
        fprintf(stderr, "\n");
        fflush(stderr);
    }
#endif

#ifdef _WIN32
    for (argument_index = 0; argv[argument_index] != NULL; argument_index++) {
        if (argument_index > 0) {
            if (command_line_length + 1 >= sizeof(command_line)) {
                fprintf(stderr, "Command line too long for %s\n", executable);
                return (-1);
            }
            command_line[command_line_length++] = ' ';
        }
        if (append_windows_argument(command_line, sizeof(command_line),
                                    &command_line_length, argv[argument_index]) != 0) {
            fprintf(stderr, "Command line too long for %s\n", executable);
            return (-1);
        }
    }
    command_line[command_line_length] = '\0';

    memset(&startup_info, 0, sizeof(startup_info));
    memset(&process_info, 0, sizeof(process_info));
    startup_info.cb = sizeof(startup_info);
    if (!CreateProcessA(executable, command_line, NULL, NULL, FALSE, 0,
                        NULL, NULL, &startup_info, &process_info)) {
        fprintf(stderr, "CreateProcess failed for %s (error %lu)\n",
                executable, GetLastError());
        return (-1);
    }
    CloseHandle(process_info.hThread);
    child->handle = process_info.hProcess;
    child->process_id = process_info.dwProcessId;
#else
    child->process_id = fork();
    if (child->process_id < 0) {
        perror("fork");
        return (-1);
    }
    if (child->process_id == 0) {
        execv(executable, argv);
        perror("execv");
        _exit(127);
    }
#endif
    child->finished = 0;
    child->exit_code = -1;
    return (0);
}

/* Return 1 while running, 0 when finished, and -1 on a wait error. */
static int
poll_child(integration_child_t *child)
{
    if (child->finished) {
        return (0);
    }
#ifdef _WIN32
    {
        DWORD status = WaitForSingleObject(child->handle, 0);
        DWORD exit_code;

        if (status == WAIT_TIMEOUT) {
            return (1);
        }
        if (status != WAIT_OBJECT_0 ||
            !GetExitCodeProcess(child->handle, &exit_code)) {
            fprintf(stderr, "Could not query child process (error %lu)\n",
                    GetLastError());
            return (-1);
        }
        child->exit_code = (int)exit_code;
        child->finished = 1;
        CloseHandle(child->handle);
        child->handle = NULL;
    }
#else
    {
        int status;
        pid_t result = waitpid(child->process_id, &status, WNOHANG);

        if (result == 0) {
            return (1);
        }
        if (result < 0) {
            perror("waitpid");
            return (-1);
        }
        if (WIFEXITED(status)) {
            child->exit_code = WEXITSTATUS(status);
        } else if (WIFSIGNALED(status)) {
            child->exit_code = 128 + WTERMSIG(status);
        } else {
            child->exit_code = 1;
        }
        child->finished = 1;
    }
#endif
    return (0);
}

/* Return 0 on normal completion, 1 on timeout, and -1 on a wait error. */
static int
wait_child(integration_child_t *child, unsigned int timeout_ms)
{
    unsigned int elapsed = 0;
    int status;

    while (elapsed <= timeout_ms) {
        status = poll_child(child);
        if (status <= 0) {
            return (status);
        }
        sleep_milliseconds(100);
        elapsed += 100;
    }
    return (1);
}

static void
terminate_child(integration_child_t *child)
{
    if (poll_child(child) != 1) {
        return;
    }
#ifdef _WIN32
    TerminateProcess(child->handle, 1);
    WaitForSingleObject(child->handle, 5000);
    CloseHandle(child->handle);
    child->handle = NULL;
#else
    kill(child->process_id, SIGTERM);
    {
        unsigned int elapsed;
        for (elapsed = 0; elapsed < 1000; elapsed += 100) {
            if (poll_child(child) == 0) {
                return;
            }
            sleep_milliseconds(100);
        }
    }
    kill(child->process_id, SIGKILL);
    wait_child(child, 5000);
#endif
    child->finished = 1;
    child->exit_code = 1;
}

static int
run_scenario(const char *description,
             const char *server_executable, const char *const server_arguments[],
             const char *client_executable, const char *const client_arguments[])
{
    integration_child_t server, client;
    int status;

    printf("\n== Integration scenario: %s ==\n", description);
    fflush(stdout);

    if (start_child(server_executable, server_arguments, &server) != 0) {
        return (-1);
    }
    sleep_milliseconds(SERVER_STARTUP_MS);
    status = poll_child(&server);
    if (status != 1) {
        fprintf(stderr, "Server exited before client start (status %d, exit %d)\n",
                status, server.exit_code);
        terminate_child(&server);
        return (-1);
    }

    if (start_child(client_executable, client_arguments, &client) != 0) {
        terminate_child(&server);
        return (-1);
    }

    status = wait_child(&client, POSITIVE_CLIENT_TIMEOUT_MS);
    if (status != 0) {
        fprintf(stderr, "Client timed out or could not be waited on (status %d)\n", status);
        terminate_child(&client);
        terminate_child(&server);
        return (-1);
    }
    if (client.exit_code != 0) {
        fprintf(stderr, "Client exited with status %d\n", client.exit_code);
        terminate_child(&server);
        return (-1);
    }

    status = wait_child(&server, SERVER_TIMEOUT_MS);
    if (status != 0) {
        fprintf(stderr, "Server did not exit after client completion (status %d)\n", status);
        terminate_child(&server);
        return (-1);
    }
    if (server.exit_code != 0) {
        fprintf(stderr, "Server exited with status %d\n", server.exit_code);
        return (-1);
    }

    printf("PASS: %s\n", description);
    return (0);
}

static int
run_expected_failure(const char *description,
                      const char *server_executable, const char *const server_arguments[],
                      const char *client_executable, const char *const client_arguments[])
{
    integration_child_t server, client;
    int status;

    printf("\n== Integration scenario: %s ==\n", description);
    fflush(stdout);

    if (start_child(server_executable, server_arguments, &server) != 0) {
        return (-1);
    }
    sleep_milliseconds(SERVER_STARTUP_MS);
    status = poll_child(&server);
    if (status != 1) {
        fprintf(stderr, "Server exited before negative client test (status %d, exit %d)\n",
                status, server.exit_code);
        terminate_child(&server);
        return (-1);
    }

    if (start_child(client_executable, client_arguments, &client) != 0) {
        terminate_child(&server);
        return (-1);
    }

    status = wait_child(&client, NEGATIVE_CLIENT_TIMEOUT_MS);
    if (status != 0) {
        fprintf(stderr, "Negative client timed out or could not be waited on (status %d)\n",
                status);
        terminate_child(&client);
        terminate_child(&server);
        return (-1);
    }
    if ((client.exit_code != 60) && (client.exit_code != 61)) {
        fprintf(stderr, "Expected client exit 60 or 61, got %d\n", client.exit_code);
        terminate_child(&server);
        return (-1);
    }

    status = poll_child(&server);
    if (status != 1) {
        fprintf(stderr, "Server exited unexpectedly during negative test (status %d, exit %d)\n",
                status, server.exit_code);
        terminate_child(&server);
        return (-1);
    }

    terminate_child(&server);
    printf("PASS: %s (client exit %d)\n", description, client.exit_code);
    return (0);
}

static unsigned int
current_process_id(void)
{
#ifdef _WIN32
    return (unsigned int)GetCurrentProcessId();
#else
    return (unsigned int)getpid();
#endif
}

int
main(int argc, char *argv[])
{
    char server_udp[16], client_udp[16], sctp_port[16];
    char wrong_sctp_port[16], wrong_udp_port[16];
    const char *server_executable, *st_client, *http_client, *http_client_upcall;
    const char *server_arguments[6];
    const char *client_arguments[8];
    unsigned int base_port;
    unsigned int scenario = 0;
    unsigned int family, client_index;
    int failed = 0;
    const char *clients[] = {NULL, NULL};
    const char *client_names[] = {"http_client", "http_client_upcall"};
    const char *families[] = {"--ip4", "--ip6"};
    const char *addresses[] = {"127.0.0.1", "::1"};

    if (argc != 5) {
        fprintf(stderr,
                "Usage: %s integration-server st-client http-client http-client-upcall\n",
                argv[0]);
        return (2);
    }
    server_executable = argv[1];
    st_client = argv[2];
    http_client = argv[3];
    http_client_upcall = argv[4];
    clients[0] = http_client;
    clients[1] = http_client_upcall;

    /* Four distinct ports per scenario: server UDP, client UDP, SCTP, wrong UDP. */
    base_port = 15000 + (current_process_id() % 3000) * 16;

    /* AF_CONN over a connected UDP socket, using the in-tree st_client. */
    snprintf(server_udp, sizeof(server_udp), "%u", base_port + scenario * 4);
    snprintf(client_udp, sizeof(client_udp), "%u", base_port + scenario * 4 + 1);
    snprintf(sctp_port, sizeof(sctp_port), "%u", base_port + scenario * 4 + 2);
    server_arguments[0] = "--af-conn";
    server_arguments[1] = server_udp;
    server_arguments[2] = client_udp;
    server_arguments[3] = sctp_port;
    server_arguments[4] = NULL;
    client_arguments[0] = "127.0.0.1";
    client_arguments[1] = client_udp;
    client_arguments[2] = "127.0.0.1";
    client_arguments[3] = server_udp;
    client_arguments[4] = sctp_port;
    client_arguments[5] = NULL;
    if (run_scenario("st_client over AF_CONN/UDP",
                     server_executable, server_arguments,
                     st_client, client_arguments) != 0) {
        failed = 1;
    }
    scenario++;

    /*
     * Recreate the remote-lab HTTP matrix locally:
     * success, incorrect SCTP port and incorrect UDP encapsulation port,
     * for each client over IPv4 and IPv6.
     */
    for (family = 0; family < 2; family++) {
        for (client_index = 0; client_index < 2; client_index++) {
            snprintf(server_udp, sizeof(server_udp), "%u", base_port + scenario * 4);
            snprintf(client_udp, sizeof(client_udp), "%u", base_port + scenario * 4 + 1);
            snprintf(sctp_port, sizeof(sctp_port), "%u", base_port + scenario * 4 + 2);
            server_arguments[0] = families[family];
            server_arguments[1] = sctp_port;
            server_arguments[2] = server_udp;
            server_arguments[3] = client_udp;
            server_arguments[4] = NULL;
            client_arguments[0] = addresses[family];
            client_arguments[1] = sctp_port;
            client_arguments[2] = "0";
            client_arguments[3] = client_udp;
            client_arguments[4] = server_udp;
            client_arguments[5] = "/";
            client_arguments[6] = NULL;
            if (run_scenario(client_names[client_index],
                             server_executable, server_arguments,
                             clients[client_index], client_arguments) != 0) {
                failed = 1;
            }
            scenario++;

            snprintf(server_udp, sizeof(server_udp), "%u", base_port + scenario * 4);
            snprintf(client_udp, sizeof(client_udp), "%u", base_port + scenario * 4 + 1);
            snprintf(sctp_port, sizeof(sctp_port), "%u", base_port + scenario * 4 + 2);
            snprintf(wrong_sctp_port, sizeof(wrong_sctp_port), "%u",
                     (unsigned int)strtoul(sctp_port, NULL, 10) + 1);
            server_arguments[0] = families[family];
            server_arguments[1] = sctp_port;
            server_arguments[2] = server_udp;
            server_arguments[3] = client_udp;
            server_arguments[4] = NULL;
            client_arguments[0] = addresses[family];
            client_arguments[1] = wrong_sctp_port;
            client_arguments[2] = "0";
            client_arguments[3] = client_udp;
            client_arguments[4] = server_udp;
            client_arguments[5] = "/";
            client_arguments[6] = NULL;
            {
                char description[128];
                snprintf(description, sizeof(description), "%s %s wrong SCTP port",
                         client_names[client_index], family == 0 ? "IPv4" : "IPv6");
                if (run_expected_failure(description,
                                         server_executable, server_arguments,
                                         clients[client_index], client_arguments) != 0) {
                    failed = 1;
                }
            }
            scenario++;

            snprintf(server_udp, sizeof(server_udp), "%u", base_port + scenario * 4);
            snprintf(client_udp, sizeof(client_udp), "%u", base_port + scenario * 4 + 1);
            snprintf(sctp_port, sizeof(sctp_port), "%u", base_port + scenario * 4 + 2);
            snprintf(wrong_udp_port, sizeof(wrong_udp_port), "%u",
                     base_port + scenario * 4 + 3);
            server_arguments[0] = families[family];
            server_arguments[1] = sctp_port;
            server_arguments[2] = server_udp;
            server_arguments[3] = client_udp;
            server_arguments[4] = NULL;
            client_arguments[0] = addresses[family];
            client_arguments[1] = sctp_port;
            client_arguments[2] = "0";
            client_arguments[3] = client_udp;
            client_arguments[4] = wrong_udp_port;
            client_arguments[5] = "/";
            client_arguments[6] = NULL;
            {
                char description[128];
                snprintf(description, sizeof(description), "%s %s wrong UDP encapsulation port",
                         client_names[client_index], family == 0 ? "IPv4" : "IPv6");
                if (run_expected_failure(description,
                                         server_executable, server_arguments,
                                         clients[client_index], client_arguments) != 0) {
                    failed = 1;
                }
            }
            scenario++;
        }
    }

    if (failed) {
        fprintf(stderr, "SCTP integration scenarios failed\n");
        return (1);
    }
    printf("\nAll %u local SCTP integration scenarios passed\n", scenario);
    return (0);
}
