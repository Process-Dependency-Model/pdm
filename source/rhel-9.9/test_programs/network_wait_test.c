/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define TEST_PORT       9090
#define TEST_ADDRESS    "127.0.0.1"

#define CLIENT_COUNT    4

#define RECEIVE_WAIT_INTERVAL 4

#define SEND_CHUNK_SIZE         (64 * 1024)
#define SEND_SERVER_READ_SIZE   (64 * 1024)
#define SEND_READ_INTERVAL_MS   500
#define SEND_SOCKET_BUFFER_SIZE (64 * 1024)

static volatile sig_atomic_t running = 1;

static void handle_signal(int sig)
{
    (void)sig;
    running = 0;
}

/* ============================================================
 * Server socket
 * ============================================================ */

static int create_server_socket(void)
{
    int fd;
    int opt = 1;
    struct sockaddr_in addr;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return -1;
    }

    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR,
                   &opt, sizeof(opt)) < 0) {
        perror("setsockopt SO_REUSEADDR");
        close(fd);
        return -1;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr(TEST_ADDRESS);
    addr.sin_port = htons(TEST_PORT);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(fd);
        return -1;
    }

    if (listen(fd, CLIENT_COUNT) < 0) {
        perror("listen");
        close(fd);
        return -1;
    }

    return fd;
}

/* ============================================================
 * Client socket
 * ============================================================ */

static int create_client_socket(void)
{
    int fd;
    int sndbuf = SEND_SOCKET_BUFFER_SIZE;
    struct sockaddr_in addr;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return -1;
    }

    if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF,
                   &sndbuf, sizeof(sndbuf)) < 0) {
        perror("setsockopt SO_SNDBUF");
        close(fd);
        return -1;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr(TEST_ADDRESS);
    addr.sin_port = htons(TEST_PORT);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("connect");
        close(fd);
        return -1;
    }

    return fd;
}

/* ============================================================
 * RECEIVE SERVER
 *
 * One server thread accepts all four clients.
 * Each connection gets a server thread.
 *
 * The clients block in recv(), while the server sends
 * one byte every 4 seconds.
 * ============================================================ */

struct receive_client_arg {
    int client_fd;
    int client_no;
};

static void *receive_server_client(void *arg)
{
    struct receive_client_arg *ctx = arg;
    int client_fd = ctx->client_fd;
    int client_no = ctx->client_no;
    char byte = 'R';
    unsigned long count = 0;

    free(ctx);

    printf("[SERVER][RECEIVE] Client %d connected (fd=%d)\n",
           client_no, client_fd);

    printf("[SERVER][RECEIVE] Client %d: sending 1 byte every %d seconds\n",
           client_no, RECEIVE_WAIT_INTERVAL);
    fflush(stdout);

    while (running) {
        sleep(RECEIVE_WAIT_INTERVAL);

        if (!running)
            break;

        ssize_t rc = send(client_fd, &byte, 1, 0);

        if (rc < 0) {
            if (errno == EINTR)
                continue;

            perror("[SERVER][RECEIVE] send");
            break;
        }

        printf("[SERVER][RECEIVE] Client %d: sent byte #%lu\n",
               client_no, ++count);
        fflush(stdout);
    }

    close(client_fd);
    return NULL;
}

static int run_receive_server(int server_fd)
{
    pthread_t threads[CLIENT_COUNT];
    int thread_count = 0;

    printf("[SERVER] RECEIVE server listening on %s:%d\n",
           TEST_ADDRESS, TEST_PORT);
    printf("[SERVER] Waiting for %d clients...\n", CLIENT_COUNT);
    fflush(stdout);

    while (running && thread_count < CLIENT_COUNT) {
        int client_fd = accept(server_fd, NULL, NULL);

        if (client_fd < 0) {
            if (errno == EINTR)
                continue;

            perror("[SERVER][RECEIVE] accept");
            break;
        }

        struct receive_client_arg *ctx =
            malloc(sizeof(*ctx));

        if (!ctx) {
            perror("malloc");
            close(client_fd);
            break;
        }

        ctx->client_fd = client_fd;
        ctx->client_no = thread_count + 1;

        if (pthread_create(&threads[thread_count],
                           NULL,
                           receive_server_client,
                           ctx) != 0) {
            perror("pthread_create");
            free(ctx);
            close(client_fd);
            break;
        }

        thread_count++;
    }

    printf("[SERVER] RECEIVE: connected clients = %d\n",
           thread_count);
    fflush(stdout);

    while (running)
        sleep(1);

    for (int i = 0; i < thread_count; i++)
        pthread_join(threads[i], NULL);

    return 0;
}

/* ============================================================
 * RECEIVE CLIENT
 *
 * This process is the PID to monitor in PDM.
 * ============================================================ */

static void run_receive_client(int client_no)
{
    int client_fd;
    char buffer[1];
    unsigned long count = 0;

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    client_fd = create_client_socket();

    if (client_fd < 0)
        exit(1);

    printf("[CLIENT %d] RECEIVE test started.\n", client_no);
    printf("[CLIENT %d] PID=%d\n", client_no, getpid());
    printf("[CLIENT %d] Waiting for server data...\n", client_no);
    fflush(stdout);

    while (running) {
        ssize_t rc = recv(client_fd,
                          buffer,
                          sizeof(buffer),
                          0);

        if (rc == 0)
            break;

        if (rc < 0) {
            if (errno == EINTR)
                continue;

            perror("[CLIENT][RECEIVE] recv");
            break;
        }

        printf("[CLIENT %d] Received %zd byte(s) #%lu\n",
               client_no, rc, ++count);
        fflush(stdout);
    }

    close(client_fd);

    printf("[CLIENT %d] RECEIVE test stopped.\n", client_no);
    fflush(stdout);

    exit(0);
}

/* ============================================================
 * SEND SERVER
 *
 * The server deliberately drains each client slowly.
 * This creates send-side socket pressure in the clients.
 * ============================================================ */

struct send_client_arg {
    int client_fd;
    int client_no;
};

static void *send_server_client(void *arg)
{
    struct send_client_arg *ctx = arg;
    int client_fd = ctx->client_fd;
    int client_no = ctx->client_no;

    char *buffer;
    unsigned long long total_received = 0;
    unsigned long read_count = 0;

    free(ctx);

    buffer = malloc(SEND_SERVER_READ_SIZE);
    if (!buffer) {
        perror("malloc");
        close(client_fd);
        return NULL;
    }

    printf("[SERVER][SEND] Client %d connected (fd=%d)\n",
           client_no, client_fd);

    printf("[SERVER][SEND] Client %d: reading %d KB every %d ms\n",
           client_no,
           SEND_SERVER_READ_SIZE / 1024,
           SEND_READ_INTERVAL_MS);
    fflush(stdout);

    while (running) {
        usleep(SEND_READ_INTERVAL_MS * 1000);

        if (!running)
            break;

        ssize_t rc = recv(client_fd,
                          buffer,
                          SEND_SERVER_READ_SIZE,
                          0);

        if (rc == 0)
            break;

        if (rc < 0) {
            if (errno == EINTR)
                continue;

            perror("[SERVER][SEND] recv");
            break;
        }

        total_received += (unsigned long long)rc;

        printf("[SERVER][SEND] Client %d: read %zd bytes #%lu "
               "(total=%llu KB)\n",
               client_no,
               rc,
               ++read_count,
               total_received / 1024);
        fflush(stdout);
    }

    free(buffer);
    close(client_fd);

    return NULL;
}

static int run_send_server(int server_fd)
{
    pthread_t threads[CLIENT_COUNT];
    int thread_count = 0;

    printf("[SERVER] SEND server listening on %s:%d\n",
           TEST_ADDRESS, TEST_PORT);
    printf("[SERVER] Waiting for %d clients...\n", CLIENT_COUNT);
    fflush(stdout);

    while (running && thread_count < CLIENT_COUNT) {
        int client_fd = accept(server_fd, NULL, NULL);

        if (client_fd < 0) {
            if (errno == EINTR)
                continue;

            perror("[SERVER][SEND] accept");
            break;
        }

        struct send_client_arg *ctx =
            malloc(sizeof(*ctx));

        if (!ctx) {
            perror("malloc");
            close(client_fd);
            break;
        }

        ctx->client_fd = client_fd;
        ctx->client_no = thread_count + 1;

        if (pthread_create(&threads[thread_count],
                           NULL,
                           send_server_client,
                           ctx) != 0) {
            perror("pthread_create");
            free(ctx);
            close(client_fd);
            break;
        }

        thread_count++;
    }

    printf("[SERVER] SEND: connected clients = %d\n",
           thread_count);
    fflush(stdout);

    while (running)
        sleep(1);

    for (int i = 0; i < thread_count; i++)
        pthread_join(threads[i], NULL);

    return 0;
}

/* ============================================================
 * SEND CLIENT
 *
 * This process is the PID to monitor in PDM.
 * ============================================================ */

static void run_send_client(int client_no)
{
    int client_fd;
    char *buffer;

    unsigned long long total_sent = 0;
    unsigned long send_count = 0;

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    client_fd = create_client_socket();

    if (client_fd < 0)
        exit(1);

    buffer = malloc(SEND_CHUNK_SIZE);

    if (!buffer) {
        perror("malloc");
        close(client_fd);
        exit(1);
    }

    memset(buffer, 'S', SEND_CHUNK_SIZE);

    printf("[CLIENT %d] SEND test started.\n", client_no);
    printf("[CLIENT %d] PID=%d\n", client_no, getpid());
    printf("[CLIENT %d] Continuously sending %d KB chunks.\n",
           client_no, SEND_CHUNK_SIZE / 1024);
    printf("[CLIENT %d] SO_SNDBUF requested: %d KB.\n",
           client_no, SEND_SOCKET_BUFFER_SIZE / 1024);
    printf("[CLIENT %d] Server drains %d KB every %d ms.\n",
           client_no,
           SEND_SERVER_READ_SIZE / 1024,
           SEND_READ_INTERVAL_MS);
    printf("[CLIENT %d] Expected: repeated "
           "sk_stream_wait_memory() waits.\n", client_no);
    fflush(stdout);

    while (running) {
        ssize_t rc = send(client_fd,
                          buffer,
                          SEND_CHUNK_SIZE,
                          0);

        if (rc < 0) {
            if (errno == EINTR)
                continue;

            perror("[CLIENT][SEND] send");
            break;
        }

        if (rc == 0)
            break;

        total_sent += (unsigned long long)rc;
        ++send_count;

        if ((send_count % 100) == 0) {
            printf("[CLIENT %d] Sent %llu KB total\n",
                   client_no, total_sent / 1024);
            fflush(stdout);
        }
    }

    free(buffer);
    close(client_fd);

    printf("[CLIENT %d] SEND test stopped.\n", client_no);
    fflush(stdout);

    exit(0);
}

/* ============================================================
 * CLIENT MANAGEMENT
 *
 * Exactly four client processes are created.
 * The server runs in the parent as a thread.
 * ============================================================ */

struct server_thread_arg {
    int server_fd;
    int is_receive;
};

static void *server_thread_main(void *arg)
{
    struct server_thread_arg *ctx = arg;

    int server_fd = ctx->server_fd;
    int is_receive = ctx->is_receive;

    free(ctx);

    if (is_receive)
        run_receive_server(server_fd);
    else
        run_send_server(server_fd);

    return NULL;
}

static int start_clients(const char *mode,
                         pid_t clients[CLIENT_COUNT])
{
    for (int i = 0; i < CLIENT_COUNT; i++) {
        pid_t pid = fork();

        if (pid < 0) {
            perror("fork");
            running = 0;
            return 1;
        }

        if (pid == 0) {
            if (strcmp(mode, "receive") == 0)
                run_receive_client(i + 1);
            else
                run_send_client(i + 1);

            exit(0);
        }

        clients[i] = pid;

        printf("[PARENT] Started client %d: PID=%d\n",
               i + 1, pid);
        fflush(stdout);
    }

    printf("\n");
    printf("==================================================\n");
    printf("CLIENT PIDs TO MONITOR IN PDM\n");
    printf("==================================================\n");

    for (int i = 0; i < CLIENT_COUNT; i++)
        printf("CLIENT %d -> PID %d\n",
               i + 1, clients[i]);

    printf("==================================================\n\n");
    fflush(stdout);

    return 0;
}

static void stop_clients(pid_t clients[CLIENT_COUNT])
{
    for (int i = 0; i < CLIENT_COUNT; i++) {
        if (clients[i] > 0)
            kill(clients[i], SIGTERM);
    }

    for (int i = 0; i < CLIENT_COUNT; i++) {
        if (clients[i] > 0)
            waitpid(clients[i], NULL, 0);
    }
}

/* ============================================================
 * MAIN
 * ============================================================ */

static void print_usage(const char *program)
{
    printf("Usage: %s <receive|send>\n", program);
    printf("\n");
    printf("  receive  Generate RECEIVE waits in 4 client PIDs\n");
    printf("  send     Generate SEND waits in 4 client PIDs\n");
}

int main(int argc, char **argv)
{
    int server_fd;
    pthread_t server_thread;
    struct server_thread_arg *server_arg;

    pid_t clients[CLIENT_COUNT] = {0};

    int is_receive;

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    printf("==================================================\n");
    printf("PDM NETWORK_WAIT Multi-PID Test\n");
    printf("==================================================\n");
    printf("Clients : %d\n", CLIENT_COUNT);
    printf("Address : %s\n", TEST_ADDRESS);
    printf("Port    : %d\n", TEST_PORT);
    printf("==================================================\n\n");

    if (argc != 2) {
        print_usage(argv[0]);
        return 1;
    }

    if (strcmp(argv[1], "receive") == 0) {
        is_receive = 1;
    } else if (strcmp(argv[1], "send") == 0) {
        is_receive = 0;
    } else {
        print_usage(argv[0]);
        return 1;
    }

    /*
     * Create the listening socket before starting the clients.
     */
    server_fd = create_server_socket();

    if (server_fd < 0)
        return 1;

    /*
     * Start the server first.
     */
    server_arg = malloc(sizeof(*server_arg));

    if (!server_arg) {
        perror("malloc");
        close(server_fd);
        return 1;
    }

    server_arg->server_fd = server_fd;
    server_arg->is_receive = is_receive;

    if (pthread_create(&server_thread,
                       NULL,
                       server_thread_main,
                       server_arg) != 0) {
        perror("pthread_create");
        free(server_arg);
        close(server_fd);
        return 1;
    }

    /*
     * Give the server thread a moment to enter accept().
     */
    sleep(1);

    /*
     * Start exactly four client processes.
     */
    if (start_clients(argv[1], clients) != 0) {
        running = 0;
        stop_clients(clients);
        pthread_join(server_thread, NULL);
        close(server_fd);
        return 1;
    }

    /*
     * Parent remains alive while the workload runs.
     */
    while (running)
        sleep(1);

    /*
     * Stop clients first.
     */
    stop_clients(clients);

    /*
     * Then stop and join the server.
     */
    running = 0;

    pthread_join(server_thread, NULL);

    close(server_fd);

    printf("[PARENT] Test stopped.\n");

    return 0;
}
