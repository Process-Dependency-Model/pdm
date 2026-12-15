/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * io_workload.c
 *
 * Multi-process synchronous I/O workload for PDM IO_WAIT testing.
 *
 * Creates one large test file and starts multiple independent worker
 * processes. Each worker repeatedly performs synchronous O_DIRECT reads
 * against a private region of the file.
 *
 * The workload is intentionally I/O-bound. It does not perform CPU work
 * between reads, so the worker processes can spend time waiting for
 * block I/O.
 *
 * Build:
 *   gcc -O2 -Wall -o io_workload io_workload.c
 *
 * Run:
 *   ./io_workload
 *
 * Stop:
 *   Ctrl-C
 */

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define TEST_FILE       "pdm_io_test_file"
#define FILE_SIZE       (4ULL * 1024ULL * 1024ULL * 1024ULL) /* 4 GiB */
#define BLOCK_SIZE      4096
#define WORKER_COUNT    4
#define READS_PER_BATCH 2000

static volatile sig_atomic_t stop_requested = 0;

static void handle_signal(int sig)
{
    (void)sig;
    stop_requested = 1;
}

static int prepare_file(void)
{
    int fd = open(TEST_FILE, O_CREAT | O_RDWR, 0644);
    if (fd < 0) {
        perror("open test file");
        return -1;
    }

    if (ftruncate(fd, (off_t)FILE_SIZE) != 0) {
        perror("ftruncate");
        close(fd);
        return -1;
    }

    close(fd);
    return 0;
}

static void worker_loop(int worker_id)
{
    int fd = open(TEST_FILE, O_RDONLY | O_DIRECT);
    if (fd < 0) {
        perror("worker open");
        _exit(EXIT_FAILURE);
    }

    void *buf = NULL;

    if (posix_memalign(&buf, BLOCK_SIZE, BLOCK_SIZE) != 0) {
        fprintf(stderr, "worker %d: posix_memalign failed\n", worker_id);
        close(fd);
        _exit(EXIT_FAILURE);
    }

    /*
     * Give each process its own portion of the file. The access pattern
     * deliberately changes so that the workload does not repeatedly read
     * exactly the same cached blocks.
     */
    const uint64_t worker_region =
        FILE_SIZE / WORKER_COUNT;

    const uint64_t region_start =
        (uint64_t)worker_id * worker_region;

    const uint64_t blocks_in_region =
        worker_region / BLOCK_SIZE;

    uint64_t seed =
        0x9e3779b97f4a7c15ULL ^
        ((uint64_t)getpid() << 17) ^
        (uint64_t)worker_id;

    fprintf(stderr,
            "IO worker PID=%d region=[%llu..%llu MB]\n",
            getpid(),
            (unsigned long long)(region_start / (1024 * 1024)),
            (unsigned long long)((region_start + worker_region) /
                                 (1024 * 1024)));

    while (!stop_requested) {
        for (int i = 0; i < READS_PER_BATCH && !stop_requested; i++) {

            /*
             * Simple pseudo-random block selection.
             * Keep it deterministic and avoid rand()/libc overhead.
             */
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;

            uint64_t block =
                seed % (blocks_in_region - 1);

            off_t offset =
                (off_t)(region_start + block * BLOCK_SIZE);

            ssize_t n = pread(fd, buf, BLOCK_SIZE, offset);

            if (n != BLOCK_SIZE) {
                if (n < 0)
                    perror("pread");
                else
                    fprintf(stderr,
                            "worker %d: short read: %zd\n",
                            worker_id, n);

                free(buf);
                close(fd);
                _exit(EXIT_FAILURE);
            }
        }

        /*
         * Force the kernel to service a fresh set of pages periodically.
         * This is intentionally done from user space rather than adding
         * artificial sleeps, because we want genuine I/O wait evidence.
         */
        if (fsync(fd) != 0 && errno != EINVAL) {
            perror("fsync");
        }
    }

    free(buf);
    close(fd);
    _exit(EXIT_SUCCESS);
}

int main(void)
{
    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    printf("Preparing %llu GiB test file: %s\n",
           (unsigned long long)(FILE_SIZE / (1024ULL * 1024ULL * 1024ULL)),
           TEST_FILE);

    if (prepare_file() != 0)
        return EXIT_FAILURE;

    printf("Starting %d I/O worker processes...\n", WORKER_COUNT);
    printf("Use these PIDs for PDM IO_WAIT monitoring.\n");

    pid_t workers[WORKER_COUNT];

    for (int i = 0; i < WORKER_COUNT; i++) {
        pid_t pid = fork();

        if (pid < 0) {
            perror("fork");
            stop_requested = 1;
            break;
        }

        if (pid == 0)
            worker_loop(i);

        workers[i] = pid;

        printf("Worker %d PID=%d\n", i, pid);
    }

    while (!stop_requested) {
        int status;
        pid_t result = waitpid(-1, &status, WNOHANG);

        if (result == 0) {
            sleep(1);
            continue;
        }

        if (result < 0) {
            if (errno == EINTR)
                continue;

            if (errno == ECHILD)
                break;

            perror("waitpid");
            break;
        }

        fprintf(stderr, "Worker PID=%d exited\n", result);
    }

    printf("\nStopping workers...\n");

    for (int i = 0; i < WORKER_COUNT; i++) {
        if (workers[i] > 0)
            kill(workers[i], SIGTERM);
    }

    for (int i = 0; i < WORKER_COUNT; i++) {
        if (workers[i] > 0)
            waitpid(workers[i], NULL, 0);
    }

    printf("IO workload stopped.\n");
    return 0;
}
