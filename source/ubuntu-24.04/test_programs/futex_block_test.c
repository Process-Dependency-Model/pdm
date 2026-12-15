/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <linux/futex.h>
#include <pthread.h>
#include <errno.h>
#include <time.h>

static volatile int futex_word = 0;

static int futex_wait(
        int *addr,
        int expected,
        const struct timespec *timeout)
{
    return syscall(
        SYS_futex,
        addr,
        FUTEX_WAIT,
        expected,
        timeout,
        NULL,
        0);
}

static void *futex_worker(void *arg)
{
    long id = (long)arg;

    printf(
        "Worker %ld: PID=%d TID=%ld starting\n",
        id,
        getpid(),
        syscall(SYS_gettid));

    fflush(stdout);

    while (1)
    {
        struct timespec timeout;

        timeout.tv_sec = 2;
        timeout.tv_nsec = 0;

        int ret =
            futex_wait(
                (int *)&futex_word,
                0,
                &timeout);

        if (ret == -1)
        {
            if (errno == ETIMEDOUT)
            {
                printf(
                    "Worker %ld: futex wait completed "
                    "after timeout\n",
                    id);
            }
            else if (errno != EINTR &&
                     errno != EAGAIN)
            {
                perror("futex_wait");
            }
        }

        fflush(stdout);

        /*
         * Small gap before the next futex wait.
         */
        usleep(10000);
    }

    return NULL;
}

int main(int argc, char **argv)
{
    int workers = 1;

    if (argc > 1)
        workers = atoi(argv[1]);

    if (workers <= 0)
        workers = 1;

    printf(
        "Futex test process started: PID=%d\n",
        getpid());

    printf(
        "Creating %d futex worker(s)\n",
        workers);

    fflush(stdout);

    pthread_t *threads =
        calloc(
            workers,
            sizeof(pthread_t));

    if (!threads)
    {
        perror("calloc");
        return 1;
    }

    for (int i = 0; i < workers; i++)
    {
        if (pthread_create(
                &threads[i],
                NULL,
                futex_worker,
                (void *)(long)(i + 1)) != 0)
        {
            perror("pthread_create");
            free(threads);
            return 1;
        }
    }

    /*
     * Keep the process alive.
     */
    while (1)
    {
        sleep(1);
    }

    free(threads);

    return 0;
}