/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <pthread.h>
#include <unistd.h>
#include <stdio.h>
#include <sys/wait.h>

#define CLIENT_COUNT 4

void *worker(void *arg)
{
    (void)arg;

    while (1)
        sleep(60);

    return NULL;
}

static void run_thread_workload(int process_no)
{
    printf("THREAD growth test started\n");
    printf("WORKLOAD %d PID = %d\n", process_no, getpid());
    fflush(stdout);

    while (1)
    {
        pthread_t tid;

        pthread_create(&tid, NULL, worker, NULL);

        printf("[PID %d] Created thread\n", getpid());
        fflush(stdout);

        sleep(2);
    }
}

int main(void)
{
    pid_t children[CLIENT_COUNT];

    printf("==================================================\n");
    printf("PDM THREAD_GROWTH Multi-PID Test\n");
    printf("==================================================\n");

    for (int i = 0; i < CLIENT_COUNT; i++)
    {
        pid_t pid = fork();

        if (pid < 0)
        {
            perror("fork");
            return 1;
        }

        if (pid == 0)
        {
            run_thread_workload(i + 1);
            return 0;
        }

        children[i] = pid;
        printf("WORKLOAD %d -> PID %d\n", i + 1, pid);
        fflush(stdout);
    }

    printf("\n==================================================\n");
    printf("PIDs TO MONITOR IN PDM\n");
    printf("==================================================\n");

    for (int i = 0; i < CLIENT_COUNT; i++)
        printf("PID %d\n", children[i]);

    printf("==================================================\n");
    fflush(stdout);

    for (int i = 0; i < CLIENT_COUNT; i++)
        waitpid(children[i], NULL, 0);

    return 0;
}