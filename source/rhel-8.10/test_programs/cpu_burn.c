/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdio.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/wait.h>
#include <stdlib.h>

#define CLIENT_COUNT 4

static volatile unsigned long counter = 0;

void *cpu_worker(void *arg)
{
    (void)arg;
    while (1)
    {
        counter++;
        counter *= 3;
        counter /= 3;
    }
    return NULL;
}

static void run_cpu_worker_process(int process_no)
{
    pthread_t t1, t2;

    printf("CPU saturation test started\n");
    printf("WORKLOAD %d PID = %d\n", process_no, getpid());
    fflush(stdout);

    pthread_create(&t1, NULL, cpu_worker, NULL);
    pthread_create(&t2, NULL, cpu_worker, NULL);

    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
}

int main(void)
{
    pid_t children[CLIENT_COUNT];

    printf("==================================================\n");
    printf("PDM CPU SATURATION Multi-PID Test\n");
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
            run_cpu_worker_process(i + 1);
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
