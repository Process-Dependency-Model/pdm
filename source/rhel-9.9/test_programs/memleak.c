/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>

#define BLOCK_SIZE_MB  1
#define MAX_BLOCKS     100
#define GROW_SECONDS   60
#define HOLD_SECONDS   30
#define IDLE_SECONDS   30
#define CLIENT_COUNT   4

static void run_memory_workload(int process_no)
{
    void *blocks[MAX_BLOCKS];

    memset(blocks, 0, sizeof(blocks));

    printf("MEMORY growth test started\n");
    printf("WORKLOAD %d PID = %d\n", process_no, getpid());
    fflush(stdout);

    while (1)
    {
        int allocated = 0;

        printf("\n[PID %d] === GROW PHASE ===\n", getpid());

        while (allocated < GROW_SECONDS &&
               allocated < MAX_BLOCKS)
        {
            blocks[allocated] =
                malloc(BLOCK_SIZE_MB * 1024 * 1024);

            if (blocks[allocated])
            {
                memset(blocks[allocated],
                       0,
                       BLOCK_SIZE_MB * 1024 * 1024);
            }

            allocated++;

            printf("[PID %d] Allocated %d MB\n",
                   getpid(), allocated);
            fflush(stdout);

            sleep(1);
        }

        printf("\n[PID %d] === HOLD PHASE (%d sec) ===\n",
               getpid(), HOLD_SECONDS);
        fflush(stdout);

        sleep(HOLD_SECONDS);

        printf("\n[PID %d] === RELEASE PHASE ===\n",
               getpid());

        for (int i = 0; i < allocated; i++)
        {
            free(blocks[i]);
            blocks[i] = NULL;
        }

        printf("[PID %d] Released %d MB\n",
               getpid(), allocated);

        printf("\n[PID %d] === IDLE PHASE (%d sec) ===\n",
               getpid(), IDLE_SECONDS);
        fflush(stdout);

        sleep(IDLE_SECONDS);
    }
}

int main(void)
{
    pid_t children[CLIENT_COUNT];

    printf("==================================================\n");
    printf("PDM MEMORY_GROWTH Multi-PID Test\n");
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
            run_memory_workload(i + 1);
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
