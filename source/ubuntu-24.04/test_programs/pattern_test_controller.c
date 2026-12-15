/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * pattern_test_controller.c
 *
 * Persistent multi-PID workload controller for PDM Pattern Engine testing.
 *
 * Starts the existing workloads once:
 *   ./futex_block_test
 *   ./cpu_burn
 *
 * Both processes remain alive until Ctrl+C.
 *
 * This is intentionally NOT a phased test.
 */

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define FUTEX_TEST "./futex_block_test"
#define CPU_TEST   "./cpu_burn"

#define CPU_START_DELAY_MS 50

static volatile sig_atomic_t running = 1;

static pid_t futex_pid = -1;
static pid_t cpu_pid   = -1;

static void handle_signal(int sig)
{
    (void)sig;
    running = 0;
}

static void sleep_ms(unsigned int ms)
{
    struct timespec req;

    req.tv_sec = ms / 1000;
    req.tv_nsec = (long)(ms % 1000) * 1000000L;

    while (nanosleep(&req, &req) == -1 && errno == EINTR)
    {
        /* Continue sleeping for the remaining time. */
    }
}

static pid_t start_program(const char *program)
{
    pid_t pid = fork();

    if (pid < 0)
    {
        perror("fork");
        return -1;
    }

    if (pid == 0)
    {
        execl(program, program, (char *)NULL);

        fprintf(stderr,
                "[TEST] Failed to start %s: %s\n",
                program,
                strerror(errno));

        _exit(127);
    }

    printf("[TEST] Started %s PID=%d\n", program, (int)pid);
    fflush(stdout);

    return pid;
}

static int process_alive(pid_t pid)
{
    if (pid <= 0)
        return 0;

    if (kill(pid, 0) == 0)
        return 1;

    return errno == EPERM;
}

static void stop_program(pid_t *pid)
{
    if (!pid || *pid <= 0)
        return;

    if (process_alive(*pid))
    {
        printf("[TEST] Stopping PID=%d\n", (int)*pid);
        fflush(stdout);

        if (kill(*pid, SIGTERM) != 0 && errno != ESRCH)
            perror("kill");
    }

    /*
     * Wait for the child to exit, but do not get stuck forever.
     */
    for (int i = 0; i < 20; i++)
    {
        int status;
        pid_t rc = waitpid(*pid, &status, WNOHANG);

        if (rc == *pid)
        {
            *pid = -1;
            return;
        }

        if (rc < 0 && (errno == ECHILD || errno == ESRCH))
        {
            *pid = -1;
            return;
        }

        sleep_ms(50);
    }

    /*
     * Existing workloads should normally have exited by now.
     * Force termination only if necessary.
     */
    if (process_alive(*pid))
    {
        printf("[TEST] Force stopping PID=%d\n", (int)*pid);
        fflush(stdout);

        if (kill(*pid, SIGKILL) != 0 && errno != ESRCH)
            perror("kill");
    }

    waitpid(*pid, NULL, 0);
    *pid = -1;
}

static void stop_workloads(void)
{
    stop_program(&cpu_pid);
    stop_program(&futex_pid);
}

int main(void)
{
    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    printf("\n");
    printf("============================================\n");
    printf(" PDM Pattern Engine Multi-PID Test\n");
    printf(" FUTEX_BLOCK + CPU_SATURATION\n");
    printf("============================================\n");
    printf("\n");

    /*
     * Start FUTEX_BLOCK first.
     */
    printf("[TEST] Starting FUTEX_BLOCK workload\n");

    futex_pid = start_program(FUTEX_TEST);

    if (futex_pid < 0)
        goto cleanup;

    /*
     * Start CPU workload 50 ms later.
     * This creates the intended temporal relationship while
     * keeping both PIDs alive afterwards.
     */
    sleep_ms(CPU_START_DELAY_MS);

    if (!running)
        goto cleanup;

    printf("[TEST] Starting CPU_SATURATION workload after %d ms\n",
           CPU_START_DELAY_MS);

    cpu_pid = start_program(CPU_TEST);

    if (cpu_pid < 0)
        goto cleanup;

    printf("\n");
    printf("[TEST] BOTH WORKLOADS ARE NOW PERSISTENT\n");
    printf("[TEST] FUTEX_BLOCK PID    = %d\n", (int)futex_pid);
    printf("[TEST] CPU_SATURATION PID = %d\n", (int)cpu_pid);
    printf("\n");
    printf("[TEST] Start PDM in another terminal NOW.\n");
    printf("[TEST] Keep this controller running during the PDM test.\n");
    printf("[TEST] PDM signal interval is 30 seconds; allow 90 seconds.\n");
    printf("[TEST] Press Ctrl+C here when the test is complete.\n");
    printf("\n");
    fflush(stdout);

    /*
     * IMPORTANT:
     *
     * There is deliberately NO:
     *   PHASE 1
     *   PHASE 2
     *   phase duration
     *   gap
     *   workload restart
     *
     * The same two PIDs stay alive for the complete test.
     */
    while (running)
    {
        if (futex_pid > 0 && !process_alive(futex_pid))
        {
            printf("[TEST] FUTEX_BLOCK PID=%d exited unexpectedly\n",
                   (int)futex_pid);
            futex_pid = -1;
        }

        if (cpu_pid > 0 && !process_alive(cpu_pid))
        {
            printf("[TEST] CPU_SATURATION PID=%d exited unexpectedly\n",
                   (int)cpu_pid);
            cpu_pid = -1;
        }

        if (futex_pid < 0 && cpu_pid < 0)
        {
            printf("[TEST] Both workloads exited. Ending test.\n");
            break;
        }

        sleep_ms(1000);
    }

cleanup:
    printf("\n[TEST] Cleaning up workloads\n");
    stop_workloads();
    printf("[TEST] Pattern test completed\n");

    return 0;
}
