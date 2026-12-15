/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * cpu_delay_test.c
 *
 * CPU Delay Provider Test Program
 *
 * Initial workers:
 *     4
 *
 * Commands:
 *     r = create monitored worker
 *     k = stop last monitored worker
 *     b = start CPU burner threads
 *     x = stop CPU burner threads
 *     l = list threads
 *     q = quit
 *
 * The program is intentionally kept in a single process so that
 * all pthreads share the same TGID and can exercise the PDM
 * PID -> TID tracking logic.
 */

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <signal.h>
#include <string.h>
#include <errno.h>
#include <stdint.h>

#define DEFAULT_THREADS     4
#define MAX_WORKERS         64

/*
 * Number of CPU burners used for the initial contention test.
 *
 * VM has 4 CPUs.
 * 4 monitored workers + 4 burners = 8 runnable CPU-bound threads.
 */
#define CPU_BURNERS         4


/* =========================================================================
 * Worker information
 * =========================================================================
 */

typedef struct
{
    pthread_t thread;

    int worker_id;

    pid_t tid;

    volatile int running;

    int active;

} worker_info_t;


/* =========================================================================
 * Normal workers
 * =========================================================================
 */

static worker_info_t workers[MAX_WORKERS];

static int worker_count = 0;


/* =========================================================================
 * CPU burner information
 * =========================================================================
 */

static worker_info_t burners[CPU_BURNERS];

static int burner_count = 0;

static volatile int burners_running = 0;


/* =========================================================================
 * Global state
 * =========================================================================
 */

static volatile int program_running = 1;

static pthread_mutex_t workers_lock =
    PTHREAD_MUTEX_INITIALIZER;


/* =========================================================================
 * Utility
 * =========================================================================
 */

static pid_t get_tid(void)
{
    return (pid_t)syscall(SYS_gettid);
}


/* =========================================================================
 * Normal worker
 * =========================================================================
 */

static void *worker_thread(void *arg)
{
    worker_info_t *worker =
        (worker_info_t *)arg;

    worker->tid = get_tid();

    printf(
        "Worker %d started: TID=%d\n",
        worker->worker_id,
        worker->tid);

    fflush(stdout);


    /*
     * Normal worker workload.
     *
     * It periodically sleeps and wakes.
     *
     * This is useful later for testing the
     * sched_wakeup path.
     */
    while (worker->running)
    {
        usleep(10000);
    }


    printf(
        "Worker %d exiting: TID=%d\n",
        worker->worker_id,
        worker->tid);

    fflush(stdout);

    return NULL;
}


/* =========================================================================
 * CPU burner
 * =========================================================================
 */

static void *burner_thread(void *arg)
{
    worker_info_t *burner =
        (worker_info_t *)arg;

    burner->tid = get_tid();

    printf(
        "CPU burner %d started: TID=%d\n",
        burner->worker_id,
        burner->tid);

    fflush(stdout);


    /*
     * CPU-intensive loop.
     *
     * Keep the computation observable so the
     * compiler cannot trivially eliminate it.
     */
    volatile uint64_t value =
        0x12345678ULL;

    while (burner->running &&
           burners_running)
    {
        value =
            value * 1664525ULL
            + 1013904223ULL;

        value ^= value >> 13;

        value += 0x9e3779b97f4a7c15ULL;
    }


    /*
     * Prevent the compiler from considering
     * the computation completely irrelevant.
     */
    if (value == 0xdeadbeefULL)
    {
        printf(
            "Burner %d reached sentinel\n",
            burner->worker_id);
    }


    printf(
        "CPU burner %d exiting: TID=%d\n",
        burner->worker_id,
        burner->tid);

    fflush(stdout);

    return NULL;
}


/* =========================================================================
 * Create normal worker
 * =========================================================================
 */

static int create_worker(void)
{
    pthread_mutex_lock(&workers_lock);

    if (worker_count >= MAX_WORKERS)
    {
        pthread_mutex_unlock(&workers_lock);

        printf(
            "Maximum worker count (%d) reached\n",
            MAX_WORKERS);

        return -1;
    }


    int index =
        worker_count;

    worker_info_t *worker =
        &workers[index];


    memset(
        worker,
        0,
        sizeof(*worker));


    worker->worker_id =
        index + 1;

    worker->running = 1;
    worker->active = 1;


    int rc =
        pthread_create(
            &worker->thread,
            NULL,
            worker_thread,
            worker);


    if (rc != 0)
    {
        worker->running = 0;
        worker->active = 0;

        pthread_mutex_unlock(&workers_lock);

        fprintf(
            stderr,
            "pthread_create failed: %s\n",
            strerror(rc));

        return -1;
    }


    worker_count++;


    pthread_mutex_unlock(&workers_lock);

    return 0;
}


/* =========================================================================
 * Stop last normal worker
 * =========================================================================
 */

static int stop_last_worker(void)
{
    pthread_mutex_lock(&workers_lock);

    int index = -1;


    for (int i = worker_count - 1;
         i >= 0;
         i--)
    {
        if (workers[i].active)
        {
            index = i;
            break;
        }
    }


    if (index < 0)
    {
        pthread_mutex_unlock(&workers_lock);

        printf(
            "No active workers\n");

        return -1;
    }


    worker_info_t *worker =
        &workers[index];

    pid_t tid =
        worker->tid;


    worker->running = 0;
    worker->active = 0;


    pthread_mutex_unlock(&workers_lock);


    pthread_join(
        worker->thread,
        NULL);


    printf(
        "Worker %d stopped: TID=%d\n",
        worker->worker_id,
        tid);

    fflush(stdout);

    return 0;
}


/* =========================================================================
 * Start CPU burners
 * =========================================================================
 */

static int start_burners(void)
{
    pthread_mutex_lock(&workers_lock);


    if (burners_running)
    {
        pthread_mutex_unlock(&workers_lock);

        printf(
            "CPU burners are already running\n");

        return 0;
    }


    burners_running = 1;
    burner_count = 0;


    for (int i = 0;
         i < CPU_BURNERS;
         i++)
    {
        worker_info_t *burner =
            &burners[i];


        memset(
            burner,
            0,
            sizeof(*burner));


        burner->worker_id =
            i + 1;

        burner->running = 1;
        burner->active = 1;


        int rc =
            pthread_create(
                &burner->thread,
                NULL,
                burner_thread,
                burner);


        if (rc != 0)
        {
            burner->running = 0;
            burner->active = 0;

            fprintf(
                stderr,
                "Failed to create CPU burner %d: %s\n",
                i + 1,
                strerror(rc));

            burners_running = 0;

            pthread_mutex_unlock(
                &workers_lock);

            /*
             * Stop any burners that were
             * already created.
             */
            for (int j = 0;
                 j < burner_count;
                 j++)
            {
                burners[j].running = 0;

                pthread_join(
                    burners[j].thread,
                    NULL);
            }

            burner_count = 0;

            return -1;
        }


        burner_count++;
    }


    pthread_mutex_unlock(&workers_lock);


    /*
     * Give all burners time to initialize.
     */
    sleep(1);


    printf(
        "Started %d CPU burners\n",
        burner_count);

    fflush(stdout);

    return 0;
}


/* =========================================================================
 * Stop CPU burners
 * =========================================================================
 */

static int stop_burners(void)
{
    pthread_mutex_lock(&workers_lock);


    if (!burners_running)
    {
        pthread_mutex_unlock(&workers_lock);

        printf(
            "CPU burners are not running\n");

        return 0;
    }


    burners_running = 0;


    for (int i = 0;
         i < burner_count;
         i++)
    {
        burners[i].running = 0;
        burners[i].active = 0;
    }


    int count =
        burner_count;


    pthread_mutex_unlock(&workers_lock);


    for (int i = 0;
         i < count;
         i++)
    {
        pthread_join(
            burners[i].thread,
            NULL);
    }


    pthread_mutex_lock(&workers_lock);

    burner_count = 0;

    pthread_mutex_unlock(&workers_lock);


    printf(
        "CPU burners stopped\n");

    fflush(stdout);

    return 0;
}


/* =========================================================================
 * List threads
 * =========================================================================
 */

static void list_workers(void)
{
    pthread_mutex_lock(&workers_lock);


    printf("\n");
    printf(
        "PID: %d\n",
        getpid());

    printf(
        "--------------------------------------------------\n");

    printf(
        "Normal workers:\n");


    for (int i = 0;
         i < worker_count;
         i++)
    {
        if (workers[i].active)
        {
            printf(
                "  Worker %d   TID=%d   RUNNING\n",
                workers[i].worker_id,
                workers[i].tid);
        }
    }


    printf("\nCPU burners:\n");


    for (int i = 0;
         i < burner_count;
         i++)
    {
        if (burners[i].active)
        {
            printf(
                "  Burner %d   TID=%d   RUNNING\n",
                burners[i].worker_id,
                burners[i].tid);
        }
    }


    printf(
        "--------------------------------------------------\n\n");


    pthread_mutex_unlock(&workers_lock);
}


/* =========================================================================
 * Stop all threads
 * =========================================================================
 */

static void stop_all_workers(void)
{
    /*
     * Stop CPU burners first.
     */
    stop_burners();


    /*
     * Mark normal workers as stopped.
     */
    pthread_mutex_lock(&workers_lock);


    for (int i = 0;
         i < worker_count;
         i++)
    {
        if (workers[i].active)
        {
            workers[i].running = 0;
            workers[i].active = 0;
        }
    }


    pthread_mutex_unlock(&workers_lock);


    /*
     * Join normal workers.
     */
    for (int i = 0;
         i < worker_count;
         i++)
    {
        pthread_join(
            workers[i].thread,
            NULL);
    }
}


/* =========================================================================
 * Signal handler
 * =========================================================================
 */

static void handle_signal(int sig)
{
    (void)sig;

    program_running = 0;
}



/* =========================================================================
 * Multi-process test
 * =========================================================================
 *
 * This program creates multiple child processes. Each child has its own
 * TGID/PID, allowing the PDM CPU Delay Provider to be tested with multiple
 * monitored PIDs at the same time.
 *
 * Parent commands:
 *
 *     l = list child processes
 *     b = start CPU burners in selected child
 *     x = stop CPU burners in selected child
 *     s = select child PID for b/x commands
 *     q = quit
 *
 * The default child workload consists of normal sleeping workers.
 *
 * Usage:
 *
 *     ./cpu_delay_test_multi_pid
 *     ./cpu_delay_test_multi_pid 3
 *
 * The optional argument specifies the number of child processes.
 */

#include <sys/wait.h>

#define DEFAULT_PROCESSES 3
#define MAX_PROCESSES     8

typedef struct
{
    pid_t pid;
    int index;
} child_info_t;

static child_info_t children[MAX_PROCESSES];
static int child_count = 0;
static int selected_child = 0;

static volatile sig_atomic_t child_running = 1;
static volatile sig_atomic_t child_burners_running = 0;


/* =========================================================================
 * Child workload
 * =========================================================================
 */

static void child_normal_worker(void)
{
    while (child_running)
    {
        usleep(10000);
    }
}


static void child_cpu_burner(void)
{
    volatile uint64_t value = 0x12345678ULL;

    while (child_running &&
           child_burners_running)
    {
        value =
            value * 1664525ULL
            + 1013904223ULL;

        value ^= value >> 13;

        value += 0x9e3779b97f4a7c15ULL;
    }

    if (value == 0xdeadbeefULL)
        printf("CPU burner reached sentinel\n");
}


/* =========================================================================
 * Child process
 * =========================================================================
 */

static void child_signal_handler(int sig)
{
    (void)sig;

    child_running = 0;
    child_burners_running = 0;
}


static void run_child(int index)
{
    pthread_t workers[DEFAULT_THREADS];
    pthread_t burners[CPU_BURNERS];

    int worker_created = 0;
    int burner_created = 0;

    signal(SIGINT, child_signal_handler);
    signal(SIGTERM, child_signal_handler);

    printf(
        "CHILD %d started: PID=%d\n",
        index + 1,
        getpid());

    fflush(stdout);

    /*
     * Create normal worker threads.
     */
    for (int i = 0; i < DEFAULT_THREADS; i++)
    {
        int rc =
            pthread_create(
                &workers[i],
                NULL,
                (void *(*)(void *))child_normal_worker,
                NULL);

        if (rc != 0)
        {
            fprintf(
                stderr,
                "Child %d: failed to create worker %d: %s\n",
                index + 1,
                i + 1,
                strerror(rc));

            child_running = 0;
            break;
        }

        worker_created++;
    }

    printf(
        "CHILD %d ready: PID=%d workers=%d\n",
        index + 1,
        getpid(),
        worker_created);

    fflush(stdout);

    /*
     * Child command loop.
     *
     * Parent communicates through signals:
     *
     * SIGUSR1 -> start CPU burners
     * SIGUSR2 -> stop CPU burners
     * SIGTERM -> exit
     *
     * CPU burners are created lazily.
     */
    while (child_running)
    {
        pause();
    }

    child_running = 0;
    child_burners_running = 0;

    for (int i = 0; i < burner_created; i++)
        pthread_join(burners[i], NULL);

    for (int i = 0; i < worker_created; i++)
        pthread_join(workers[i], NULL);

    printf(
        "CHILD %d exiting: PID=%d\n",
        index + 1,
        getpid());

    fflush(stdout);

    _exit(0);
}


/* =========================================================================
 * Child CPU burner control
 * =========================================================================
 *
 * We use a small dedicated signal-handler state and create the burner
 * threads from the child main loop rather than from a signal handler.
 */

static volatile sig_atomic_t child_start_burners = 0;
static volatile sig_atomic_t child_stop_burners = 0;


static void child_burner_signal_handler(int sig)
{
    if (sig == SIGUSR1)
        child_start_burners = 1;
    else if (sig == SIGUSR2)
        child_stop_burners = 1;
}


static void run_child_with_burn_control(int index)
{
    pthread_t workers[DEFAULT_THREADS];
    pthread_t burners[CPU_BURNERS];

    int worker_created = 0;
    int burner_created = 0;

    signal(SIGTERM, child_signal_handler);
    signal(SIGINT, child_signal_handler);
    signal(SIGUSR1, child_burner_signal_handler);
    signal(SIGUSR2, child_burner_signal_handler);

    printf(
        "CHILD %d started: PID=%d\n",
        index + 1,
        getpid());

    fflush(stdout);

    for (int i = 0; i < DEFAULT_THREADS; i++)
    {
        int rc =
            pthread_create(
                &workers[i],
                NULL,
                (void *(*)(void *))child_normal_worker,
                NULL);

        if (rc != 0)
        {
            fprintf(
                stderr,
                "Child %d: failed to create worker %d: %s\n",
                index + 1,
                i + 1,
                strerror(rc));

            child_running = 0;
            break;
        }

        worker_created++;
    }

    printf(
        "CHILD %d ready: PID=%d workers=%d\n",
        index + 1,
        getpid(),
        worker_created);

    fflush(stdout);

    while (child_running)
    {
        pause();

        if (child_start_burners)
        {
            child_start_burners = 0;

            if (!child_burners_running)
            {
                child_burners_running = 1;
                burner_created = 0;

                for (int i = 0;
                     i < CPU_BURNERS;
                     i++)
                {
                    int rc =
                        pthread_create(
                            &burners[i],
                            NULL,
                            (void *(*)(void *))child_cpu_burner,
                            NULL);

                    if (rc != 0)
                    {
                        fprintf(
                            stderr,
                            "Child %d: failed to create burner %d: %s\n",
                            index + 1,
                            i + 1,
                            strerror(rc));

                        child_burners_running = 0;
                        break;
                    }

                    burner_created++;
                }

                printf(
                    "CHILD %d: started %d CPU burners\n",
                    index + 1,
                    burner_created);

                fflush(stdout);
            }
        }

        if (child_stop_burners)
        {
            child_stop_burners = 0;

            if (child_burners_running)
            {
                child_burners_running = 0;

                for (int i = 0;
                     i < burner_created;
                     i++)
                {
                    pthread_join(
                        burners[i],
                        NULL);
                }

                burner_created = 0;

                printf(
                    "CHILD %d: CPU burners stopped\n",
                    index + 1);

                fflush(stdout);
            }
        }
    }

    child_burners_running = 0;

    for (int i = 0; i < burner_created; i++)
        pthread_join(burners[i], NULL);

    for (int i = 0; i < worker_created; i++)
        pthread_join(workers[i], NULL);

    printf(
        "CHILD %d exiting: PID=%d\n",
        index + 1,
        getpid());

    fflush(stdout);

    _exit(0);
}


/* =========================================================================
 * Parent helpers
 * =========================================================================
 */

static void list_children(void)
{
    printf("\n");
    printf("PDM CPU Delay Multi-PID Test\n");
    printf("============================\n");

    printf(
        "Parent PID: %d\n",
        getpid());

    printf(
        "Selected child: %d\n\n",
        selected_child + 1);

    for (int i = 0; i < child_count; i++)
    {
        printf(
            "  Child %d   PID=%d%s\n",
            i + 1,
            children[i].pid,
            (i == selected_child) ? "   <SELECTED>" : "");
    }

    printf("\n");
}


static int start_selected_burners(void)
{
    if (selected_child < 0 ||
        selected_child >= child_count)
        return -1;

    if (kill(
            children[selected_child].pid,
            SIGUSR1) != 0)
    {
        fprintf(
            stderr,
            "Failed to start burners in PID %d: %s\n",
            children[selected_child].pid,
            strerror(errno));

        return -1;
    }

    printf(
        "Requested CPU burners in child %d (PID=%d)\n",
        selected_child + 1,
        children[selected_child].pid);

    return 0;
}


static int stop_selected_burners(void)
{
    if (selected_child < 0 ||
        selected_child >= child_count)
        return -1;

    if (kill(
            children[selected_child].pid,
            SIGUSR2) != 0)
    {
        fprintf(
            stderr,
            "Failed to stop burners in PID %d: %s\n",
            children[selected_child].pid,
            strerror(errno));

        return -1;
    }

    printf(
        "Requested CPU burner stop in child %d (PID=%d)\n",
        selected_child + 1,
        children[selected_child].pid);

    return 0;
}


static void stop_children(void)
{
    for (int i = 0; i < child_count; i++)
    {
        if (children[i].pid > 0)
        {
            kill(
                children[i].pid,
                SIGTERM);
        }
    }

    for (int i = 0; i < child_count; i++)
    {
        if (children[i].pid > 0)
        {
            waitpid(
                children[i].pid,
                NULL,
                0);
        }
    }
}


/* =========================================================================
 * Main
 * =========================================================================
 */

int main(int argc, char *argv[])
{
    int requested_processes =
        DEFAULT_PROCESSES;

    if (argc > 1)
    {
        requested_processes =
            atoi(argv[1]);

        if (requested_processes <= 0 ||
            requested_processes > MAX_PROCESSES)
        {
            fprintf(
                stderr,
                "Invalid process count: %s\n",
                argv[1]);

            return 1;
        }
    }

    printf(
        "PDM CPU Delay Multi-PID Test\n");

    printf(
        "============================\n");

    printf(
        "Parent PID: %d\n",
        getpid());

    printf(
        "Child processes: %d\n",
        requested_processes);

    printf(
        "Each child has TGID/PID + %d worker threads\n\n",
        DEFAULT_THREADS);

    /*
     * Create independent child processes.
     *
     * Each child has a different TGID, which is what we need
     * to validate the PDM monitored_pids hash.
     */
    for (int i = 0;
         i < requested_processes;
         i++)
    {
        pid_t pid = fork();

        if (pid < 0)
        {
            fprintf(
                stderr,
                "fork() failed for child %d: %s\n",
                i + 1,
                strerror(errno));

            stop_children();
            return 1;
        }

        if (pid == 0)
        {
            run_child_with_burn_control(i);
        }

        children[child_count].pid = pid;
        children[child_count].index = i;

        child_count++;
    }

    /*
     * Allow children to initialize.
     */
    sleep(1);

    list_children();

    printf(
        "Commands:\n");

    printf(
        "  1..%d = select child\n",
        child_count);

    printf(
        "  b     = start CPU burners in selected child\n");

    printf(
        "  x     = stop CPU burners in selected child\n");

    printf(
        "  l     = list child PIDs\n");

    printf(
        "  q     = quit\n\n");

    printf(
        "Recommended test:\n"
        "  1. Add ALL child PIDs above to PDM.\n"
        "  2. Select one child with 1/2/3...\n"
        "  3. Start burners with 'b'.\n"
        "  4. Wait at least 15-20 seconds.\n"
        "  5. Verify CPU-delay evidence is isolated to that PID.\n"
        "  6. Select another child and repeat.\n\n");

    fflush(stdout);

    while (1)
    {
        char command[32];

        printf("> ");
        fflush(stdout);

        if (fgets(
                command,
                sizeof(command),
                stdin) == NULL)
        {
            break;
        }

        if (command[0] == 'q' ||
            command[0] == 'Q')
        {
            break;
        }

        if (command[0] == 'l' ||
            command[0] == 'L')
        {
            list_children();
            continue;
        }

        if (command[0] == 'b' ||
            command[0] == 'B')
        {
            start_selected_burners();
            continue;
        }

        if (command[0] == 'x' ||
            command[0] == 'X')
        {
            stop_selected_burners();
            continue;
        }

        if (command[0] >= '1' &&
            command[0] <= '9')
        {
            int selected =
                command[0] - '1';

            if (selected >= 0 &&
                selected < child_count)
            {
                selected_child = selected;

                printf(
                    "Selected child %d (PID=%d)\n",
                    selected_child + 1,
                    children[selected_child].pid);
            }
            else
            {
                printf(
                    "Invalid child selection\n");
            }

            continue;
        }

        printf(
            "Unknown command. Use 1..%d, b, x, l or q\n",
            child_count);
    }

    printf(
        "\nStopping all child processes...\n");

    stop_children();

    printf(
        "PDM CPU Delay Multi-PID Test exiting.\n");

    return 0;
}
