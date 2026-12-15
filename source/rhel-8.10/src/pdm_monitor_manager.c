/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdio.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <time.h>
#include <pthread.h>

#include "pdm_monitor_manager.h"
#include "pdm_storage_db.h"
#include "pdm_storage_event.h"
#include "pdm_storage_health.h"
#include "pdm_storage_process.h"
#include "pdm_storage_signal.h"
#include "pdm_storage_query.h"
#include "pdm_storage_internal.h"
#include "pdm_monitored_process.h"
#include "pdm_process_inventory.h"
#include "pdm_thread_util.h"
#include "pdm_log.h"
#include "pdm_provider_resolver.h"
#include "pdm_time.h"


#define PDM_MONITOR_INTERVAL_SEC 10
#define PDM_MAX_MONITORED_PROCS 256

static pthread_t monitor_thread;
static volatile int monitor_running = 0;

/* ---------------------------------------------------------
 * Monitor Thread
 * --------------------------------------------------------- */
static void *pdm_monitor_thread_main(void *arg)
{
    (void)arg;

    printf("[INFO] Monitor Manager started (%d sec interval)\n",
           PDM_MONITOR_INTERVAL_SEC);

    while (monitor_running)
    {
        /*
         * Refresh inventory so process resource values
         * remain current for evidence collection.
         */
        pdm_refresh_process_inventory();

        pdm_monitored_process_t procs[
            PDM_MAX_MONITORED_PROCS];

        int count =
            pdm_db_get_monitored_processes(
                procs,
                PDM_MAX_MONITORED_PROCS);

        if (count < 0)
        {
            fprintf(stderr,
                    "[MONITOR] Failed to read monitored processes\n");

            pdm_interruptible_sleep(
                PDM_MONITOR_INTERVAL_SEC,
                &monitor_running);

            continue;
        }

        /*
         * Monitor process lifecycle.
         *
         * Resource evidence collection is handled by
         * the active evidence providers below.
         */
        for (int i = 0; i < count; i++)
        {
            pid_t pid = procs[i].pid;

            /*
             * kill(pid, 0)
             * ------------
             * Does not send a signal.
             * Checks whether process exists.
             */
            if (kill(pid, 0) == 0)
            {
                uint64_t now =
                    pdm_monotonic_ns();

                pdm_db_update_last_seen(
                    pid,
                    now);
            }
            else
            {
                if (errno == ESRCH)
                {
                    printf(
                        "[MONITOR] PID %d (%s) exited. "
                        "Disabling monitoring.\n",
                        pid,
                        procs[i].process_name);

                    /*
                     * Remove the PID from active providers
                     * before disabling monitoring.
                     */
                    pdm_provider_resolver_remove_pid(pid);

                    pdm_db_disable_monitored_process(
                        pid);
                }
            }
        }

        /*
        * Collect evidence only when providers are active.
        *
        * Providers are started lazily when the first
        * process is selected for monitoring.
        */
        if (pdm_provider_resolver_is_started())
        {
            if (pdm_provider_resolver_collect() != 0)
            {
                LOG_ERROR(
                    "Provider evidence collection failed");
            }
        }

        pdm_interruptible_sleep(
            PDM_MONITOR_INTERVAL_SEC,
            &monitor_running);
    }

    LOG_INFO("Monitor Manager stopped");

    return NULL;
}

/* ---------------------------------------------------------
 * Start
 * --------------------------------------------------------- */
int pdm_monitor_manager_start(void)
{
    if (monitor_running)
        return 0;

    monitor_running = 1;

    int rc =
        pthread_create(
            &monitor_thread,
            NULL,
            pdm_monitor_thread_main,
            NULL);

    if (rc != 0)
    {
        monitor_running = 0;

        fprintf(stderr,
                "[MONITOR] Failed to create monitor thread\n");

        return -1;
    }

    return 0;
}

/* ---------------------------------------------------------
 * Stop
 * --------------------------------------------------------- */
void pdm_monitor_manager_stop(void)
{
    if (!monitor_running)
        return;

    monitor_running = 0;

    pthread_join(
        monitor_thread,
        NULL);
}