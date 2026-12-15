/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdio.h>
#include <unistd.h>
#include <pthread.h>

#include "pdm_health.h"
#include "pdm_storage_db.h"
#include "pdm_storage_event.h"
#include "pdm_storage_health.h"
#include "pdm_storage_process.h"
#include "pdm_storage_resource.h"
#include "pdm_storage_signal.h"
#include "pdm_storage_query.h"
#include "pdm_storage_internal.h"
#include "pdm_health_sampler.h"
#include "pdm_thread_util.h"
#include "pdm_log.h"

static pthread_t health_thread;
static volatile int running = 0;

#define PDM_HEALTH_INTERVAL_SEC 10

static void *health_thread_main(void *arg)
{
    (void)arg;

    while (running)
    {
        pdm_health_snapshot_t snapshot;

        if (pdm_health_collect(&snapshot) == 0)
        {
            pdm_db_insert_health_snapshot(&snapshot);

            printf("[HEALTH] "
                   "cpu=%.2f "
                   "mem=%.2f "
                   "proc=%u\n",
                   snapshot.cpu_usage_pct,
                   snapshot.memory_usage_pct,
                   snapshot.process_count);
        }
        else
        {
            printf("[WARN] Health collection failed\n");
        }

        pdm_interruptible_sleep(
        PDM_HEALTH_INTERVAL_SEC,
        &running);
    }

    LOG_INFO("Health sampler stopped");

    return NULL;
}

int pdm_health_sampler_start(void)
{
    running = 1;
    printf("[INFO] Health sampler started (%d sec interval)\n",
           PDM_HEALTH_INTERVAL_SEC);

    int rc = pthread_create(
            &health_thread,
            NULL,
            health_thread_main,
            NULL);
    
    if (rc != 0)
        {
            running = 0;
        }

    return rc;
}

void pdm_health_sampler_stop(void)
{
    if (!running)
        return;

    running = 0;

    pthread_join(
            health_thread,
            NULL);
}