/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <pthread.h>
#include <unistd.h>

#include "pdm_config.h"
#include "signal_engine.h"
#include "signal_engine_thread.h"
#include "pdm_log.h"
#include "pdm_thread_util.h"
#include "pdm_pattern_engine.h"

static pthread_t signal_thread;
static volatile int signal_thread_running = 0;

static void *signal_engine_worker(
        void *arg)
{
    (void)arg;
    
     int interval =
        pdm_get_signal_engine_interval();

    if (interval <= 0)
        interval = 60;

while (signal_thread_running)
{
    LOG_INFO("Running signal engine cycle");

    pdm_run_signal_engine();

    /*
    * Signal Engine cycle is complete.
    * Wake Pattern Engine once so it can evaluate
    * the resulting signal state.
    */
    pdm_pattern_engine_trigger();

    pdm_interruptible_sleep(
            interval,
            &signal_thread_running);
}

LOG_INFO("Signal Engine stopped");

    return NULL;
}

int pdm_signal_engine_start(void)
{
    if (signal_thread_running)
        return 0;

    signal_thread_running = 1;

    if (pthread_create(
            &signal_thread,
            NULL,
            signal_engine_worker,
            NULL) != 0)
    {
        signal_thread_running = 0;
        return -1;
    }

    return 0;
}

void pdm_signal_engine_stop(void)
{
    if (!signal_thread_running)
        return;

    signal_thread_running = 0;

    pthread_join(
            signal_thread,
            NULL);
}