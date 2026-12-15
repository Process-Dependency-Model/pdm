/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <time.h>

#include "futex_block_detector.h"
#include "pdm_config.h"
#include "pdm_common.h"
#include "pdm_storage_query.h"
#include "pdm_storage_process.h"
#include "pdm_time.h"
#include "pdm_monitored_process.h"
#include "pdm_signal.h"
#include "pdm_signal_manager.h"
#include "pdm_log.h"

#define PDM_MAX_MONITORED_PROCS \
        256

#define PDM_FUTEX_INFO_SEC \
        5.0

#define PDM_FUTEX_WARNING_SEC \
        15.0

#define PDM_FUTEX_CRITICAL_SEC \
        30.0


static int detect_for_process(
        const pdm_monitored_process_t *proc);


int pdm_detect_futex_block(void)
{
    pdm_monitored_process_t procs[
            PDM_MAX_MONITORED_PROCS];

    int proc_count =
        pdm_db_get_monitored_processes(
                procs,
                PDM_MAX_MONITORED_PROCS);

    if (proc_count <= 0)
        return -1;

    for (int i = 0; i < proc_count; i++)
    {
        detect_for_process(
                &procs[i]);
    }

    return 0;
}


static int detect_for_process(
        const pdm_monitored_process_t *proc)
{
    uint64_t latest_ts = 0;
    uint64_t window_start_ts = 0;
    uint64_t total_wait_ns = 0;
    uint64_t window_sec =
        pdm_get_detector_config()->futex_block_window_sec;

    if (pdm_db_get_latest_event_ts(
            proc->pid,
            PDM_EVENT_FUTEX_WAIT,
            &latest_ts) != 0)
    {
        return -1;
    }

    /*
     * No FUTEX evidence yet.
     */
    if (latest_ts == 0)
        return 0;

    window_start_ts =
        latest_ts -
        (window_sec * 1000000000ULL);

    if (pdm_db_get_futex_wait_total_ns(
            proc->pid,
            window_start_ts,
            &total_wait_ns) != 0)
    {
        return -1;
    }

    double total_wait_sec =
        (double)total_wait_ns /
        1000000000.0;


    /*
     * FUTEX contention is considered
     * detected once accumulated wait
     * crosses the INFO threshold.
     */
    int futex_block_detected =
        total_wait_sec >= PDM_FUTEX_INFO_SEC;


    /*
     * Clear existing signal when the
     * contention condition disappears.
     */
    if (!futex_block_detected)
    {
        char pid_str[64];

        snprintf(
                pid_str,
                sizeof(pid_str),
                "%d",
                proc->pid);

        return pdm_signal_clear(
                PDM_SOURCE_PROCESS,
                pid_str,
                PDM_SIGNAL_FUTEX_BLOCK,
                0);
    }


    pdm_signal_t signal;

    memset(
            &signal,
            0,
            sizeof(signal));

    signal.ts =
        pdm_monotonic_ns();

    signal.source_type =
        PDM_SOURCE_PROCESS;

    snprintf(
            signal.source_id,
            sizeof(signal.source_id),
            "%d",
            proc->pid);

    PDM_STRCPY(
            signal.signal_type,
            PDM_SIGNAL_FUTEX_BLOCK);


    /*
     * Severity is based on accumulated
     * futex wait time.
     */
    if (total_wait_sec >=
            PDM_FUTEX_CRITICAL_SEC)
    {
        signal.severity =
            PDM_SEVERITY_CRITICAL;
    }
    else if (total_wait_sec >=
            PDM_FUTEX_WARNING_SEC)
    {
        signal.severity =
            PDM_SEVERITY_WARNING;
    }
    else
    {
        signal.severity =
            PDM_SEVERITY_INFO;
    }


    signal.current_value =
        total_wait_sec;

    signal.peak_value =
        total_wait_sec;


    snprintf(
            signal.message,
            sizeof(signal.message),
            "Process spent %.2f sec waiting "
            "on futexes during last %llu sec",
            total_wait_sec,
            (unsigned long long)window_sec);


    signal.evidence_start_ts =
        window_start_ts;

    signal.evidence_end_ts =
        latest_ts;


    return pdm_signal_raise(
            &signal);
}