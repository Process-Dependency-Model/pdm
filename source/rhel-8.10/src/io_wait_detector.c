/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <time.h>

#include "io_wait_detector.h"
#include "pdm_time.h"
#include "pdm_storage_query.h"
#include "pdm_storage_process.h"

#include "pdm_monitored_process.h"
#include "pdm_signal.h"
#include "pdm_signal_manager.h"
#include "pdm_log.h"


/* =========================================================================
 * Configuration
 * =========================================================================
 */

#define PDM_MAX_MONITORED_PROCS \
        256

#define PDM_IO_WAIT_WINDOW_SAMPLES \
        5

#define PDM_IO_WAIT_MIN_SAMPLES \
        3

/*
 * A window is considered a high I/O-wait
 * window when at least 10% of the window
 * duration was spent in I/O wait.
 */
#define PDM_IO_WAIT_THRESHOLD_RATIO \
        0.10

/*
 * At least 70% of the observed windows
 * must be high I/O-wait windows.
 */
#define PDM_IO_WAIT_MIN_HIGH_RATIO \
        0.70


/* =========================================================================
 * Internal functions
 * =========================================================================
 */

static int detect_for_process(
        const pdm_monitored_process_t *proc);


/* =========================================================================
 * Public detector
 * =========================================================================
 */

int pdm_detect_io_wait(void)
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


/* =========================================================================
 * Per-process detection
 * =========================================================================
 */

static int detect_for_process(
        const pdm_monitored_process_t *proc)
{
    struct pdm_io_wait_event events[
            PDM_IO_WAIT_WINDOW_SAMPLES];

    int event_count =
        pdm_db_get_latest_io_wait_events(
                proc->pid,
                events,
                PDM_IO_WAIT_WINDOW_SAMPLES);

    if (event_count < PDM_IO_WAIT_MIN_SAMPLES)
        return 0;


    /*
     * Events are returned newest first:
     *
     * events[0]              -> newest
     * events[event_count-1]  -> oldest
     */

    double total_wait_ratio = 0.0;

    double peak_wait_ratio = 0.0;

    int high_wait_events = 0;


    for (int i = 0; i < event_count; i++)
    {
        uint64_t window_duration_ns =
            0;

        double wait_ratio =
            0.0;


        if (events[i].window_end_ts >
            events[i].window_start_ts)
        {
            window_duration_ns =
                events[i].window_end_ts -
                events[i].window_start_ts;
        }

        if (window_duration_ns == 0)
            continue;


        wait_ratio =
            (double)events[i].io_wait_ns /
            (double)window_duration_ns;


        total_wait_ratio += wait_ratio;


        if (wait_ratio >
            peak_wait_ratio)
        {
            peak_wait_ratio =
                wait_ratio;
        }


        if (wait_ratio >=
            PDM_IO_WAIT_THRESHOLD_RATIO)
        {
            high_wait_events++;
        }
    }


    double average_wait_ratio =
        total_wait_ratio /
        (double)event_count;


    double high_wait_ratio =
        (double)high_wait_events /
        (double)event_count;


    double average_wait_percent =
        average_wait_ratio * 100.0;

    double peak_wait_percent =
        peak_wait_ratio * 100.0;


    LOG_INFO(
        "PID=%d samples=%d avg_io_wait=%.2f%% "
        "peak_io_wait=%.2f%% high_ratio=%.2f",
        proc->pid,
        event_count,
        average_wait_percent,
        peak_wait_percent,
        high_wait_ratio);


    /* =====================================================================
     * Detection decision
     * =====================================================================
     */

    int io_wait_detected =
        1;


    if (high_wait_ratio <
        PDM_IO_WAIT_MIN_HIGH_RATIO)
    {
        io_wait_detected =
            0;
    }


    /* =====================================================================
     * Clear existing signal
     * =====================================================================
     */

    if (!io_wait_detected)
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
            PDM_SIGNAL_IO_STALL,
            0);
    }


    /* =====================================================================
     * Construct signal
     * =====================================================================
     */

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
        PDM_SIGNAL_IO_STALL);


    /* =====================================================================
     * Severity
     * =====================================================================
     */

    if (average_wait_percent >= 50.0)
    {
        signal.severity =
            PDM_SEVERITY_CRITICAL;
    }
    else if (average_wait_percent >= 20.0)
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
        average_wait_percent;

    signal.peak_value =
        peak_wait_percent;


    snprintf(
        signal.message,
        sizeof(signal.message),
        "I/O wait %.2f%% avg "
        "peak %.2f%% during observation window",
        average_wait_percent,
        peak_wait_percent);


    /* =====================================================================
     * Evidence range
     * =====================================================================
     */

    signal.evidence_start_ts =
        events[event_count - 1].window_start_ts;

    signal.evidence_end_ts =
        events[0].window_end_ts;


    /* =====================================================================
     * Store signal
     * =====================================================================
     */

    return pdm_signal_raise(
            &signal);
}