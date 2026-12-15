/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <time.h>

#include "cpu_starvation_detector.h"
#include "pdm_config.h"
#include "pdm_time.h"
#include "pdm_storage_db.h"
#include "pdm_storage_event.h"
#include "pdm_storage_health.h"
#include "pdm_storage_process.h"
#include "pdm_storage_resource.h"
#include "pdm_storage_signal.h"
#include "pdm_storage_query.h"
#include "pdm_storage_internal.h"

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

#define PDM_CPU_STARVATION_WINDOW_SAMPLES \
        10

#define PDM_CPU_STARVATION_MIN_SAMPLES \
        5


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

int pdm_detect_cpu_starvation(void)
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
    struct pdm_event events[
            PDM_CPU_STARVATION_WINDOW_SAMPLES];

    int event_count =
        pdm_db_get_latest_cpu_delay_events(
                proc->pid,
                events,
                PDM_CPU_STARVATION_WINDOW_SAMPLES);

    if (event_count < PDM_CPU_STARVATION_MIN_SAMPLES)
        return 0;


    /*
     * Events are returned newest first:
     *
     * events[0]              -> newest
     * events[event_count-1]  -> oldest
     */

    uint64_t total_delay_ns = 0;
    uint64_t peak_delay_ns = 0;

    int high_delay_events = 0;


    for (int i = 0; i < event_count; i++)
    {
        uint64_t delay =
            events[i].cpu_delay_ns;

        total_delay_ns += delay;

        if (delay > peak_delay_ns)
            peak_delay_ns = delay;

        if (delay >=
                pdm_get_detector_config()->cpu_starvation_delay_threshold_ns)
        {
            high_delay_events++;
        }
    }


    double average_delay_ns =
        (double)total_delay_ns /
        (double)event_count;

    double high_delay_ratio =
        (double)high_delay_events /
        (double)event_count;


    double average_delay_ms =
        average_delay_ns / 1000000.0;

    double peak_delay_ms =
        (double)peak_delay_ns / 1000000.0;


    LOG_INFO(
        "PID=%d samples=%d avg_delay=%.3f ms "
        "peak_delay=%.3f ms ratio=%.2f",
        proc->pid,
        event_count,
        average_delay_ms,
        peak_delay_ms,
        high_delay_ratio);


    /* =====================================================================
     * Detection decision
     * =====================================================================
     */

    int starvation_detected = 1;

    if (high_delay_ratio <
            pdm_get_detector_config()->cpu_starvation_min_high_ratio)
    {
        starvation_detected = 0;
    }


    /* =====================================================================
     * Clear existing signal
     * =====================================================================
     */

    if (!starvation_detected)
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
            PDM_SIGNAL_CPU_STARVATION,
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
        PDM_SIGNAL_CPU_STARVATION);


    /*
     * Initial severity policy.
     *
     * These values are deliberately based on
     * observed delay rather than CPU utilization.
     */
    if (average_delay_ms >= 100.0)
    {
        signal.severity =
            PDM_SEVERITY_CRITICAL;
    }
    else if (average_delay_ms >= 20.0)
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
        average_delay_ms;

    signal.peak_value =
        peak_delay_ms;


    snprintf(
        signal.message,
        sizeof(signal.message),
        "CPU starvation avg delay %.3f ms "
        "peak %.3f ms during window",
        average_delay_ms,
        peak_delay_ms);


    /*
     * Evidence range.
     *
     * Database returns newest first.
     */
    signal.evidence_start_ts =
        events[event_count - 1].ts;

    signal.evidence_end_ts =
        events[0].ts;


    return pdm_signal_raise(
        &signal);
}
