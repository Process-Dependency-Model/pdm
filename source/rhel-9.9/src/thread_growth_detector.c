/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdio.h>
#include <string.h>
#include <time.h>

#include "thread_growth_detector.h"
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
#include "pdm_process_resource.h"
#include "pdm_signal.h"
#include "pdm_log.h"
#include "pdm_signal_manager.h"

#define PDM_MAX_MONITORED_PROCS      256
#define PDM_THREAD_WINDOW_SAMPLES    10
#define PDM_MIN_SAMPLE_COUNT         5


static int detect_for_process(
        const pdm_monitored_process_t *proc);

int pdm_detect_thread_growth(void)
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
    pdm_process_resource_snapshot_t snapshots[
            PDM_THREAD_WINDOW_SAMPLES];

    int sample_count =
        pdm_db_get_latest_process_snapshots(
                proc->pid,
                snapshots,
                PDM_THREAD_WINDOW_SAMPLES);

    if (sample_count < PDM_MIN_SAMPLE_COUNT)
        return 0;

    long oldest_threads =
        snapshots[sample_count - 1].thread_count;

    long latest_threads =
        snapshots[0].thread_count;

    if (oldest_threads <= 0)
        return 0;

    long thread_growth =
        latest_threads - oldest_threads;

    int positive_transitions = 0;

    for (int i = sample_count - 1; i > 0; i--)
    {
        if (snapshots[i - 1].thread_count >
            snapshots[i].thread_count)
        {
            positive_transitions++;
        }
    }

    double positive_ratio =
        (double)positive_transitions
            / (double)(sample_count - 1);

    LOG_INFO(
        "PID=%d samples=%d thread_growth=%ld ratio=%.2f",
        proc->pid,
        sample_count,
        thread_growth,
        positive_ratio);

    int growth_detected = 1;

    if (thread_growth <
            pdm_get_detector_config()->thread_growth_min_growth)
    {
        growth_detected = 0;
    }

    if (positive_ratio <
            pdm_get_detector_config()->thread_growth_min_positive_ratio)
    {
        growth_detected = 0;
    }

    if (!growth_detected)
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
            PDM_SIGNAL_THREAD_GROWTH,
            0);
    }

    pdm_signal_t signal;

    memset(
            &signal,
            0,
            sizeof(signal));

    signal.ts =
        pdm_monotonic_ns();

    
            signal.source_type = PDM_SOURCE_PROCESS;

    snprintf(
            signal.source_id,
            sizeof(signal.source_id),
            "%d",
            proc->pid);

    PDM_STRCPY(
            signal.signal_type,
            PDM_SIGNAL_THREAD_GROWTH);

    if (thread_growth >= 50)
    {
        signal.severity =
            PDM_SEVERITY_CRITICAL;
    }
    else if (thread_growth >= 20)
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
        (double)latest_threads;

    signal.peak_value =
        (double)thread_growth;


    snprintf(
        signal.message,
        sizeof(signal.message),
        "Threads grew from %ld to %ld (+%ld)",
        oldest_threads,
        latest_threads,
        thread_growth);

    signal.evidence_start_ts =
        snapshots[sample_count - 1].ts;

    signal.evidence_end_ts =
        snapshots[0].ts;

    return pdm_signal_raise(
                &signal);
}
