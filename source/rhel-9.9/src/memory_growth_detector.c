/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdio.h>
#include <string.h>
#include <time.h>

#include "memory_growth_detector.h"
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
#include "pdm_signal_manager.h"
#include "pdm_log.h"
#include "pdm_bpf_common.h"

#define PDM_MAX_MONITORED_PROCS      256
#define PDM_MEMORY_WINDOW_SAMPLES    10
#define PDM_MIN_SAMPLE_COUNT         5


static int detect_for_process(
        const pdm_monitored_process_t *proc);

int pdm_detect_memory_growth(void)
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
            PDM_MEMORY_WINDOW_SAMPLES];

    int sample_count =
        pdm_db_get_latest_process_snapshots(
                proc->pid,
                snapshots,
                PDM_MEMORY_WINDOW_SAMPLES);

    if (sample_count < PDM_MIN_SAMPLE_COUNT)
        return 0;

    /*
     * API returns newest first:
     *
     * snapshots[0]           -> newest
     * snapshots[count - 1]   -> oldest
     */
    long oldest_rss =
        snapshots[sample_count - 1].rss_kb;

    long latest_rss =
        snapshots[0].rss_kb;

    if (oldest_rss <= 0)
        return 0;

    double growth_percent =
        ((double)(latest_rss - oldest_rss)
            / (double)oldest_rss)
            * 100.0;

    int positive_transitions = 0;

    /*
     * Walk oldest -> newest
     */
    for (int i = sample_count - 1; i > 0; i--)
    {
        if (snapshots[i - 1].rss_kb >
            snapshots[i].rss_kb)
        {
            positive_transitions++;
        }
    }

    double positive_ratio =
        (double)positive_transitions
            / (double)(sample_count - 1);

LOG_INFO(
    "PID=%d samples=%d growth=%.2f%% ratio=%.2f",
    proc->pid,
    sample_count,
    growth_percent,
    positive_ratio);

int growth_detected = 1;

    if (growth_percent <
            pdm_get_detector_config()->memory_growth_min_growth_percent)
    {
        growth_detected = 0;
    }

    if (positive_ratio <
            pdm_get_detector_config()->memory_growth_min_positive_ratio)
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
            PDM_SIGNAL_MEMORY_GROWTH,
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

    PDM_STRCPY(signal.signal_type,
           PDM_SIGNAL_MEMORY_GROWTH);

    if (growth_percent > 75.0)
    {
        signal.severity =
            PDM_SEVERITY_CRITICAL;
    }
    else if (growth_percent > 40.0)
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
        (double)latest_rss;

    signal.peak_value =
        growth_percent;


    snprintf(
        signal.message,
        sizeof(signal.message),
        "RSS grew %.2f%% (%ld KB -> %ld KB)",
        growth_percent,
        oldest_rss,
        latest_rss);

    signal.evidence_start_ts =
        snapshots[sample_count - 1].ts;

    signal.evidence_end_ts =
        snapshots[0].ts;

    return pdm_signal_raise(
            &signal);
}
