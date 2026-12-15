/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdio.h>
#include <string.h>
#include <time.h>

#include "cpu_saturation_detector.h"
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


#define PDM_MAX_MONITORED_PROCS          256

#define PDM_CPU_WINDOW_SAMPLES           10
#define PDM_MIN_SAMPLE_COUNT             5



static int detect_for_process(
        const pdm_monitored_process_t *proc);


int pdm_detect_cpu_saturation(void)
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
            PDM_CPU_WINDOW_SAMPLES];


    int sample_count =
        pdm_db_get_latest_process_snapshots(
                proc->pid,
                snapshots,
                PDM_CPU_WINDOW_SAMPLES);


    if (sample_count < PDM_MIN_SAMPLE_COUNT)
        return 0;


    int high_cpu_samples = 0;

    double total_cpu = 0.0;
    double peak_cpu = 0.0;


    for (int i = 0; i < sample_count; i++)
    {
        double cpu =
            snapshots[i].cpu_percent;


        total_cpu += cpu;


        if (cpu > peak_cpu)
            peak_cpu = cpu;


        if (cpu >=
                pdm_get_detector_config()->cpu_saturation_threshold_percent)
        {
            high_cpu_samples++;
        }
    }


    double avg_cpu =
        total_cpu /
        (double)sample_count;


    double high_cpu_ratio =
        (double)high_cpu_samples /
        (double)sample_count;


    LOG_INFO(
        "PID=%d samples=%d avg_cpu=%.2f peak_cpu=%.2f ratio=%.2f",
        proc->pid,
        sample_count,
        avg_cpu,
        peak_cpu,
        high_cpu_ratio);



    int saturation_detected = 1;


    if (high_cpu_ratio <
            pdm_get_detector_config()->cpu_saturation_min_high_ratio)
    {
        saturation_detected = 0;
    }


    if (!saturation_detected)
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
            PDM_SIGNAL_CPU_SATURATION,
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
        PDM_SIGNAL_CPU_SATURATION);



    if (avg_cpu >= 150.0)
    {
        signal.severity =
            PDM_SEVERITY_CRITICAL;
    }
    else if (avg_cpu >= 90.0)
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
        avg_cpu;


    signal.peak_value =
        peak_cpu;



    snprintf(
        signal.message,
        sizeof(signal.message),
        "CPU saturated avg %.2f%% peak %.2f%% during window",
        avg_cpu,
        peak_cpu);



    signal.evidence_start_ts =
        snapshots[sample_count - 1].ts;


    signal.evidence_end_ts =
        snapshots[0].ts;



    return pdm_signal_raise(
                &signal);
}
