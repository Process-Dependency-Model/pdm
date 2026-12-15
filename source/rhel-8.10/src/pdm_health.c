/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdio.h>
#include <string.h>
#include <time.h>

#include "pdm_health.h"
#include "pdm_process_inventory.h"
#include "pdm_time.h"

static unsigned long long prev_total = 0;
static unsigned long long prev_idle = 0;

/*Memory Usage Collection*/
static int pdm_collect_memory_usage(
        pdm_health_snapshot_t *snapshot)
{
    FILE *fp;
    char key[64];

    unsigned long value;

    unsigned long mem_total = 0;
    unsigned long mem_available = 0;

    fp = fopen("/proc/meminfo", "r");
    if (!fp)
        return -1;

    while (fscanf(fp, "%63s %lu", key, &value) == 2)
    {
        if (strcmp(key, "MemTotal:") == 0)
            mem_total = value;

        else if (strcmp(key, "MemAvailable:") == 0)
            mem_available = value;

        fgets(key, sizeof(key), fp);

        if (mem_total && mem_available)
            break;
    }

    fclose(fp);

    if (!mem_total)
        return -1;

    snapshot->memory_usage_pct =
        ((double)(mem_total - mem_available) * 100.0)
        / (double)mem_total;

    return 0;
}

/*CPU Usage Collection*/
static int pdm_collect_cpu_usage(
        pdm_health_snapshot_t *snapshot)
{
    FILE *fp;

    unsigned long long user;
    unsigned long long nice;
    unsigned long long system;
    unsigned long long idle;
    unsigned long long iowait;
    unsigned long long irq;
    unsigned long long softirq;
    unsigned long long steal;

    unsigned long long total;
    unsigned long long idle_all;

    fp = fopen("/proc/stat", "r");
    if (!fp)
        return -1;

    if (fscanf(fp,
               "cpu %llu %llu %llu %llu %llu %llu %llu %llu",
               &user,
               &nice,
               &system,
               &idle,
               &iowait,
               &irq,
               &softirq,
               &steal) != 8)
    {
        fclose(fp);
        return -1;
    }

    fclose(fp);

    idle_all = idle + iowait;

    total =
        user +
        nice +
        system +
        idle +
        iowait +
        irq +
        softirq +
        steal;

    if (prev_total != 0 && total >= prev_total && idle_all >= prev_idle)
    {
        unsigned long long total_delta = total - prev_total;
        unsigned long long idle_delta = idle_all - prev_idle;

        /* Reject impossible deltas and leave this sample unavailable. */
        if (total_delta > 0 && idle_delta <= total_delta)
        {
            snapshot->cpu_usage_pct =
                ((double)(total_delta - idle_delta) * 100.0)
                / (double)total_delta;
            snapshot->cpu_usage_valid = 1;
        }
    }

    /* Refresh baseline even when this interval was unusable. */
    prev_total = total;
    prev_idle = idle_all;

    return 0;
}
/* =========================================================
 * Collect Health Snapshot
 * ========================================================= */
int pdm_health_collect(pdm_health_snapshot_t *snapshot)
{
    if (!snapshot)
        return -1;

    memset(snapshot, 0, sizeof(*snapshot));

    /* CPU is unavailable until a valid counter delta is observed. */
    snapshot->cpu_usage_pct = 0.0;
    snapshot->cpu_usage_valid = 0;

    snapshot->ts = pdm_monotonic_ns();

    FILE *fp = fopen("/proc/loadavg", "r");

    if (fp)
        {
            fscanf(fp,
                "%lf %lf %lf",
                 &snapshot->load_avg_1,
                 &snapshot->load_avg_5,
                 &snapshot->load_avg_15);

            fclose(fp);
        }

    snapshot->process_count =
            pdm_get_process_count();
    
    pdm_collect_memory_usage(snapshot);
    pdm_collect_cpu_usage(snapshot);

    return 0;
}