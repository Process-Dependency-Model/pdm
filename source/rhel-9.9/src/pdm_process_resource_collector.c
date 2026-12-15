/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>
#include <time.h>

#include "pdm_process_resource_collector.h"
#include "pdm_time.h"
#include "pdm_process_inventory.h"
#include "pdm_process_resource.h"
#include "pdm_storage_resource.h"
#include "pdm_log.h"

/* ---------------------------------------------------------
 * Find Process in Inventory
 * --------------------------------------------------------- */

static int
find_process_by_pid(
    pid_t pid,
    struct pdm_process_info *out)
{
    if (pid <= 0 || !out)
        return -1;

    return pdm_lookup_process(pid, out);
}

/* ---------------------------------------------------------
 * Collect Process Resource Evidence
 * --------------------------------------------------------- */

int pdm_process_resource_collect_pid(pid_t pid)
{
    struct pdm_process_info proc_info;

    if (pid <= 0)
        return -1;

    int lookup_result =
        find_process_by_pid(pid, &proc_info);

    if (lookup_result == 1)
    {
        LOG_DEBUG(
            "PID %d not found in process inventory",
            pid);

        return 0;
    }

    if (lookup_result != 0)
    {
        LOG_ERROR(
            "Failed to look up PID %d in process inventory",
            pid);

        return -1;
    }

    pdm_process_resource_snapshot_t snapshot;

    memset(
        &snapshot,
        0,
        sizeof(snapshot));

    snapshot.ts =
        pdm_monotonic_ns();

    snapshot.pid =
        pid;

    snapshot.rss_kb =
        proc_info.rss_kb;

    snapshot.thread_count =
        proc_info.thread_count;

    snapshot.cpu_percent =
        proc_info.cpu_percent;

    if (pdm_db_insert_process_resource_snapshot(
            &snapshot) != 0)
    {
        LOG_ERROR(
            "Failed to store process resource "
            "snapshot for PID %d",
            pid);

        return -1;
    }

    LOG_DEBUG(
        "PID=%d RSS=%ld KB Threads=%d CPU=%.2f",
        pid,
        snapshot.rss_kb,
        snapshot.thread_count,
        snapshot.cpu_percent);

    return 0;
}