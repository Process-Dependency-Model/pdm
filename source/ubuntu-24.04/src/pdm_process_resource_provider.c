/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stddef.h>
#include <sys/types.h>
#include <pthread.h>
#include <string.h>

#include "pdm_process_resource_provider.h"
#include "pdm_process_resource_collector.h"
#include "pdm_log.h"

#define PDM_MAX_PROCESS_RESOURCE_PIDS 256

static pid_t monitored_pids[
    PDM_MAX_PROCESS_RESOURCE_PIDS];

static size_t monitored_pid_count = 0;

/*
 * Protects the monitored PID array and count. Collection takes a
 * bounded snapshot under this mutex and performs process sampling
 * after releasing it.
 */
static pthread_mutex_t monitored_pids_mutex = PTHREAD_MUTEX_INITIALIZER;


/* =========================================================
 * Find PID
 *
 * Caller must hold monitored_pids_mutex.
 * ========================================================= */

static int find_pid_locked(pid_t pid)
{
    for (size_t i = 0;
         i < monitored_pid_count;
         i++)
    {
        if (monitored_pids[i] == pid)
            return (int)i;
    }

    return -1;
}


/* =========================================================
 * Probe
 * ========================================================= */

static int pdm_process_resource_provider_probe(void)
{
    return 0;
}


/* =========================================================
 * Start
 * ========================================================= */

static int pdm_process_resource_provider_start(void)
{
    if (pthread_mutex_lock(&monitored_pids_mutex) != 0)
        return -1;

    monitored_pid_count = 0;
    memset(monitored_pids, 0, sizeof(monitored_pids));

    pthread_mutex_unlock(&monitored_pids_mutex);

    LOG_INFO(
        "Starting Process Resource Provider");

    return 0;
}


/* =========================================================
 * Stop
 * ========================================================= */

static int pdm_process_resource_provider_stop(void)
{
    if (pthread_mutex_lock(&monitored_pids_mutex) != 0)
        return -1;

    monitored_pid_count = 0;
    memset(monitored_pids, 0, sizeof(monitored_pids));

    pthread_mutex_unlock(&monitored_pids_mutex);

    LOG_INFO(
        "Stopping Process Resource Provider");

    return 0;
}


/* =========================================================
 * Add PID
 * ========================================================= */

static int pdm_process_resource_provider_add_pid(
    pid_t pid)
{
    int rc = 0;

    if (pid <= 0)
        return -1;

    if (pthread_mutex_lock(&monitored_pids_mutex) != 0)
        return -1;

    if (find_pid_locked(pid) >= 0)
        goto out;

    if (monitored_pid_count >=
        PDM_MAX_PROCESS_RESOURCE_PIDS)
    {
        LOG_ERROR(
            "Process Resource Provider PID limit reached");

        rc = -1;
        goto out;
    }

    monitored_pids[monitored_pid_count++] = pid;

    LOG_DEBUG(
        "Process Resource Provider added PID %d",
        pid);

out:
    pthread_mutex_unlock(&monitored_pids_mutex);
    return rc;
}


/* =========================================================
 * Remove PID
 * ========================================================= */

static int pdm_process_resource_provider_remove_pid(
    pid_t pid)
{
    int index;

    if (pid <= 0)
        return -1;

    if (pthread_mutex_lock(&monitored_pids_mutex) != 0)
        return -1;

    index = find_pid_locked(pid);

    if (index >= 0)
    {
        for (size_t i = (size_t)index;
             i + 1 < monitored_pid_count;
             i++)
        {
            monitored_pids[i] = monitored_pids[i + 1];
        }

        monitored_pid_count--;
        monitored_pids[monitored_pid_count] = 0;

        LOG_DEBUG(
            "Process Resource Provider removed PID %d",
            pid);
    }

    pthread_mutex_unlock(&monitored_pids_mutex);
    return 0;
}


/* =========================================================
 * Collect
 * ========================================================= */

static int pdm_process_resource_provider_collect(void)
{
    pid_t pid_snapshot[PDM_MAX_PROCESS_RESOURCE_PIDS];
    size_t snapshot_count;
    int failed = 0;

    /*
     * Copy a consistent PID list while holding the mutex. Do not hold
     * it while reading process inventory or writing SQLite snapshots.
     */
    if (pthread_mutex_lock(&monitored_pids_mutex) != 0)
        return -1;

    snapshot_count = monitored_pid_count;
    memcpy(
        pid_snapshot,
        monitored_pids,
        snapshot_count * sizeof(pid_snapshot[0]));

    pthread_mutex_unlock(&monitored_pids_mutex);

    for (size_t i = 0; i < snapshot_count; i++)
    {
        pid_t pid = pid_snapshot[i];

        if (pdm_process_resource_collect_pid(pid) != 0)
        {
            LOG_ERROR(
                "Failed to collect process resource "
                "evidence for PID %d",
                pid);

            failed = 1;
        }
    }

    return failed ? -1 : 0;
}


/* =========================================================
 * Provider Definition
 * ========================================================= */

static const pdm_evidence_provider_t
    pdm_process_resource_provider =
{
    .name =
        "PDM Process Resource Provider",

    .evidence =
        PDM_EVIDENCE_PROCESS_RESOURCE,

    .required_capabilities =
        0,

    .priority =
        PDM_PROVIDER_PRIORITY_NORMAL,

    .probe =
        pdm_process_resource_provider_probe,

    .start =
        pdm_process_resource_provider_start,

    .stop =
        pdm_process_resource_provider_stop,

    .collect =
        pdm_process_resource_provider_collect,

    .add_pid =
        pdm_process_resource_provider_add_pid,

    .remove_pid =
        pdm_process_resource_provider_remove_pid
};


/* =========================================================
 * Provider Accessor
 * ========================================================= */

const pdm_evidence_provider_t *
pdm_process_resource_provider_get(void)
{
    return &pdm_process_resource_provider;
}