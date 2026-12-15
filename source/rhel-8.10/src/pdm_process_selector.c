/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>
#include <time.h>

#include "pdm_process_selector.h"
#include "pdm_process_inventory.h"
#include "pdm_monitored_process.h"
#include "pdm_provider_resolver.h"
#include "pdm_storage_db.h"
#include "pdm_storage_event.h"
#include "pdm_storage_health.h"
#include "pdm_storage_process.h"
#include "pdm_storage_resource.h"
#include "pdm_storage_signal.h"
#include "pdm_storage_query.h"
#include "pdm_storage_internal.h"
#include "backend.h"
#include "pdm_log.h"
#include "pdm_time.h"


static int
find_process_by_pid(pid_t pid, struct pdm_process_info *out)
{
    return pdm_lookup_process(pid, out);
}

int pdm_monitor_process(
        pid_t pid,
        int monitor_level)
{
    struct pdm_process_info proc;
    int lookup_rc = find_process_by_pid(pid, &proc);

    if (lookup_rc != 0)
        return -1;

    pdm_monitored_process_t monitored;

    memset(
        &monitored,
        0,
        sizeof(monitored));

    monitored.pid = pid;

    strncpy(
        monitored.process_name,
        proc.name,
        sizeof(monitored.process_name) - 1);

    strncpy(
        monitored.exe_path,
        proc.exe_path,
        sizeof(monitored.exe_path) - 1);

    monitored.monitor_level = monitor_level;
    monitored.monitoring_enabled = 1;
    monitored.created_ts = pdm_monotonic_ns();
    monitored.last_seen_ts = monitored.created_ts;

    int rc =
        pdm_db_add_monitored_process(
            &monitored);
    LOG_INFO("pdm_db_add_monitored_process() = %d", rc);

    if (rc != 0)
        return rc;

    /*
     * Start providers.
     * Safe to call multiple times.
     */
    rc = pdm_provider_resolver_start();
    LOG_INFO("pdm_provider_resolver_start() = %d", rc);
    if (rc != 0)
    {
        LOG_ERROR(
            "Failed to start evidence providers");

        return rc;
    }

    /*
     * Notify providers about newly
     * monitored process.
     */
    rc = pdm_provider_resolver_add_pid(pid);
    LOG_INFO("pdm_provider_resolver_add_pid() = %d", rc);
    if (rc != 0)
    {
        LOG_ERROR(
            "Failed to register PID %d with providers",
            pid);

        return rc;
    }

    LOG_INFO(
        "Monitoring PID=%d (%s)",
        pid,
        monitored.process_name);

    return 0;
}

int pdm_unmonitor_process(
        pid_t pid)
{
    int rc;

    rc =
        pdm_db_disable_monitored_process(
            pid);

    if (rc != 0)
        return rc;

    rc =
        pdm_provider_resolver_remove_pid(
            pid);

    if (rc != 0)
    {
        LOG_ERROR(
            "Failed to unregister PID %d from providers",
            pid);
    }

    /*
     * If no monitored processes remain,
     * stop all providers.
     */
    pdm_monitored_process_t procs[1];

    int count =
        pdm_db_get_monitored_processes(
            procs,
            1);

    if (count == 0)
    {
        LOG_INFO(
            "No monitored processes remaining. "
            "Stopping providers.");

        if (pdm_provider_resolver_stop() != 0)
        {
            LOG_ERROR("Provider shutdown failed after the final monitored PID was removed");
            rc = -1;
        }
    }

    return rc;
}