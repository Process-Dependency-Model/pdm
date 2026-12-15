/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */


#include <stdint.h>
#include "sqlite3.h"
#include "pdm_storage_event.h"
#include "pdm_storage_internal.h"
#include "pdm_common.h"
#include "pdm_log.h"


int pdm_db_insert_event(struct pdm_event *event)
{
    pdm_db_lock();
    if (!db || !insert_stmt || !event)
        PDM_DB_RETURN(-1)

    int idx = 1;

    /* -----------------------------------------
     * Identity
     * ----------------------------------------- */
    sqlite3_bind_int(
            insert_stmt,
            idx++,
            event->node_id);

    sqlite3_bind_int(
            insert_stmt,
            idx++,
            event->pid);

    sqlite3_bind_int(
            insert_stmt,
            idx++,
            event->tid);

    sqlite3_bind_int64(
            insert_stmt,
            idx++,
            event->ts);

    /* -----------------------------------------
     * Classification
     * ----------------------------------------- */
    sqlite3_bind_int(
            insert_stmt,
            idx++,
            event->source_type);

    sqlite3_bind_int(
            insert_stmt,
            idx++,
            event->event_type);

    sqlite3_bind_int(
            insert_stmt,
            idx++,
            event->state_type);

    sqlite3_bind_int(
            insert_stmt,
            idx++,
            event->flags);

    /* -----------------------------------------
     * Resource Information
     * ----------------------------------------- */
    sqlite3_bind_int64(
            insert_stmt,
            idx++,
            event->resource_id);

    sqlite3_bind_int64(
            insert_stmt,
            idx++,
            event->resource_value);

    /* -----------------------------------------
     * Network Evidence
     * ----------------------------------------- */
    sqlite3_bind_int(
            insert_stmt,
            idx++,
            event->daddr);

    sqlite3_bind_int(
            insert_stmt,
            idx++,
            event->dport);

    sqlite3_bind_int64(
            insert_stmt,
            idx++,
            event->latency_ns);

    sqlite3_bind_int(
            insert_stmt,
            idx++,
            event->ret_code);

    sqlite3_bind_int64(
            insert_stmt,
            idx++,
            event->bytes_transferred);

    /* -----------------------------------------
     * CPU Evidence
     * ----------------------------------------- */
    sqlite3_bind_int64(
            insert_stmt,
            idx++,
            event->cpu_delay_ns);

    sqlite3_bind_int64(
            insert_stmt,
            idx++,
            event->cpu_runtime_ns);

    /* -----------------------------------------
     * Lock Evidence
     * ----------------------------------------- */
    sqlite3_bind_int64(
            insert_stmt,
            idx++,
            event->lock_wait_ns);

    /* -----------------------------------------
     * Memory Evidence
     * ----------------------------------------- */
    sqlite3_bind_int64(
            insert_stmt,
            idx++,
            event->rss_bytes);

    sqlite3_bind_int64(
            insert_stmt,
            idx++,
            event->page_faults);

    /* -----------------------------------------
     * I/O Evidence
     * ----------------------------------------- */
    sqlite3_bind_int64(
            insert_stmt,
            idx++,
            event->io_wait_ns);

    int rc =
        sqlite3_step(insert_stmt);

    if (rc != SQLITE_DONE)
    {
        LOG_ERROR(
            "Event insert failed: %s",
            sqlite3_errmsg(db));
    }

    sqlite3_reset(insert_stmt);
    sqlite3_clear_bindings(insert_stmt);

    PDM_DB_RETURN((rc == SQLITE_DONE) ? 0 : -1)

    /* -----------------------------------------------------
     * Reset Statement
     * ----------------------------------------------------- */
    sqlite3_reset(insert_stmt);
    sqlite3_clear_bindings(insert_stmt);

    PDM_DB_RETURN(0)
}


int pdm_db_insert_cpu_delay_evidence(
        int pid,
        uint64_t window_start_ts,
        uint64_t window_end_ts,
        uint64_t total_delay_ns,
        uint64_t max_delay_ns,
        uint64_t delay_event_count)
{
    pdm_db_lock();
    if (!db ||
        !cpu_delay_insert_stmt ||
        pid <= 0)
    {
        PDM_DB_RETURN(-1)
    }

    sqlite3_reset(
        cpu_delay_insert_stmt);

    sqlite3_clear_bindings(
        cpu_delay_insert_stmt);

    int idx = 1;

    /*
     * Process identity.
     *
     * CPU-delay aggregation is currently process-level.
     * tid = 0 means the record represents the aggregate
     * across all TIDs belonging to the monitored PID.
     */
    sqlite3_bind_int(
        cpu_delay_insert_stmt,
        idx++,
        pid);

    sqlite3_bind_int(
        cpu_delay_insert_stmt,
        idx++,
        0);

    /*
     * Event timestamp.
     *
     * Use the end of the observation window as the
     * canonical event timestamp.
     */
    sqlite3_bind_int64(
        cpu_delay_insert_stmt,
        idx++,
        (sqlite3_int64)window_end_ts);

    /*
     * Classification.
     */
    sqlite3_bind_int(
        cpu_delay_insert_stmt,
        idx++,
        PDM_SOURCE_SCHED);

    sqlite3_bind_int(
        cpu_delay_insert_stmt,
        idx++,
        PDM_EVENT_CPU_DELAY);

    sqlite3_bind_int(
        cpu_delay_insert_stmt,
        idx++,
        PDM_STATE_RUNQUEUE);

    /*
     * Aggregated CPU delay.
     */
    sqlite3_bind_int64(
        cpu_delay_insert_stmt,
        idx++,
        (sqlite3_int64)total_delay_ns);

    /*
     * CPU runtime is not part of this evidence yet.
     */
    sqlite3_bind_int64(
        cpu_delay_insert_stmt,
        idx++,
        0);

    /*
     * Peak individual scheduling delay.
     */
    sqlite3_bind_int64(
        cpu_delay_insert_stmt,
        idx++,
        (sqlite3_int64)max_delay_ns);

    /*
     * Number of scheduler-delay observations.
     */
    sqlite3_bind_int64(
        cpu_delay_insert_stmt,
        idx++,
        (sqlite3_int64)delay_event_count);

    /*
     * Observation window.
     */
    sqlite3_bind_int64(
        cpu_delay_insert_stmt,
        idx++,
        (sqlite3_int64)window_start_ts);

    sqlite3_bind_int64(
        cpu_delay_insert_stmt,
        idx++,
        (sqlite3_int64)window_end_ts);


    int rc =
        sqlite3_step(
            cpu_delay_insert_stmt);

    if (rc != SQLITE_DONE)
    {
        LOG_ERROR(
            "CPU delay evidence insert failed: %s",
            sqlite3_errmsg(db));

        sqlite3_reset(
            cpu_delay_insert_stmt);

        sqlite3_clear_bindings(
            cpu_delay_insert_stmt);

        PDM_DB_RETURN(-1)
    }

    sqlite3_reset(
        cpu_delay_insert_stmt);

    sqlite3_clear_bindings(
        cpu_delay_insert_stmt);

    PDM_DB_RETURN(0)
}

int pdm_db_insert_io_wait_evidence(
        int pid,
        uint64_t window_start_ts,
        uint64_t window_end_ts,
        uint64_t total_io_wait_ns,
        uint64_t max_io_wait_ns,
        uint64_t io_wait_event_count)
{
    pdm_db_lock();
    if (!db ||
        !io_wait_insert_stmt ||
        pid <= 0)
    {
        PDM_DB_RETURN(-1)
    }

    sqlite3_reset(
        io_wait_insert_stmt);

    sqlite3_clear_bindings(
        io_wait_insert_stmt);

    int idx = 1;

    /*
     * Process identity.
     *
     * IO-wait aggregation is process-level.
     * tid = 0 means the record represents the aggregate
     * across all TIDs belonging to the monitored PID.
     */
    sqlite3_bind_int(
        io_wait_insert_stmt,
        idx++,
        pid);

    sqlite3_bind_int(
        io_wait_insert_stmt,
        idx++,
        0);

    /*
     * Event timestamp.
     *
     * Use the end of the observation window as the
     * canonical event timestamp.
     */
    sqlite3_bind_int64(
        io_wait_insert_stmt,
        idx++,
        (sqlite3_int64)window_end_ts);

    /*
     * Classification.
     */
    sqlite3_bind_int(
        io_wait_insert_stmt,
        idx++,
        PDM_SOURCE_BLOCK_IO);

    sqlite3_bind_int(
        io_wait_insert_stmt,
        idx++,
        PDM_EVENT_IO_WAIT);

    sqlite3_bind_int(
        io_wait_insert_stmt,
        idx++,
        PDM_STATE_IOWAIT);

    /*
     * Total I/O wait observed during the window.
     */
    sqlite3_bind_int64(
        io_wait_insert_stmt,
        idx++,
        (sqlite3_int64)total_io_wait_ns);

    /*
     * Peak individual I/O wait interval.
     */
    sqlite3_bind_int64(
        io_wait_insert_stmt,
        idx++,
        (sqlite3_int64)max_io_wait_ns);

    /*
     * Number of I/O wait observations.
     */
    sqlite3_bind_int64(
        io_wait_insert_stmt,
        idx++,
        (sqlite3_int64)io_wait_event_count);

    /*
     * Observation window.
     */
    sqlite3_bind_int64(
        io_wait_insert_stmt,
        idx++,
        (sqlite3_int64)window_start_ts);

    sqlite3_bind_int64(
        io_wait_insert_stmt,
        idx++,
        (sqlite3_int64)window_end_ts);

    int rc =
        sqlite3_step(
            io_wait_insert_stmt);

    if (rc != SQLITE_DONE)
    {
        LOG_ERROR(
            "I/O wait evidence insert failed: %s",
            sqlite3_errmsg(db));

        sqlite3_reset(
            io_wait_insert_stmt);

        sqlite3_clear_bindings(
            io_wait_insert_stmt);

        PDM_DB_RETURN(-1)
    }

    sqlite3_reset(
        io_wait_insert_stmt);

    sqlite3_clear_bindings(
        io_wait_insert_stmt);

    PDM_DB_RETURN(0)
}

int pdm_db_insert_network_wait_evidence(
        int pid,
        uint64_t window_start_ts,
        uint64_t window_end_ts,
        int network_direction,
        uint64_t total_network_wait_ns,
        uint64_t max_network_wait_ns,
        uint64_t network_wait_event_count)
{
    pdm_db_lock();
    if (!db ||
        !network_wait_insert_stmt ||
        pid <= 0)
    {
        PDM_DB_RETURN(-1)
    }

    sqlite3_reset(
        network_wait_insert_stmt);

    sqlite3_clear_bindings(
        network_wait_insert_stmt);

    int idx = 1;

    /*
     * Process identity.
     *
     * Network-wait aggregation is process-level.
     * tid = 0 means the record represents the aggregate
     * across all TIDs belonging to the monitored PID.
     */
    sqlite3_bind_int(
        network_wait_insert_stmt,
        idx++,
        pid);

    sqlite3_bind_int(
        network_wait_insert_stmt,
        idx++,
        0);

    /*
     * Event timestamp.
     *
     * Use the end of the observation window as the
     * canonical event timestamp.
     */
    sqlite3_bind_int64(
        network_wait_insert_stmt,
        idx++,
        (sqlite3_int64)window_end_ts);

    /*
     * Classification.
     */
    sqlite3_bind_int(
        network_wait_insert_stmt,
        idx++,
        PDM_SOURCE_NETWORK);

    sqlite3_bind_int(
        network_wait_insert_stmt,
        idx++,
        PDM_EVENT_NETWORK_WAIT);

    /*
     * Network wait state.
     */
    sqlite3_bind_int(
        network_wait_insert_stmt,
        idx++,
        0);

    /*
     * Direction:
     *
     * RECEIVE = process waiting for socket receive data
     * SEND    = process waiting for socket send capacity
     */
    sqlite3_bind_int(
        network_wait_insert_stmt,
        idx++,
        network_direction);

    /*
     * Total network wait observed during the window.
     */
    sqlite3_bind_int64(
        network_wait_insert_stmt,
        idx++,
        (sqlite3_int64)total_network_wait_ns);

    /*
     * Peak individual network wait interval.
     */
    sqlite3_bind_int64(
        network_wait_insert_stmt,
        idx++,
        (sqlite3_int64)max_network_wait_ns);

    /*
     * Number of network wait observations.
     */
    sqlite3_bind_int64(
        network_wait_insert_stmt,
        idx++,
        (sqlite3_int64)network_wait_event_count);

    /*
     * Observation window.
     */
    sqlite3_bind_int64(
        network_wait_insert_stmt,
        idx++,
        (sqlite3_int64)window_start_ts);

    sqlite3_bind_int64(
        network_wait_insert_stmt,
        idx++,
        (sqlite3_int64)window_end_ts);

    int rc =
        sqlite3_step(
            network_wait_insert_stmt);

    if (rc != SQLITE_DONE)
    {
        LOG_ERROR(
            "Network wait evidence insert failed: %s",
            sqlite3_errmsg(db));

        sqlite3_reset(
            network_wait_insert_stmt);

        sqlite3_clear_bindings(
            network_wait_insert_stmt);

        PDM_DB_RETURN(-1)
    }

    sqlite3_reset(
        network_wait_insert_stmt);

    sqlite3_clear_bindings(
        network_wait_insert_stmt);

    PDM_DB_RETURN(0)
}
