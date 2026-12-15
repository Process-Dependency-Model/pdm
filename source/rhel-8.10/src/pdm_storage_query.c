/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stddef.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>

#include "sqlite3.h"
#include "pdm_storage_query.h"
#include "pdm_storage_internal.h"
#include "pdm_common.h"
#include "pdm_log.h"

int pdm_db_get_latest_event_ts(
        int pid,
        int event_type,
        uint64_t *latest_ts)
{
    pdm_db_lock();
    sqlite3_stmt *stmt = NULL;

    const char *sql =
        "SELECT MAX(ts) "
        "FROM pdm_events "
        "WHERE pid = ? "
        "AND event_type = ?";

    if (!db || !latest_ts)
        PDM_DB_RETURN(-1)

    *latest_ts = 0;

    if (sqlite3_prepare_v2(
            db,
            sql,
            -1,
            &stmt,
            NULL) != SQLITE_OK)
    {
        PDM_DB_RETURN(-1)
    }

    sqlite3_bind_int(stmt, 1, pid);
    sqlite3_bind_int(stmt, 2, event_type);

    if (sqlite3_step(stmt) == SQLITE_ROW)
    {
        *latest_ts =
            (uint64_t)
            sqlite3_column_int64(stmt, 0);
    }

    sqlite3_finalize(stmt);

    PDM_DB_RETURN(0)
}


int pdm_db_get_futex_wait_total_ns(
        int pid,
        uint64_t start_ts,
        uint64_t *total_wait_ns)
{
    pdm_db_lock();
    sqlite3_stmt *stmt = NULL;

    const char *sql =
        "SELECT COALESCE(SUM(lock_wait_ns),0) "
        "FROM pdm_events "
        "WHERE pid = ? "
        "AND event_type = ? "
        "AND ts >= ?";

    if (!db || !total_wait_ns)
        PDM_DB_RETURN(-1)

    *total_wait_ns = 0;

    if (sqlite3_prepare_v2(
            db,
            sql,
            -1,
            &stmt,
            NULL) != SQLITE_OK)
    {
        PDM_DB_RETURN(-1)
    }

    sqlite3_bind_int(stmt, 1, pid);

    sqlite3_bind_int(
            stmt,
            2,
            PDM_EVENT_FUTEX_WAIT);

    sqlite3_bind_int64(
            stmt,
            3,
            (sqlite3_int64)start_ts);

    if (sqlite3_step(stmt) == SQLITE_ROW)
    {
        *total_wait_ns =
            (uint64_t)
            sqlite3_column_int64(
                    stmt,
                    0);
    }

    sqlite3_finalize(stmt);

    PDM_DB_RETURN(0)
}


/*
 * Return the latest CPU-delay evidence events
 * for a monitored PID.
 *
 * Results are returned newest first.
 */
int pdm_db_get_latest_cpu_delay_events(
        int pid,
        struct pdm_event *events,
        int max_events)
{
    pdm_db_lock();
    sqlite3_stmt *stmt = NULL;

    const char *sql =
        "SELECT "
        "node_id,"
        "pid,"
        "tid,"
        "ts,"
        "source_type,"
        "event_type,"
        "state_type,"
        "flags,"
        "resource_id,"
        "resource_value,"
        "daddr,"
        "dport,"
        "latency_ns,"
        "ret_code,"
        "bytes_transferred,"
        "cpu_delay_ns,"
        "cpu_runtime_ns,"
        "lock_wait_ns,"
        "rss_bytes,"
        "page_faults,"
        "io_wait_ns "
        "FROM pdm_events "
        "WHERE pid = ? "
        "AND cpu_delay_ns > 0 "
        "ORDER BY ts DESC "
        "LIMIT ?";

    int count = 0;

    if (!events || max_events <= 0)
        PDM_DB_RETURN(-1)

    if (!db)
        PDM_DB_RETURN(-1)

    if (sqlite3_prepare_v2(
            db,
            sql,
            -1,
            &stmt,
            NULL) != SQLITE_OK)
    {
        PDM_DB_RETURN(-1)
    }

    sqlite3_bind_int(
            stmt,
            1,
            pid);

    sqlite3_bind_int(
            stmt,
            2,
            max_events);

    while (count < max_events &&
           sqlite3_step(stmt) == SQLITE_ROW)
    {
        struct pdm_event *event =
            &events[count];

        event->node_id =
            sqlite3_column_int(stmt, 0);

        event->pid =
            sqlite3_column_int(stmt, 1);

        event->tid =
            sqlite3_column_int(stmt, 2);

        event->ts =
            (uint64_t)
            sqlite3_column_int64(stmt, 3);

        event->source_type =
            sqlite3_column_int(stmt, 4);

        event->event_type =
            sqlite3_column_int(stmt, 5);

        event->state_type =
            sqlite3_column_int(stmt, 6);

        event->flags =
            sqlite3_column_int(stmt, 7);

        event->resource_id =
            (uint64_t)
            sqlite3_column_int64(stmt, 8);

        event->resource_value =
            (uint64_t)
            sqlite3_column_int64(stmt, 9);

        event->daddr =
            sqlite3_column_int(stmt, 10);

        event->dport =
            sqlite3_column_int(stmt, 11);

        event->latency_ns =
            (uint64_t)
            sqlite3_column_int64(stmt, 12);

        event->ret_code =
            sqlite3_column_int(stmt, 13);

        event->bytes_transferred =
            (uint32_t)
            sqlite3_column_int64(stmt, 14);

        event->cpu_delay_ns =
            (uint64_t)
            sqlite3_column_int64(stmt, 15);

        event->cpu_runtime_ns =
            (uint64_t)
            sqlite3_column_int64(stmt, 16);

        event->lock_wait_ns =
            (uint64_t)
            sqlite3_column_int64(stmt, 17);

        event->rss_bytes =
            (uint64_t)
            sqlite3_column_int64(stmt, 18);

        event->page_faults =
            (uint64_t)
            sqlite3_column_int64(stmt, 19);

        event->io_wait_ns =
            (uint64_t)
            sqlite3_column_int64(stmt, 20);

        count++;
    }

    sqlite3_finalize(stmt);

    PDM_DB_RETURN(count)
}

int pdm_db_get_latest_io_wait_events(
        int pid,
        struct pdm_io_wait_event *events,
        int max_events)
{
    pdm_db_lock();
    sqlite3_stmt *stmt = NULL;

    const char *sql =
        "SELECT "
        "ts,"
        "io_wait_ns,"
        "io_wait_max_ns,"
        "io_wait_event_count,"
        "window_start_ts,"
        "window_end_ts "
        "FROM pdm_events "
        "WHERE pid = ? "
        "AND event_type = ? "
        "ORDER BY ts DESC "
        "LIMIT ?";

    int count = 0;

    if (!events || max_events <= 0)
        PDM_DB_RETURN(-1)

    if (!db)
        PDM_DB_RETURN(-1)

    if (sqlite3_prepare_v2(
            db,
            sql,
            -1,
            &stmt,
            NULL) != SQLITE_OK)
    {
        PDM_DB_RETURN(-1)
    }

    sqlite3_bind_int(
            stmt,
            1,
            pid);

    sqlite3_bind_int(
            stmt,
            2,
            PDM_EVENT_IO_WAIT);

    sqlite3_bind_int(
            stmt,
            3,
            max_events);

    while (count < max_events &&
           sqlite3_step(stmt) == SQLITE_ROW)
    {
        struct pdm_io_wait_event *event =
            &events[count];

        event->ts =
            (uint64_t)
            sqlite3_column_int64(stmt, 0);

        event->io_wait_ns =
            (uint64_t)
            sqlite3_column_int64(stmt, 1);

        event->io_wait_max_ns =
            (uint64_t)
            sqlite3_column_int64(stmt, 2);

        event->io_wait_event_count =
            (uint64_t)
            sqlite3_column_int64(stmt, 3);

        event->window_start_ts =
            (uint64_t)
            sqlite3_column_int64(stmt, 4);

        event->window_end_ts =
            (uint64_t)
            sqlite3_column_int64(stmt, 5);

        count++;
    }

    sqlite3_finalize(stmt);

    PDM_DB_RETURN(count)
}

int pdm_db_get_latest_network_wait_events(
        int pid,
        int network_direction,
        struct pdm_network_wait_event *events,
        int max_events)
{
    pdm_db_lock();
    sqlite3_stmt *stmt = NULL;

    const char *sql =
        "SELECT "
        "ts,"
        "network_direction,"
        "network_wait_ns,"
        "network_wait_max_ns,"
        "network_wait_event_count,"
        "window_start_ts,"
        "window_end_ts "
        "FROM pdm_events "
        "WHERE pid = ? "
        "AND event_type = ? "
        "AND network_direction = ? "
        "ORDER BY ts DESC "
        "LIMIT ?";

    int count = 0;

    if (!events || max_events <= 0)
        PDM_DB_RETURN(-1)

    if (!db)
        PDM_DB_RETURN(-1)

    if (sqlite3_prepare_v2(
            db,
            sql,
            -1,
            &stmt,
            NULL) != SQLITE_OK)
    {
        PDM_DB_RETURN(-1)
    }

    sqlite3_bind_int(
        stmt,
        1,
        pid);

    sqlite3_bind_int(
        stmt,
        2,
        PDM_EVENT_NETWORK_WAIT);

    sqlite3_bind_int(
        stmt,
        3,
        network_direction);

    sqlite3_bind_int(
        stmt,
        4,
        max_events);

    while (count < max_events &&
           sqlite3_step(stmt) == SQLITE_ROW)
    {
        struct pdm_network_wait_event *event =
            &events[count];

        event->ts =
            (uint64_t)
            sqlite3_column_int64(stmt, 0);

        event->network_direction =
            sqlite3_column_int(stmt, 1);

        event->network_wait_ns =
            (uint64_t)
            sqlite3_column_int64(stmt, 2);

        event->network_wait_max_ns =
            (uint64_t)
            sqlite3_column_int64(stmt, 3);

        event->network_wait_event_count =
            (uint64_t)
            sqlite3_column_int64(stmt, 4);

        event->window_start_ts =
            (uint64_t)
            sqlite3_column_int64(stmt, 5);

        event->window_end_ts =
            (uint64_t)
            sqlite3_column_int64(stmt, 6);

        count++;
    }

    sqlite3_finalize(stmt);

    PDM_DB_RETURN(count)
}


/*
 * Read the newest bounded set of pattern observations, returned
 * in chronological order. Signal/provenance strings are copied
 * without changing their persisted representation.
 *
 * Returns row count (0 is valid), or -1 on failure. If a string
 * cannot fit in the destination field, fail rather than truncate.
 */
int pdm_db_get_pattern_observations(
        struct pdm_pattern_observation *observations,
        size_t capacity)
{
    pdm_db_lock();
    if (!db || (capacity > 0 && !observations) ||
        capacity > (size_t)INT_MAX)
        PDM_DB_RETURN(-1)

    if (capacity == 0)
        PDM_DB_RETURN(0)

    const char *sql =
        "SELECT id, pattern_ts, pattern_weight, signals_identified, signal_provenance "
        "FROM ("
        "  SELECT id, pattern_ts, pattern_weight, signals_identified, signal_provenance "
        "  FROM pdm_pattern "
        "  ORDER BY pattern_ts DESC, id DESC "
        "  LIMIT ?"
        ") "
        "ORDER BY pattern_ts ASC, id ASC;";

    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK)
    {
        LOG_ERROR("Failed to prepare pattern observation query: %s",
                  sqlite3_errmsg(db));
        PDM_DB_RETURN(-1)
    }

    sqlite3_bind_int(stmt, 1, (int)capacity);

    size_t count = 0;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW)
    {
        struct pdm_pattern_observation *row = &observations[count];
        memset(row, 0, sizeof(*row));

        row->id = sqlite3_column_int64(stmt, 0);
        row->pattern_ts = (uint64_t)sqlite3_column_int64(stmt, 1);
        row->pattern_weight = sqlite3_column_double(stmt, 2);

        const unsigned char *signals = sqlite3_column_text(stmt, 3);
        int signals_bytes = sqlite3_column_bytes(stmt, 3);
        if (!signals || signals_bytes < 0 ||
            (size_t)signals_bytes >= sizeof(row->signals_identified))
        {
            LOG_ERROR("Pattern observation signal field exceeds supported size");
            sqlite3_finalize(stmt);
            PDM_DB_RETURN(-1)
        }
        memcpy(row->signals_identified, signals, (size_t)signals_bytes);
        row->signals_identified[signals_bytes] = '\0';

        const unsigned char *provenance = sqlite3_column_text(stmt, 4);
        int provenance_bytes = sqlite3_column_bytes(stmt, 4);
        if (provenance_bytes < 0 ||
            (provenance && (size_t)provenance_bytes >=
                           sizeof(row->signal_provenance)))
        {
            LOG_ERROR("Pattern observation provenance exceeds supported size");
            sqlite3_finalize(stmt);
            PDM_DB_RETURN(-1)
        }
        if (provenance && provenance_bytes > 0)
        {
            memcpy(row->signal_provenance, provenance,
                   (size_t)provenance_bytes);
            row->signal_provenance[provenance_bytes] = '\0';
        }

        count++;
    }

    if (rc != SQLITE_DONE)
    {
        LOG_ERROR("Failed reading pattern observations: %s",
                  sqlite3_errmsg(db));
        sqlite3_finalize(stmt);
        PDM_DB_RETURN(-1)
    }

    sqlite3_finalize(stmt);
    PDM_DB_RETURN((int)count)
}

int pdm_db_get_latest_pattern_ts(uint64_t *pattern_ts)
{
    pdm_db_lock();
    if (!db || !pattern_ts)
        PDM_DB_RETURN(-1)

    const char *sql =
        "SELECT pattern_ts "
        "FROM pdm_pattern "
        "ORDER BY pattern_ts DESC "
        "LIMIT 1;";

    sqlite3_stmt *stmt = NULL;

    int rc = sqlite3_prepare_v2(
        db,
        sql,
        -1,
        &stmt,
        NULL);

    if (rc != SQLITE_OK)
    {
        LOG_ERROR(
            "Failed to prepare latest pattern timestamp query: %s",
            sqlite3_errmsg(db));

        PDM_DB_RETURN(-1)
    }

    rc = sqlite3_step(stmt);

    if (rc == SQLITE_ROW)
    {
        *pattern_ts =
            (uint64_t)sqlite3_column_int64(stmt, 0);

        sqlite3_finalize(stmt);
        PDM_DB_RETURN(0)
    }

    if (rc == SQLITE_DONE)
    {
        /*
         * Pattern table is empty.
         * This is the normal bootstrap condition.
         */
        *pattern_ts = 0;

        sqlite3_finalize(stmt);
        PDM_DB_RETURN(0)
    }

    LOG_ERROR(
        "Failed to read latest pattern timestamp: %s",
        sqlite3_errmsg(db));

    sqlite3_finalize(stmt);
    PDM_DB_RETURN(-1)
}

int pdm_db_get_signal_changes_after(
        uint64_t pattern_ts,
        struct pdm_signal_change *signals,
        int max_signals)
{
    pdm_db_lock();
    if (!db || !signals || max_signals <= 0)
        PDM_DB_RETURN(-1)

    const char *sql =
        "SELECT "
        "id, "
        "source_id, "
        "signal_type, "
        "active, "
        "evidence_start_ts, "
        "evidence_end_ts, "
        "cleared_ts, "
        "CASE "
        "    WHEN active = 1 THEN evidence_end_ts "
        "    ELSE cleared_ts "
        "END AS change_ts "
        "FROM pdm_signal "
        "WHERE "
        "CASE "
        "    WHEN active = 1 THEN evidence_end_ts "
        "    ELSE cleared_ts "
        "END > ? "
        "ORDER BY change_ts ASC, id ASC "
        "LIMIT ?;";

    sqlite3_stmt *stmt = NULL;

    int rc = sqlite3_prepare_v2(
        db,
        sql,
        -1,
        &stmt,
        NULL);

    if (rc != SQLITE_OK)
    {
        LOG_ERROR(
            "Failed to prepare signal change query: %s",
            sqlite3_errmsg(db));

        PDM_DB_RETURN(-1)
    }

    sqlite3_bind_int64(
        stmt,
        1,
        (sqlite3_int64)pattern_ts);

    sqlite3_bind_int(
        stmt,
        2,
        max_signals);

    int count = 0;

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW)
    {
        struct pdm_signal_change *signal =
            &signals[count];

        memset(signal, 0, sizeof(*signal));

        signal->id =
            sqlite3_column_int64(stmt, 0);

        const unsigned char *source_id =
            sqlite3_column_text(stmt, 1);

        if (source_id)
        {
            snprintf(
                signal->source_id,
                sizeof(signal->source_id),
                "%s",
                (const char *)source_id);
        }

        const unsigned char *signal_type =
            sqlite3_column_text(stmt, 2);

        if (signal_type)
        {
            snprintf(
                signal->signal_type,
                sizeof(signal->signal_type),
                "%s",
                (const char *)signal_type);
        }

        signal->active =
            sqlite3_column_int(stmt, 3);

        signal->evidence_start_ts =
            (uint64_t)sqlite3_column_int64(stmt, 4);

        signal->evidence_end_ts =
            (uint64_t)sqlite3_column_int64(stmt, 5);

        signal->cleared_ts =
            (uint64_t)sqlite3_column_int64(stmt, 6);

        signal->change_ts =
            (uint64_t)sqlite3_column_int64(stmt, 7);

        count++;

        if (count >= max_signals)
            break;
    }

    if (rc != SQLITE_ROW && rc != SQLITE_DONE)
    {
        LOG_ERROR(
            "Failed while reading signal changes: %s",
            sqlite3_errmsg(db));

        sqlite3_finalize(stmt);
        PDM_DB_RETURN(-1)
    }

    sqlite3_finalize(stmt);

    PDM_DB_RETURN(count)
}