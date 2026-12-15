/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>
#include "sqlite3.h"
#include "pdm_storage_signal.h"
#include "pdm_storage_internal.h"

int pdm_db_insert_signal(
        const pdm_signal_t *signal)
{
    pdm_db_lock();
    if (!db ||
        !signal_insert_stmt ||
        !signal)
    {
        PDM_DB_RETURN(-1)
    }

    sqlite3_reset(signal_insert_stmt);
    sqlite3_clear_bindings(signal_insert_stmt);

    int idx = 1;

    sqlite3_bind_int64(
            signal_insert_stmt,
            idx++,
            signal->ts);

    sqlite3_bind_int(
            signal_insert_stmt,
            idx++,
            signal->source_type);

    sqlite3_bind_text(
            signal_insert_stmt,
            idx++,
            signal->source_id,
            -1,
            SQLITE_TRANSIENT);

    sqlite3_bind_text(
            signal_insert_stmt,
            idx++,
            signal->signal_type,
            -1,
            SQLITE_TRANSIENT);

    sqlite3_bind_int(
            signal_insert_stmt,
            idx++,
            signal->severity);

    sqlite3_bind_double(
            signal_insert_stmt,
            idx++,
            signal->current_value);

    sqlite3_bind_double(
            signal_insert_stmt,
            idx++,
            signal->peak_value);

    sqlite3_bind_int(
            signal_insert_stmt,
            idx++,
            signal->active);

    sqlite3_bind_text(
            signal_insert_stmt,
            idx++,
            signal->message,
            -1,
            SQLITE_TRANSIENT);

    /* Network direction
     *
     * 0 = NONE
     * 1 = RECEIVE
     * 2 = SEND
     *
     * Non-network signals use NONE.
     */
    sqlite3_bind_int(
            signal_insert_stmt,
            idx++,
            signal->network_direction);

    sqlite3_bind_int64(
            signal_insert_stmt,
            idx++,
            signal->evidence_start_ts);

    sqlite3_bind_int64(
            signal_insert_stmt,
            idx++,
            signal->evidence_end_ts);

    int rc =
        sqlite3_step(signal_insert_stmt);

    sqlite3_reset(signal_insert_stmt);
    sqlite3_clear_bindings(signal_insert_stmt);

    PDM_DB_RETURN((rc == SQLITE_DONE)
            ? 0
            : -1)
}


int pdm_db_find_active_signal(
        uint16_t  source_type,
        const char *source_id,
        const char *signal_type,
        int network_direction,
        pdm_signal_t *signal)
{
    pdm_db_lock();
    if (!db ||
        !signal_find_active_stmt ||
        !source_type ||
        !source_id ||
        !signal_type ||
        !signal)
    {
        PDM_DB_RETURN(-1)
    }

    sqlite3_reset(
            signal_find_active_stmt);

    sqlite3_clear_bindings(
            signal_find_active_stmt);

    sqlite3_bind_int(
            signal_find_active_stmt,
            1,
            source_type);

    sqlite3_bind_text(
            signal_find_active_stmt,
            2,
            source_id,
            -1,
            SQLITE_TRANSIENT);

    sqlite3_bind_text(
            signal_find_active_stmt,
            3,
            signal_type,
            -1,
            SQLITE_TRANSIENT);

    sqlite3_bind_int(
            signal_find_active_stmt,
            4,
            network_direction);

    int rc =
        sqlite3_step(
            signal_find_active_stmt);

    if (rc == SQLITE_ROW)
    {
        memset(
            signal,
            0,
            sizeof(*signal));

        signal->id =
            sqlite3_column_int64(
                    signal_find_active_stmt,
                    0);

        signal->ts =
            sqlite3_column_int64(
                    signal_find_active_stmt,
                    1);

        signal->source_type =
            (uint16_t)sqlite3_column_int(
                    signal_find_active_stmt,
                    2);

        strncpy(
            signal->source_id,
            (const char *)sqlite3_column_text(
                    signal_find_active_stmt,
                    3),
            sizeof(signal->source_id) - 1);

        strncpy(
            signal->signal_type,
            (const char *)sqlite3_column_text(
                    signal_find_active_stmt,
                    4),
            sizeof(signal->signal_type) - 1);

        signal->severity =
            sqlite3_column_int(
                    signal_find_active_stmt,
                    5);

        signal->current_value =
            sqlite3_column_double(
                    signal_find_active_stmt,
                    6);

        signal->peak_value =
            sqlite3_column_double(
                    signal_find_active_stmt,
                    7);

        signal->active =
            sqlite3_column_int(
                    signal_find_active_stmt,
                    8);

        strncpy(
            signal->message,
            (const char *)sqlite3_column_text(
                    signal_find_active_stmt,
                    9),
            sizeof(signal->message) - 1);

        signal->network_direction =
            sqlite3_column_int(
                    signal_find_active_stmt,
                    10);

        signal->evidence_start_ts =
            sqlite3_column_int64(
                    signal_find_active_stmt,
                    11);

        signal->evidence_end_ts =
            sqlite3_column_int64(
                    signal_find_active_stmt,
                    12);

        sqlite3_reset(
                signal_find_active_stmt);

        sqlite3_clear_bindings(
                signal_find_active_stmt);

        PDM_DB_RETURN(1)
    }

    sqlite3_reset(
            signal_find_active_stmt);

    sqlite3_clear_bindings(
            signal_find_active_stmt);

    PDM_DB_RETURN(0)
}


int pdm_db_update_signal(
        const pdm_signal_t *signal)
{
    pdm_db_lock();
    if (!db ||
        !signal_update_stmt ||
        !signal)
    {
        PDM_DB_RETURN(-1)
    }

    sqlite3_reset(
            signal_update_stmt);

    sqlite3_clear_bindings(
            signal_update_stmt);

    int idx = 1;

    sqlite3_bind_int(
            signal_update_stmt,
            idx++,
            signal->severity);

    sqlite3_bind_double(
            signal_update_stmt,
            idx++,
            signal->current_value);

    sqlite3_bind_double(
            signal_update_stmt,
            idx++,
            signal->peak_value);

    sqlite3_bind_text(
            signal_update_stmt,
            idx++,
            signal->message,
            -1,
            SQLITE_TRANSIENT);

    sqlite3_bind_int64(
            signal_update_stmt,
            idx++,
            signal->evidence_end_ts);

    sqlite3_bind_int64(
            signal_update_stmt,
            idx++,
            signal->id);

    int rc =
        sqlite3_step(
            signal_update_stmt);

    sqlite3_reset(
            signal_update_stmt);

    sqlite3_clear_bindings(
            signal_update_stmt);

    PDM_DB_RETURN((rc == SQLITE_DONE)
            ? 0
            : -1)
}


int pdm_db_clear_signal(
        int64_t signal_id,
        uint64_t cleared_ts)
{
    pdm_db_lock();
    if (!db ||
        !signal_clear_stmt)
    {
        PDM_DB_RETURN(-1)
    }

    sqlite3_reset(
            signal_clear_stmt);

    sqlite3_clear_bindings(
            signal_clear_stmt);

    sqlite3_bind_int64(
            signal_clear_stmt,
            1,
            cleared_ts);

    sqlite3_bind_int64(
            signal_clear_stmt,
            2,
            signal_id);

    int rc =
        sqlite3_step(
            signal_clear_stmt);

    sqlite3_reset(
            signal_clear_stmt);

    sqlite3_clear_bindings(
            signal_clear_stmt);

    PDM_DB_RETURN((rc == SQLITE_DONE)
            ? 0
            : -1)
}