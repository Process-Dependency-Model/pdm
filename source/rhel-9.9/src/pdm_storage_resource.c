/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include "sqlite3.h"
#include "pdm_storage_resource.h"
#include "pdm_storage_internal.h"

int pdm_db_insert_process_resource_snapshot(
        const pdm_process_resource_snapshot_t *snapshot)
{
    pdm_db_lock();
    if (!db ||
        !process_resource_insert_stmt ||
        !snapshot)
    {
        PDM_DB_RETURN(-1)
    }

    sqlite3_reset(
            process_resource_insert_stmt);

    sqlite3_clear_bindings(
            process_resource_insert_stmt);

    int idx = 1;

    sqlite3_bind_int64(
            process_resource_insert_stmt,
            idx++,
            snapshot->ts);

    sqlite3_bind_int(
            process_resource_insert_stmt,
            idx++,
            snapshot->pid);

    sqlite3_bind_int64(
            process_resource_insert_stmt,
            idx++,
            snapshot->rss_kb);

    sqlite3_bind_int(
            process_resource_insert_stmt,
            idx++,
            snapshot->thread_count);

    sqlite3_bind_double(
            process_resource_insert_stmt,
            idx++,
            snapshot->cpu_percent);

    int rc =
        sqlite3_step(
            process_resource_insert_stmt);

    sqlite3_reset(
            process_resource_insert_stmt);

    sqlite3_clear_bindings(
            process_resource_insert_stmt);

    PDM_DB_RETURN((rc == SQLITE_DONE)
            ? 0
            : -1)
}


int pdm_db_get_latest_process_snapshots(
        pid_t pid,
        pdm_process_resource_snapshot_t *snapshots,
        int max_snapshots)
{
    pdm_db_lock();
    if (!db ||
        !process_resource_select_stmt ||
        !snapshots ||
        max_snapshots <= 0)
    {
        PDM_DB_RETURN(-1)
    }

    sqlite3_reset(
            process_resource_select_stmt);

    sqlite3_clear_bindings(
            process_resource_select_stmt);

    sqlite3_bind_int(
            process_resource_select_stmt,
            1,
            pid);

    sqlite3_bind_int(
            process_resource_select_stmt,
            2,
            max_snapshots);

    int count = 0;

    while (sqlite3_step(
                process_resource_select_stmt)
                == SQLITE_ROW)
    {
        snapshots[count].ts =
            sqlite3_column_int64(
                    process_resource_select_stmt,
                    0);

        snapshots[count].pid =
            sqlite3_column_int(
                    process_resource_select_stmt,
                    1);

        snapshots[count].rss_kb =
            sqlite3_column_int64(
                    process_resource_select_stmt,
                    2);

        snapshots[count].thread_count =
            sqlite3_column_int(
                    process_resource_select_stmt,
                    3);
        snapshots[count].cpu_percent =
            sqlite3_column_double(
                    process_resource_select_stmt,
                    4);

        count++;

        if (count >= max_snapshots)
            break;
    }

    sqlite3_reset(
            process_resource_select_stmt);

    sqlite3_clear_bindings(
            process_resource_select_stmt);

    PDM_DB_RETURN(count)
}

