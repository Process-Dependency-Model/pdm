/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>
#include "sqlite3.h"
#include "pdm_storage_process.h"
#include "pdm_storage_internal.h"

int pdm_db_add_monitored_process(
        const pdm_monitored_process_t *proc)
{
    pdm_db_lock();
    if (!db || !monitored_insert_stmt || !proc)
        PDM_DB_RETURN(-1)

    sqlite3_reset(monitored_insert_stmt);
    sqlite3_clear_bindings(monitored_insert_stmt);

    sqlite3_bind_int(
            monitored_insert_stmt,
            1,
            proc->pid);

    sqlite3_bind_text(
            monitored_insert_stmt,
            2,
            proc->process_name,
            -1,
            SQLITE_TRANSIENT);

    sqlite3_bind_text(
            monitored_insert_stmt,
            3,
            proc->exe_path,
            -1,
            SQLITE_TRANSIENT);

    sqlite3_bind_int(
            monitored_insert_stmt,
            4,
            proc->monitor_level);

    sqlite3_bind_int(
            monitored_insert_stmt,
            5,
            proc->monitoring_enabled);

    sqlite3_bind_int64(
            monitored_insert_stmt,
            6,
            proc->created_ts);
    sqlite3_bind_int64(
            monitored_insert_stmt,
            7,
            proc->last_seen_ts);

    int rc = sqlite3_step(monitored_insert_stmt);

    sqlite3_reset(monitored_insert_stmt);
    sqlite3_clear_bindings(monitored_insert_stmt);

    PDM_DB_RETURN((rc == SQLITE_DONE) ? 0 : -1)
}


int pdm_db_remove_monitored_process(pid_t pid)
{
    pdm_db_lock();
    if (!db || !monitored_delete_stmt)
        PDM_DB_RETURN(-1)

    sqlite3_reset(monitored_delete_stmt);
    sqlite3_clear_bindings(monitored_delete_stmt);

    sqlite3_bind_int(
            monitored_delete_stmt,
            1,
            pid);

    int rc = sqlite3_step(monitored_delete_stmt);

    sqlite3_reset(monitored_delete_stmt);
    sqlite3_clear_bindings(monitored_delete_stmt);

    PDM_DB_RETURN((rc == SQLITE_DONE) ? 0 : -1)
}


int pdm_db_update_last_seen(
        pid_t pid,
        uint64_t last_seen_ts)
{
    pdm_db_lock();
    if (!db || !monitored_update_last_seen_stmt)
        PDM_DB_RETURN(-1)

    sqlite3_reset(
            monitored_update_last_seen_stmt);

    sqlite3_clear_bindings(
            monitored_update_last_seen_stmt);

    sqlite3_bind_int64(
            monitored_update_last_seen_stmt,
            1,
            last_seen_ts);

    sqlite3_bind_int(
            monitored_update_last_seen_stmt,
            2,
            pid);

    int rc = sqlite3_step(
            monitored_update_last_seen_stmt);

    PDM_DB_RETURN((rc == SQLITE_DONE) ? 0 : -1)
}


int pdm_db_disable_monitored_process(
        pid_t pid)
{
    pdm_db_lock();
    if (!db || !monitored_disable_stmt)
        PDM_DB_RETURN(-1)

    sqlite3_reset(
            monitored_disable_stmt);

    sqlite3_clear_bindings(
            monitored_disable_stmt);

    sqlite3_bind_int(
            monitored_disable_stmt,
            1,
            pid);

    int rc = sqlite3_step(
            monitored_disable_stmt);

    PDM_DB_RETURN((rc == SQLITE_DONE) ? 0 : -1)
}


int pdm_db_get_monitored_processes(
        pdm_monitored_process_t *procs,
        int max_procs)
{
    pdm_db_lock();
    int count = 0;

    if (!db ||
        !monitored_select_stmt ||
        !procs)
    {
        PDM_DB_RETURN(-1)
    }

    sqlite3_reset(monitored_select_stmt);

    while (sqlite3_step(monitored_select_stmt)
            == SQLITE_ROW)
    {
        if (count >= max_procs)
            break;

        procs[count].pid =
            sqlite3_column_int(
                monitored_select_stmt,
                0);

        strncpy(
            procs[count].process_name,
            (const char *)sqlite3_column_text(
                monitored_select_stmt,
                1),
            sizeof(procs[count].process_name)-1);

        strncpy(
            procs[count].exe_path,
            (const char *)sqlite3_column_text(
                monitored_select_stmt,
                2),
            sizeof(procs[count].exe_path)-1);

        procs[count].monitor_level =
            sqlite3_column_int(
                monitored_select_stmt,
                3);

        procs[count].monitoring_enabled =
            sqlite3_column_int(
                monitored_select_stmt,
                4);

        procs[count].created_ts =
            sqlite3_column_int64(
                monitored_select_stmt,
                5);

        procs[count].last_seen_ts =
            sqlite3_column_int64(
                monitored_select_stmt,
                6);

        count++;
    }

    sqlite3_reset(monitored_select_stmt);

    PDM_DB_RETURN(count)
}

