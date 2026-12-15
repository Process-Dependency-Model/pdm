/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */


#include <stdint.h>
#include <stdio.h>
#include "sqlite3.h"
#include "pdm_storage_health.h"
#include "pdm_storage_internal.h"

int pdm_db_insert_health_snapshot(
        const pdm_health_snapshot_t *snapshot)
{
    pdm_db_lock();
    if (!db || !health_insert_stmt || !snapshot)
        PDM_DB_RETURN(-1)

    int idx = 1;
    printf("db=%p\n", db);
    // printf("stmt=%p\n", health_insert_stmt);
    sqlite3_bind_int64(
            health_insert_stmt,
            idx++,
            snapshot->ts);

    if (snapshot->cpu_usage_pct != snapshot->cpu_usage_pct)
    {
        /* NAN marks an unavailable CPU sample; persist SQL NULL. */
        sqlite3_bind_null(health_insert_stmt, idx++);
    }
    else
    {
        sqlite3_bind_double(
                health_insert_stmt,
                idx++,
                snapshot->cpu_usage_pct);
    }

    sqlite3_bind_double(
            health_insert_stmt,
            idx++,
            snapshot->memory_usage_pct);

    sqlite3_bind_double(
            health_insert_stmt,
            idx++,
            snapshot->load_avg_1);

    sqlite3_bind_double(
            health_insert_stmt,
            idx++,
            snapshot->load_avg_5);

    sqlite3_bind_double(
            health_insert_stmt,
            idx++,
            snapshot->load_avg_15);

    sqlite3_bind_int(
            health_insert_stmt,
            idx++,
            snapshot->process_count);
    // printf("Binding complete\n");    
    /* -----------------------------------------------------
     * Execute Insert
     * ----------------------------------------------------- */

    int rc = sqlite3_step(health_insert_stmt);

    if (rc != SQLITE_DONE)
    {
        fprintf(stderr,
                "Health snapshot insert failed rc=%d : %s\n",
                rc,
                sqlite3_errmsg(db));

        sqlite3_reset(health_insert_stmt);
        sqlite3_clear_bindings(health_insert_stmt);

        PDM_DB_RETURN(-1)
    }

    /* -----------------------------------------------------
     * Reset Statement
     * ----------------------------------------------------- */
    sqlite3_reset(health_insert_stmt);
    sqlite3_clear_bindings(health_insert_stmt);

    PDM_DB_RETURN(0)
}

