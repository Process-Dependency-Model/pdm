/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdio.h>
#include <string.h>

#include "sqlite3.h"
#include "pdm_interpretation_storage.h"
#include "pdm_storage_internal.h"
#include "pdm_log.h"

static void reset_stmt(sqlite3_stmt *stmt)
{
    if (stmt)
    {
        sqlite3_reset(stmt);
        sqlite3_clear_bindings(stmt);
    }
}

static int execute_update(sqlite3_stmt *stmt, const char *operation)
{
    int rc = sqlite3_step(stmt);
    int changed = (rc == SQLITE_DONE) ? sqlite3_changes(db) : 0;
    reset_stmt(stmt);

    if (rc != SQLITE_DONE)
    {
        LOG_ERROR("%s failed: %s", operation,
                  db ? sqlite3_errmsg(db) : "database is not initialized");
        return -1;
    }

    if (changed != 1)
    {
        LOG_ERROR("%s affected no row (missing or finalized interpretation)",
                  operation);
        return -1;
    }

    return 0;
}

int pdm_db_insert_interpretation(
    int64_t pattern_id,
    const char *persistence_data,
    int64_t created_at)
{
    pdm_db_lock();
    if (!db || !interpretation_insert_stmt || pattern_id <= 0 ||
        !persistence_data || persistence_data[0] == '\0')
    {
        LOG_ERROR("Invalid argument/state for interpretation insert");
        PDM_DB_RETURN(-1)
    }

    reset_stmt(interpretation_insert_stmt);
    int rc = sqlite3_bind_int64(interpretation_insert_stmt, 1, pattern_id);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(interpretation_insert_stmt, 2,
                               persistence_data, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(interpretation_insert_stmt, 3, created_at);

    if (rc == SQLITE_OK)
        rc = sqlite3_step(interpretation_insert_stmt);

    reset_stmt(interpretation_insert_stmt);

    if (rc != SQLITE_DONE)
    {
        LOG_ERROR("Interpretation insert failed: %s", sqlite3_errmsg(db));
        PDM_DB_RETURN(-1)
    }

    PDM_DB_RETURN(0)
}

static void copy_column_text(sqlite3_stmt *stmt, int column,
                             char *destination, size_t capacity)
{
    const unsigned char *value = sqlite3_column_text(stmt, column);
    if (!capacity)
        return;
    if (!value)
    {
        destination[0] = '\0';
        return;
    }
    snprintf(destination, capacity, "%s", (const char *)value);
}

int pdm_db_get_interpretation(
    int64_t pattern_id,
    pdm_interpretation_record_t *record)
{
    pdm_db_lock();
    if (!db || !interpretation_select_stmt || pattern_id <= 0 || !record)
    {
        LOG_ERROR("Invalid argument/state for interpretation lookup");
        PDM_DB_RETURN(-1)
    }

    memset(record, 0, sizeof(*record));
    reset_stmt(interpretation_select_stmt);
    int rc = sqlite3_bind_int64(interpretation_select_stmt, 1, pattern_id);
    if (rc != SQLITE_OK)
    {
        LOG_ERROR("Interpretation lookup bind failed: %s", sqlite3_errmsg(db));
        reset_stmt(interpretation_select_stmt);
        PDM_DB_RETURN(-1)
    }

    rc = sqlite3_step(interpretation_select_stmt);
    if (rc == SQLITE_DONE)
    {
        reset_stmt(interpretation_select_stmt);
        PDM_DB_RETURN(1)
    }
    if (rc != SQLITE_ROW)
    {
        LOG_ERROR("Interpretation lookup failed: %s", sqlite3_errmsg(db));
        reset_stmt(interpretation_select_stmt);
        PDM_DB_RETURN(-1)
    }

    record->id = sqlite3_column_int64(interpretation_select_stmt, 0);
    record->pattern_id = sqlite3_column_int64(interpretation_select_stmt, 1);
    copy_column_text(interpretation_select_stmt, 2, record->persistence_data,
                     sizeof(record->persistence_data));
    copy_column_text(interpretation_select_stmt, 3, record->interpretation,
                     sizeof(record->interpretation));
    copy_column_text(interpretation_select_stmt, 4, record->health_dimension,
                     sizeof(record->health_dimension));
    copy_column_text(interpretation_select_stmt, 5, record->mset_dimension,
                     sizeof(record->mset_dimension));
    record->state = (pdm_interpretation_state_t)
        sqlite3_column_int(interpretation_select_stmt, 6);
    record->created_at = sqlite3_column_int64(interpretation_select_stmt, 7);
    record->has_finalized_at =
        sqlite3_column_type(interpretation_select_stmt, 8) != SQLITE_NULL;
    if (record->has_finalized_at)
        record->finalized_at = sqlite3_column_int64(interpretation_select_stmt, 8);

    reset_stmt(interpretation_select_stmt);
    PDM_DB_RETURN(0)
}

int pdm_db_update_interpretation_text(
    int64_t pattern_id,
    const char *interpretation)
{
    pdm_db_lock();
    if (!db || !interpretation_text_update_stmt || pattern_id <= 0 || !interpretation)
        PDM_DB_RETURN(-1)

    reset_stmt(interpretation_text_update_stmt);
    int rc = sqlite3_bind_text(interpretation_text_update_stmt, 1,
                               interpretation, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(interpretation_text_update_stmt, 2, pattern_id);
    if (rc != SQLITE_OK)
    {
        reset_stmt(interpretation_text_update_stmt);
        LOG_ERROR("Interpretation text bind failed: %s", sqlite3_errmsg(db));
        PDM_DB_RETURN(-1)
    }
    PDM_DB_RETURN(execute_update(interpretation_text_update_stmt,
                          "Interpretation text update"))
}

int pdm_db_update_health_dimension(
    int64_t pattern_id,
    const char *health_dimension)
{
    pdm_db_lock();
    if (!db || !interpretation_health_update_stmt || pattern_id <= 0 ||
        !health_dimension)
        PDM_DB_RETURN(-1)

    reset_stmt(interpretation_health_update_stmt);
    int rc = sqlite3_bind_text(interpretation_health_update_stmt, 1,
                               health_dimension, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(interpretation_health_update_stmt, 2, pattern_id);
    if (rc != SQLITE_OK)
    {
        reset_stmt(interpretation_health_update_stmt);
        LOG_ERROR("Health dimension bind failed: %s", sqlite3_errmsg(db));
        PDM_DB_RETURN(-1)
    }
    PDM_DB_RETURN(execute_update(interpretation_health_update_stmt,
                          "Health dimension update"))
}

int pdm_db_update_mset_dimension(
    int64_t pattern_id,
    const char *mset_dimension)
{
    pdm_db_lock();
    if (!db || !interpretation_mset_update_stmt || pattern_id <= 0 ||
        !mset_dimension)
        PDM_DB_RETURN(-1)

    reset_stmt(interpretation_mset_update_stmt);
    int rc = sqlite3_bind_text(interpretation_mset_update_stmt, 1,
                               mset_dimension, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(interpretation_mset_update_stmt, 2, pattern_id);
    if (rc != SQLITE_OK)
    {
        reset_stmt(interpretation_mset_update_stmt);
        LOG_ERROR("M-set dimension bind failed: %s", sqlite3_errmsg(db));
        PDM_DB_RETURN(-1)
    }
    PDM_DB_RETURN(execute_update(interpretation_mset_update_stmt,
                          "M-set dimension update"))
}

int pdm_db_finalize_interpretation(
    int64_t pattern_id,
    int64_t finalized_at)
{
    pdm_db_lock();
    if (!db || !interpretation_finalize_stmt || pattern_id <= 0)
        PDM_DB_RETURN(-1)

    reset_stmt(interpretation_finalize_stmt);
    int rc = sqlite3_bind_int64(interpretation_finalize_stmt, 1, finalized_at);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(interpretation_finalize_stmt, 2, pattern_id);
    if (rc != SQLITE_OK)
    {
        reset_stmt(interpretation_finalize_stmt);
        LOG_ERROR("Interpretation finalize bind failed: %s", sqlite3_errmsg(db));
        PDM_DB_RETURN(-1)
    }
    PDM_DB_RETURN(execute_update(interpretation_finalize_stmt,
                          "Interpretation finalization"))
}
