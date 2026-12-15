/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_STORAGE_INTERNAL_H
#define PDM_STORAGE_INTERNAL_H

#include "sqlite3.h"

/* Serialize complete SQLite operations, including shared statement
 * bind/step/reset sequences and database connection lifecycle. The mutex is
 * recursive because high-level interpretation workflows call storage APIs. */
void pdm_db_lock(void);
void pdm_db_unlock(void);
#define PDM_DB_RETURN(value) do { pdm_db_unlock(); return (value); } while (0);

extern sqlite3 *db;
extern sqlite3_stmt *insert_stmt;
extern sqlite3_stmt *health_insert_stmt;
extern sqlite3_stmt *monitored_insert_stmt;
extern sqlite3_stmt *monitored_delete_stmt;
extern sqlite3_stmt *monitored_update_last_seen_stmt;
extern sqlite3_stmt *monitored_disable_stmt;
extern sqlite3_stmt *monitored_select_stmt;
extern sqlite3_stmt *process_resource_insert_stmt;
extern sqlite3_stmt *signal_insert_stmt;
extern sqlite3_stmt *process_resource_select_stmt;
extern sqlite3_stmt *signal_find_active_stmt;
extern sqlite3_stmt *signal_update_stmt;
extern sqlite3_stmt *signal_clear_stmt;
extern sqlite3_stmt *cpu_delay_insert_stmt;
extern sqlite3_stmt *io_wait_insert_stmt;
extern sqlite3_stmt *network_wait_insert_stmt;
extern sqlite3_stmt *pattern_insert_stmt;
extern sqlite3_stmt *interpretation_insert_stmt;
extern sqlite3_stmt *interpretation_select_stmt;
extern sqlite3_stmt *interpretation_text_update_stmt;
extern sqlite3_stmt *interpretation_health_update_stmt;
extern sqlite3_stmt *interpretation_mset_update_stmt;
extern sqlite3_stmt *interpretation_finalize_stmt;

#endif /* PDM_STORAGE_INTERNAL_H */
