/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <unistd.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <pthread.h>

#include "sqlite3.h"
#include "pdm_storage_db.h"
#include "pdm_mset_loader.h"
#include "pdm_storage_internal.h"
#include "pdm_log.h"

/* ===== SQLite operation/lifecycle serialization ===== */
static pthread_once_t pdm_db_mutex_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t pdm_db_mutex;

static void pdm_db_mutex_initialize(void)
{
    pthread_mutexattr_t attr;

    if (pthread_mutexattr_init(&attr) != 0)
        abort();

    if (pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE) != 0)
        abort();

    if (pthread_mutex_init(&pdm_db_mutex, &attr) != 0)
        abort();

    pthread_mutexattr_destroy(&attr);
}

void pdm_db_lock(void)
{
    (void)pthread_once(&pdm_db_mutex_once, pdm_db_mutex_initialize);
    (void)pthread_mutex_lock(&pdm_db_mutex);
}

void pdm_db_unlock(void)
{
    (void)pthread_mutex_unlock(&pdm_db_mutex);
}

/* ===== Global DB + Statement ===== */
sqlite3 *db = NULL;
sqlite3_stmt *insert_stmt = NULL;
sqlite3_stmt *health_insert_stmt = NULL;
sqlite3_stmt *monitored_insert_stmt = NULL;
sqlite3_stmt *monitored_delete_stmt = NULL;
sqlite3_stmt *monitored_update_last_seen_stmt = NULL;
sqlite3_stmt *monitored_disable_stmt = NULL;
sqlite3_stmt *monitored_select_stmt = NULL;
sqlite3_stmt *process_resource_insert_stmt = NULL;
sqlite3_stmt *signal_insert_stmt = NULL;
sqlite3_stmt *process_resource_select_stmt = NULL;
sqlite3_stmt *signal_find_active_stmt = NULL;
sqlite3_stmt *signal_update_stmt = NULL;
sqlite3_stmt *signal_clear_stmt = NULL;
sqlite3_stmt *cpu_delay_insert_stmt = NULL;
sqlite3_stmt *io_wait_insert_stmt = NULL;
sqlite3_stmt *network_wait_insert_stmt = NULL;
sqlite3_stmt *pattern_insert_stmt = NULL;
sqlite3_stmt *interpretation_insert_stmt = NULL;
sqlite3_stmt *interpretation_select_stmt = NULL;
sqlite3_stmt *interpretation_text_update_stmt = NULL;
sqlite3_stmt *interpretation_health_update_stmt = NULL;
sqlite3_stmt *interpretation_mset_update_stmt = NULL;
sqlite3_stmt *interpretation_finalize_stmt = NULL;


static int pdm_db_remove_transient(const char *db_path)
{
    size_t path_len;
    char *sidecar_path;

    if (!db_path || db_path[0] == '\0')
        return -1;

    path_len = strlen(db_path);

    /*
     * Allocate enough space for either SQLite sidecar suffix, including
     * the terminating NUL. Avoid fixed-size buffers and silent truncation.
     */
    if (path_len > SIZE_MAX - sizeof("-wal"))
    {
        LOG_ERROR("Database path is too long");
        return -1;
    }

    sidecar_path = malloc(path_len + sizeof("-wal"));
    if (!sidecar_path)
    {
        LOG_ERROR("Unable to allocate database sidecar path");
        return -1;
    }

    /*
     * Remove only the exact SQLite sidecar paths derived from db_path.
     * unlink() removes a symlink itself; it does not follow the symlink.
     *
     * Remove sidecars before the main database so a failure does not leave
     * a newly created database alongside stale WAL/SHM files.
     */
    memcpy(sidecar_path, db_path, path_len);

    memcpy(sidecar_path + path_len, "-wal", sizeof("-wal"));
    if (unlink(sidecar_path) != 0 && errno != ENOENT)
    {
        int saved_errno = errno;
        LOG_ERROR("Failed to remove WAL file '%s': %s",
                  sidecar_path, strerror(saved_errno));
        free(sidecar_path);
        return -1;
    }

    memcpy(sidecar_path + path_len, "-shm", sizeof("-shm"));
    if (unlink(sidecar_path) != 0 && errno != ENOENT)
    {
        int saved_errno = errno;
        LOG_ERROR("Failed to remove SHM file '%s': %s",
                  sidecar_path, strerror(saved_errno));
        free(sidecar_path);
        return -1;
    }

    free(sidecar_path);

    /*
     * PDM intentionally starts each execution with a fresh transient
     * database. unlink() removes the named directory entry only; it does
     * not recursively traverse directories or follow a database symlink.
     */
    if (unlink(db_path) != 0 && errno != ENOENT)
    {
        int saved_errno = errno;
        LOG_ERROR("Failed to remove existing database '%s': %s",
                  db_path, strerror(saved_errno));
        return -1;
    }

    LOG_INFO("Transient database reset: %s", db_path);
    return 0;
}

int pdm_db_init(const char *db_path)
{
    pdm_db_lock();

    /* Never reset or replace a database connection that is already live. */
    if (db != NULL)
    {
        LOG_ERROR("Database is already initialized");
        PDM_DB_RETURN(-1)
    }

    if (!db_path || db_path[0] == '\0')
    {
        LOG_ERROR("Invalid database path");
        goto fail;
    }

    /*
     * PDM Community Edition uses transient storage.
     *
     * Every SDK execution starts with a completely fresh
     * runtime database. Historical evidence is intentionally
     * not retained across PDM executions.
     */
    if (pdm_db_remove_transient(db_path) != 0)
    {
        LOG_ERROR(
            "Failed to reset transient database");

        goto fail;
    }

    int rc = sqlite3_open(db_path, &db);
    char *err_msg = NULL;

    if (rc)
    {
        fprintf(
            stderr,
            "Can't open DB: %s\n",
            sqlite3_errmsg(db));

        sqlite3_close(db);
        db = NULL;

        goto fail;
    }


    /* -----------------------------------------------------
     * SQLite Performance Pragmas
     * ----------------------------------------------------- */
    sqlite3_exec(db, "PRAGMA journal_mode=WAL;", NULL, NULL, NULL);
    sqlite3_exec(db, "PRAGMA synchronous=NORMAL;", NULL, NULL, NULL);

    /* Enforce declared foreign-key constraints on this connection. */
    rc = sqlite3_exec(db, "PRAGMA foreign_keys=ON;", NULL, NULL, &err_msg);
    if (rc != SQLITE_OK)
    {
        LOG_ERROR("Failed to enable SQLite foreign keys: %s",
                  err_msg ? err_msg : sqlite3_errmsg(db));
        sqlite3_free(err_msg);
        sqlite3_close(db);
        db = NULL;
        goto fail;
    }

    /* -----------------------------------------------------
     * Main RCA Event Table
     * ----------------------------------------------------- */
const char *create_sql =
    "CREATE TABLE IF NOT EXISTS pdm_events ("

    "id INTEGER PRIMARY KEY AUTOINCREMENT,"

    /* Future correlation */
    "node_id INTEGER,"

    /* Process / Thread */
    "pid INTEGER,"
    "tid INTEGER,"

    /* Event timestamp */
    "ts INTEGER,"

    /* Event classification */
    "source_type INTEGER,"
    "event_type INTEGER,"
    "state_type INTEGER,"

    /* Generic flags */
    "flags INTEGER,"

    /* Resource identity */
    "resource_id INTEGER,"
    "resource_value INTEGER,"

    /* Network identity */
    "daddr INTEGER,"
    "dport INTEGER,"
    "network_direction INTEGER,"
    
    /* Network wait evidence */
    "network_wait_ns INTEGER,"
    "network_wait_max_ns INTEGER,"
    "network_wait_event_count INTEGER,"

    "latency_ns INTEGER,"
    "ret_code INTEGER,"
    "bytes_transferred INTEGER,"

    /* CPU evidence */
    "cpu_delay_ns INTEGER,"
    "cpu_runtime_ns INTEGER,"
    "cpu_delay_max_ns INTEGER,"
    "cpu_delay_event_count INTEGER,"
    "window_start_ts INTEGER,"
    "window_end_ts INTEGER,"

    /* Synchronization evidence */
    "lock_wait_ns INTEGER,"

    /* Memory evidence */
    "rss_bytes INTEGER,"
    "page_faults INTEGER,"

    /* Storage evidence */
    "io_wait_ns INTEGER,"
    "io_wait_max_ns INTEGER,"
    "io_wait_event_count INTEGER"
    ");";

    rc = sqlite3_exec(db, create_sql, NULL, NULL, &err_msg);

    if (rc != SQLITE_OK) {
        fprintf(stderr, "SQL create table error: %s\n", err_msg);
        sqlite3_free(err_msg);
        goto fail;
    }

    /* -----------------------------------------------------
    * Global Health Snapshot Table
    * ----------------------------------------------------- */
    const char *health_sql =
    "CREATE TABLE IF NOT EXISTS pdm_health_snapshot ("

    "id INTEGER PRIMARY KEY AUTOINCREMENT,"

    "ts INTEGER,"

    "cpu_usage_pct REAL,"
    "memory_usage_pct REAL,"

    "load_avg_1 REAL,"
    "load_avg_5 REAL,"
    "load_avg_15 REAL,"

    "process_count INTEGER"

    ");";

    rc = sqlite3_exec(db,
                  health_sql,
                  NULL,
                  NULL,
                  &err_msg);

    if (rc != SQLITE_OK) {
    fprintf(stderr,
            "Health table create error: %s\n",
            err_msg);

    sqlite3_free(err_msg);
    goto fail;
    }

    /* -----------------------------------------------------
    * PDM Monitored Process Table
    * ----------------------------------------------------- */
    const char *monitored_process_sql =
    "CREATE TABLE IF NOT EXISTS pdm_monitored_process ("

    "id INTEGER PRIMARY KEY AUTOINCREMENT,"

    "pid INTEGER NOT NULL UNIQUE,"

    "process_name TEXT NOT NULL,"

    "exe_path TEXT NOT NULL,"

    "monitor_level INTEGER NOT NULL DEFAULT 1,"

    "monitoring_enabled INTEGER NOT NULL DEFAULT 1,"

    "created_ts INTEGER NOT NULL,"
    "last_seen_ts INTEGER NOT NULL"

    ");";

    rc = sqlite3_exec(db,
                  monitored_process_sql,
                  NULL,
                  NULL,
                  &err_msg);

    if (rc != SQLITE_OK) {
    fprintf(stderr,
            "Monitored process table create error: %s\n",
            err_msg);

    sqlite3_free(err_msg);
    goto fail;
    }

    /* -----------------------------------------------------
    * PDM Monitored Process resources Table
    * ----------------------------------------------------- */
    const char *pdm_process_resource_sql =
    "CREATE TABLE IF NOT EXISTS pdm_process_resource_snapshot ("
    "id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "ts INTEGER NOT NULL,"
    "pid INTEGER NOT NULL,"
    "rss_kb INTEGER NOT NULL,"
    "thread_count INTEGER NOT NULL,"
    "cpu_percent REAL NOT NULL DEFAULT 0);";


    rc = sqlite3_exec(db,
                  pdm_process_resource_sql,
                  NULL,
                  NULL,
                  &err_msg);


    if (rc != SQLITE_OK) {
        fprintf(stderr,
                "Process resource snapshot table create error: %s\n",
                err_msg);

        sqlite3_free(err_msg);

        goto fail;
    }

    /* ------------------
    * PDM Signal Table
    * ------------------- */
    const char *pdm_signal_sql =
    "CREATE TABLE IF NOT EXISTS pdm_signal ("
    "id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "ts INTEGER NOT NULL,"
    "source_type INTEGER NOT NULL,"
    "source_id TEXT NOT NULL,"
    "signal_type TEXT NOT NULL,"
    "severity INTEGER NOT NULL,"
    "current_value REAL,"
    "peak_value REAL,"
    "active INTEGER DEFAULT 1,"
    "cleared_ts INTEGER,"
    "message TEXT NOT NULL,"
    "network_direction INTEGER NOT NULL DEFAULT 0,"
    "evidence_start_ts INTEGER,"
    "evidence_end_ts INTEGER);";


    rc = sqlite3_exec(db,
                  pdm_signal_sql,
                  NULL,
                  NULL,
                  &err_msg);
    
    if (rc != SQLITE_OK) {  
    fprintf(stderr,
            "Signal table create error: %s\n",
            err_msg);
    sqlite3_free(err_msg);
    goto fail;
    }

    /* ------------------
    * PDM Pattern Table
    * ------------------- */
    const char *pdm_pattern_sql =
    "CREATE TABLE IF NOT EXISTS pdm_pattern ("
    "id INTEGER PRIMARY KEY AUTOINCREMENT, "
    "signals_identified TEXT NOT NULL, "
    "signal_provenance TEXT, "
    "pattern_start_ts INTEGER NOT NULL, "
    "pattern_end_ts INTEGER NOT NULL, "
    "sequence TEXT, "
    "cooccurrence TEXT, "
    "coexistence TEXT, "
    "cooc_start_ts INTEGER, "
    "coex_start_ts INTEGER, "
    "pattern_ts INTEGER NOT NULL, "
    "pattern_weight REAL NOT NULL DEFAULT 0.0);";

    rc = sqlite3_exec(db,
                  pdm_pattern_sql,
                  NULL,
                  NULL,
                  &err_msg);
    
    if (rc != SQLITE_OK) {  
    fprintf(stderr,
            "Pattern table create error: %s\n",
            err_msg);
    sqlite3_free(err_msg);
    goto fail;
    }

    /* --------------------------
     * PDM Interpretation Table
     * -------------------------- */
    const char *pdm_interpretation_sql =
    "CREATE TABLE IF NOT EXISTS pdm_interpretation ("
    "id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "pattern_id INTEGER NOT NULL UNIQUE,"
    "persistence_data TEXT NOT NULL,"
    "interpretation TEXT,"
    "health_dimension TEXT,"
    "mset_dimension TEXT,"
    "state INTEGER NOT NULL DEFAULT 1 CHECK(state IN (1,2,3)),"
    "created_at INTEGER NOT NULL,"
    "finalized_at INTEGER,"
    "FOREIGN KEY(pattern_id) REFERENCES pdm_pattern(id)"
    ");";

    rc = sqlite3_exec(db, pdm_interpretation_sql, NULL, NULL, &err_msg);
    if (rc != SQLITE_OK)
    {
        LOG_ERROR("Interpretation table create error: %s",
                  err_msg ? err_msg : sqlite3_errmsg(db));
        sqlite3_free(err_msg);
        goto fail;
    }
    /* -----------------------------------------------------
     * Indexes
     * ----------------------------------------------------- */

const char *idx_pid_tid =
    "CREATE INDEX IF NOT EXISTS idx_pid_tid "
    "ON pdm_events(pid, tid);";

const char *idx_ts =
    "CREATE INDEX IF NOT EXISTS idx_ts "
    "ON pdm_events(ts);";

const char *idx_dest =
    "CREATE INDEX IF NOT EXISTS idx_dest "
    "ON pdm_events(daddr, dport);";

const char *idx_node_pid =
    "CREATE INDEX IF NOT EXISTS idx_node_pid "
    "ON pdm_events(node_id, pid);";

/* New indexes for Signal Layer */

const char *idx_pid_ts =
    "CREATE INDEX IF NOT EXISTS idx_pid_ts "
    "ON pdm_events(pid, ts);";

const char *idx_event_type_ts =
    "CREATE INDEX IF NOT EXISTS idx_event_type_ts "
    "ON pdm_events(event_type, ts);";

const char *idx_source_type_ts =
    "CREATE INDEX IF NOT EXISTS idx_source_type_ts "
    "ON pdm_events(source_type, ts);";

const char *idx_resource_id =
    "CREATE INDEX IF NOT EXISTS idx_resource_id "
    "ON pdm_events(resource_id);";


sqlite3_exec(db, idx_pid_tid, NULL, NULL, NULL);
sqlite3_exec(db, idx_ts, NULL, NULL, NULL);
sqlite3_exec(db, idx_dest, NULL, NULL, NULL);
sqlite3_exec(db, idx_node_pid, NULL, NULL, NULL);

sqlite3_exec(db, idx_pid_ts, NULL, NULL, NULL);
sqlite3_exec(db, idx_event_type_ts, NULL, NULL, NULL);
sqlite3_exec(db, idx_source_type_ts, NULL, NULL, NULL);
sqlite3_exec(db, idx_resource_id, NULL, NULL, NULL);

/*
 * NETWORK_WAIT persistence idempotency.
 *
 * A BPF map checkpoint can fail after SQLite has committed an evidence
 * row. Retrying that checkpoint must not insert the same direction/window
 * a second time. window_start_ts is stable for the lifetime of a BPF
 * aggregation bucket; RECEIVE and SEND are separate identities.
 */
const char *idx_network_wait_idempotency =
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_network_wait_idempotency "
    "ON pdm_events(pid, tid, network_direction, window_start_ts) "
    "WHERE source_type = 1 AND event_type = 1 "
    "AND network_direction IN (1, 2) "
    "AND window_start_ts IS NOT NULL;";

rc = sqlite3_exec(db, idx_network_wait_idempotency,
                  NULL, NULL, &err_msg);
if (rc != SQLITE_OK)
{
    LOG_ERROR("NETWORK_WAIT idempotency index creation failed: %s",
              err_msg ? err_msg : sqlite3_errmsg(db));
    sqlite3_free(err_msg);
    goto fail;
}

    const char *idx_health_ts =
    "CREATE INDEX IF NOT EXISTS idx_health_ts "
    "ON pdm_health_snapshot(ts);";

    sqlite3_exec(db, idx_health_ts, NULL, NULL, NULL);

    const char *idx_monitored_pid =
    "CREATE INDEX IF NOT EXISTS idx_monitored_pid "
    "ON pdm_monitored_process(pid);";

    const char *idx_monitored_enabled =
    "CREATE INDEX IF NOT EXISTS idx_monitored_enabled "
    "ON pdm_monitored_process(monitoring_enabled);";

    sqlite3_exec(db,
             idx_monitored_pid,
             NULL,
             NULL,
             NULL);

    sqlite3_exec(db,
             idx_monitored_enabled,
             NULL,
             NULL,
             NULL);

    const char *idx_prs_pid =
    "CREATE INDEX IF NOT EXISTS idx_prs_pid "
    "ON pdm_process_resource_snapshot(pid);";

    const char *idx_prs_ts =
    "CREATE INDEX IF NOT EXISTS idx_prs_ts "
    "ON pdm_process_resource_snapshot(ts);";

    sqlite3_exec(db, idx_prs_pid, NULL, NULL, NULL);
    sqlite3_exec(db, idx_prs_ts, NULL, NULL, NULL);

    const char *idx_signal_active =
    "CREATE INDEX IF NOT EXISTS idx_signal_active "
    "ON pdm_signal(source_type, source_id, signal_type, network_direction, active);";
    sqlite3_exec(db, idx_signal_active, NULL, NULL, NULL);

    const char *idx_pattern_ts =
    "CREATE INDEX IF NOT EXISTS idx_pattern_ts "
    "ON pdm_pattern(pattern_ts);";

sqlite3_exec(
    db,
    idx_pattern_ts,
    NULL,
    NULL,
    NULL);

    /* ---------------------------------------------------------
     * Prepared Insert Statement - eBPF events for selected PIDs
     * --------------------------------------------------------*/
 const char *insert_sql =
"INSERT INTO pdm_events ("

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
"io_wait_ns"

") VALUES ("

"?, ?, ?, ?, ?, ?, ?, ?, ?, ?, "
"?, ?, ?, ?, ?, ?, ?, ?, ?, ?, "
"?"

");";

    rc = sqlite3_prepare_v2(db,
                            insert_sql,
                            -1,
                            &insert_stmt,
                            NULL);

    if (rc != SQLITE_OK) {
        fprintf(stderr,
                "Prepare failed: %s\n",
                sqlite3_errmsg(db));
        goto fail;
    }

    /* -----------------------------------------------------
     * Health Snapshot Insert Statement
     * ----------------------------------------------------- */
    const char *health_insert_sql =
    "INSERT INTO pdm_health_snapshot ("
    "ts,"
    "cpu_usage_pct,"
    "memory_usage_pct,"
    "load_avg_1,"
    "load_avg_5,"
    "load_avg_15,"
    "process_count"
    ") VALUES (?, ?, ?, ?, ?, ?, ?);";

    rc = sqlite3_prepare_v2(
        db,
        health_insert_sql,
        -1,
        &health_insert_stmt,
        NULL);

    if (rc != SQLITE_OK) {
    fprintf(stderr,
            "Health insert prepare failed: %s\n",
            sqlite3_errmsg(db));
    goto fail;
    }

   /* ------------------------------------
     * Selected PID for monitoring - Insert
     * ------------------------------------ */

     fprintf(stderr, "[DEBUG] SQLite version: %s\n",
        sqlite3_libversion());

fprintf(stderr, "[DEBUG] SQLite version number: %d\n",
        sqlite3_libversion_number());
        
const char *monitored_insert_sql =
    "INSERT INTO pdm_monitored_process ("

    "pid,"
    "process_name,"
    "exe_path,"
    "monitor_level,"
    "monitoring_enabled,"
    "created_ts,"
    "last_seen_ts"

    ") VALUES (?, ?, ?, ?, ?, ?, ?) "
    "ON CONFLICT(pid) DO UPDATE SET "
    "process_name = excluded.process_name, "
    "exe_path = excluded.exe_path, "
    "monitor_level = excluded.monitor_level, "
    "monitoring_enabled = 1, "
    "last_seen_ts = excluded.last_seen_ts;";

    rc = sqlite3_prepare_v2(
        db,
        monitored_insert_sql,
        -1,
        &monitored_insert_stmt,
        NULL);

    if (rc != SQLITE_OK) {
        fprintf(stderr,
            "Monitored insert prepare failed: %s\n",
            sqlite3_errmsg(db));

    goto fail;
    }

    /* ------------------------------------
     * Selected PID for monitoring - Delete
     * ------------------------------------ */  

    const char *monitored_delete_sql =
    "DELETE FROM pdm_monitored_process "
    "WHERE pid = ?;";

    rc = sqlite3_prepare_v2(
        db,
        monitored_delete_sql,
        -1,
        &monitored_delete_stmt,
        NULL);

    if (rc != SQLITE_OK) {
    fprintf(stderr,
            "Monitored delete prepare failed: %s\n",
            sqlite3_errmsg(db));

    goto fail;
    }

    /* -------------------------------------------------
     * Selected PID for monitoring - Update last_seen_ts
     * ------------------------------------------------*/  
    const char *update_last_seen_sql =
    "UPDATE pdm_monitored_process "
    "SET last_seen_ts = ? "
    "WHERE pid = ?;";

    rc = sqlite3_prepare_v2(
        db,
        update_last_seen_sql,
        -1,
        &monitored_update_last_seen_stmt,
        NULL);

    if (rc != SQLITE_OK) {
    fprintf(stderr,
            "Update last_seen prepare failed: %s\n",
            sqlite3_errmsg(db));
    goto fail;
    }

    /* -------------------------------------------------
     * Selected PID for monitoring - Disable monitoring
     * ------------------------------------------------*/
    const char *disable_monitor_sql =
    "UPDATE pdm_monitored_process "
    "SET monitoring_enabled = 0 "
    "WHERE pid = ?;";

    rc = sqlite3_prepare_v2(
        db,
        disable_monitor_sql,
        -1,
        &monitored_disable_stmt,
        NULL);

    if (rc != SQLITE_OK) {
    fprintf(stderr,
            "Disable monitor prepare failed: %s\n",
            sqlite3_errmsg(db));
    goto fail;
    }

    /* -------------------------------------------------
     * Selected PID for monitoring - Select enabled processes
     * ------------------------------------------------*/
    const char *monitored_select_sql =
    "SELECT "
    "pid, "
    "process_name, "
    "exe_path, "
    "monitor_level, "
    "monitoring_enabled, "
    "created_ts, "
    "last_seen_ts "
    "FROM pdm_monitored_process "
    "WHERE monitoring_enabled = 1;";

    rc = sqlite3_prepare_v2(
        db,
        monitored_select_sql,
        -1,
        &monitored_select_stmt,
        NULL);

    if (rc != SQLITE_OK)
    {
    fprintf(stderr,
            "Monitored select prepare failed: %s\n",
            sqlite3_errmsg(db));

    goto fail;
    }

/* -------------------------------------------------
     * Process Resource Snapshot Insert Statement
     * ------------------------------------------------*/
    const char *process_resource_insert_sql =
    "INSERT INTO pdm_process_resource_snapshot ("

    "ts,"
    "pid,"
    "rss_kb,"
    "thread_count,"
    "cpu_percent"

    ") VALUES (?, ?, ?, ?, ?);";

    rc = sqlite3_prepare_v2(
        db,
        process_resource_insert_sql,
        -1,
        &process_resource_insert_stmt,
        NULL);

    if (rc != SQLITE_OK)
    {
    fprintf(stderr,
            "Process resource insert prepare failed: %s\n",
            sqlite3_errmsg(db));

    goto fail;
    }

    /* -------------------------------------------------
     * PDM signal Insert Statement
     * ------------------------------------------------*/
    const char *signal_insert_sql =
    "INSERT INTO pdm_signal ("
    "ts,"
    "source_type,"
    "source_id,"
    "signal_type,"
    "severity,"
    "current_value,"
    "peak_value,"
    "active,"
    "message,"
    "network_direction,"
    "evidence_start_ts,"
    "evidence_end_ts"
    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);";

    rc = sqlite3_prepare_v2(
        db,
        signal_insert_sql,
        -1,
        &signal_insert_stmt,
        NULL);
    
    if (rc != SQLITE_OK)
    {
    fprintf(stderr,
            "Signal insert prepare failed: %s\n",
            sqlite3_errmsg(db));
    goto fail;
    }
    /* -------------------------------------------------
     * PDM Pattern Insert Statement
     * ------------------------------------------------*/
    const char *pattern_insert_sql =
    "INSERT INTO pdm_pattern ("
    "signals_identified, "
    "signal_provenance, "
    "sequence, "
    "cooccurrence, "
    "coexistence, "
    "cooc_start_ts, "
    "coex_start_ts, "
    "pattern_start_ts, "
    "pattern_end_ts, "
    "pattern_ts, "
    "pattern_weight"
    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);";

    rc = sqlite3_prepare_v2(
        db,
        pattern_insert_sql,
        -1,
        &pattern_insert_stmt,
        NULL);
    if (rc != SQLITE_OK)
    {
    fprintf(stderr,
            "Pattern insert prepare failed: %s\n",
            sqlite3_errmsg(db));
    goto fail;
    }

    /* -------------------------------------------------
     * PDM Interpretation Storage Statements
     * ------------------------------------------------- */
    const char *interpretation_insert_sql =
        "INSERT INTO pdm_interpretation "
        "(pattern_id, persistence_data, state, created_at) "
        "VALUES (?, ?, 1, ?);";

    rc = sqlite3_prepare_v2(db, interpretation_insert_sql, -1,
                            &interpretation_insert_stmt, NULL);
    if (rc != SQLITE_OK)
    {
        LOG_ERROR("Interpretation insert prepare failed: %s", sqlite3_errmsg(db));
        goto fail;
    }

    const char *interpretation_select_sql =
        "SELECT id, pattern_id, persistence_data, interpretation, "
        "health_dimension, mset_dimension, state, created_at, finalized_at "
        "FROM pdm_interpretation WHERE pattern_id=?;";
    rc = sqlite3_prepare_v2(db, interpretation_select_sql, -1,
                            &interpretation_select_stmt, NULL);
    if (rc != SQLITE_OK)
    {
        LOG_ERROR("Interpretation select prepare failed: %s", sqlite3_errmsg(db));
        goto fail;
    }

    const char *interpretation_text_update_sql =
        "UPDATE pdm_interpretation SET interpretation=?, "
        "state=CASE WHEN state < 2 THEN 2 ELSE state END "
        "WHERE pattern_id=? AND state < 3;";
    rc = sqlite3_prepare_v2(db, interpretation_text_update_sql, -1,
                            &interpretation_text_update_stmt, NULL);
    if (rc != SQLITE_OK)
    {
        LOG_ERROR("Interpretation text update prepare failed: %s", sqlite3_errmsg(db));
        goto fail;
    }

    const char *interpretation_health_update_sql =
        "UPDATE pdm_interpretation SET health_dimension=? "
        "WHERE pattern_id=? AND state < 3;";
    rc = sqlite3_prepare_v2(db, interpretation_health_update_sql, -1,
                            &interpretation_health_update_stmt, NULL);
    if (rc != SQLITE_OK)
    {
        LOG_ERROR("Interpretation health update prepare failed: %s", sqlite3_errmsg(db));
        goto fail;
    }

    const char *interpretation_mset_update_sql =
        "UPDATE pdm_interpretation SET mset_dimension=? "
        "WHERE pattern_id=? AND state < 3;";
    rc = sqlite3_prepare_v2(db, interpretation_mset_update_sql, -1,
                            &interpretation_mset_update_stmt, NULL);
    if (rc != SQLITE_OK)
    {
        LOG_ERROR("Interpretation M-set update prepare failed: %s", sqlite3_errmsg(db));
        goto fail;
    }

    const char *interpretation_finalize_sql =
        "UPDATE pdm_interpretation SET state=3, finalized_at=? "
        "WHERE pattern_id=? AND state < 3;";
    rc = sqlite3_prepare_v2(db, interpretation_finalize_sql, -1,
                            &interpretation_finalize_stmt, NULL);
    if (rc != SQLITE_OK)
    {
        LOG_ERROR("Interpretation finalize prepare failed: %s", sqlite3_errmsg(db));
        goto fail;
    }

    /* -------------------------------------------------
     * Active Signal Lookup select statemet
     * ------------------------------------------------*/
static const char *signal_find_active_sql =
    "SELECT "
    "id, "
    "ts, "
    "source_type, "
    "source_id, "
    "signal_type, "
    "severity, "
    "current_value, "
    "peak_value, "
    "active, "
    "message, "
    "network_direction, "
    "evidence_start_ts, "
    "evidence_end_ts "
    "FROM pdm_signal "
    "WHERE source_type=? "
    "AND source_id=? "
    "AND signal_type=? "
    "AND network_direction=? "
    "AND active=1 "
    "LIMIT 1;";

    if (sqlite3_prepare_v2(
        db,
        signal_find_active_sql,
        -1,
        &signal_find_active_stmt,
        NULL) != SQLITE_OK)

        fprintf(stderr,
        "Signal active lookup prepare failed: %s\n",
        sqlite3_errmsg(db));

    /* -------------------------------------------------
     * Active Signal Update statemet
     * ------------------------------------------------*/
static const char *signal_update_sql =
    "UPDATE pdm_signal "
    "SET "
    "severity=?, "
    "current_value=?, "
    "peak_value=?, "
    "message=?, "
    "evidence_end_ts=? "
    "WHERE id=?;";

    if (sqlite3_prepare_v2(
        db,
        signal_update_sql,
        -1,
        &signal_update_stmt,
        NULL) != SQLITE_OK)
        
        fprintf(stderr,
        "Signal update prepare failed: %s\n",
        sqlite3_errmsg(db));

    /* -------------------------------------------------
     * Cleared Signal Update statemet
     * ------------------------------------------------*/
static const char *signal_clear_sql =
    "UPDATE pdm_signal "
    "SET "
    "active = 0, "
    "cleared_ts = ? "
    "WHERE id = ?;";

if (sqlite3_prepare_v2(
        db,
        signal_clear_sql,
        -1,
        &signal_clear_stmt,
        NULL) != SQLITE_OK)
{
    fprintf(stderr,
            "Signal clear prepare failed: %s\n",
            sqlite3_errmsg(db));

    goto fail;
}

    /* -------------------------------------------------
     * Process Resource Select Statement
     * ------------------------------------------------*/

    const char *process_resource_select_sql =
    "SELECT "
    "ts, "
    "pid, "
    "rss_kb, "
    "thread_count, "
    "cpu_percent "
    "FROM pdm_process_resource_snapshot "
    "WHERE pid = ? "
    "ORDER BY ts DESC "
    "LIMIT ?;";

    rc = sqlite3_prepare_v2(
        db,
        process_resource_select_sql,
        -1,
        &process_resource_select_stmt,
        NULL);

    if (rc != SQLITE_OK)
    {
    fprintf(stderr,
            "Process resource select prepare failed: %s\n",
            sqlite3_errmsg(db));

    goto fail;
    }

    /* -----------------------------------------------------
     * CPU Delay Window Evidence Insert Statement
     * ----------------------------------------------------- */

    const char *cpu_delay_insert_sql =
        "INSERT INTO pdm_events ("

        "pid,"
        "tid,"
        "ts,"

        "source_type,"
        "event_type,"
        "state_type,"

        "cpu_delay_ns,"
        "cpu_runtime_ns,"
        "cpu_delay_max_ns,"
        "cpu_delay_event_count,"

        "window_start_ts,"
        "window_end_ts"

        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);";

    rc = sqlite3_prepare_v2(
        db,
        cpu_delay_insert_sql,
        -1,
        &cpu_delay_insert_stmt,
        NULL);

    if (rc != SQLITE_OK)
    {
        LOG_ERROR(
            "CPU delay insert prepare failed: %s",
            sqlite3_errmsg(db));

        goto fail;
    }

    /* -----------------------------------------------------
     * I/O Wait Window Evidence Insert Statement
     * ----------------------------------------------------- */

    const char *io_wait_insert_sql =
        "INSERT INTO pdm_events ("

        "pid,"
        "tid,"
        "ts,"

        "source_type,"
        "event_type,"
        "state_type,"

        "io_wait_ns,"
        "io_wait_max_ns,"
        "io_wait_event_count,"

        "window_start_ts,"
        "window_end_ts"

        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);";

    rc = sqlite3_prepare_v2(
        db,
        io_wait_insert_sql,
        -1,
        &io_wait_insert_stmt,
        NULL);

    if (rc != SQLITE_OK)
    {
        LOG_ERROR(
            "I/O wait insert prepare failed: %s",
            sqlite3_errmsg(db));

        goto fail;
    }

/* -----------------------------------------------------
 * Network Wait Window Evidence Insert Statement
 * ----------------------------------------------------- */

const char *network_wait_insert_sql =
    "INSERT OR IGNORE INTO pdm_events ("

    "pid,"
    "tid,"
    "ts,"

    "source_type,"
    "event_type,"
    "state_type,"

    "network_direction,"

    "network_wait_ns,"
    "network_wait_max_ns,"
    "network_wait_event_count,"

    "window_start_ts,"
    "window_end_ts"

    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);";

rc = sqlite3_prepare_v2(
    db,
    network_wait_insert_sql,
    -1,
    &network_wait_insert_stmt,
    NULL);

if (rc != SQLITE_OK)
{
    LOG_ERROR(
        "Network wait insert prepare failed: %s",
        sqlite3_errmsg(db));

    goto fail;
}

    /* Load the XML source-of-truth catalogue before SDK startup completes. */
    int mset_rows = pdm_mset_load(NULL);
    if (mset_rows < 0)
    {
        LOG_ERROR("M-set catalogue initialization failed");
        goto fail;
    }

    PDM_DB_RETURN(0)

fail:
    /* Release every statement and the connection created so far. The
     * recursive DB mutex remains held by this function while close runs. */
    pdm_db_close();
    PDM_DB_RETURN(-1)
}


void pdm_db_close()
{
    pdm_db_lock();
    if (insert_stmt) {
        sqlite3_finalize(insert_stmt);
        insert_stmt = NULL;
    }

    if (health_insert_stmt) {
        sqlite3_finalize(health_insert_stmt);
        health_insert_stmt = NULL;
    }

    if (monitored_insert_stmt) {
    sqlite3_finalize(monitored_insert_stmt);
    monitored_insert_stmt = NULL;
    }

    if (monitored_delete_stmt) {
    sqlite3_finalize(monitored_delete_stmt);
    monitored_delete_stmt = NULL;
    }

    if (monitored_select_stmt)
    {
    sqlite3_finalize(monitored_select_stmt);
    monitored_select_stmt = NULL;
    }

    if (process_resource_insert_stmt)
    {
    sqlite3_finalize(
            process_resource_insert_stmt);

    process_resource_insert_stmt = NULL;
    }

    if (signal_insert_stmt)
    {
    sqlite3_finalize(
            signal_insert_stmt);

    signal_insert_stmt = NULL;
    }

    if (process_resource_select_stmt)
    {
    sqlite3_finalize(
            process_resource_select_stmt);

    process_resource_select_stmt = NULL;
    }

    if (signal_find_active_stmt)
{
    sqlite3_finalize(
            signal_find_active_stmt);

    signal_find_active_stmt = NULL;
}

if (signal_update_stmt)
{
    sqlite3_finalize(
            signal_update_stmt);

    signal_update_stmt = NULL;
}

if (monitored_update_last_seen_stmt)
{
    sqlite3_finalize(
            monitored_update_last_seen_stmt);

    monitored_update_last_seen_stmt = NULL;
}

if (monitored_disable_stmt)
{
    sqlite3_finalize(
            monitored_disable_stmt);

    monitored_disable_stmt = NULL;
}

if (signal_clear_stmt)
{
    sqlite3_finalize(
            signal_clear_stmt);

    signal_clear_stmt = NULL;
}

    if (pattern_insert_stmt)
{
    sqlite3_finalize(
            pattern_insert_stmt);

    pattern_insert_stmt = NULL;
}

        if (cpu_delay_insert_stmt)
    {
        sqlite3_finalize(
            cpu_delay_insert_stmt);

        cpu_delay_insert_stmt = NULL;
    }

    if (io_wait_insert_stmt)
    {
        sqlite3_finalize(
            io_wait_insert_stmt);

        io_wait_insert_stmt = NULL;
    }

    if (network_wait_insert_stmt)
    {
        sqlite3_finalize(
            network_wait_insert_stmt);

        network_wait_insert_stmt = NULL;
    }

    if (interpretation_insert_stmt) { sqlite3_finalize(interpretation_insert_stmt); interpretation_insert_stmt = NULL; }
    if (interpretation_select_stmt) { sqlite3_finalize(interpretation_select_stmt); interpretation_select_stmt = NULL; }
    if (interpretation_text_update_stmt) { sqlite3_finalize(interpretation_text_update_stmt); interpretation_text_update_stmt = NULL; }
    if (interpretation_health_update_stmt) { sqlite3_finalize(interpretation_health_update_stmt); interpretation_health_update_stmt = NULL; }
    if (interpretation_mset_update_stmt) { sqlite3_finalize(interpretation_mset_update_stmt); interpretation_mset_update_stmt = NULL; }
    if (interpretation_finalize_stmt) { sqlite3_finalize(interpretation_finalize_stmt); interpretation_finalize_stmt = NULL; }

    if (db)
    {
        int close_rc = sqlite3_close(db);
        if (close_rc == SQLITE_OK)
        {
            db = NULL;
        }
        else
        {
            LOG_ERROR("SQLite database close failed: %s",
                      sqlite3_errstr(close_rc));
        }
    }

    pdm_db_unlock();
}

