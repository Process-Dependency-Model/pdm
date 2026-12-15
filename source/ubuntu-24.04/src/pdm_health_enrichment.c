/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <inttypes.h>
#include <limits.h>

#include "sqlite3.h"
#include "pdm_storage_internal.h"
#include "pdm_log.h"
#include "pdm_health_enrichment.h"

#define PDM_HEALTH_MAX_OFFSET_NS (30LL * 1000LL * 1000LL * 1000LL)

/*
 * Find the nearest snapshot to this pattern's observation timestamp.
 * Tie-break: earlier snapshot. Snapshot and pattern timestamps are both
 * expected to be CLOCK_MONOTONIC nanoseconds.
 *
 * Returns:
 *   0: snapshot found within the accepted window
 *   1: no qualifying snapshot (not an error)
 *  -1: storage/processing error
 */
static int select_nearest_snapshot(
        int64_t pattern_id,
        sqlite3_int64 *pattern_ts,
        sqlite3_stmt **snapshot_stmt)
{
    sqlite3_stmt *st = NULL;
    const char *pattern_sql =
        "SELECT pattern_ts FROM pdm_pattern WHERE id=?;";
    int rc = sqlite3_prepare_v2(db, pattern_sql, -1, &st, NULL);
    if (rc != SQLITE_OK) {
        LOG_ERROR("Health enrichment: pattern query prepare failed: %s",
                  sqlite3_errmsg(db));
        return -1;
    }

    sqlite3_bind_int64(st, 1, (sqlite3_int64)pattern_id);
    rc = sqlite3_step(st);
    if (rc != SQLITE_ROW) {
        LOG_ERROR("Health enrichment: pattern_id=%lld not found",
                  (long long)pattern_id);
        sqlite3_finalize(st);
        return -1;
    }
    *pattern_ts = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);

    /*
     * Restrict candidates in SQL and sort by absolute distance.
     * Equal-distance candidates prefer the earlier snapshot.
     */
    const char *snapshot_sql =
        "SELECT ts, cpu_usage_pct, memory_usage_pct, "
        "load_avg_1, load_avg_5, load_avg_15, process_count "
        "FROM pdm_health_snapshot "
        "WHERE ts BETWEEN ? AND ? "
        "ORDER BY ABS(ts - ?), ts ASC "
        "LIMIT 1;";

    rc = sqlite3_prepare_v2(db, snapshot_sql, -1, snapshot_stmt, NULL);
    if (rc != SQLITE_OK) {
        LOG_ERROR("Health enrichment: snapshot query prepare failed: %s",
                  sqlite3_errmsg(db));
        return -1;
    }

    sqlite3_int64 low = *pattern_ts - PDM_HEALTH_MAX_OFFSET_NS;
    sqlite3_int64 high = *pattern_ts + PDM_HEALTH_MAX_OFFSET_NS;
    if (low < 0) low = 0;
    if (high < *pattern_ts) high = LLONG_MAX; /* overflow guard */

    sqlite3_bind_int64(*snapshot_stmt, 1, low);
    sqlite3_bind_int64(*snapshot_stmt, 2, high);
    sqlite3_bind_int64(*snapshot_stmt, 3, *pattern_ts);

    rc = sqlite3_step(*snapshot_stmt);
    if (rc == SQLITE_ROW)
        return 0;
    if (rc == SQLITE_DONE) {
        sqlite3_finalize(*snapshot_stmt);
        *snapshot_stmt = NULL;
        return 1;
    }

    LOG_ERROR("Health enrichment: snapshot query failed: %s",
              sqlite3_errmsg(db));
    sqlite3_finalize(*snapshot_stmt);
    *snapshot_stmt = NULL;
    return -1;
}

static int update_health_dimension(int64_t pattern_id, const char *json)
{
    sqlite3_stmt *st = NULL;
    const char *sql =
        "UPDATE pdm_interpretation SET health_dimension=? "
        "WHERE pattern_id=? AND state < 3;";

    int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    if (rc != SQLITE_OK) {
        LOG_ERROR("Health enrichment: update prepare failed: %s",
                  sqlite3_errmsg(db));
        return -1;
    }

    sqlite3_bind_text(st, 1, json, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)pattern_id);
    rc = sqlite3_step(st);

    if (rc != SQLITE_DONE) {
        LOG_ERROR("Health enrichment: update failed: %s",
                  sqlite3_errmsg(db));
        sqlite3_finalize(st);
        return -1;
    }

    int changed = sqlite3_changes(db);
    sqlite3_finalize(st);
    if (changed != 1) {
        LOG_ERROR("Health enrichment: expected one open interpretation row "
                  "for pattern_id=%lld, updated=%d",
                  (long long)pattern_id, changed);
        return -1;
    }
    return 0;
}

int pdm_health_enrichment_process(int64_t pattern_id)
{
    pdm_db_lock();
    if (!db || pattern_id <= 0) {
        LOG_ERROR("Health enrichment: invalid request");
        PDM_DB_RETURN(-1)
    }

    sqlite3_int64 pattern_ts = 0;
    sqlite3_stmt *st = NULL;
    int rc = select_nearest_snapshot(pattern_id, &pattern_ts, &st);
    if (rc == 1) {
        LOG_DEBUG("Health enrichment: no snapshot within 30 seconds "
                  "for pattern_id=%lld", (long long)pattern_id);
        PDM_DB_RETURN(0) /* Keep health_dimension NULL; absence is not failure. */
    }
    if (rc != 0)
        PDM_DB_RETURN(-1)

    sqlite3_int64 snapshot_ts = sqlite3_column_int64(st, 0);
    sqlite3_int64 delta = snapshot_ts - pattern_ts;
    sqlite3_int64 offset_ns = delta >= 0 ? delta : -delta;
    double offset_ms = (double)offset_ns / 1000000.0;

    /*
     * Preserve an unavailable CPU sample as JSON null. The collector marks
     * its first CPU reading unavailable by persisting SQLite NULL.
     */
    char json[768];
    const char *cpu_json = "null";
    char cpu_buf[64];
    if (sqlite3_column_type(st, 1) != SQLITE_NULL) {
        snprintf(cpu_buf, sizeof(cpu_buf), "%.6g",
                 sqlite3_column_double(st, 1));
        cpu_json = cpu_buf;
    }

    int n = snprintf(
        json, sizeof(json),
        "{\"snapshot_ts\":%lld,\"offset_ms\":%.3f,"
        "\"cpu_usage_pct\":%s,\"memory_usage_pct\":%.6g,"
        "\"load_avg_1\":%.6g,\"load_avg_5\":%.6g,"
        "\"load_avg_15\":%.6g,\"process_count\":%d}",
        (long long)snapshot_ts, offset_ms, cpu_json,
        sqlite3_column_double(st, 2),
        sqlite3_column_double(st, 3),
        sqlite3_column_double(st, 4),
        sqlite3_column_double(st, 5),
        sqlite3_column_int(st, 6));

    sqlite3_finalize(st);

    if (n < 0 || (size_t)n >= sizeof(json)) {
        LOG_ERROR("Health enrichment: JSON buffer overflow");
        PDM_DB_RETURN(-1)
    }

    if (update_health_dimension(pattern_id, json) != 0)
        PDM_DB_RETURN(-1)

    LOG_DEBUG("Health context enriched for pattern_id=%lld: %s",
              (long long)pattern_id, json);
    PDM_DB_RETURN(0)
}
