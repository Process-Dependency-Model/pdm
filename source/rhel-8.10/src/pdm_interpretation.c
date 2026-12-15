/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sqlite3.h>

#include "pdm_interpretation.h"
#include "pdm_language_engine.h"
#include "pdm_health_enrichment.h"
#include "pdm_mset_relevance.h"
#include "pdm_interpretation_storage.h"
#include "pdm_storage_internal.h"
#include "pdm_log.h"

#define PDM_PERSIST_MAX_IDENTITIES 256
#define PDM_PERSIST_NAME_MAX      96
#define PDM_PERSIST_KEY_MAX       192
#define PDM_PERSIST_TEXT_MAX      PDM_INTERPRETATION_DATA_MAX

typedef struct {
    char signal[PDM_PERSIST_NAME_MAX];
    char pid[PDM_PERSIST_NAME_MAX];
    int active;
} identity_state_t;

typedef struct {
    identity_state_t items[PDM_PERSIST_MAX_IDENTITIES];
    size_t count;
} identity_set_t;

typedef struct {
    char signals[4096];
    char provenance[4096];
    char sequence[4096];
    char cooccurrence[4096];
    char coexistence[4096];
} pattern_row_t;

static void copy_sql_text(sqlite3_stmt *st, int col,
                          char *dst, size_t cap)
{
    const unsigned char *v = sqlite3_column_text(st, col);
    if (!cap) return;
    if (!v) { dst[0] = '\0'; return; }
    snprintf(dst, cap, "%s", (const char *)v);
}

static void trim(char *s)
{
    size_t n;
    while (*s == ' ' || *s == '\t') memmove(s, s + 1, strlen(s));
    n = strlen(s);
    while (n && (s[n-1] == ' ' || s[n-1] == '\t')) s[--n] = '\0';
}

/* Find/create an identity; the last event for a PID+signal wins. */
static identity_state_t *identity_get(identity_set_t *set,
                                      const char *signal,
                                      const char *pid)
{
    for (size_t i = 0; i < set->count; i++)
        if (!strcmp(set->items[i].signal, signal) &&
            !strcmp(set->items[i].pid, pid))
            return &set->items[i];

    if (set->count >= PDM_PERSIST_MAX_IDENTITIES) return NULL;
    identity_state_t *v = &set->items[set->count++];
    memset(v, 0, sizeof(*v));
    snprintf(v->signal, sizeof(v->signal), "%s", signal);
    snprintf(v->pid, sizeof(v->pid), "%s", pid);
    return v;
}

/*
 * The Pattern Engine appends signals_identified and signal_provenance
 * entries in the same loop/order:
 *   TYPE:ACTIVE,TYPE:CLEARED
 *   TYPE:[source_id],TYPE:[source_id]
 * Pair by position, and retain the final state for each PID+signal.
 */
static int parse_identities(const pattern_row_t *row, identity_set_t *out)
{
    char identified[sizeof(row->signals)];
    char provenance[sizeof(row->provenance)];
    char *isave = NULL, *psave = NULL;
    char *itok, *ptok;

    memset(out, 0, sizeof(*out));
    snprintf(identified, sizeof(identified), "%s", row->signals);
    snprintf(provenance, sizeof(provenance), "%s", row->provenance);

    itok = strtok_r(identified, ",", &isave);
    ptok = strtok_r(provenance, ",", &psave);

    while (itok && ptok) {
        char *istate = strchr(itok, ':');
        char *open = strchr(ptok, '[');
        char *close = open ? strchr(open + 1, ']') : NULL;
        char signal[PDM_PERSIST_NAME_MAX];
        char pid[PDM_PERSIST_NAME_MAX];
        identity_state_t *entry;
        size_t n;

        if (!istate || !open || !close) {
            LOG_ERROR("Malformed pattern provenance/identified pair");
            return -1;
        }

        *istate++ = '\0';
        *close = '\0';
        snprintf(signal, sizeof(signal), "%s", itok);
        snprintf(pid, sizeof(pid), "%s", open + 1);
        trim(signal);
        trim(pid);

        if (!signal[0] || !pid[0] ||
            (strcmp(istate, "ACTIVE") && strcmp(istate, "CLEARED"))) {
            LOG_ERROR("Unsupported signal entry in persisted pattern");
            return -1;
        }

        /* Ensure provenance and identified entries refer to same signal. */
        char *pcolon = strchr(ptok, ':');
        if (!pcolon) return -1;
        n = (size_t)(pcolon - ptok);
        if (strlen(signal) != n || strncmp(signal, ptok, n) != 0) {
            LOG_ERROR("Pattern signal/provenance entries are misaligned");
            return -1;
        }

        entry = identity_get(out, signal, pid);
        if (!entry) {
            LOG_ERROR("Pattern exceeds persistence identity capacity");
            return -1;
        }
        entry->active = !strcmp(istate, "ACTIVE");

        itok = strtok_r(NULL, ",", &isave);
        ptok = strtok_r(NULL, ",", &psave);
    }

    if (itok || ptok) {
        LOG_ERROR("Pattern identified/provenance entry counts differ");
        return -1;
    }
    return 0;
}

static int load_pattern(int64_t pattern_id, pattern_row_t *row)
{
    sqlite3_stmt *st = NULL;
    const char *sql =
        "SELECT signals_identified, signal_provenance, "
        "COALESCE(sequence,''), COALESCE(cooccurrence,''), "
        "COALESCE(coexistence,'') "
        "FROM pdm_pattern WHERE id=?;";

    int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    if (rc != SQLITE_OK) goto fail;
    sqlite3_bind_int64(st, 1, pattern_id);
    rc = sqlite3_step(st);
    if (rc != SQLITE_ROW) {
        sqlite3_finalize(st);
        if (rc == SQLITE_DONE) {
            LOG_ERROR("Pattern %lld not found", (long long)pattern_id);
            return -1;
        }
        goto fail;
    }

    copy_sql_text(st, 0, row->signals, sizeof(row->signals));
    copy_sql_text(st, 1, row->provenance, sizeof(row->provenance));
    copy_sql_text(st, 2, row->sequence, sizeof(row->sequence));
    copy_sql_text(st, 3, row->cooccurrence, sizeof(row->cooccurrence));
    copy_sql_text(st, 4, row->coexistence, sizeof(row->coexistence));
    sqlite3_finalize(st);
    return 0;

fail:
    LOG_ERROR("Pattern lookup failed: %s", sqlite3_errmsg(db));
    if (st) sqlite3_finalize(st);
    return -1;
}

/*
 * V1 environmental identity:
 * - identity is the set of distinct signal types in signals_identified
 * - ordering, ACTIVE/CLEARED state, PID attribution, and pattern primitives
 *   do not participate
 * - duplicate signal types are normalized to one membership entry
 *
 * This is a derived comparison only; persisted observation values remain intact.
 */
static int collect_signal_membership(const pattern_row_t *row,
                                     char members[PDM_PERSIST_MAX_IDENTITIES]
                                                    [PDM_PERSIST_NAME_MAX],
                                     size_t *count)
{
    char buf[sizeof(row->signals)];
    char *save = NULL;
    char *tok;
    *count = 0;
    snprintf(buf, sizeof(buf), "%s", row->signals);
    tok = strtok_r(buf, ",", &save);
    while (tok) {
        char *colon = strchr(tok, ':');
        char signal[PDM_PERSIST_NAME_MAX];
        size_t n;
        if (!colon) return -1;
        n = (size_t)(colon - tok);
        if (n == 0 || n >= sizeof(signal)) return -1;
        memcpy(signal, tok, n);
        signal[n] = '\0';
        trim(signal);
        if (!signal[0]) return -1;
        int exists = 0;
        for (size_t i = 0; i < *count; ++i)
            if (!strcmp(members[i], signal)) { exists = 1; break; }
        if (!exists) {
            if (*count >= PDM_PERSIST_MAX_IDENTITIES) return -1;
            snprintf(members[*count], PDM_PERSIST_NAME_MAX, "%s", signal);
            (*count)++;
        }
        tok = strtok_r(NULL, ",", &save);
    }
    /* Insertion sort produces a canonical ordering without changing source. */
    for (size_t i = 1; i < *count; ++i) {
        char key[PDM_PERSIST_NAME_MAX];
        snprintf(key, sizeof(key), "%s", members[i]);
        size_t j = i;
        while (j > 0 && strcmp(members[j - 1], key) > 0) {
            snprintf(members[j], PDM_PERSIST_NAME_MAX, "%s", members[j - 1]);
            --j;
        }
        snprintf(members[j], PDM_PERSIST_NAME_MAX, "%s", key);
    }
    return 0;
}

static int same_environmental_pattern(const pattern_row_t *a,
                                      const pattern_row_t *b)
{
    char a_members[PDM_PERSIST_MAX_IDENTITIES][PDM_PERSIST_NAME_MAX];
    char b_members[PDM_PERSIST_MAX_IDENTITIES][PDM_PERSIST_NAME_MAX];
    size_t a_count = 0, b_count = 0;
    if (collect_signal_membership(a, a_members, &a_count) != 0 ||
        collect_signal_membership(b, b_members, &b_count) != 0)
        return 0;
    if (a_count != b_count) return 0;
    for (size_t i = 0; i < a_count; ++i)
        if (strcmp(a_members[i], b_members[i]) != 0) return 0;
    return 1;
}

static int entity_is_active(const identity_set_t *set,
                            const char *signal, const char *pid)
{
    for (size_t i = 0; i < set->count; i++)
        if (set->items[i].active &&
            !strcmp(set->items[i].signal, signal) &&
            !strcmp(set->items[i].pid, pid))
            return 1;
    return 0;
}

static int entity_count_in_pattern(const identity_set_t *set,
                                   const char *signal, const char *pid)
{
    return entity_is_active(set, signal, pid);
}

/* JSON escaping for signal names/PID tokens, which normally contain no quotes. */
static int append_json_string(char *dst, size_t cap, size_t *off,
                              const char *value)
{
    int n = snprintf(dst + *off, cap - *off, "\"");
    if (n < 0 || (size_t)n >= cap - *off) return -1;
    *off += (size_t)n;

    for (const unsigned char *p = (const unsigned char *)value; *p; ++p) {
        const char *esc = NULL;
        char tmp[8];
        if (*p == '"' || *p == '\\') {
            tmp[0] = '\\'; tmp[1] = (char)*p; tmp[2] = '\0'; esc = tmp;
        } else if (*p < 0x20) {
            snprintf(tmp, sizeof(tmp), "\\u%04x", *p); esc = tmp;
        } else {
            tmp[0] = (char)*p; tmp[1] = '\0'; esc = tmp;
        }
        n = snprintf(dst + *off, cap - *off, "%s", esc);
        if (n < 0 || (size_t)n >= cap - *off) return -1;
        *off += (size_t)n;
    }
    n = snprintf(dst + *off, cap - *off, "\"");
    if (n < 0 || (size_t)n >= cap - *off) return -1;
    *off += (size_t)n;
    return 0;
}

/*
 * Walk prior persisted pattern observations newest-first.
 * Environmental persistence follows an unbroken same-structure run among
 * observed patterns. Entity persistence follows an unbroken presence run for
 * each active PID+signal. Empty wall-clock windows create no row and do not
 * interrupt either chain.
 */
static int calculate_and_encode(int64_t pattern_id,
                                const pattern_row_t *current,
                                const identity_set_t *current_ids,
                                char *json, size_t json_cap)
{
    sqlite3_stmt *st = NULL;
    const char *sql =
        "SELECT id, signals_identified, signal_provenance, "
        "COALESCE(sequence,''), COALESCE(cooccurrence,''), "
        "COALESCE(coexistence,'') "
        "FROM pdm_pattern WHERE id < ? ORDER BY id DESC;";
    int env_count = 1;
    int entity_counts[PDM_PERSIST_MAX_IDENTITIES] = {0};
    size_t off = 0;
    int rc;

    for (size_t i = 0; i < current_ids->count; i++)
        if (current_ids->items[i].active)
            entity_counts[i] = 1;

    rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    if (rc != SQLITE_OK) goto fail;
    sqlite3_bind_int64(st, 1, pattern_id);

    int env_open = 1;
    int *entity_open = calloc(current_ids->count ? current_ids->count : 1,
                              sizeof(int));
    if (!entity_open) { sqlite3_finalize(st); return -1; }
    for (size_t i = 0; i < current_ids->count; i++)
        entity_open[i] = current_ids->items[i].active;

    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        pattern_row_t prev;
        identity_set_t prev_ids;
        memset(&prev, 0, sizeof(prev));
        copy_sql_text(st, 1, prev.signals, sizeof(prev.signals));
        copy_sql_text(st, 2, prev.provenance, sizeof(prev.provenance));
        copy_sql_text(st, 3, prev.sequence, sizeof(prev.sequence));
        copy_sql_text(st, 4, prev.cooccurrence, sizeof(prev.cooccurrence));
        copy_sql_text(st, 5, prev.coexistence, sizeof(prev.coexistence));

        if (env_open) {
            if (same_environmental_pattern(current, &prev))
                env_count++;
            else
                env_open = 0;
        }

        int parsed = parse_identities(&prev, &prev_ids);
        if (parsed != 0) {
            free(entity_open);
            sqlite3_finalize(st);
            return -1;
        }

        for (size_t i = 0; i < current_ids->count; i++) {
            const identity_state_t *id = &current_ids->items[i];
            if (!entity_open[i]) continue;
            if (id->active &&
                entity_count_in_pattern(&prev_ids, id->signal, id->pid)) {
                entity_counts[i]++;
            } else {
                entity_open[i] = 0;
            }
        }

        int any_open = env_open;
        for (size_t i = 0; i < current_ids->count; i++)
            if (entity_open[i]) any_open = 1;
        if (!any_open) break;
    }

    if (rc != SQLITE_DONE && rc != SQLITE_ROW) {
        free(entity_open);
        goto fail;
    }
    free(entity_open);
    sqlite3_finalize(st);
    st = NULL;

    int n = snprintf(json, json_cap,
                     "{\"environmental\":{\"count\":%d,\"persistent\":%s},"
                     "\"entities\":[",
                     env_count, env_count >= 2 ? "true" : "false");
    if (n < 0 || (size_t)n >= json_cap) return -1;
    off = (size_t)n;

    int emitted = 0;
    for (size_t i = 0; i < current_ids->count; i++) {
        const identity_state_t *id = &current_ids->items[i];
        if (!id->active) continue;
        if (emitted++) {
            n = snprintf(json + off, json_cap - off, ",");
            if (n < 0 || (size_t)n >= json_cap - off) return -1;
            off += (size_t)n;
        }
        n = snprintf(json + off, json_cap - off, "{\"signal\":");
        if (n < 0 || (size_t)n >= json_cap - off) return -1;
        off += (size_t)n;
        if (append_json_string(json, json_cap, &off, id->signal) != 0)
            return -1;
        n = snprintf(json + off, json_cap - off, ",\"pid\":");
        if (n < 0 || (size_t)n >= json_cap - off) return -1;
        off += (size_t)n;
        if (append_json_string(json, json_cap, &off, id->pid) != 0)
            return -1;
        n = snprintf(json + off, json_cap - off,
                     ",\"count\":%d,\"persistent\":%s}",
                     entity_counts[i],
                     entity_counts[i] >= 2 ? "true" : "false");
        if (n < 0 || (size_t)n >= json_cap - off) return -1;
        off += (size_t)n;
    }

    n = snprintf(json + off, json_cap - off, "]}");
    if (n < 0 || (size_t)n >= json_cap - off) return -1;
    return 0;

fail:
    LOG_ERROR("Persistence history query failed: %s", sqlite3_errmsg(db));
    if (st) sqlite3_finalize(st);
    return -1;
}

int pdm_interpretation_process(int64_t pattern_id)
{
    pdm_db_lock();
    pattern_row_t current;
    identity_set_t current_ids;
    char persistence_json[PDM_PERSIST_TEXT_MAX];

    if (!db || pattern_id <= 0) {
        LOG_ERROR("Invalid persistence processing request");
        PDM_DB_RETURN(-1)
    }

    memset(&current, 0, sizeof(current));
    if (load_pattern(pattern_id, &current) != 0)
        PDM_DB_RETURN(-1)

    if (parse_identities(&current, &current_ids) != 0)
        PDM_DB_RETURN(-1)

    if (calculate_and_encode(pattern_id, &current, &current_ids,
                             persistence_json, sizeof(persistence_json)) != 0) {
        LOG_ERROR("Failed to calculate persistence for pattern %lld",
                  (long long)pattern_id);
        PDM_DB_RETURN(-1)
    }

    if (pdm_db_insert_interpretation(pattern_id, persistence_json,
                                     (int64_t)time(NULL)) != 0) {
        LOG_ERROR("Failed to persist interpretation row for pattern %lld",
                  (long long)pattern_id);
        PDM_DB_RETURN(-1)
    }

    LOG_DEBUG("Persistence calculated for pattern_id=%lld: %s",
              (long long)pattern_id, persistence_json);

    /* Persistence data and interpretation row now exist; generate language. */
    if (pdm_language_engine_process(pattern_id) != 0) {
        LOG_ERROR("Language Engine failed for pattern_id=%lld",
                  (long long)pattern_id);
        /* Preserve the record. Enrichment remains unattempted on this path. */
        PDM_DB_RETURN(-1)
    }

    /*
     * Phase 5: attach system health context after language generation.
     * Optional enrichment failures must not prevent the remaining enrichment
     * attempts or finalization of an otherwise valid interpretation.
     */
    if (pdm_health_enrichment_process(pattern_id) != 0) {
        LOG_ERROR("Health enrichment failed for pattern_id=%lld",
                  (long long)pattern_id);
    }

    /*
     * Phase 6: attach optional Linux diagnostic knowledge references.
     * No match is valid and is represented by NULL in mset_dimension.
     */
    if (pdm_mset_relevance_process(pattern_id) != 0) {
        LOG_ERROR("M-set enrichment failed for pattern_id=%lld",
                  (long long)pattern_id);
    }

    /*
     * Finalization is the presentation-readiness boundary.
     * Downstream presentation must consume state=3 rows only.
     */
    if (pdm_db_finalize_interpretation(pattern_id,
                                        (int64_t)time(NULL)) != 0) {
        LOG_ERROR("Interpretation finalization failed for pattern_id=%lld",
                  (long long)pattern_id);
        PDM_DB_RETURN(-1)
    }

    PDM_DB_RETURN(0)
}
