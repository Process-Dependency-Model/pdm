/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#define _POSIX_C_SOURCE 200809L
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sqlite3.h>

#include "pdm_language_engine.h"
#include "pdm_interpretation_storage.h"
#include "pdm_storage_internal.h"
#define LOG_ERROR(...) do { fprintf(stderr, __VA_ARGS__); fputc('\n', stderr); } while (0)
#define LOG_DEBUG(...) do { } while (0)

#define LE_TEXT_MAX  PDM_INTERPRETATION_TEXT_MAX
#define LE_FIELD_MAX 4096
#define LE_SIGNAL_MAX 64

typedef struct {
    char name[96];
    char state[16];
} signal_t;

static const char *signal_label(const char *s)
{
    if (!strcmp(s, "MEMORY_GROWTH")) return "memory growth";
    if (!strcmp(s, "THREAD_GROWTH")) return "thread growth";
    if (!strcmp(s, "FUTEX_BLOCK")) return "FUTEX blocking";
    if (!strcmp(s, "CPU_STARVATION")) return "CPU starvation";
    if (!strcmp(s, "IO_STALL")) return "I/O stall";
    if (!strcmp(s, "NETWORK_WAIT")) return "network wait";
    if (!strcmp(s, "CPU_SATURATION")) return "CPU saturation";
    return NULL; /* Unknown identifiers are not silently reinterpreted. */
}

static void copy_text(sqlite3_stmt *st, int col, char *dst, size_t cap)
{
    const unsigned char *p = sqlite3_column_text(st, col);
    if (!cap) return;
    if (!p) { dst[0] = '\0'; return; }
    snprintf(dst, cap, "%s", (const char *)p);
}

static char *trim_ws(char *s)
{
    while (isspace((unsigned char)*s)) s++;
    size_t n = strlen(s);
    while (n && isspace((unsigned char)s[n-1])) s[--n] = '\0';
    return s;
}

/* Parse TYPE:STATE,TYPE:STATE. The format is emitted by Pattern Engine. */
static int parse_signals(const char *encoded, signal_t *out, size_t cap,
                         size_t *out_count)
{
    char tmp[LE_FIELD_MAX];
    char *save = NULL, *tok;
    *out_count = 0;
    if (!encoded || strlen(encoded) >= sizeof(tmp)) return -1;
    snprintf(tmp, sizeof(tmp), "%s", encoded);
    tok = strtok_r(tmp, ",", &save);
    while (tok) {
        char *colon = strchr(tok, ':');
        if (!colon || *out_count >= cap) return -1;
        *colon++ = '\0';
        char *name = trim_ws(tok);
        char *state = trim_ws(colon);
        if (!signal_label(name) ||
            (strcmp(state, "ACTIVE") && strcmp(state, "CLEARED")))
            return -1;
        snprintf(out[*out_count].name, sizeof(out[*out_count].name), "%s", name);
        snprintf(out[*out_count].state, sizeof(out[*out_count].state), "%s", state);
        (*out_count)++;
        tok = strtok_r(NULL, ",", &save);
    }
    return *out_count ? 0 : -1;
}

static const char *find_state(const signal_t *signals, size_t n, const char *name)
{
    for (size_t i=0; i<n; i++)
        if (!strcmp(signals[i].name, name)) return signals[i].state;
    return "UNKNOWN";
}

/* Render a group as e.g. "FUTEX blocking (active) and CPU starvation (active)". */
static int append_group(char *dst, size_t cap, size_t *off,
                        const char *group, const signal_t *states, size_t state_n)
{
    char tmp[LE_FIELD_MAX];
    char seen[LE_SIGNAL_MAX][96];
    size_t seen_n = 0;
    char *p, *save = NULL, *tok;
    int count = 0;

    if (strlen(group) >= sizeof(tmp)) return -1;
    snprintf(tmp, sizeof(tmp), "%s", group);
    p = tmp;
    while (*p == '[' || *p == ']' || isspace((unsigned char)*p)) p++;
    tok = strtok_r(p, ",]", &save);

    while (tok) {
        char *name = trim_ws(tok);
        const char *label = signal_label(name);
        const char *state = find_state(states, state_n, name);
        int duplicate = 0, n;

        if (!label) return -1;
        for (size_t i = 0; i < seen_n; i++) {
            if (!strcmp(seen[i], name)) {
                duplicate = 1;
                break;
            }
        }

        if (!duplicate) {
            if (seen_n >= LE_SIGNAL_MAX) return -1;
            snprintf(seen[seen_n++], sizeof(seen[0]), "%s", name);
            n = snprintf(dst + *off, cap - *off, "%s%s (%s)",
                         count ? (count == 1 ? " and " : ", ") : "",
                         label,
                         !strcmp(state, "ACTIVE") ? "active" :
                         !strcmp(state, "CLEARED") ? "cleared" :
                         "state unavailable");
            if (n < 0 || (size_t)n >= cap - *off) return -1;
            *off += (size_t)n;
            count++;
        }
        tok = strtok_r(NULL, ",]", &save);
    }
    return count ? 0 : -1;
}

/* Sequence format: [A,B]>[C]. Co-occurrence fallback: A,B. */
static int build_pattern_sentence(const char *sequence, const char *cooc,
                                  const signal_t *states, size_t state_n,
                                  char *out, size_t cap)
{
    size_t off=0;
    if (sequence && sequence[0]) {
        char tmp[LE_FIELD_MAX], *cursor, *next;
        if (strlen(sequence)>=sizeof(tmp)) return -1;
        snprintf(tmp,sizeof(tmp),"%s",sequence);
        cursor=tmp;
        while ((next=strchr(cursor,'>')) != NULL) {
            *next='\0';
            if (off && off+16<cap) {
                int n=snprintf(out+off,cap-off,", followed by ");
                if(n<0 || (size_t)n>=cap-off) return -1;
                off+=(size_t)n;
            }
            if (append_group(out,cap,&off,cursor,states,state_n)!=0) return -1;
            cursor=next+1;
        }
        if (off) {
            int n=snprintf(out+off,cap-off,", followed by ");
            if(n<0 || (size_t)n>=cap-off) return -1;
            off+=(size_t)n;
        }
        if (append_group(out,cap,&off,cursor,states,state_n)!=0) return -1;
        if (snprintf(out+off,cap-off," were observed during this observation window.") >= (int)(cap-off))
            return -1;
        return 0;
    }

    /* Co-occurrence stores a comma-separated signal group. */
    if (cooc && cooc[0]) {
        char tmp[LE_FIELD_MAX];
        size_t count=0;
        if(strlen(cooc)>=sizeof(tmp)) return -1;
        snprintf(tmp,sizeof(tmp),"%s",cooc);
        char *save=NULL,*tok=strtok_r(tmp,",;",&save);
        while(tok) {
            char *name=trim_ws(tok);
            const char *label=signal_label(name);
            if(!label) return -1;
            int n=snprintf(out+off,cap-off,"%s%s (%s)",
                count ? (count==1 ? " and " : ", ") : "",
                label,
                !strcmp(find_state(states,state_n,name),"ACTIVE") ? "active" :
                !strcmp(find_state(states,state_n,name),"CLEARED") ? "cleared" :
                "state unavailable");
            if(n<0 || (size_t)n>=cap-off) return -1;
            off+=(size_t)n; count++;
            tok=strtok_r(NULL,",;",&save);
        }
        if(count==1) {
            if(snprintf(out+off,cap-off," was observed during this observation window.") >= (int)(cap-off)) return -1;
        } else if(count>1) {
            if(snprintf(out+off,cap-off," were observed together during this observation window.") >= (int)(cap-off)) return -1;
        } else return -1;
        return 0;
    }

    /* Pattern without temporal primitive: describe each signal state. */
    if(state_n==1) {
        const char *label=signal_label(states[0].name);
        int n=snprintf(out,cap,"%s (%s) was observed during this observation window.",
            label, !strcmp(states[0].state,"ACTIVE")?"active":"cleared");
        return n<0 || (size_t)n>=cap ? -1 : 0;
    }
    return -1;
}

/*
 * Persistence JSON emitted by pdm_persistence.c:
 * {"environmental":{"count":N,"persistent":...},
 *  "entities":[{"signal":"...","pid":"...","count":N,...},...]}
 *
 * Read the known scalar/object fields without adding a JSON dependency.
 * The parser is intentionally bounded and rejects malformed values.
 */
static int json_int_after(const char *from, const char *key, int *value)
{
    char needle[80];
    const char *p;
    snprintf(needle,sizeof(needle),"\"%s\":",key);
    p=strstr(from,needle);
    if(!p) return -1;
    p+=strlen(needle);
    while(isspace((unsigned char)*p)) p++;
    if(!isdigit((unsigned char)*p)) return -1;
    long v=strtol(p,(char **)&p,10);
    if(v<1 || v>2147483647L) return -1;
    *value=(int)v;
    return 0;
}

/*
 * Persistence JSON:
 * {"environmental":{"count":N,"persistent":...},
 *  "entities":[{"signal":"...","pid":"...","count":N,...},...]}
 *
 * Group entities by (signal, persistence count), counting distinct PIDs.
 * This keeps same-signal process multiplicity out of the pattern sentence
 * while preserving per-process persistence differences.
 */
#define LE_ENTITY_MAX 256

typedef struct {
    char signal[96];
    char count_text[24];
    int count;
    char pids[LE_ENTITY_MAX][48];
    size_t pid_n;
} persistence_group_t;

static int json_string_field(const char *obj, const char *key,
                             char *out, size_t out_cap)
{
    char needle[80];
    const char *p, *end;
    int n = snprintf(needle, sizeof(needle), "\"%s\":\"", key);
    if (n < 0 || (size_t)n >= sizeof(needle)) return -1;
    p = strstr(obj, needle);
    if (!p) return -1;
    p += strlen(needle);
    end = strchr(p, '"');
    if (!end || (size_t)(end - p) >= out_cap) return -1;
    memcpy(out, p, (size_t)(end - p));
    out[end - p] = '\0';
    return out[0] ? 0 : -1;
}

static int append_persistence(const char *json, char *out, size_t cap,
                              size_t *off)
{
    const char *env = strstr(json, "\"environmental\":{");
    const char *entities = strstr(json, "\"entities\":[");
    persistence_group_t groups[LE_ENTITY_MAX] = {0};
    size_t group_n = 0;
    int env_count;

    if (!env || !entities ||
        json_int_after(env, "count", &env_count) != 0)
        return -1;

    int n;
    if (env_count > 1) {
        n = snprintf(out + *off, cap - *off,
            " The pattern has been observed across %d observation windows among monitored processes.",
            env_count);
    } else {
        n = snprintf(out + *off, cap - *off,
            " The pattern has been observed among monitored processes.");
    }
    if (n < 0 || (size_t)n >= cap - *off) return -1;
    *off += (size_t)n;

    const char *p = strchr(entities, '[');
    if (!p) return -1;
    p++;

    while (*p && *p != ']') {
        const char *end = strchr(p, '}');
        if (!end) return -1;
        size_t len = (size_t)(end - p + 1);
        char obj[513], sig[96], pid[48];
        int count;

        if (len > 512) return -1;
        memcpy(obj, p, len);
        obj[len] = '\0';

        if (json_string_field(obj, "signal", sig, sizeof(sig)) != 0 ||
            json_string_field(obj, "pid", pid, sizeof(pid)) != 0 ||
            !signal_label(sig) ||
            json_int_after(obj, "count", &count) != 0)
            return -1;

        size_t gi;
        for (gi = 0; gi < group_n; gi++) {
            if (groups[gi].count == count &&
                !strcmp(groups[gi].signal, sig))
                break;
        }
        if (gi == group_n) {
            if (group_n >= LE_ENTITY_MAX) return -1;
            snprintf(groups[gi].signal, sizeof(groups[gi].signal), "%s", sig);
            groups[gi].count = count;
            group_n++;
        }

        persistence_group_t *g = &groups[gi];
        int duplicate_pid = 0;
        for (size_t k = 0; k < g->pid_n; k++) {
            if (!strcmp(g->pids[k], pid)) {
                duplicate_pid = 1;
                break;
            }
        }
        if (!duplicate_pid) {
            if (g->pid_n >= LE_ENTITY_MAX) return -1;
            snprintf(g->pids[g->pid_n++], sizeof(g->pids[0]), "%s", pid);
        }

        p = end + 1;
        while (*p == ',' || isspace((unsigned char)*p)) p++;
    }

    for (size_t i = 0; i < group_n; i++) {
        const persistence_group_t *g = &groups[i];
        const char *label = signal_label(g->signal);

        if (g->count > 1 && g->pid_n > 1) {
            n = snprintf(out + *off, cap - *off,
                " %s has been observed across %d observation windows for each of %zu monitored processes.",
                label, g->count, g->pid_n);
        } else if (g->count > 1) {
            n = snprintf(out + *off, cap - *off,
                " %s has been observed across %d observation windows for the same process.",
                label, g->count);
        } else if (g->pid_n > 1) {
            n = snprintf(out + *off, cap - *off,
                " %s has been observed for each of %zu monitored processes.",
                label, g->pid_n);
        } else {
            n = snprintf(out + *off, cap - *off,
                " %s has been observed for the same process.",
                label);
        }
        if (n < 0 || (size_t)n >= cap - *off) return -1;
        *off += (size_t)n;
    }

    return 0;
}

int pdm_language_engine_process(int64_t pattern_id)
{
    pdm_db_lock();
    sqlite3_stmt *st=NULL;
    char identified[LE_FIELD_MAX], sequence[LE_FIELD_MAX], cooc[LE_FIELD_MAX];
    char persistence[PDM_INTERPRETATION_DATA_MAX];
    signal_t signals[LE_SIGNAL_MAX];
    size_t signal_n=0, off=0;
    char text[LE_TEXT_MAX];
    int rc, result=-1;

    if(!db || pattern_id<=0) PDM_DB_RETURN(-1)
    const char *sql=
        "SELECT p.signals_identified, COALESCE(p.sequence,''), "
        "COALESCE(p.cooccurrence,''), i.persistence_data "
        "FROM pdm_pattern p JOIN pdm_interpretation i ON i.pattern_id=p.id "
        "WHERE p.id=?;";
    rc=sqlite3_prepare_v2(db,sql,-1,&st,NULL);
    if(rc!=SQLITE_OK) goto done;
    sqlite3_bind_int64(st,1,pattern_id);
    rc=sqlite3_step(st);
    if(rc!=SQLITE_ROW) goto done;
    copy_text(st,0,identified,sizeof(identified));
    copy_text(st,1,sequence,sizeof(sequence));
    copy_text(st,2,cooc,sizeof(cooc));
    copy_text(st,3,persistence,sizeof(persistence));
    sqlite3_finalize(st); st=NULL;

    if(parse_signals(identified,signals,LE_SIGNAL_MAX,&signal_n)!=0) {
        LOG_ERROR("Language Engine: unsupported/malformed signal list for pattern %lld",
                  (long long)pattern_id);
        PDM_DB_RETURN(-1)
    }
    if(build_pattern_sentence(sequence,cooc,signals,signal_n,text,sizeof(text))!=0) {
        LOG_ERROR("Language Engine: unable to interpret pattern %lld",
                  (long long)pattern_id);
        PDM_DB_RETURN(-1)
    }
    off=strlen(text);
    if(append_persistence(persistence,text,sizeof(text),&off)!=0) {
        LOG_ERROR("Language Engine: invalid persistence data for pattern %lld",
                  (long long)pattern_id);
        PDM_DB_RETURN(-1)
    }
    if(pdm_db_update_interpretation_text(pattern_id,text)!=0) PDM_DB_RETURN(-1)
    LOG_DEBUG("Language Engine generated interpretation for pattern_id=%lld",
              (long long)pattern_id);
    result=0;

done:
    if(st) sqlite3_finalize(st);
    if(rc!=SQLITE_ROW) {
        LOG_ERROR("Language Engine: pattern/interpretation lookup failed for %lld",
                  (long long)pattern_id);
        PDM_DB_RETURN(-1)
    }
    PDM_DB_RETURN(result)
}
