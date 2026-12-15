/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <stdint.h>
typedef struct { char signals[4096]; } pattern_row_t;
/*
 * V1 environmental identity:
 * Same logical pattern iff the set of signal TYPES is identical.
 * Ordering, ACTIVE/CLEARED state, PID attribution, and relationship encoding
 * are intentionally excluded. Original persisted fields remain untouched.
 */
#define PDM_IDENTITY_SIGNAL_MAX 128
#define PDM_IDENTITY_NAME_MAX   96

typedef struct {
    char names[PDM_IDENTITY_SIGNAL_MAX][PDM_IDENTITY_NAME_MAX];
    size_t count;
} signal_membership_t;

static void trim_token(char *s)
{
    size_t n;
    while (*s == ' ' || *s == '\t') memmove(s, s + 1, strlen(s));
    n = strlen(s);
    while (n && (s[n-1] == ' ' || s[n-1] == '\t')) s[--n] = '\0';
}

static int compare_names(const void *a, const void *b)
{
    return strcmp((const char *)a, (const char *)b);
}

static int build_signal_membership(const char *identified,
                                   signal_membership_t *out)
{
    char copy[4096];
    char *save = NULL;
    char *tok;

    if (!identified || !out || strlen(identified) >= sizeof(copy)) return -1;
    memset(out, 0, sizeof(*out));
    snprintf(copy, sizeof(copy), "%s", identified);
    tok = strtok_r(copy, ",", &save);
    while (tok) {
        char *state = strchr(tok, ':');
        char name[PDM_IDENTITY_NAME_MAX];
        size_t n;
        if (!state) return -1;
        n = (size_t)(state - tok);
        if (!n || n >= sizeof(name)) return -1;
        memcpy(name, tok, n); name[n] = '\0'; trim_token(name);
        if (!name[0]) return -1;
        int duplicate = 0;
        for (size_t i = 0; i < out->count; i++)
            if (strcmp(out->names[i], name) == 0) { duplicate = 1; break; }
        if (!duplicate) {
            if (out->count >= PDM_IDENTITY_SIGNAL_MAX) return -1;
            snprintf(out->names[out->count++], PDM_IDENTITY_NAME_MAX, "%s", name);
        }
        tok = strtok_r(NULL, ",", &save);
    }
    qsort(out->names, out->count, sizeof(out->names[0]), compare_names);
    return 0;
}

static int same_environmental_pattern(const pattern_row_t *a,
                                      const pattern_row_t *b)
{
    signal_membership_t left, right;
    if (build_signal_membership(a->signals, &left) != 0 ||
        build_signal_membership(b->signals, &right) != 0)
        return 0;
    if (left.count != right.count) return 0;
    for (size_t i = 0; i < left.count; i++)
        if (strcmp(left.names[i], right.names[i]) != 0) return 0;
    return 1;
}

int main(void) {
 pattern_row_t a={"MEMORY_GROWTH:ACTIVE,CPU_STARVATION:CLEARED"};
 pattern_row_t b={"CPU_STARVATION:ACTIVE,MEMORY_GROWTH:CLEARED"};
 pattern_row_t c={"CPU_STARVATION:ACTIVE,IO_STALL:ACTIVE,MEMORY_GROWTH:ACTIVE"};
 pattern_row_t d={"MEMORY_GROWTH:ACTIVE,MEMORY_GROWTH:CLEARED"};
 pattern_row_t e={"MEMORY_GROWTH:ACTIVE"};
 if (!same_environmental_pattern(&a,&b)) return 1;
 if (same_environmental_pattern(&a,&c)) return 2;
 if (!same_environmental_pattern(&d,&e)) return 3; /* duplicate type normalized */
 if (same_environmental_pattern(&a,&e)) return 4;
 puts("PASS: ordering/state ignored; membership difference detected; duplicate type normalized");
 return 0;
}
