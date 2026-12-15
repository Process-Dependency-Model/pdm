/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include "pdm_temporal_membership.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

static char *trim_in_place(char *s)
{
    char *end;
    while (*s && isspace((unsigned char)*s)) ++s;
    if (*s == '\0') return s;
    end = s + strlen(s) - 1;
    while (end > s && isspace((unsigned char)*end)) --end;
    end[1] = '\0';
    return s;
}

static int cmp_strings(const void *a, const void *b)
{
    const char *const *sa = (const char *const *)a;
    const char *const *sb = (const char *const *)b;
    return strcmp(*sa, *sb);
}

void pdm_temporal_membership_free(struct pdm_signal_membership *m)
{
    size_t i;
    if (!m) return;
    for (i = 0; i < m->count; ++i) free(m->signal_types[i]);
    free(m->signal_types);
    m->signal_types = NULL;
    m->count = 0;
}

int pdm_temporal_membership_parse(
    const char *serialized,
    struct pdm_signal_membership *out)
{
    char *copy = NULL, *cursor, *token;
    size_t n = 0, cap = 0;
    char **items = NULL;

    if (!out || !serialized) return -1;
    out->signal_types = NULL;
    out->count = 0;

    copy = strdup(serialized);
    if (!copy) return -1;

    cursor = copy;
    while ((token = strsep(&cursor, ",")) != NULL) {
        char *entry = trim_in_place(token);
        char *colon, *name;
        size_t name_len;
        char *owned;

        /* Ignore empty tokens, but reject non-empty malformed entries. */
        if (*entry == '\0') continue;

        colon = strchr(entry, ':');
        if (colon) *colon = '\0';
        name = trim_in_place(entry);
        if (*name == '\0') goto fail;

        /* Signal names must not contain whitespace or extra delimiters. */
        if (strchr(name, ',') || strchr(name, ':')) goto fail;
        for (char *p = name; *p; ++p) {
            if (isspace((unsigned char)*p)) goto fail;
        }

        name_len = strlen(name);
        owned = (char *)malloc(name_len + 1);
        if (!owned) goto fail;
        memcpy(owned, name, name_len + 1);

        if (n == cap) {
            size_t new_cap = cap ? cap * 2 : 8;
            char **grown;
            if (new_cap < cap || new_cap > ((size_t)-1) / sizeof(*items)) {
                free(owned);
                goto fail;
            }
            grown = (char **)realloc(items, new_cap * sizeof(*items));
            if (!grown) {
                free(owned);
                goto fail;
            }
            items = grown;
            cap = new_cap;
        }
        items[n++] = owned;
    }

    free(copy);
    if (n == 0) {
        free(items);
        /* Empty membership is valid as a parsed value; caller decides semantics. */
        out->signal_types = NULL;
        out->count = 0;
        return 0;
    }

    qsort(items, n, sizeof(*items), cmp_strings);
    out->signal_types = items;
    out->count = n;
    return 0;

fail:
    free(copy);
    for (size_t i = 0; i < n; ++i) free(items[i]);
    free(items);
    return -1;
}

int pdm_temporal_membership_compare(
    const struct pdm_signal_membership *a,
    const struct pdm_signal_membership *b)
{
    size_t i, common;
    int c;
    if (!a || !b) return a ? 1 : (b ? -1 : 0);
    common = a->count < b->count ? a->count : b->count;
    for (i = 0; i < common; ++i) {
        c = strcmp(a->signal_types[i], b->signal_types[i]);
        if (c) return c;
    }
    if (a->count < b->count) return -1;
    if (a->count > b->count) return 1;
    return 0;
}

/* Sorted multiset containment: does small occur with at least its multiplicities in large? */
static int is_submultiset(
    const struct pdm_signal_membership *small,
    const struct pdm_signal_membership *large)
{
    size_t i = 0, j = 0;
    while (i < small->count && j < large->count) {
        int c = strcmp(small->signal_types[i], large->signal_types[j]);
        if (c == 0) {
            ++i;
            ++j;
        } else if (c > 0) {
            ++j;
        } else {
            return 0;
        }
    }
    return i == small->count;
}

enum pdm_temporal_relationship pdm_temporal_membership_relationship(
    const struct pdm_signal_membership *previous,
    const struct pdm_signal_membership *current)
{
    if (!previous || !current) return PDM_TEMPORAL_UNRELATED;

    if (pdm_temporal_membership_compare(previous, current) == 0)
        return PDM_TEMPORAL_CONTINUITY;

    if (previous->count < current->count &&
        is_submultiset(previous, current))
        return PDM_TEMPORAL_EXPANSION;

    if (current->count < previous->count &&
        is_submultiset(current, previous))
        return PDM_TEMPORAL_CONTRACTION;

    return PDM_TEMPORAL_UNRELATED;
}
