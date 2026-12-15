/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_TEMPORAL_MEMBERSHIP_H
#define PDM_TEMPORAL_MEMBERSHIP_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Pattern identity is a multiset of signal types:
 * - order is ignored
 * - state is ignored
 * - PID/provenance is ignored
 * - duplicate signal types are preserved
 *
 * Input format: comma-separated SIGNAL_NAME:STATE entries.
 * Whitespace around entries is ignored.
 */

struct pdm_signal_membership {
    char **signal_types; /* sorted; duplicates retained */
    size_t count;
};

enum pdm_temporal_relationship {
    PDM_TEMPORAL_INITIAL = 0,
    PDM_TEMPORAL_CONTINUITY,
    PDM_TEMPORAL_EXPANSION,
    PDM_TEMPORAL_CONTRACTION,
    PDM_TEMPORAL_UNRELATED
};

/* Parse serialized signals into sorted canonical multiset. Returns 0 or -1. */
int pdm_temporal_membership_parse(
    const char *serialized,
    struct pdm_signal_membership *out);

/* Release memory allocated by parse; safe for a zero-initialized object. */
void pdm_temporal_membership_free(struct pdm_signal_membership *membership);

/* Compare canonical multisets: 0 equal, <0 left sorts first, >0 right sorts first. */
int pdm_temporal_membership_compare(
    const struct pdm_signal_membership *left,
    const struct pdm_signal_membership *right);

/*
 * Classify current relative to previous:
 * equal => CONTINUITY
 * strict multiset superset => EXPANSION
 * strict multiset subset => CONTRACTION
 * partial overlap or disjoint => UNRELATED
 */
enum pdm_temporal_relationship pdm_temporal_membership_relationship(
    const struct pdm_signal_membership *previous,
    const struct pdm_signal_membership *current);

#ifdef __cplusplus
}
#endif

#endif
