/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_TEMPORAL_GRAPH_H
#define PDM_TEMPORAL_GRAPH_H

#include <stddef.h>
#include <stdint.h>
#include "pdm_storage_query.h"
#include "pdm_temporal_membership.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Derived relationship for one persisted observation.
 * INITIAL: first observation in supplied history.
 * UNRELATED: the immediately preceding observation exists but no supported
 * structural relationship applies.
 *
 * The source observation remains authoritative for raw membership/provenance.
 * These relationships are derived in memory and are not persisted.
 */
struct pdm_temporal_edge {
    int64_t from_observation_id; /* 0 when relationship is INITIAL/UNRELATED */
    int64_t to_observation_id;
    enum pdm_temporal_relationship relationship;
};

/*
 * Classify adjacent observations in chronological input order.
 *
 * Preconditions:
 * - observations are ordered by pattern_ts ASC, then id ASC (as returned by
 *   pdm_db_get_pattern_observations).
 * - count does not exceed the number of initialized observation records.
 * - edges has capacity >= count when count > 0.
 *
 * Output:
 * - one edge record per observation
 * - first edge is INITIAL
 * - each later edge compares ONLY with its immediate predecessor
 * - UNRELATED has from_observation_id=0; do not draw an edge for it
 *
 * Returns 0 on success, -1 on invalid arguments or malformed serialized
 * signal membership. On failure, edge contents are unspecified.
 */
int pdm_temporal_graph_classify(
    const struct pdm_pattern_observation *observations,
    size_t count,
    struct pdm_temporal_edge *edges,
    size_t edge_capacity);

#ifdef __cplusplus
}
#endif

#endif
