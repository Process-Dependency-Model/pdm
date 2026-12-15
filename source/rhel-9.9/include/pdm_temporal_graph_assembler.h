/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_TEMPORAL_GRAPH_ASSEMBLER_H
#define PDM_TEMPORAL_GRAPH_ASSEMBLER_H

#include <stddef.h>
#include <stdint.h>
#include "pdm_storage_query.h"
#include "pdm_temporal_graph.h"

#ifdef __cplusplus
extern "C" {
#endif

struct pdm_temporal_graph_node {
    struct pdm_pattern_observation observation; /* owned snapshot */
    char *canonical_identity;                   /* sorted multiset, comma-separated */
    enum pdm_temporal_relationship relationship; /* relative to immediate predecessor */
    int64_t previous_observation_id;            /* 0 when INITIAL/UNRELATED */
};

struct pdm_temporal_graph_link {
    int64_t from_observation_id;
    int64_t to_observation_id;
    enum pdm_temporal_relationship relationship; /* continuity/expansion/contraction */
};

struct pdm_temporal_graph {
    struct pdm_temporal_graph_node *nodes;
    size_t node_count;
    struct pdm_temporal_graph_link *links;
    size_t link_count;
};

/*
 * Assemble graph-ready snapshots from observations in chronological order.
 * Input must be ordered by pattern_ts ASC, then id ASC.
 * Node relationship labels include INITIAL/UNRELATED. Links are emitted only
 * for CONTINUITY/EXPANSION/CONTRACTION. The first node is INITIAL only within
 * this supplied slice; it is not proof of the first-ever observation.
 *
 * Returns 0 on success, -1 on invalid input, malformed membership, or allocation
 * failure. On failure, output is reset to an empty graph.
 */
int pdm_temporal_graph_assemble(
    const struct pdm_pattern_observation *observations,
    size_t count,
    struct pdm_temporal_graph *out);

/* Release all graph-owned allocations; safe for a zero-initialized graph. */
void pdm_temporal_graph_free(struct pdm_temporal_graph *graph);

#ifdef __cplusplus
}
#endif
#endif
