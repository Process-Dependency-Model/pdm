/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include "pdm_temporal_graph.h"

#include <stddef.h>

int pdm_temporal_graph_classify(
    const struct pdm_pattern_observation *observations,
    size_t count,
    struct pdm_temporal_edge *edges,
    size_t edge_capacity)
{
    struct pdm_signal_membership previous = {0};
    int have_previous = 0;

    if (count == 0)
        return 0;

    if (!observations || !edges || edge_capacity < count)
        return -1;

    for (size_t i = 0; i < count; ++i) {
        struct pdm_signal_membership current = {0};

        if (pdm_temporal_membership_parse(
                observations[i].signals_identified, &current) != 0) {
            pdm_temporal_membership_free(&previous);
            return -1;
        }

        edges[i].to_observation_id = observations[i].id;

        if (!have_previous) {
            edges[i].from_observation_id = 0;
            edges[i].relationship = PDM_TEMPORAL_INITIAL;
        } else {
            enum pdm_temporal_relationship rel =
                pdm_temporal_membership_relationship(&previous, &current);

            edges[i].relationship = rel;
            /*
             * Expose a source endpoint only for supported direct edges.
             * An UNRELATED transition deliberately breaks the visual chain.
             */
            edges[i].from_observation_id =
                (rel == PDM_TEMPORAL_CONTINUITY ||
                 rel == PDM_TEMPORAL_EXPANSION ||
                 rel == PDM_TEMPORAL_CONTRACTION)
                    ? observations[i - 1].id : 0;
        }

        pdm_temporal_membership_free(&previous);
        previous = current;
        have_previous = 1;
    }

    pdm_temporal_membership_free(&previous);
    return 0;
}
