/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include "pdm_temporal_graph_assembler.h"
#include "pdm_temporal_membership.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static char *membership_to_string(const struct pdm_signal_membership *m)
{
    size_t bytes = 1;
    char *result, *p;

    if (!m) return NULL;
    for (size_t i = 0; i < m->count; ++i) {
        size_t len = strlen(m->signal_types[i]);
        if (len > SIZE_MAX - bytes) return NULL;
        bytes += len;
        if (i + 1 < m->count) {
            if (bytes == SIZE_MAX) return NULL;
            ++bytes;
        }
    }

    result = (char *)malloc(bytes);
    if (!result) return NULL;
    p = result;
    for (size_t i = 0; i < m->count; ++i) {
        size_t len = strlen(m->signal_types[i]);
        memcpy(p, m->signal_types[i], len);
        p += len;
        if (i + 1 < m->count) *p++ = ',';
    }
    *p = '\0';
    return result;
}

void pdm_temporal_graph_free(struct pdm_temporal_graph *graph)
{
    if (!graph) return;
    if (graph->nodes) {
        for (size_t i = 0; i < graph->node_count; ++i)
            free(graph->nodes[i].canonical_identity);
    }
    free(graph->nodes);
    free(graph->links);
    graph->nodes = NULL;
    graph->node_count = 0;
    graph->links = NULL;
    graph->link_count = 0;
}

int pdm_temporal_graph_assemble(
    const struct pdm_pattern_observation *observations,
    size_t count,
    struct pdm_temporal_graph *out)
{
    struct pdm_temporal_edge *classified = NULL;
    size_t link_count = 0;

    if (!out) return -1;
    out->nodes = NULL;
    out->node_count = 0;
    out->links = NULL;
    out->link_count = 0;

    if (count == 0) return 0;
    if (!observations || count > SIZE_MAX / sizeof(*out->nodes) ||
        count > SIZE_MAX / sizeof(*classified))
        return -1;

    out->nodes = (struct pdm_temporal_graph_node *)calloc(count, sizeof(*out->nodes));
    classified = (struct pdm_temporal_edge *)calloc(count, sizeof(*classified));
    if (!out->nodes || !classified) goto fail;

    if (pdm_temporal_graph_classify(observations, count, classified, count) != 0)
        goto fail;

    out->node_count = count;
    for (size_t i = 0; i < count; ++i) {
        struct pdm_signal_membership membership = {0};

        out->nodes[i].observation = observations[i];
        out->nodes[i].relationship = classified[i].relationship;
        out->nodes[i].previous_observation_id = classified[i].from_observation_id;

        if (pdm_temporal_membership_parse(
                observations[i].signals_identified, &membership) != 0)
            goto fail;

        out->nodes[i].canonical_identity = membership_to_string(&membership);
        pdm_temporal_membership_free(&membership);
        if (!out->nodes[i].canonical_identity) goto fail;

        if (classified[i].relationship == PDM_TEMPORAL_CONTINUITY ||
            classified[i].relationship == PDM_TEMPORAL_EXPANSION ||
            classified[i].relationship == PDM_TEMPORAL_CONTRACTION)
            ++link_count;
    }

    if (link_count) {
        if (link_count > SIZE_MAX / sizeof(*out->links)) goto fail;
        out->links = (struct pdm_temporal_graph_link *)calloc(
            link_count, sizeof(*out->links));
        if (!out->links) goto fail;

        for (size_t i = 0, j = 0; i < count; ++i) {
            enum pdm_temporal_relationship rel = classified[i].relationship;
            if (rel != PDM_TEMPORAL_CONTINUITY &&
                rel != PDM_TEMPORAL_EXPANSION &&
                rel != PDM_TEMPORAL_CONTRACTION)
                continue;

            out->links[j].from_observation_id = classified[i].from_observation_id;
            out->links[j].to_observation_id = classified[i].to_observation_id;
            out->links[j].relationship = rel;
            ++j;
        }
    }

    out->link_count = link_count;
    free(classified);
    return 0;

fail:
    free(classified);
    pdm_temporal_graph_free(out);
    return -1;
}
