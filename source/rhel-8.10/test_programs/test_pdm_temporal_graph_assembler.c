/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include "pdm_temporal_graph_assembler.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void fill(struct pdm_pattern_observation *o, int64_t id,
                 uint64_t ts, const char *signals, const char *provenance)
{
    memset(o, 0, sizeof(*o));
    o->id = id;
    o->pattern_ts = ts;
    snprintf(o->signals_identified, sizeof(o->signals_identified), "%s", signals);
    snprintf(o->signal_provenance, sizeof(o->signal_provenance), "%s", provenance);
}

int main(void)
{
    struct pdm_pattern_observation observations[5];
    struct pdm_temporal_graph graph = {0};

    fill(&observations[0], 10, 100, "FUTEX_BLOCK:ACTIVE", "FUTEX_BLOCK:[101]");
    fill(&observations[1], 11, 200, "FUTEX_BLOCK:ACTIVE", "FUTEX_BLOCK:[202]");
    fill(&observations[2], 12, 300,
         "FUTEX_BLOCK:ACTIVE,CPU_SATURATION:ACTIVE,CPU_SATURATION:ACTIVE",
         "FUTEX_BLOCK:[202],CPU_SATURATION:[303],CPU_SATURATION:[404]");
    fill(&observations[3], 13, 400,
         "CPU_SATURATION:ACTIVE,FUTEX_BLOCK:ACTIVE",
         "CPU_SATURATION:[999],FUTEX_BLOCK:[888]");
    fill(&observations[4], 14, 500, "IO_STALL:ACTIVE", "IO_STALL:[505]");

    assert(pdm_temporal_graph_assemble(observations, 5, &graph) == 0);
    assert(graph.node_count == 5);
    /* Initial, continuity, expansion, contraction, unrelated */
    assert(graph.nodes[0].relationship == PDM_TEMPORAL_INITIAL);
    assert(graph.nodes[1].relationship == PDM_TEMPORAL_CONTINUITY);
    assert(graph.nodes[2].relationship == PDM_TEMPORAL_EXPANSION);
    assert(graph.nodes[3].relationship == PDM_TEMPORAL_CONTRACTION);
    assert(graph.nodes[4].relationship == PDM_TEMPORAL_UNRELATED);
    assert(graph.link_count == 3);
    assert(graph.nodes[0].previous_observation_id == 0);
    assert(graph.nodes[1].previous_observation_id == 10);
    assert(graph.nodes[4].previous_observation_id == 0);
    assert(strcmp(graph.nodes[2].canonical_identity,
                  "CPU_SATURATION,CPU_SATURATION,FUTEX_BLOCK") == 0);
    assert(strcmp(graph.nodes[2].observation.signal_provenance,
                  observations[2].signal_provenance) == 0);

    pdm_temporal_graph_free(&graph);
    assert(graph.nodes == NULL && graph.node_count == 0 && graph.links == NULL);

    assert(pdm_temporal_graph_assemble(NULL, 0, &graph) == 0);
    assert(graph.node_count == 0 && graph.link_count == 0);
    puts("temporal graph assembler tests: PASS");
    return 0;
}
