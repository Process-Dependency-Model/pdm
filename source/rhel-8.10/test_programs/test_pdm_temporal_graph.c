/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include "pdm_temporal_graph.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void set_obs(struct pdm_pattern_observation *o, int64_t id,
                    uint64_t ts, const char *signals)
{
    memset(o, 0, sizeof(*o));
    o->id = id;
    o->pattern_ts = ts;
    snprintf(o->signals_identified, sizeof(o->signals_identified), "%s", signals);
}

int main(void)
{
    struct pdm_pattern_observation obs[6];
    struct pdm_temporal_edge edges[6];

    set_obs(&obs[0], 10, 100, "FUTEX_BLOCK:ACTIVE");
    set_obs(&obs[1], 11, 200, "FUTEX_BLOCK:ACTIVE");
    set_obs(&obs[2], 12, 300,
            "FUTEX_BLOCK:ACTIVE,CPU_SATURATION:ACTIVE,CPU_SATURATION:ACTIVE");
    set_obs(&obs[3], 13, 400, "CPU_SATURATION:ACTIVE");
    set_obs(&obs[4], 14, 500, "IO_STALL:ACTIVE");
    set_obs(&obs[5], 15, 600, "CPU_SATURATION:ACTIVE,FUTEX_BLOCK:ACTIVE");

    assert(pdm_temporal_graph_classify(obs, 6, edges, 6) == 0);

    assert(edges[0].relationship == PDM_TEMPORAL_INITIAL);
    assert(edges[0].from_observation_id == 0);

    assert(edges[1].relationship == PDM_TEMPORAL_CONTINUITY);
    assert(edges[1].from_observation_id == 10);

    assert(edges[2].relationship == PDM_TEMPORAL_EXPANSION);
    assert(edges[2].from_observation_id == 11);

    assert(edges[3].relationship == PDM_TEMPORAL_CONTRACTION);
    assert(edges[3].from_observation_id == 12);

    assert(edges[4].relationship == PDM_TEMPORAL_UNRELATED);
    assert(edges[4].from_observation_id == 0);

    /* Compare only to immediate prior observation (IO_STALL), not older match. */
    assert(edges[5].relationship == PDM_TEMPORAL_UNRELATED);
    assert(edges[5].from_observation_id == 0);

    assert(pdm_temporal_graph_classify(NULL, 0, NULL, 0) == 0);
    assert(pdm_temporal_graph_classify(obs, 2, edges, 1) == -1);

    puts("temporal graph classification tests: PASS");
    return 0;
}
