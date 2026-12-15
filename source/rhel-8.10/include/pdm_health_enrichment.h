/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_HEALTH_ENRICHMENT_H
#define PDM_HEALTH_ENRICHMENT_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Attach nearest system health snapshot within 30 seconds of pattern_ts.
 * Missing qualifying context is a successful no-op (health_dimension stays
 * NULL). Returns 0 on success/no context, -1 on processing failure.
 */
int pdm_health_enrichment_process(int64_t pattern_id);

#ifdef __cplusplus
}
#endif

#endif /* PDM_HEALTH_ENRICHMENT_H */
