/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_PATTERN_STORAGE_H
#define PDM_PATTERN_STORAGE_H

#include <stdint.h>

int64_t pdm_db_insert_pattern(
        const char *signals_identified,
        const char *signal_provenance,
        const char *sequence,
        const char *cooccurrence,
        const char *coexistence,
        uint64_t cooc_start_ts,
        uint64_t coex_start_ts,
        uint64_t pattern_start_ts,
        uint64_t pattern_end_ts,
        uint64_t pattern_ts,
        double pattern_weight);

#endif /* PDM_PATTERN_STORAGE_H */