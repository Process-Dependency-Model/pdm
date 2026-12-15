/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_LANGUAGE_ENGINE_H
#define PDM_LANGUAGE_ENGINE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Generate deterministic pattern + persistence interpretation for one row. */
int pdm_language_engine_process(int64_t pattern_id);

#ifdef __cplusplus
}
#endif

#endif
