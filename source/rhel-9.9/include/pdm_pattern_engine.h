/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_PATTERN_ENGINE_H
#define PDM_PATTERN_ENGINE_H

#ifdef __cplusplus
extern "C" {
#endif

int pdm_pattern_engine_start(void);

void pdm_pattern_engine_trigger(void);

void pdm_pattern_engine_stop(void);

#ifdef __cplusplus
}
#endif

#endif /* PDM_PATTERN_ENGINE_H */