/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_INTERPRETATION_H
#define PDM_INTERPRETATION_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Calculate observation-driven persistence, create the interpretation row,
 * invoke the Language Engine, then attach health context for one successfully inserted pattern.
 *
 * Returns 0 on success, -1 on error. A Language Engine failure leaves the
 * pattern and persistence/interpretation record intact for later recovery.
 */
int pdm_interpretation_process(int64_t pattern_id);

#ifdef __cplusplus
}
#endif

#endif /* PDM_INTERPRETATION_H */
