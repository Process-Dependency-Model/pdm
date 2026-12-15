/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_SIGNAL_MANAGER_H
#define PDM_SIGNAL_MANAGER_H

#include "pdm_signal.h"

/*
 * =========================================================
 * Signal Lifecycle Manager
 *
 * Responsible for:
 *
 * - Signal deduplication
 * - Insert vs update decision
 * - Severity updates
 * - Peak tracking
 * - Signal clearing
 *
 * Detectors only decide:
 *
 * "Does a condition exist?"
 * =========================================================
 */


/*
 * Raise or update an active signal.
 *
 * If signal does not exist:
 *      INSERT
 *
 * If signal exists:
 *      UPDATE existing row
 */
int pdm_signal_raise(
        pdm_signal_t *signal);


/*
 * Clear an active signal.
 */
int pdm_signal_clear(
    uint16_t source_type,
    const char *source_id,
    const char *signal_type,
    int network_direction);


#endif /* PDM_SIGNAL_MANAGER_H */