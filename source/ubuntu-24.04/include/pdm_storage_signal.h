/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_STORAGE_SIGNAL_H
#define PDM_STORAGE_SIGNAL_H

#ifdef __cplusplus
extern "C" {
#endif

#include "pdm_signal.h"

int pdm_db_insert_signal(const pdm_signal_t *signal);
int pdm_db_find_active_signal(
    uint16_t source_type,
    const char *source_id,
    const char *signal_type,
    int network_direction,
    pdm_signal_t *signal);
int pdm_db_update_signal(const pdm_signal_t *signal);
int pdm_db_clear_signal(int64_t signal_id, uint64_t cleared_ts);

#ifdef __cplusplus
}
#endif

#endif /* PDM_STORAGE_SIGNAL_H */
