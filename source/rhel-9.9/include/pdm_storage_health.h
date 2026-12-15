/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_STORAGE_HEALTH_H
#define PDM_STORAGE_HEALTH_H

#ifdef __cplusplus
extern "C" {
#endif

#include "pdm_health.h"

int pdm_db_insert_health_snapshot(const pdm_health_snapshot_t *snapshot);

#ifdef __cplusplus
}
#endif

#endif /* PDM_STORAGE_HEALTH_H */
