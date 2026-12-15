/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_STORAGE_RESOURCE_H
#define PDM_STORAGE_RESOURCE_H

#ifdef __cplusplus
extern "C" {
#endif

#include "pdm_process_resource.h"

int pdm_db_insert_process_resource_snapshot(const pdm_process_resource_snapshot_t *snapshot);
int pdm_db_get_latest_process_snapshots(pid_t pid, pdm_process_resource_snapshot_t *snapshots, int max_snapshots);

#ifdef __cplusplus
}
#endif

#endif /* PDM_STORAGE_RESOURCE_H */
