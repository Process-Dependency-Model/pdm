/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_STORAGE_PROCESS_H
#define PDM_STORAGE_PROCESS_H

#ifdef __cplusplus
extern "C" {
#endif

#include "pdm_monitored_process.h"

int pdm_db_add_monitored_process(const pdm_monitored_process_t *proc);
int pdm_db_remove_monitored_process(pid_t pid);
int pdm_db_enable_monitored_process(pid_t pid, int monitor_level);
int pdm_db_disable_monitored_process(pid_t pid);
int pdm_db_update_last_seen(pid_t pid, uint64_t last_seen_ts);
int pdm_db_get_monitored_processes(pdm_monitored_process_t *procs, int max_procs);

#ifdef __cplusplus
}
#endif

#endif /* PDM_STORAGE_PROCESS_H */
