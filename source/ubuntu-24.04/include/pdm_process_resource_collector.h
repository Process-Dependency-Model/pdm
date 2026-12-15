/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_PROCESS_RESOURCE_COLLECTOR_H
#define PDM_PROCESS_RESOURCE_COLLECTOR_H

#include <sys/types.h>

/*
 * Collect current process resource information
 * for a single PID and persist the snapshot.
 *
 * The caller is responsible for deciding which
 * PIDs should be collected.
 */
int pdm_process_resource_collect_pid(pid_t pid);

#endif /* PDM_PROCESS_RESOURCE_COLLECTOR_H */