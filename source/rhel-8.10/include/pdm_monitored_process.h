/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_MONITORED_PROCESS_H
#define PDM_MONITORED_PROCESS_H

#include <stdint.h>
#include <sys/types.h>

#define PDM_MONITOR_LEVEL_BASIC       1
#define PDM_MONITOR_LEVEL_NETWORK     2
#define PDM_MONITOR_LEVEL_DEPENDENCY  3
#define PDM_MONITOR_LEVEL_TRACE       4

typedef struct
{
    int64_t id;

    pid_t pid;

    char process_name[64];
    char exe_path[256];

    int monitor_level;
    int monitoring_enabled;

    uint64_t created_ts;
    uint64_t updated_ts;
    uint64_t last_seen_ts;

} pdm_monitored_process_t;

#endif