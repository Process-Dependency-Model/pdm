/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_PROCESS_RESOURCE_H
#define PDM_PROCESS_RESOURCE_H

#include <stdint.h>
#include <sys/types.h>

typedef struct
{
    uint64_t ts;

    pid_t pid;

    long rss_kb;

    int thread_count;
    double cpu_percent;

} pdm_process_resource_snapshot_t;

#endif