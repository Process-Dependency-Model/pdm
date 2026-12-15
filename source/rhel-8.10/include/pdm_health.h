/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_HEALTH_H
#define PDM_HEALTH_H

#include <stdint.h>

typedef struct
{
    uint64_t ts;

    double cpu_usage_pct;
    int cpu_usage_valid; /* 1 only when derived from a valid counter delta */
    double memory_usage_pct;

    double load_avg_1;
    double load_avg_5;
    double load_avg_15;

    uint32_t process_count;

} pdm_health_snapshot_t;

int pdm_health_collect(
        pdm_health_snapshot_t *snapshot);

#endif