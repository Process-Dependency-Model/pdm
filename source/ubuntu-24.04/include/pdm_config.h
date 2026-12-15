/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_CONFIG_H
#define PDM_CONFIG_H

/* =========================================================
 * Database Configuration
 * ========================================================= */

#define PDM_CONFIG_DB_PATH_MAX 255

#include <stdint.h>

/*
 * Runtime-tunable detector parameters.
 * Internal sample capacities and minimum evidence counts deliberately
 * remain compile-time implementation details in the detector modules.
 */
typedef struct
{
    double memory_growth_min_growth_percent;
    double memory_growth_min_positive_ratio;

    int thread_growth_min_growth;
    double thread_growth_min_positive_ratio;

    double cpu_saturation_threshold_percent;
    double cpu_saturation_min_high_ratio;

    uint64_t cpu_starvation_delay_threshold_ns;
    double cpu_starvation_min_high_ratio;

    double io_stall_wait_threshold_ratio;
    double io_stall_min_high_ratio;

    double network_wait_threshold_ratio;
    double network_wait_min_high_ratio;

    uint64_t futex_block_window_sec;
} pdm_detector_config_t;

const pdm_detector_config_t *pdm_get_detector_config(void);
int pdm_set_detector_config(const pdm_detector_config_t *config);

int pdm_set_db_path(
        const char *path);

const char *pdm_get_db_path(void);

/* =========================================================
 * Signal Engine Configuration
 * ========================================================= */

void pdm_set_signal_engine_interval(
        int interval_sec);

int pdm_get_signal_engine_interval(void);

#endif /* PDM_CONFIG_H */