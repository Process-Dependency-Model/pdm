/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdio.h>
#include <string.h>
#include <float.h>

#include "pdm_config.h"
#include "pdm_log.h"

/* =========================================================
 * Global Configuration State
 * ========================================================= */

static char g_db_path[PDM_CONFIG_DB_PATH_MAX + 1] =
    "pdm_events.db";

static int g_signal_engine_interval_sec =
    60;

static pdm_detector_config_t g_detector_config =
{
    .memory_growth_min_growth_percent = 1.0,
    .memory_growth_min_positive_ratio = 0.70,

    .thread_growth_min_growth = 10,
    .thread_growth_min_positive_ratio = 0.70,

    .cpu_saturation_threshold_percent = 80.0,
    .cpu_saturation_min_high_ratio = 0.70,

    .cpu_starvation_delay_threshold_ns = 100000ULL,
    .cpu_starvation_min_high_ratio = 0.25,

    .io_stall_wait_threshold_ratio = 0.10,
    .io_stall_min_high_ratio = 0.70,

    .network_wait_threshold_ratio = 0.10,
    .network_wait_min_high_ratio = 0.70,

    .futex_block_window_sec = 300ULL
};

/* =========================================================
 * Database Path
 * ========================================================= */

int pdm_set_db_path(
        const char *path)
{
    size_t path_len;

    if (!path || path[0] == '\0')
        return -1;

    path_len = strlen(path);

    if (path_len > PDM_CONFIG_DB_PATH_MAX)
        return -1;

    memcpy(g_db_path, path, path_len + 1);

    return 0;
}

const char *pdm_get_db_path(void)
{
    return g_db_path;
}

/* =========================================================
 * Signal Engine Interval
 * ========================================================= */

void pdm_set_signal_engine_interval(
        int interval_sec)
{
    if (interval_sec > 0)
    {
        g_signal_engine_interval_sec =
            interval_sec;
    }
}

int pdm_get_signal_engine_interval(void)
{
    return g_signal_engine_interval_sec;
}
/* =========================================================
 * Detector Configuration
 * ========================================================= */

static int valid_nonnegative(double value)
{
    /* The comparisons also reject NaN and positive infinity. */
    return value >= 0.0 && value <= DBL_MAX;
}

static int valid_ratio(double value)
{
    return value >= 0.0 && value <= 1.0;
}

const pdm_detector_config_t *pdm_get_detector_config(void)
{
    return &g_detector_config;
}

int pdm_set_detector_config(const pdm_detector_config_t *config)
{
    if (!config)
        return -1;

    if (!valid_nonnegative(config->memory_growth_min_growth_percent) ||
        !valid_ratio(config->memory_growth_min_positive_ratio) ||
        config->thread_growth_min_growth < 0 ||
        !valid_ratio(config->thread_growth_min_positive_ratio) ||
        !valid_nonnegative(config->cpu_saturation_threshold_percent) ||
        !valid_ratio(config->cpu_saturation_min_high_ratio) ||
        config->cpu_starvation_delay_threshold_ns == 0 ||
        !valid_ratio(config->cpu_starvation_min_high_ratio) ||
        !valid_ratio(config->io_stall_wait_threshold_ratio) ||
        !valid_ratio(config->io_stall_min_high_ratio) ||
        !valid_ratio(config->network_wait_threshold_ratio) ||
        !valid_ratio(config->network_wait_min_high_ratio) ||
        config->futex_block_window_sec == 0 ||
        config->futex_block_window_sec > UINT64_MAX / 1000000000ULL)
    {
        return -1;
    }

    g_detector_config = *config;
    return 0;
}
