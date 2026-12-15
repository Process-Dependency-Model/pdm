/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_LOG_H
#define PDM_LOG_H

#include <stdio.h>

extern int pdm_debug_enabled;

#define LOG_INFO(fmt, ...) \
    printf("[INFO] " fmt "\n", ##__VA_ARGS__)

#define LOG_ERROR(fmt, ...) \
    printf("[ERROR] " fmt "\n", ##__VA_ARGS__)

#define LOG_DEBUG(fmt, ...) \
    do { \
        if (pdm_debug_enabled) \
            printf("[DEBUG] " fmt "\n", ##__VA_ARGS__); \
    } while (0)

#endif