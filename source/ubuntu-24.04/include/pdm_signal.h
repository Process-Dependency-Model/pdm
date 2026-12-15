/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_SIGNAL_H
#define PDM_SIGNAL_H

#include <stdint.h>
#include "pdm_bpf_common.h"

/* Severity */

#define PDM_SEVERITY_INFO      1
#define PDM_SEVERITY_WARNING   2
#define PDM_SEVERITY_CRITICAL  3

/* =========================================================
 * Signal Types
 *
 * Signal Layer (Frozen MVP)
 * ========================================================= */

#define PDM_SIGNAL_MEMORY_GROWTH   "MEMORY_GROWTH"
#define PDM_SIGNAL_THREAD_GROWTH   "THREAD_GROWTH"
#define PDM_SIGNAL_FUTEX_BLOCK     "FUTEX_BLOCK"
#define PDM_SIGNAL_CPU_STARVATION  "CPU_STARVATION"
#define PDM_SIGNAL_IO_STALL        "IO_STALL"
#define PDM_SIGNAL_NETWORK_WAIT    "NETWORK_WAIT"
#define PDM_SIGNAL_CPU_SATURATION "CPU_SATURATION"

/* Source Types */
#define PDM_SOURCE_NAME_PROCESS_TEXT   "PROCESS"
#define PDM_SOURCE_NAME_HOST_TEXT      "HOST"
#define PDM_SOURCE_NAME_DB_TEXT        "DATABASE"
#define PDM_SOURCE_NAME_API_TEXT       "API"

/* Cleanup Macro */
#define PDM_STRCPY(dst, src) \
    do { \
        strncpy((dst), (src), sizeof(dst) - 1); \
        (dst)[sizeof(dst) - 1] = '\0'; \
    } while (0)

typedef struct
{
    int64_t id;

    uint64_t ts;

    uint16_t source_type;

    char source_id[64];

    char signal_type[64];

    int network_direction;

    int severity;

    double current_value;

    double peak_value;

    int active;

    uint64_t cleared_ts;

    char message[256];

    uint64_t evidence_start_ts;

    uint64_t evidence_end_ts;

} pdm_signal_t;

#endif