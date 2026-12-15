/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_EVIDENCE_PROVIDER_H
#define PDM_EVIDENCE_PROVIDER_H

#include <stdint.h>
#include <sys/types.h>

#include "pdm_common.h"

/* =========================================================
 * Evidence Types
 * ========================================================= */

typedef enum
{
    PDM_EVIDENCE_UNKNOWN = 0,

    /*
     * Periodic process resource evidence.
     *
     * Provides:
     *   - RSS
     *   - thread count
     *   - CPU utilization
     *
     * This evidence source may be consumed by
     * multiple signals such as:
     *   - MEMORY_GROWTH
     *   - THREAD_GROWTH
     *   - CPU_SATURATION
     */
    PDM_EVIDENCE_PROCESS_RESOURCE,

    /*
     * Event-driven evidence sources
     */
    PDM_EVIDENCE_CPU_DELAY,
    PDM_EVIDENCE_FUTEX_WAIT,
    PDM_EVIDENCE_BLOCK_IO,
    PDM_EVIDENCE_NETWORK_WAIT,

    PDM_EVIDENCE_MAX

} pdm_evidence_type_t;

/* =========================================================
 * Provider Priority
 * ========================================================= */

typedef enum
{
    PDM_PROVIDER_PRIORITY_LOW = 0,
    PDM_PROVIDER_PRIORITY_NORMAL,
    PDM_PROVIDER_PRIORITY_HIGH

} pdm_provider_priority_t;

/* =========================================================
 * Evidence Provider Interface
 * ========================================================= */

typedef struct pdm_evidence_provider
{
    /*
     * Provider metadata
     */
    const char *name;

    pdm_evidence_type_t evidence;

    uint64_t required_capabilities;

    pdm_provider_priority_t priority;

    /*
     * Lifecycle
     */
    int (*probe)(void);

    int (*start)(void);

    int (*stop)(void);

    /*
     * Periodic evidence collection.
     *
     * Called by the monitoring framework when
     * the provider is expected to collect its
     * current evidence.
     *
     * Providers that are purely event-driven
     * may set this to NULL.
     */
    int (*collect)(void);

    /*
     * Monitoring notifications
     *
     * Called whenever a process starts/stops
     * being monitored. Providers should update
     * their internal state (for example, BPF maps)
     * accordingly.
     */
    int (*add_pid)(pid_t pid);
    int (*remove_pid)(pid_t pid);

} pdm_evidence_provider_t;

#endif