/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_CAPABILITY_MANAGER_H
#define PDM_CAPABILITY_MANAGER_H

#include <stdint.h>
#include <stddef.h>

#include "pdm_evidence_provider.h"

typedef enum
{
    PDM_CAP_NONE             = 0,
    PDM_CAP_TRACEPOINT       = 1ULL << 0,
    PDM_CAP_TP_BTF           = 1ULL << 1,
    PDM_CAP_KPROBE           = 1ULL << 2,
    PDM_CAP_PROCFS           = 1ULL << 3,
    PDM_CAP_BTF              = 1ULL << 4,
    PDM_CAP_RINGBUF          = 1ULL << 5,

    /*
     * Scheduler tracepoints required by
     * scheduler-based evidence providers.
     *
     * Currently used by:
     *     - IO_WAIT
     *     - CPU_DELAY
     */
    PDM_CAP_SCHED_TRACEPOINT = 1ULL << 6,

} pdm_capability_t;


/*
 * Initialize the capability framework.
 *
 * Detects platform capabilities and
 * initializes all registered evidence
 * providers.
 */
int pdm_capability_manager_init(void);


/*
 * Shutdown the capability framework.
 */
void pdm_capability_manager_shutdown(void);


/*
 * Returns the active provider for an evidence type.
 *
 * Returns NULL if no suitable provider exists.
 */
const pdm_evidence_provider_t *
pdm_get_evidence_provider(
        pdm_evidence_type_t evidence);


/*
 * Returns all detected platform capabilities.
 */
uint64_t pdm_get_capabilities(void);


/*
 * Returns non-zero if the requested capability
 * is supported by the current platform.
 */
int pdm_has_capability(uint64_t capability);


/*
 * Dumps detected capabilities for debugging.
 */
void pdm_dump_capabilities(void);


uint64_t
pdm_capability_manager_get_capabilities(void);
typedef struct { const char *name; uint64_t mask; } pdm_capability_info_t;
size_t pdm_capability_manager_get_capability_info(pdm_capability_info_t *rows, size_t capacity);

#endif