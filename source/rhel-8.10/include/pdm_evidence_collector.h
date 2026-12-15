/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_EVIDENCE_COLLECTOR_H
#define PDM_EVIDENCE_COLLECTOR_H
#include <stdint.h>

typedef struct pdm_evidence_collector
{
    const char *name;

    int priority;

    uint64_t required_capabilities;

    int (*start)(void);

    int (*stop)(void);

} pdm_evidence_collector_t;

#endif