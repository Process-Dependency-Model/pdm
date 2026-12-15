/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_PROVIDER_REGISTRY_H
#define PDM_PROVIDER_REGISTRY_H

#include <stddef.h>

#include "pdm_evidence_provider.h"

/* =========================================================
 * Provider Registry
 * ========================================================= */

/* Initialize registry */
int pdm_provider_registry_init(void);

/* Register a provider */
int pdm_provider_registry_register(
    const pdm_evidence_provider_t *provider);

/* Get registered providers */
const pdm_evidence_provider_t * const *
pdm_provider_registry_get_all(
    size_t *count);

#endif /* PDM_PROVIDER_REGISTRY_H */