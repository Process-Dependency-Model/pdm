/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stddef.h>

#include "pdm_provider_registry.h"
#include "pdm_common.h"


#define PDM_MAX_PROVIDERS 32

static const pdm_evidence_provider_t *provider_registry[PDM_MAX_PROVIDERS];
static size_t provider_count = 0;

/* =========================================================
 * Initialize Registry
 * ========================================================= */
int pdm_provider_registry_init(void)
{
    provider_count = 0;

    return 0;
}

/* =========================================================
 * Register Provider
 * ========================================================= */
int pdm_provider_registry_register(
    const pdm_evidence_provider_t *provider)
{
    if (!provider)
        return -1;

    if (provider_count >= PDM_MAX_PROVIDERS)
        return -1;

    provider_registry[provider_count++] = provider;

    return 0;
}

/* =========================================================
 * Get All Providers
 * ========================================================= */
const pdm_evidence_provider_t * const *
pdm_provider_registry_get_all(
    size_t *count)
{
    if (count)
        *count = provider_count;

    return provider_registry;
}