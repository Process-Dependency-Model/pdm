/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_PROVIDER_RESOLVER_H
#define PDM_PROVIDER_RESOLVER_H
#include <sys/types.h>
#include <stddef.h>
#include "pdm_evidence_provider.h"

/* =========================================================
 * Provider Resolver
 * ========================================================= */

/*
 * Resolver operations are serialized internally. Provider callbacks invoked
 * by the resolver must not call back into pdm_provider_resolver_* APIs.
 * get_provider() returns a pointer to a statically owned provider descriptor;
 * the descriptor remains valid for the lifetime of the process.
 */

/*
 * Initialize the provider framework.
 *
 * Responsibilities:
 *   - Initialize provider registry
 *   - Register built-in providers
 *   - Resolve providers
 *   - Activate selected providers
 */
int pdm_provider_resolver_init(void);
int pdm_provider_resolver_start(void);
int pdm_provider_resolver_stop(void);
int pdm_provider_resolver_is_started(void);
typedef struct { char name[96]; char evidence[32]; char status[24]; int selected; int active; } pdm_provider_status_t;
size_t pdm_provider_resolver_get_status(pdm_provider_status_t *rows, size_t capacity);

int pdm_provider_resolver_add_pid(pid_t pid);
int pdm_provider_resolver_remove_pid(pid_t pid);


int pdm_provider_resolver_collect(void);
/*
 * Returns the active provider for an evidence type.
 */
const pdm_evidence_provider_t *
pdm_provider_resolver_get_provider(
    pdm_evidence_type_t evidence_type);



#endif /* PDM_PROVIDER_RESOLVER_H */