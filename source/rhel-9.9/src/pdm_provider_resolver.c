/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <pthread.h>
#include "pdm_common.h"
#include "pdm_log.h"

#include "pdm_capability_manager.h"
#include "pdm_provider_registry.h"
#include "pdm_provider_resolver.h"
#include "pdm_evidence_provider.h"

/* Built-in providers */
#include "pdm_process_resource_provider.h"
#include "pdm_cpu_delay_provider.h"
#include "pdm_futex_provider.h"
#include "pdm_network_wait_provider.h"
#include "pdm_block_io_provider.h"
#include "pdm_network_wait_provider.h"

/* =========================================================
 * Active Provider Table
 * ========================================================= */

static const pdm_evidence_provider_t
    *active_providers[PDM_EVIDENCE_MAX] = {0};

/*
 * Indicates whether active providers have been started.
 */
static bool providers_started = false;
static bool providers_stop_pending = false;
static bool provider_active[PDM_EVIDENCE_MAX] = {0};
static bool provider_start_failed[PDM_EVIDENCE_MAX] = {0};

/*
 * Serializes all resolver state access and provider callbacks.
 * Provider callbacks must not call back into the resolver.
 */
static pthread_mutex_t resolver_mutex = PTHREAD_MUTEX_INITIALIZER;
static const char *evidence_name(int e) { switch(e) {
case PDM_EVIDENCE_PROCESS_RESOURCE:return "PROCESS_RESOURCE"; case PDM_EVIDENCE_CPU_DELAY:return "CPU_DELAY";
case PDM_EVIDENCE_FUTEX_WAIT:return "FUTEX_WAIT"; case PDM_EVIDENCE_BLOCK_IO:return "BLOCK_IO";
case PDM_EVIDENCE_NETWORK_WAIT:return "NETWORK_WAIT"; default:return "UNKNOWN"; } }

/* =========================================================
 * Register Built-in Providers
 * ========================================================= */

static int register_builtin_providers(void)
{
    const pdm_evidence_provider_t *provider;

    /*
     * CPU Delay Provider
     */
    LOG_INFO("Getting CPU provider");

    provider = pdm_cpu_delay_provider_get();

    if (provider == NULL)
    {
        LOG_ERROR("CPU provider is NULL");
        return -1;
    }

    LOG_INFO("Provider pointer = %p", provider);
    LOG_INFO("Provider name = %s", provider->name);

    if (pdm_provider_registry_register(provider) != 0)
    {
        LOG_ERROR(
            "Failed to register CPU provider");

        return -1;
    }


    /*
     * Process Resource Provider
     */
    LOG_INFO("Getting Process Resource provider");

    provider = pdm_process_resource_provider_get();

    if (provider == NULL)
    {
        LOG_ERROR(
            "Process Resource provider is NULL");

        return -1;
    }

    LOG_INFO("Provider pointer = %p", provider);
    LOG_INFO("Provider name = %s", provider->name);

    if (pdm_provider_registry_register(provider) != 0)
    {
        LOG_ERROR(
            "Failed to register Process Resource provider");

        return -1;
    }

    /*
    * Block IO / IO_WAIT Provider
    */
    LOG_INFO("Getting Block IO provider");

    provider = pdm_block_io_provider_get();

    if (provider == NULL)
    {
        LOG_ERROR(
            "Block IO provider is NULL");

        return -1;
    }

    LOG_INFO(
        "Provider pointer = %p",
        provider);

    LOG_INFO(
        "Provider name = %s",
        provider->name);

    if (pdm_provider_registry_register(provider) != 0)
    {
        LOG_ERROR(
            "Failed to register Block IO provider");

        return -1;
    }

    /*
    * Network Wait Provider
    */
    LOG_INFO("Getting Network Wait provider");

    provider = pdm_network_wait_provider_get();

    if (provider == NULL)
    {
        LOG_ERROR(
            "Network Wait provider is NULL");

        return -1;
    }

    LOG_INFO(
        "Provider pointer = %p",
        provider);

    LOG_INFO(
        "Provider name = %s",
        provider->name);

    if (pdm_provider_registry_register(provider) != 0)
    {
        LOG_ERROR(
            "Failed to register Network Wait provider");

        return -1;
    }
    /*
     * Futex Provider
     */
    LOG_INFO("Getting Futex provider");

    provider = pdm_futex_provider_get();

    if (provider == NULL)
    {
        LOG_ERROR(
            "Futex provider is NULL");

        return -1;
    }

    LOG_INFO(
        "Provider pointer = %p",
        provider);

    LOG_INFO(
        "Provider name = %s",
        provider->name);

    if (pdm_provider_registry_register(provider) != 0)
    {
        LOG_ERROR(
            "Failed to register Futex provider");

        return -1;
    }

    return 0;
}

/* =========================================================
 * Resolve Providers
 * ========================================================= */

static int resolve_providers(void)
{
    size_t count = 0;

    uint64_t capabilities =
        pdm_capability_manager_get_capabilities();

    const pdm_evidence_provider_t * const *providers =
        pdm_provider_registry_get_all(&count);

    for (int evidence = 0;
         evidence < PDM_EVIDENCE_MAX;
         evidence++)
    {
        const pdm_evidence_provider_t *best = NULL;

        for (size_t i = 0; i < count; i++)
        {
            const pdm_evidence_provider_t *provider =
                providers[i];

            if (!provider)
                continue;

            if (provider->evidence != (pdm_evidence_type_t)evidence)
                continue;

            if ((capabilities &
                 provider->required_capabilities)
                != provider->required_capabilities)
            {
                continue;
            }

            if (provider->probe &&
                provider->probe() != 0)
            {
                continue;
            }

            if ((best == NULL) ||
                (provider->priority >
                 best->priority))
            {
                best = provider;
            }
        }

        active_providers[evidence] = best;
        provider_active[evidence] = false; provider_start_failed[evidence] = false;

        if (best)
        {
            LOG_INFO(
                "Selected provider '%s' for evidence %d",
                best->name,
                evidence);
        }
        else
        {
            LOG_INFO(
                "No compatible provider found for evidence %d",
                evidence);
        }
    }

    return 0;
}

/* =========================================================
 * Initialize Resolver
 * ========================================================= */

int pdm_provider_resolver_init(void)
{
    int rc = -1;

    if (pthread_mutex_lock(&resolver_mutex) != 0)
        return -1;

    LOG_INFO("Resolver init started");

    if (register_builtin_providers() != 0)
        goto out;

    LOG_INFO("Registered builtin providers");

    if (resolve_providers() != 0)
        goto out;

    LOG_INFO("Resolved providers");
    LOG_INFO("Provider resolver initialized");
    rc = 0;

out:
    pthread_mutex_unlock(&resolver_mutex);
    return rc;
}

/* =========================================================
 * Start Active Providers
 * ========================================================= */

int pdm_provider_resolver_start(void)
{
    int rc = 0;

    if (pthread_mutex_lock(&resolver_mutex) != 0)
        return -1;

    LOG_INFO("pdm_provider_resolver_start()");
    if (providers_stop_pending)
    {
        LOG_ERROR("Provider shutdown is incomplete; retry stop before restarting");
        rc = -1;
        goto out;
    }
    if (providers_started)
    {
        LOG_DEBUG("Providers already started");
        goto out;
    }

    for (int evidence = 0; evidence < PDM_EVIDENCE_MAX; evidence++)
    {
        const pdm_evidence_provider_t *provider = active_providers[evidence];

        if (!provider)
            continue;

        LOG_INFO("Starting provider '%s'", provider->name);
        if (provider->start && provider->start() != 0)
        {
            LOG_ERROR("Failed to start provider '%s'", provider->name);
            provider_start_failed[evidence] = true;

            /*
             * Roll back providers already started in this pass.
             *
             * A provider remains active if its stop callback fails. Keep
             * that state visible so pdm_provider_resolver_stop() can retry
             * cleanup instead of allowing a new start over live resources.
             */
            {
                bool rollback_failed = false;

                for (int j = evidence - 1; j >= 0; --j)
                {
                    const pdm_evidence_provider_t *started =
                        active_providers[j];

                    if (!provider_active[j])
                        continue;

                    if (started && started->stop &&
                        started->stop() != 0)
                    {
                        LOG_ERROR(
                            "Rollback failed to stop provider '%s'; "
                            "retaining active state for retry",
                            started->name ? started->name : "unnamed");
                        rollback_failed = true;
                        continue;
                    }

                    LOG_INFO(
                        "Rolled back provider '%s'",
                        (started && started->name) ?
                            started->name : "unnamed");
                    provider_active[j] = false;
                }

                /*
                 * Block collection and restart while any provider remains
                 * active. A subsequent resolver_stop() retries only those
                 * providers whose active state was retained.
                 */
                providers_started = rollback_failed;
                providers_stop_pending = rollback_failed;
            }
            rc = -1;
            goto out;
        }

        LOG_INFO("Started provider '%s'", provider->name);
        provider_active[evidence] = true;
        provider_start_failed[evidence] = false;
    }

    providers_started = true;

out:
    pthread_mutex_unlock(&resolver_mutex);
    return rc;
}

int pdm_provider_resolver_stop(void)
{
    int rc = 0;
    bool any_active = false;

    if (pthread_mutex_lock(&resolver_mutex) != 0)
        return -1;

    if (!providers_started && !providers_stop_pending)
        goto out;

    for (int evidence = 0; evidence < PDM_EVIDENCE_MAX; evidence++)
    {
        const pdm_evidence_provider_t *provider = active_providers[evidence];
        if (!provider || !provider_active[evidence])
            continue;

        if (provider->stop && provider->stop() != 0)
        {
            LOG_ERROR("Provider '%s' failed to stop; retaining active state for retry",
                      provider->name);
            rc = -1;
            any_active = true;
        }
        else
        {
            LOG_INFO("Stopped provider '%s'", provider->name);
            provider_active[evidence] = false;
        }
    }

    if (!any_active)
    {
        for (int evidence = 0; evidence < PDM_EVIDENCE_MAX; evidence++)
        {
            if (provider_active[evidence])
            {
                any_active = true;
                break;
            }
        }
    }

    providers_started = any_active;
    providers_stop_pending = any_active;

out:
    pthread_mutex_unlock(&resolver_mutex);
    return rc;
}

int pdm_provider_resolver_add_pid(pid_t pid)
{
    int failed = 0;

    if (pthread_mutex_lock(&resolver_mutex) != 0)
        return -1;

    if (providers_stop_pending || !providers_started)
    {
        LOG_ERROR("Providers are not available for PID updates during shutdown");
        failed = 1;
        goto out;
    }

    for (int evidence = 0; evidence < PDM_EVIDENCE_MAX; evidence++)
    {
        const pdm_evidence_provider_t *provider = active_providers[evidence];
        if (!provider || !provider->add_pid)
            continue;

        if (provider->add_pid(pid) != 0)
        {
            LOG_ERROR("Provider '%s' failed to add PID %d", provider->name, pid);
            failed = 1;
        }
    }

out:
    pthread_mutex_unlock(&resolver_mutex);
    return failed ? -1 : 0;
}

int pdm_provider_resolver_remove_pid(pid_t pid)
{
    int failed = 0;

    if (pthread_mutex_lock(&resolver_mutex) != 0)
        return -1;

    if (providers_stop_pending || !providers_started)
    {
        LOG_ERROR("Providers are not available for PID removal during shutdown");
        failed = 1;
        goto out;
    }

    for (int evidence = 0; evidence < PDM_EVIDENCE_MAX; evidence++)
    {
        const pdm_evidence_provider_t *provider = active_providers[evidence];
        if (!provider || !provider->remove_pid)
            continue;

        if (provider->remove_pid(pid) != 0)
        {
            LOG_ERROR("Provider '%s' failed to remove PID %d", provider->name, pid);
            failed = 1;
        }
    }

out:
    pthread_mutex_unlock(&resolver_mutex);
    return failed ? -1 : 0;
}

int pdm_provider_resolver_is_started(void)
{
    int started;

    if (pthread_mutex_lock(&resolver_mutex) != 0)
        return 0;
    started = (providers_started && !providers_stop_pending) ? 1 : 0;
    pthread_mutex_unlock(&resolver_mutex);
    return started;
}

int pdm_provider_resolver_collect(void)
{
    int failed = 0;

    if (pthread_mutex_lock(&resolver_mutex) != 0)
        return -1;

    if (providers_stop_pending || !providers_started)
    {
        LOG_ERROR("Providers are not available for collection during shutdown");
        failed = 1;
        goto out;
    }

    for (int evidence = 0; evidence < PDM_EVIDENCE_MAX; evidence++)
    {
        const pdm_evidence_provider_t *provider = active_providers[evidence];
        if (!provider || !provider->collect)
            continue;

        LOG_DEBUG("Collecting evidence from provider '%s'", provider->name);
        if (provider->collect() != 0)
        {
            LOG_ERROR("Provider '%s' failed to collect evidence", provider->name);
            failed = 1;
        }
    }

out:
    pthread_mutex_unlock(&resolver_mutex);
    return failed ? -1 : 0;
}

const pdm_evidence_provider_t *
pdm_provider_resolver_get_provider(pdm_evidence_type_t evidence_type)
{
    const pdm_evidence_provider_t *provider = NULL;

    if (evidence_type >= PDM_EVIDENCE_MAX)
        return NULL;
    if (pthread_mutex_lock(&resolver_mutex) != 0)
        return NULL;

    provider = active_providers[evidence_type];
    pthread_mutex_unlock(&resolver_mutex);
    return provider;
}

size_t pdm_provider_resolver_get_status(pdm_provider_status_t *rows, size_t capacity)
{
    size_t count = 0;
    size_t i;
    const pdm_evidence_provider_t * const *providers;

    if (pthread_mutex_lock(&resolver_mutex) != 0)
        return 0;

    providers = pdm_provider_registry_get_all(&count);
    for (i = 0; i < count; i++)
    {
        const pdm_evidence_provider_t *provider = providers[i];
        pdm_provider_status_t row;
        int evidence;
        int selected = 0;
        int active = 0;
        int failed = 0;

        if (!provider)
            continue;

        evidence = (int)provider->evidence;
        if (evidence >= 0 && evidence < PDM_EVIDENCE_MAX)
        {
            selected = active_providers[evidence] == provider;
            active = selected && provider_active[evidence];
            failed = selected && provider_start_failed[evidence];
        }

        memset(&row, 0, sizeof(row));
        snprintf(row.name, sizeof(row.name), "%s", provider->name ? provider->name : "unnamed");
        snprintf(row.evidence, sizeof(row.evidence), "%s", evidence_name(evidence));
        row.selected = selected;
        row.active = active;
        snprintf(row.status, sizeof(row.status), "%s",
                 active ? "active" : failed ? "start_failed" : selected ? "selected" : "registered");

        if (rows && i < capacity)
            rows[i] = row;
    }

    pthread_mutex_unlock(&resolver_mutex);
    return count;
}
