/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdio.h>
#include <string.h>

#include "backend.h"               /* For pdm_event_cb */
#include "pdm_pattern_engine.h"
#include "pdm_storage_db.h"
#include "pdm_storage_event.h"
#include "pdm_storage_health.h"
#include "pdm_storage_process.h"
#include "pdm_storage_resource.h"
#include "pdm_storage_signal.h"
#include "pdm_storage_query.h"
#include "pdm_storage_internal.h"
#include "pdm_log.h"
#include "pdm_config.h"

#include "pdm_health_sampler.h"
#include "pdm_monitor_manager.h"
#include "signal_engine_thread.h"

#include "pdm_capability_manager.h"
#include "pdm_provider_registry.h"
#include "pdm_provider_resolver.h"

/* =========================================================
 * SDK State
 * ========================================================= */

static pdm_event_cb user_cb = NULL;
static int initialized = 0;

/* Default SQLite callback */
void sqlite_event_callback(struct pdm_event *e);

/* =========================================================
 * Callback Management
 * ========================================================= */

int pdm_set_callback(pdm_event_cb cb)
{
    user_cb = cb;
    return 0;
}

pdm_event_cb get_user_callback(void)
{
    return user_cb;
}

/* =========================================================
 * SDK Initialization
 * ========================================================= */

int pdm_init(void)
{
    if (initialized)
    {
        LOG_INFO("Already initialized");
        return 0;
    }

    /*
     * Initialize components in dependency order. Any failure enters one
     * rollback path so a subsequent pdm_init() starts from a clean state.
     */
    if (pdm_capability_manager_init() != 0)
    {
        LOG_ERROR("Capability manager initialization failed");
        goto fail;
    }

    LOG_INFO("Capability manager initialized");

    if (pdm_provider_registry_init() != 0)
    {
        LOG_ERROR("Provider registry initialization failed");
        goto fail;
    }

    LOG_INFO("Provider registry initialized");

    if (pdm_provider_resolver_init() != 0)
    {
        LOG_ERROR("Provider resolver initialization failed");
        goto fail;
    }

    LOG_INFO("Provider resolver initialized");

    if (pdm_db_init(pdm_get_db_path()) != 0)
    {
        LOG_ERROR("Database initialization failed");
        goto fail;
    }

    /* Pattern Engine must be ready before signal-producing services start. */
    if (pdm_pattern_engine_start() != 0)
    {
        LOG_ERROR("Pattern Engine initialization failed");
        goto fail;
    }

    LOG_INFO("Pattern Engine initialized");

    if (user_cb == NULL)
    {
        LOG_INFO("No callback set. Using default SQLite callback");
        user_cb = sqlite_event_callback;
    }

    initialized = 1;
    LOG_INFO("PDM SDK initialized");
    return 0;

fail:
    /* Roll back in reverse dependency order. These operations are safe even
     * when the corresponding initialization step did not complete. */
    pdm_pattern_engine_stop();
    pdm_db_close();

    /* Clear any partial static registrations from resolver initialization. */
    (void)pdm_provider_registry_init();

    pdm_capability_manager_shutdown();
    initialized = 0;
    return -1;
}

/* =========================================================
 * SDK Start
 * ========================================================= */

int pdm_start(void)
{
    if (!initialized)
    {
        LOG_ERROR("SDK not initialized");
        return -1;
    }

    /*
     * Providers start when the first process
     * is monitored.
     */
    return 0;
}

/* =========================================================
 * SDK Poll
 * ========================================================= */

int pdm_poll(void)
{
    /*
     * Providers manage their own execution.
     * Kept for API compatibility.
     */
    return 0;
}

/* =========================================================
 * SDK Stop
 * ========================================================= */

int pdm_stop(void)
{
    if (!initialized)
        return -1;

    /*
     * Stop signal-producing services first.
     */
    pdm_signal_engine_stop();
    pdm_monitor_manager_stop();
    pdm_health_sampler_stop();

    if (pdm_provider_resolver_stop() != 0)
    {
        /*
         * A provider may retain detached BPF maps containing evidence that
         * could not yet be persisted. Keep SQLite open and allow the caller
         * to retry pdm_stop() rather than closing storage underneath it.
         */
        LOG_ERROR("Provider shutdown incomplete; database remains open for retry");
        return -1;
    }

    /*
     * Stop Pattern Engine before closing storage.
     */
    pdm_pattern_engine_stop();

    /*
     * Shutdown capability manager.
     */
    pdm_capability_manager_shutdown();

    /*
     * Close storage.
     */
    pdm_db_close();

    initialized = 0;

    LOG_INFO("PDM SDK stopped");

    return 0;
}