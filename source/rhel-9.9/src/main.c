/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <unistd.h>
#include <string.h>
#include <stdbool.h>

#include "pdm.h"
#include "pdm_config.h"
#include "pdm_config_loader.h"
#include "pdm_log.h"
#include "pdm_web_server.h"
#include "pdm_auth.h"
#include "pdm_auth_config.h"

#include "pdm_health_sampler.h"
#include "pdm_monitor_manager.h"
#include "signal_engine_thread.h"

#include "pdm_storage_db.h"
#include "pdm_storage_event.h"
#include "pdm_storage_health.h"
#include "pdm_storage_process.h"
#include "pdm_storage_resource.h"
#include "pdm_storage_signal.h"
#include "pdm_storage_query.h"
#include "pdm_storage_internal.h"
#include "pdm_bpf_common.h"

/* ===== Control flag ===== */
static volatile sig_atomic_t running = 1;

/* ===== Signal handler ===== */
static void handle_sigint(int sig)
{
    (void)sig;
    running = 0;
}

int main(int argc, char **argv)
{
    const char *config_file = "config.xml";
    char *dbg = getenv("PDM_DEBUG");
    pdm_web_server_t web_server;
    bool web_server_started = false;
    bool sdk_initialized = false;
    int exit_code = EXIT_FAILURE;
    int stop_rc;
    bool auth_initialized = false;

    pdm_web_server_init(&web_server);

    if (dbg && atoi(dbg) == 1)
        pdm_debug_enabled = 1;

    printf("DEBUG ENABLED = %d\n", pdm_debug_enabled);

    if (argc > 1)
        config_file = argv[1];

    LOG_INFO("Starting PDM SDK");
    LOG_INFO("Using config file: %s", config_file);

    signal(SIGINT, handle_sigint);

    /* ===== Load configuration ===== */
    if (pdm_load_config(config_file) != 0)
    {
        LOG_ERROR("Failed to load config");
        goto cleanup;
    }

    /* ===== Initialize Authentication ===== */
    if (pdm_auth_init(
            PDM_AUTH_USERNAME,
            PDM_AUTH_PASSWORD_SALT_HEX,
            PDM_AUTH_PASSWORD_HASH_HEX) != 0)
    {
        LOG_ERROR("Authentication initialization failed");
        goto cleanup;
    }

    auth_initialized = true;
    LOG_INFO("Authentication initialized");

    /* ===== Initialize SDK ===== */
    if (pdm_init() != 0)
    {
        LOG_ERROR("pdm_init failed");
        /* pdm_init owns rollback of its partial initialization. */
        goto cleanup;
    }
    sdk_initialized = true;

    /* ===== Start SDK ===== */
    if (pdm_start() != 0)
    {
        LOG_ERROR("pdm_start failed");
        goto shutdown;
    }

    /*
     * Start background services in dependency order. A failure is fatal
     * to this startup attempt; pdm_stop() owns the reverse-order cleanup
     * and is safe for services that did not successfully start.
     */
    if (pdm_health_sampler_start() != 0)
    {
        LOG_ERROR("Health sampler startup failed");
        goto shutdown;
    }

    if (pdm_monitor_manager_start() != 0)
    {
        LOG_ERROR("Monitor Manager startup failed");
        goto shutdown;
    }

    if (pdm_signal_engine_start() != 0)
    {
        LOG_ERROR("Signal Engine startup failed");
        goto shutdown;
    }

    /* Start optional PDM dashboard. Failure remains non-fatal. */
    {
        pdm_web_server_config_t web_config = {
            .enabled = true,
            .bind_address = "127.0.0.1",
            .port = 3737,
            .certificate_file = "cert/server.pem",
            .certificate_chain_file = NULL,
            .num_threads = 2
        };

        if (pdm_web_server_start(&web_server, &web_config) == 0)
        {
            web_server_started = pdm_web_server_is_running(&web_server);

            if (web_server_started)
                LOG_INFO("PDM dashboard available at https://127.0.0.1:3737/");
            else
                LOG_INFO("PDM web server disabled");
        }
        else
        {
            LOG_ERROR("PDM web server startup failed; continuing without dashboard");
            /* Stop is documented as safe when the listener did not start. */
            pdm_web_server_stop(&web_server);
        }
    }

    LOG_INFO("Configuration Loaded");
    LOG_INFO("PDM running... Press Ctrl+C to stop");

    /* ===== Main Poll Loop ===== */
    while (running)
    {
        if (pdm_poll() != 0)
        {
            LOG_ERROR("poll error");
            exit_code = EXIT_FAILURE;
            goto shutdown;
        }

        usleep(10000);
    }

    exit_code = EXIT_SUCCESS;

shutdown:
    if (web_server_started)
    {
        pdm_web_server_stop(&web_server);
        web_server_started = false;
    }

    if (sdk_initialized)
    {
        stop_rc = pdm_stop();
        if (stop_rc != 0)
        {
            LOG_ERROR("PDM shutdown reported a provider flush failure; retrying once");
            usleep(100000);
            stop_rc = pdm_stop();
        }

        if (stop_rc != 0)
        {
            LOG_ERROR("PDM shutdown incomplete; unpersisted provider evidence may be lost on process exit");
            exit_code = EXIT_FAILURE;
        }
        else
        {
            sdk_initialized = false;
            LOG_INFO("Stopped cleanly");
        }
    }

cleanup:
    /*
     * Configuration-load and pdm_init failures reach here without calling
     * pdm_stop(): pdm_init performs its own partial-initialization rollback.
     */
    if (web_server_started)
        pdm_web_server_stop(&web_server);

    if (auth_initialized)
        {
            pdm_auth_shutdown();
            auth_initialized = false;
        }

    return exit_code;
}
