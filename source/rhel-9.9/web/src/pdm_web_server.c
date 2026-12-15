/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#define _POSIX_C_SOURCE 200809L

#include "pdm_web_server.h"
#include "pdm_web_routes.h"
#include "pdm_certificate.h"
#include <civetweb.h>

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <limits.h>


#define PDM_WEB_DEFAULT_BIND_ADDRESS "127.0.0.1"
#define PDM_WEB_DEFAULT_PORT         18080
#define PDM_WEB_DEFAULT_THREADS      4


void pdm_web_server_init(pdm_web_server_t *server)
{
    if (server == NULL)
    {
        return;
    }

    server->context = NULL;
}


bool pdm_web_server_is_running(const pdm_web_server_t *server)
{
    if (server == NULL)
    {
        return false;
    }

    return server->context != NULL;
}


int pdm_web_server_start(
    pdm_web_server_t *server,
    const pdm_web_server_config_t *config)
{
    const char *bind_address;
    unsigned int port;
    unsigned int num_threads;

    const char *certificate_file;
    const char *certificate_chain_file;

    char listening_ports[128];
    char thread_count[16];

    const char *options[16];

    size_t i = 0;

    if (server == NULL || config == NULL)
    {
        return -1;
    }

    if (server->context != NULL)
    {
        fprintf(stderr,
                "[PDM-WEB] Server already running\n");

        return -1;
    }

    /*
     * Disabled server is not an error.
     */
    if (!config->enabled)
    {
        fprintf(stderr,
                "[PDM-WEB] HTTPS server disabled\n");

        return 0;
    }

    bind_address = config->bind_address != NULL
                       ? config->bind_address
                       : PDM_WEB_DEFAULT_BIND_ADDRESS;

    port = config->port != 0
               ? config->port
               : PDM_WEB_DEFAULT_PORT;

    num_threads = config->num_threads != 0
                      ? config->num_threads
                      : PDM_WEB_DEFAULT_THREADS;
    
    certificate_file = config->certificate_file;
    certificate_chain_file = config->certificate_chain_file;

    if (certificate_file == NULL || certificate_file[0] == '\0')
        {
            fprintf(stderr,
                    "[PDM-WEB] HTTPS certificate file not configured\n");

            return -1;
        }

    /*
     * Current implementation intentionally supports
     * IPv4 numeric bind addresses only.
     *
     * IPv6 and hostname resolution are deferred.
     */
    if (strcmp(bind_address, "127.0.0.1") != 0)
        {
        fprintf(stderr,
                "[PDM-WEB] Only loopback binding is supported in V1\n");

        return -1;
        }

    /*
     * Do not silently permit wildcard binding.
     *
     * External binding requires an explicit
     * configuration value.
     */
    if (strcmp(bind_address, "0.0.0.0") == 0)
    {
        fprintf(stderr,
                "[PDM-WEB] External binding is not enabled "
                "in this implementation\n");

        return -1;
    }

    if (port > 65535)
    {
        fprintf(stderr,
                "[PDM-WEB] Invalid port: %u\n",
                port);

        return -1;
    }

    if (num_threads > 64)
    {
        fprintf(stderr,
                "[PDM-WEB] Thread count exceeds maximum\n");

        return -1;
    }

    if (num_threads == 0)
    {
        fprintf(stderr,
                "[PDM-WEB] Invalid thread count\n");

        return -1;
    }

    /*
     * Construct https listener configuration.
     */
    int written = snprintf(
        listening_ports,
        sizeof(listening_ports),
        "%s:%us",
        bind_address,
        port);

    if (written < 0 ||
        (size_t)written >= sizeof(listening_ports))
    {
        fprintf(stderr,
                "[PDM-WEB] Listener configuration overflow\n");

        return -1;
    }

    written = snprintf(
        thread_count,
        sizeof(thread_count),
        "%u",
        num_threads);

    if (written < 0 ||
        (size_t)written >= sizeof(thread_count))
    {
        fprintf(stderr,
                "[PDM-WEB] Thread configuration overflow\n");

        return -1;
    }

    /*
     * CivetWeb configuration.
     *
     * HTTPS ENABLED, NO_FILES, NO_CGI, NO_WEBSOCKET
     *
     * Do not enable:
     *   - filesystem serving
     *   - directory listings
     *   - CGI
     *   - WebSockets
     *
     * NO_FILES and NO_CGI were selected
     * during the CivetWeb build.
     */
    options[i++] = "listening_ports";
    options[i++] = listening_ports;

    options[i++] = "num_threads";
    options[i++] = thread_count;

    options[i++] = "ssl_certificate";
    options[i++] = certificate_file;

    if (certificate_chain_file != NULL &&
        certificate_chain_file[0] != '\0')
        {
            options[i++] = "ssl_certificate_chain";
            options[i++] = certificate_chain_file;
        }

    options[i++] = NULL;

    /*
     * Ensure the HTTPS certificate and private key are ready before
     * starting CivetWeb. A missing, invalid, expired, or mismatched
     * certificate is replaced by pdm_certificate_ensure().
     */
    fprintf(stderr,
            "[PDM-WEB] Checking HTTPS certificate: %s\n",
            certificate_file);

    if (pdm_certificate_ensure(certificate_file) != 0)
    {
        fprintf(stderr,
                "[PDM-WEB] HTTPS certificate initialization failed; "
                "web server will not start\n");
        return -1;
    }

    /*
     * Start CivetWeb.
     */
    struct mg_context *ctx =
        mg_start(NULL, NULL, options);

    if (ctx == NULL)
    {
        fprintf(stderr,
                "[PDM-WEB] Failed to start HTTPS server\n");

        return -1;
    }

    /*
     * Register application routes.
     *
     * Route registration is implemented separately.
     */
    if (pdm_web_routes_register(ctx) != 0)
    {
        fprintf(stderr,
                "[PDM-WEB] Route registration failed\n");

        mg_stop(ctx);

        return -1;
    }

    server->context = ctx;

    fprintf(stderr,
            "[PDM-WEB] HTTPS server started on %s\n",
            listening_ports);

    return 0;
}


void pdm_web_server_stop(pdm_web_server_t *server)
{
    if (server == NULL)
    {
        return;
    }

    if (server->context == NULL)
    {
        return;
    }

    struct mg_context *ctx = server->context;

    /*
     * Clear the handle before stopping.
     *
     * This prevents accidental repeated stops
     * through this object.
     */
    server->context = NULL;

    /*
     * CivetWeb shutdown.
     */
    mg_stop(ctx);

    fprintf(stderr,
            "[PDM-WEB] HTTPS server stopped\n");
}