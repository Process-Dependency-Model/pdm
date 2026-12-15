/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_WEB_SERVER_H
#define PDM_WEB_SERVER_H

#include <stdbool.h>

struct mg_context;

typedef struct
{
    bool enabled;

    const char *bind_address;
    unsigned int port;

    unsigned int num_threads;

        /* HTTPS configuration */
    const char *certificate_file;
    const char *certificate_chain_file;

} pdm_web_server_config_t;


typedef struct
{
    struct mg_context *context;

} pdm_web_server_t;


/*
 * Initialize server state.
 *
 * Does not start the HTTP listener.
 */
void pdm_web_server_init(pdm_web_server_t *server);


/*
 * Start the HTTP server.
 *
 * Returns:
 *   0  Success or intentionally disabled
 *  -1  Failure
 *
 * If disabled, no listener is created.
 */
int pdm_web_server_start(
    pdm_web_server_t *server,
    const pdm_web_server_config_t *config);


/*
 * Stop the HTTP server.
 *
 * Safe to call when the server has not started.
 */
void pdm_web_server_stop(pdm_web_server_t *server);


/*
 * Check whether the HTTP server is running.
 */
bool pdm_web_server_is_running(const pdm_web_server_t *server);

#endif