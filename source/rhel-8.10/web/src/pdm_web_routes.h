/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_WEB_ROUTES_H
#define PDM_WEB_ROUTES_H

struct mg_context;

/*
 * Register the initial HTTP routes.
 *
 * Returns 0 on success, -1 on failure.
 */
int pdm_web_routes_register(struct mg_context *ctx);

#endif
