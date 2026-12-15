/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_H
#define PDM_H

#ifdef __cplusplus
extern "C" {
#endif

/* Forward declaration */
struct pdm_event;

/* Callback type */
typedef void (*pdm_event_cb)(struct pdm_event *e);

/* Core APIs */
int pdm_init();
int pdm_start();
int pdm_poll();
int pdm_stop();

/* Optional: override default callback */
int pdm_set_callback(pdm_event_cb cb);

#ifdef __cplusplus
}
#endif

#endif