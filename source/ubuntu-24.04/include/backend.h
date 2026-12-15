/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef BACKEND_H
#define BACKEND_H

#include <stdint.h>
#include "pdm_common.h"

/* ===== Callback type ===== */
typedef void (*pdm_event_cb)(struct pdm_event *e);

/* ===== Backend interface ===== */
struct pdm_backend {
    int (*init)(void);
    int (*start)(void);
    int (*poll)(void);
    int (*stop)(void);
};

/* ===== Provided by selector ===== */
struct pdm_backend* get_backend();

/* ===== Provided by core ===== */
pdm_event_cb get_user_callback();

/* ===== libbpf specific helpers ===== */
int pdm_get_monitored_pids_map_fd(void);

#endif