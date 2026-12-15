/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdio.h>
#include "backend.h"
#include "pdm_log.h"
/* Only libbpf backend is supported now */
extern struct pdm_backend libbpf_backend;

struct pdm_backend* get_backend() {
    LOG_INFO("Using libbpf (CO-RE) backend\n");
    return &libbpf_backend;
}