/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_PROCESS_SELECTOR_H
#define PDM_PROCESS_SELECTOR_H

#include <sys/types.h>

int pdm_monitor_process(
        pid_t pid,
        int monitor_level);

int pdm_unmonitor_process(
        pid_t pid);

#endif