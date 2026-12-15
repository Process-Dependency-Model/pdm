/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_STORAGE_EVENT_H
#define PDM_STORAGE_EVENT_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include "pdm_common.h"

int pdm_db_insert_event(struct pdm_event *event);
int pdm_db_insert_cpu_delay_evidence(
        int pid, uint64_t window_start_ts, uint64_t window_end_ts,
        uint64_t total_delay_ns, uint64_t max_delay_ns,
        uint64_t delay_event_count);

int pdm_db_insert_io_wait_evidence(
        int pid,
        uint64_t window_start_ts,
        uint64_t window_end_ts,
        uint64_t total_io_wait_ns,
        uint64_t max_io_wait_ns,
        uint64_t io_wait_event_count);

int pdm_db_insert_network_wait_evidence(
        int pid,
        uint64_t window_start_ts,
        uint64_t window_end_ts,
        int network_direction,
        uint64_t total_network_wait_ns,
        uint64_t max_network_wait_ns,
        uint64_t network_wait_event_count);
        
#ifdef __cplusplus
}
#endif

#endif /* PDM_STORAGE_EVENT_H */
