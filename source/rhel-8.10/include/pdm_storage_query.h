/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_STORAGE_QUERY_H
#define PDM_STORAGE_QUERY_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stddef.h>

#include "pdm_common.h"
#include "pdm_signal.h"

#define PDM_PATTERN_SIGNALS_MAX 4096
#define PDM_PATTERN_PROVENANCE_MAX 8192

struct pdm_pattern_observation
{
    int64_t id;
    uint64_t pattern_ts;
    double pattern_weight;

    char signals_identified[PDM_PATTERN_SIGNALS_MAX];
    char signal_provenance[PDM_PATTERN_PROVENANCE_MAX];
};


struct pdm_io_wait_event
{
    uint64_t ts;
    uint64_t io_wait_ns;
    uint64_t io_wait_max_ns;
    uint64_t io_wait_event_count;
    uint64_t window_start_ts;
    uint64_t window_end_ts;
};
struct pdm_network_wait_event
{
    uint64_t ts;
    int network_direction;
    uint64_t network_wait_ns;
    uint64_t network_wait_max_ns;
    uint64_t network_wait_event_count;
    uint64_t window_start_ts;
    uint64_t window_end_ts;
};

struct pdm_signal_change
{
    int64_t id;

    uint64_t change_ts;

    char source_id[64];
    char signal_type[64];

    int active;

    uint64_t evidence_start_ts;
    uint64_t evidence_end_ts;
    uint64_t cleared_ts;
};


int pdm_db_get_latest_event_ts(
        int pid,
        int event_type,
        uint64_t *latest_ts);

int pdm_db_get_futex_wait_total_ns(
        int pid,
        uint64_t start_ts,
        uint64_t *total_wait_ns);

int pdm_db_get_latest_cpu_delay_events(
        int pid,
        struct pdm_event *events,
        int max_events);

int pdm_db_get_latest_io_wait_events(
        int pid,
        struct pdm_io_wait_event *events,
        int max_events);
        
int pdm_db_get_latest_network_wait_events(
        int pid,
        int network_direction,
        struct pdm_network_wait_event *events,
        int max_events);

int pdm_db_get_pattern_observations(
        struct pdm_pattern_observation *observations,
        size_t capacity);

int pdm_db_get_latest_pattern_ts(uint64_t *pattern_ts);

int pdm_db_get_signal_changes_after(
        uint64_t pattern_ts,
        struct pdm_signal_change *signals,
        int max_signals);

#ifdef __cplusplus
}
#endif

#endif /* PDM_STORAGE_QUERY_H */