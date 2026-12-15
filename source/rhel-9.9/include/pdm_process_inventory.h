/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_PROCESS_INVENTORY_H
#define PDM_PROCESS_INVENTORY_H

#include <sys/types.h>
#include <stddef.h>

#define PDM_MAX_PROCESSES 4096


struct pdm_process_info
{
    pid_t pid;


    char name[64];

    char exe_path[256];


    long rss_kb;

    int thread_count;


    /*
     * Process CPU utilization percentage.
     *
     * Derived from:
     *   /proc/<pid>/stat
     *   /proc/stat
     *
     * Delta calculated between
     * inventory refresh cycles.
     */
    double cpu_percent;
};


int pdm_refresh_process_inventory(void);


int pdm_get_process_count(void);


const struct pdm_process_info *
pdm_get_processes(void); /* Legacy: unsafe during concurrent refresh. */

/* Thread-safe copied snapshot; returns count or -1 on error/capacity. */
int pdm_copy_process_inventory(struct pdm_process_info *buffer,
                               size_t capacity);

/* Thread-safe lookup: 0 found, 1 absent, -1 invalid/sync error. */
int pdm_lookup_process(pid_t pid, struct pdm_process_info *out);


#endif