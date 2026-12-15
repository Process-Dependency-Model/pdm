/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_COLLECTOR_H
#define PDM_COLLECTOR_H

typedef struct pdm_collector
{
    /*
     * Collector name
     */
    const char *name;

    /*
     * Higher wins.
     */
    int priority;

    /*
     * Can run?
     */
    int (*probe)(void);

    /*
     * Begin collection
     */
    int (*start)(void);

    /*
     * Stop collection
     */
    int (*stop)(void);

} pdm_collector_t;

#endif