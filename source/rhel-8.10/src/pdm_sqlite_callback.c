/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdio.h>
#include <string.h>

#include "backend.h"
#include "pdm_storage_db.h"
#include "pdm_storage_event.h"
#include "pdm_storage_health.h"
#include "pdm_storage_process.h"
#include "pdm_storage_resource.h"
#include "pdm_storage_signal.h"
#include "pdm_storage_query.h"
#include "pdm_storage_internal.h"
#include "pdm_common.h"
#include "pdm_log.h"
#include "pdm_bpf_common.h"

/* =========================================================
 * Debug Event Dump
 * ========================================================= */
static void pdm_dump_event(struct pdm_event *e)
{
    if (!e)
        return;

    printf("================================\n");

    printf("pid              : %u\n", e->pid);
    printf("tid              : %u\n", e->tid);
    printf("source_type      : %u\n", e->source_type);
    printf("event_type       : %u\n", e->event_type);

    if (e->lock_wait_ns > 0)
    {
        printf("lock_wait_ms     : %.3f\n",
               (double)e->lock_wait_ns / 1000000.0);
    }

    printf("rss_bytes        : %llu\n",
           (unsigned long long)e->rss_bytes);

    printf("page_faults      : %llu\n",
           (unsigned long long)e->page_faults);

    printf("io_wait_ns       : %llu\n",
           (unsigned long long)e->io_wait_ns);

    printf("================================\n");
}

/* =========================================================
 * SQLite Event Callback
 * ========================================================= */
void sqlite_event_callback(struct pdm_event *e)
{
    if (!e)
        return;

    if (pdm_debug_enabled)
    {
        pdm_dump_event(e);
    }

    int rc = pdm_db_insert_event(e);

    if (rc != 0)
    {
        fprintf(stderr,
                "SQLite insert failed for pid=%u tid=%u event=%u\n",
                e->pid,
                e->tid,
                e->event_type);
    }
}