/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include "backend.h"

#include <stdio.h>
#include <stdlib.h>
#include <errno.h>

#include <bpf/libbpf.h>

#include "pdm.skel.h"
#include "pdm_common.h"
#include "pdm_log.h"

/* ===== External callback ===== */
extern pdm_event_cb get_user_callback();

/* ===== Globals ===== */
static struct pdm_bpf *skel = NULL;
static struct ring_buffer *rb = NULL;

/* monitored PID filter map */
static int g_monitored_pids_fd = -1;

/* =========================================================
 * Accessor
 * ========================================================= */
int pdm_get_monitored_pids_map_fd(void)
{
    return g_monitored_pids_fd;
}

/* =========================================================
 * Event Handler
 * ========================================================= */
static int handle_event(
        void *ctx,
        void *data,
        size_t data_sz)
{
    struct pdm_event *e =
        (struct pdm_event *)data;

    if (!e)
        return 0;

    pdm_event_cb cb =
        get_user_callback();

    if (cb)
        cb(e);

    return 0;
}

/* =========================================================
 * INIT
 * ========================================================= */
static int libbpf_init(void)
{
    LOG_INFO("libbpf init");

    skel =
        pdm_bpf__open_and_load();

    if (!skel)
    {
        LOG_ERROR(
            "Failed to open/load BPF skeleton");

        return -1;
    }

    /*
     * Cache monitored_pids map FD
     */
    g_monitored_pids_fd =
        bpf_map__fd(
            skel->maps.monitored_pids);

    LOG_INFO(
        "monitored_pids fd=%d",
        g_monitored_pids_fd);

    rb =
        ring_buffer__new(
            bpf_map__fd(
                skel->maps.events),
            handle_event,
            NULL,
            NULL);

    if (!rb)
    {
        LOG_ERROR(
            "Failed to create ring buffer");

        pdm_bpf__destroy(skel);
        skel = NULL;

        return -1;
    }

    return 0;
}

/* =========================================================
 * START
 * ========================================================= */
static int libbpf_start(void)
{
    LOG_INFO(
        "Attaching BPF programs");

    int ret;

ret = pdm_bpf__attach(skel);

if (ret)
{
    LOG_ERROR(
        "pdm_bpf__attach failed: %d",
        ret);

    return -1;
}

LOG_INFO("pdm_bpf__attach successful");
LOG_INFO(
    "enter_futex link=%p",
    skel->links.trace_enter_futex);

LOG_INFO(
    "exit_futex link=%p",
    skel->links.trace_exit_futex);
    return 0;
}

/* =========================================================
 * POLL
 * ========================================================= */
static int libbpf_poll(void)
{
    int ret;

    if (!rb)
        return -1;

    ret =
        ring_buffer__poll(
            rb,
            100);

    if (ret == -EINTR)
        return 0;

    if (ret < 0)
    {
        LOG_ERROR(
            "ring_buffer__poll error: %d",
            ret);

        return -1;
    }

    return 0;
}

/* =========================================================
 * STOP
 * ========================================================= */
static int libbpf_stop(void)
{
    LOG_INFO("libbpf stop");

    g_monitored_pids_fd = -1;

    if (rb)
    {
        ring_buffer__free(rb);
        rb = NULL;
    }

    if (skel)
    {
        pdm_bpf__destroy(skel);
        skel = NULL;
    }

    return 0;
}

/* =========================================================
 * Backend
 * ========================================================= */
struct pdm_backend libbpf_backend =
{
    .init = libbpf_init,
    .start = libbpf_start,
    .stop = libbpf_stop,
    .poll = libbpf_poll,
};