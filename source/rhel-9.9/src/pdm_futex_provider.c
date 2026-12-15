/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <sys/types.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "pdm_futex.skel.h"

#include "pdm_common.h"
#include "pdm_futex_provider.h"
#include "pdm_log.h"
#include "pdm_capability_manager.h"


/* =========================================================================
 * External SQLite event callback
 * =========================================================================
 *
 * The ring-buffer callback feeds the existing event-storage path.
 */
extern void sqlite_event_callback(
        struct pdm_event *event);


/* =========================================================================
 * Provider state
 * =========================================================================
 */

static struct pdm_futex_bpf *pdm_futex_bpf = NULL;


/*
 * Ring buffer containing FUTEX_WAIT evidence events.
 */
static struct ring_buffer *futex_ring_buffer = NULL;


/*
 * Monitored PID filter map.
 *
 * BPF map:
 *
 *     key   = TGID / PID
 *     value = 1
 */
static int monitored_pids_map_fd = -1;



/* =========================================================================
 * Ring buffer event handler
 * =========================================================================
 */

static int pdm_futex_event_handler(
        void *ctx,
        void *data,
        size_t data_sz)
{
    struct pdm_event *event;

    (void)ctx;

    if (!data)
        return 0;

    if (data_sz < sizeof(struct pdm_event))
    {
        LOG_ERROR(
            "Invalid FUTEX event size: %zu",
            data_sz);

        return 0;
    }

    event =
        (struct pdm_event *)data;

    /*
     * Send the event through the existing userspace
     * event-storage path.
     */
    sqlite_event_callback(event);

    return 0;
}


/* =========================================================================
 * Provider probe
 * =========================================================================
 */

static int pdm_futex_provider_probe(void)
{
    LOG_INFO(
        "Futex Provider available");

    return 0;
}


/* =========================================================================
 * Provider collect
 * =========================================================================
 *
 * The monitor manager calls provider->collect() every
 * PDM_MONITOR_INTERVAL_SEC seconds.
 *
 * FUTEX evidence is already produced asynchronously by
 * the BPF program into the ring buffer. Therefore collect()
 * only drains currently available events.
 *
 * Timeout = 0 is intentional:
 *
 *     - never block the monitor manager
 *     - process all currently available events
 *     - return immediately when the ring buffer is empty
 *
 * Consumer ownership:
 *     - collect() is the sole normal/runtime ring-buffer consumer.
 *     - remove_pid() must never poll or drain the ring buffer.
 *     - stop() may perform one final drain during teardown. The resolver
 *       serializes stop() against collect() and all other provider calls.
 * =========================================================================
 */

static int pdm_futex_provider_collect(void)
{
    int ret;

    if (!pdm_futex_bpf)
    {
        LOG_ERROR(
            "Futex Provider is not started");

        return -1;
    }

    if (!futex_ring_buffer)
    {
        LOG_ERROR(
            "Futex Provider ring buffer is not initialized");

        return -1;
    }

    ret =
        ring_buffer__poll(
            futex_ring_buffer,
            0);

    if (ret == -EINTR)
        return 0;

    if (ret < 0)
    {
        LOG_ERROR(
            "Futex ring buffer poll failed: %d",
            ret);

        return -1;
    }

    /*
     * ret is the number of records consumed.
     *
     * No additional processing is required here because
     * pdm_futex_event_handler() has already stored each event.
     */
    return 0;
}


/* =========================================================================
 * Provider start
 * =========================================================================
 */

static int pdm_futex_provider_start(void)
{
    int err;

    LOG_INFO(
        "Starting Futex Provider");


    if (pdm_futex_bpf != NULL)
    {
        LOG_ERROR(
            "Futex Provider is already started");

        return -1;
    }


    /*
     * Open BPF skeleton.
     */
    pdm_futex_bpf =
        pdm_futex_bpf__open();

    if (!pdm_futex_bpf)
    {
        LOG_ERROR(
            "Failed to open Futex BPF skeleton");

        return -1;
    }


    /*
     * Load BPF programs and maps.
     */
    err =
        pdm_futex_bpf__load(
            pdm_futex_bpf);

    if (err)
    {
        LOG_ERROR(
            "Failed to load Futex BPF program: %d",
            err);

        goto cleanup;
    }


    /*
     * Attach BPF programs.
     */
    err =
        pdm_futex_bpf__attach(
            pdm_futex_bpf);

    if (err)
    {
        LOG_ERROR(
            "Failed to attach Futex BPF programs: %d",
            err);

        goto cleanup;
    }


    /*
     * Obtain monitored PID map FD.
     */
    monitored_pids_map_fd =
        bpf_map__fd(
            pdm_futex_bpf->maps.monitored_pids);

    if (monitored_pids_map_fd < 0)
    {
        LOG_ERROR(
            "Failed to obtain Futex monitored_pids map FD");

        err = -1;

        goto cleanup;
    }


    /*
     * Create ring buffer.
     */
    futex_ring_buffer =
        ring_buffer__new(
            bpf_map__fd(
                pdm_futex_bpf->maps.events),
            pdm_futex_event_handler,
            NULL,
            NULL);

    if (!futex_ring_buffer)
    {
        LOG_ERROR(
            "Failed to create Futex ring buffer");

        err = -1;

        goto cleanup;
    }



    LOG_INFO(
        "Futex Provider started successfully");

    LOG_INFO(
        "Futex monitored_pids map FD: %d",
        monitored_pids_map_fd);

    return 0;


cleanup:

    monitored_pids_map_fd = -1;


    if (futex_ring_buffer)
    {
        ring_buffer__free(
            futex_ring_buffer);

        futex_ring_buffer = NULL;
    }


    if (pdm_futex_bpf)
    {
        pdm_futex_bpf__destroy(
            pdm_futex_bpf);

        pdm_futex_bpf = NULL;
    }


    return err;
}


/* =========================================================================
 * Provider stop
 * =========================================================================
 */

static int pdm_futex_provider_stop(void)
{
    LOG_INFO(
        "Stopping Futex Provider");


    /*
     * Perform the final ring-buffer drain before teardown.
     *
     * This is safe because resolver-level serialization guarantees
     * that stop() cannot overlap collect(). remove_pid() does not poll;
     * collect() remains the sole normal/runtime consumer.
     * poll() with zero timeout never blocks.
     */
    if (futex_ring_buffer)
    {
        ring_buffer__poll(
            futex_ring_buffer,
            0);

        ring_buffer__free(
            futex_ring_buffer);

        futex_ring_buffer = NULL;
    }


    monitored_pids_map_fd = -1;


    /*
     * Destroy BPF skeleton last.
     */
    if (pdm_futex_bpf)
    {
        pdm_futex_bpf__destroy(
            pdm_futex_bpf);

        pdm_futex_bpf = NULL;
    }


    LOG_INFO(
        "Futex Provider stopped");

    return 0;
}


/* =========================================================================
 * Add monitored PID
 * =========================================================================
 */

static int pdm_futex_provider_add_pid(
        pid_t pid)
{
    __u32 key;
    __u8 enabled = 1;


    if (monitored_pids_map_fd < 0)
    {
        LOG_ERROR(
            "Futex Provider is not started");

        return -1;
    }


    if (pid <= 0)
    {
        LOG_ERROR(
            "Invalid PID %d",
            pid);

        return -1;
    }


    key =
        (__u32)pid;


    /*
     * Enable BPF collection for this PID.
     *
     * monitored_pids is a HASH map, therefore
     * multiple PIDs can be monitored simultaneously.
     */
    if (bpf_map_update_elem(
            monitored_pids_map_fd,
            &key,
            &enabled,
            BPF_ANY) != 0)
    {
        LOG_ERROR(
            "Failed to add PID %u to Futex Provider: %s",
            key,
            strerror(errno));

        return -1;
    }


    LOG_INFO(
        "Futex Provider monitoring PID %d",
        pid);


    return 0;
}

/* =========================================================================
 * Remove monitored PID
 * =========================================================================
 */

static int pdm_futex_provider_remove_pid(
        pid_t pid)
{
    __u32 key;


    if (monitored_pids_map_fd < 0)
    {
        LOG_ERROR(
            "Futex Provider is not started");

        return -1;
    }


    if (pid <= 0)
        return -1;


    key =
        (__u32)pid;


    /*
     * Stop accepting new FUTEX events for this PID.
     */
    if (bpf_map_delete_elem(
            monitored_pids_map_fd,
            &key) != 0)
    {
        if (errno != ENOENT)
        {
            LOG_ERROR(
                "Failed to remove PID %u from Futex Provider: %s",
                key,
                strerror(errno));

            return -1;
        }
    }


    LOG_INFO(
        "Removed PID %d from Futex Provider",
        pid);


    return 0;
}

/* =========================================================================
 * Provider definition
 * =========================================================================
 */

const pdm_evidence_provider_t
pdm_futex_provider =
{
    .name =
        "PDM Futex Provider",

    .evidence =
        PDM_EVIDENCE_FUTEX_WAIT,

    .required_capabilities =
        PDM_CAP_TRACEPOINT,

    .priority =
        PDM_PROVIDER_PRIORITY_NORMAL,

    .probe =
        pdm_futex_provider_probe,

    .start =
        pdm_futex_provider_start,

    .stop =
        pdm_futex_provider_stop,

    .collect =
        pdm_futex_provider_collect,

    .add_pid =
        pdm_futex_provider_add_pid,

    .remove_pid =
        pdm_futex_provider_remove_pid
};


/* =========================================================================
 * Provider accessor
 * =========================================================================
 */

const pdm_evidence_provider_t *
pdm_futex_provider_get(void)
{
    return &pdm_futex_provider;
}
