/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <dirent.h>
#include <unistd.h>
#include <pthread.h>
#include <time.h>
#include <errno.h>
#include <stdatomic.h>

#include <bpf/bpf.h>

#include "network_wait.skel.h"

#include "pdm_network_wait_provider.h"
#include "pdm_log.h"
#include "pdm_capability_manager.h"
#include "pdm_storage_db.h"
#include "pdm_storage_event.h"
#include "pdm_storage_health.h"
#include "pdm_storage_process.h"
#include "pdm_storage_resource.h"
#include "pdm_storage_signal.h"
#include "pdm_storage_query.h"
#include "pdm_storage_internal.h"


#define PDM_NETWORK_WAIT_WINDOW_SEC 5
#define PDM_NETWORK_WAIT_MAX_PIDS 256
#define PDM_NETWORK_WAIT_DRAIN_TIMEOUT_MS 1000
#define PDM_NETWORK_WAIT_DRAIN_POLL_NS 1000000L


/* ---------------------------------------------------------
 * Network wait window
 *
 * Must match network_wait.bpf.c exactly.
 * --------------------------------------------------------- */
struct pdm_network_wait_window
{
    uint64_t window_start_ns;

    uint64_t total_receive_wait_ns;
    uint64_t max_receive_wait_ns;
    uint64_t receive_wait_event_count;

    uint64_t total_send_wait_ns;
    uint64_t max_send_wait_ns;
    uint64_t send_wait_event_count;
};


/* ---------------------------------------------------------
 * Provider state
 * --------------------------------------------------------- */

static struct network_wait_bpf *network_wait_bpf = NULL;
static int network_wait_bpf_detached = 0;

static int monitored_pids_map_fd = -1;
static int monitored_tids_map_fd = -1;
static int receive_wait_tids_map_fd = -1;
static int send_wait_tids_map_fd = -1;
static int active_window_map_fd = -1;
static int window_inflight_map_fd = -1;

static int network_wait_window_a_map_fd = -1;
static int network_wait_window_b_map_fd = -1;

static pthread_t network_wait_window_thread;
static atomic_int network_wait_window_thread_running = ATOMIC_VAR_INIT(0);
static int network_wait_window_thread_started = 0;

/* Serializes userspace rotation, flushing, PID changes and teardown. */
static pthread_mutex_t network_wait_provider_mutex = PTHREAD_MUTEX_INITIALIZER;

/* Window whose handoff began but whose flush has not completed. */
static int network_wait_pending_window = -1;


/* ---------------------------------------------------------
 * Utility
 * --------------------------------------------------------- */

static uint64_t pdm_network_wait_monotonic_ns(void)
{
    struct timespec ts;

    clock_gettime(
        CLOCK_MONOTONIC,
        &ts);

    return
        ((uint64_t)ts.tv_sec * 1000000000ULL) +
        (uint64_t)ts.tv_nsec;
}


/* ---------------------------------------------------------
 * Populate monitored TIDs
 * --------------------------------------------------------- */

static int pdm_network_wait_populate_tids(
        int pid)
{
    if (pid <= 0 ||
        monitored_tids_map_fd < 0)
    {
        return -1;
    }

    char task_path[64];

    snprintf(
        task_path,
        sizeof(task_path),
        "/proc/%d/task",
        pid);

    DIR *dir =
        opendir(task_path);

    if (!dir)
    {
        LOG_ERROR(
            "NETWORK_WAIT: failed to open %s: %s",
            task_path,
            strerror(errno));

        return -1;
    }

    struct dirent *entry;

    while ((entry = readdir(dir)) != NULL)
    {
        if (entry->d_name[0] == '.')
            continue;

        char *end = NULL;

        long tid =
            strtol(
                entry->d_name,
                &end,
                10);

        if (!end ||
            *end != '\0' ||
            tid <= 0)
        {
            continue;
        }

        uint32_t tid_key =
            (uint32_t)tid;

        uint32_t tgid_value =
            (uint32_t)pid;

        if (bpf_map_update_elem(
                monitored_tids_map_fd,
                &tid_key,
                &tgid_value,
                BPF_ANY) != 0)
        {
            LOG_ERROR(
                "NETWORK_WAIT: failed to add TID %u",
                tid_key);
        }
    }

    closedir(dir);

    return 0;
}


/* ---------------------------------------------------------
 * Remove monitored TIDs
 * --------------------------------------------------------- */

static int pdm_network_wait_remove_tids(
        int pid)
{
    if (pid <= 0 ||
        monitored_tids_map_fd < 0)
    {
        return -1;
    }

    char task_path[64];

    snprintf(
        task_path,
        sizeof(task_path),
        "/proc/%d/task",
        pid);

    DIR *dir =
        opendir(task_path);

    if (!dir)
    {
        /*
         * Process may already have exited.
         * sched_process_exit removes individual TIDs.
         */
        return 0;
    }

    struct dirent *entry;

    while ((entry = readdir(dir)) != NULL)
    {
        if (entry->d_name[0] == '.')
            continue;

        char *end = NULL;

        long tid =
            strtol(
                entry->d_name,
                &end,
                10);

        if (!end ||
            *end != '\0' ||
            tid <= 0)
        {
            continue;
        }

        uint32_t tid_key =
            (uint32_t)tid;

        bpf_map_delete_elem(
            monitored_tids_map_fd,
            &tid_key);
    }

    closedir(dir);

    return 0;
}


/* ---------------------------------------------------------
 * Add/remove monitored process
 * --------------------------------------------------------- */

static int pdm_network_wait_add_monitored_pid(
        int pid)
{
    if (pid <= 0 ||
        monitored_pids_map_fd < 0)
    {
        return -1;
    }

    uint32_t pid_key =
        (uint32_t)pid;

    uint32_t enabled = 1;

    if (bpf_map_update_elem(
            monitored_pids_map_fd,
            &pid_key,
            &enabled,
            BPF_ANY) != 0)
    {
        LOG_ERROR(
            "NETWORK_WAIT: failed to add monitored PID %d",
            pid);

        return -1;
    }

    if (pdm_network_wait_populate_tids(pid) != 0)
    {
        bpf_map_delete_elem(
            monitored_pids_map_fd,
            &pid_key);

        return -1;
    }

    LOG_INFO(
        "NETWORK_WAIT monitoring PID %d",
        pid);

    return 0;
}


static int pdm_network_wait_remove_monitored_pid(
        int pid)
{
    if (pid <= 0)
        return -1;

    if (monitored_pids_map_fd >= 0)
    {
        uint32_t pid_key =
            (uint32_t)pid;

        bpf_map_delete_elem(
            monitored_pids_map_fd,
            &pid_key);
    }

    pdm_network_wait_remove_tids(pid);

    LOG_INFO(
        "NETWORK_WAIT stopped monitoring PID %d",
        pid);

    return 0;
}


/* ---------------------------------------------------------
 * Reset aggregation window
 * --------------------------------------------------------- */

static int pdm_network_wait_reset_window(int map_fd)
{
    if (map_fd < 0)
        return -1;

    /* Delete the first remaining key each time. This avoids using a
     * cursor key after deleting it (which can restart HASH iteration). */
    for (;;)
    {
        uint32_t pid_key;

        if (bpf_map_get_next_key(map_fd, NULL, &pid_key) != 0)
        {
            if (errno == ENOENT)
                return 0;

            LOG_ERROR("NETWORK_WAIT: failed to enumerate map during reset: %s",
                      strerror(errno));
            return -1;
        }

        if (bpf_map_delete_elem(map_fd, &pid_key) != 0)
        {
            LOG_ERROR("NETWORK_WAIT: failed to delete stale PID %u: %s",
                      pid_key, strerror(errno));
            return -1;
        }
    }
}

/* ---------------------------------------------------------
 * Flush one PID bucket
 * --------------------------------------------------------- */

static int pdm_network_wait_flush_pid(
        int map_fd,
        uint32_t pid,
        const struct pdm_network_wait_window *window)
{
    struct pdm_network_wait_window remaining;

    if (!window)
        return -1;

    remaining = *window;

    if (remaining.receive_wait_event_count > 0)
    {
        uint64_t end_ts = pdm_network_wait_monotonic_ns();

        if (pdm_db_insert_network_wait_evidence(
                (int)pid,
                remaining.window_start_ns,
                end_ts,
                PDM_NETWORK_DIRECTION_RECEIVE,
                remaining.total_receive_wait_ns,
                remaining.max_receive_wait_ns,
                remaining.receive_wait_event_count) != 0)
        {
            LOG_ERROR(
                "NETWORK_WAIT: failed to persist RECEIVE evidence for PID %u",
                pid);
            return -1;
        }

        /* Checkpoint RECEIVE immediately so a later SEND failure does not
         * cause RECEIVE to be inserted again on the next retry. */
        remaining.total_receive_wait_ns = 0;
        remaining.max_receive_wait_ns = 0;
        remaining.receive_wait_event_count = 0;

        if (bpf_map_update_elem(map_fd, &pid, &remaining, BPF_ANY) != 0)
        {
            LOG_ERROR(
                "NETWORK_WAIT: failed to checkpoint RECEIVE evidence for PID %u: %s",
                pid, strerror(errno));
            return -1;
        }
    }

    if (remaining.send_wait_event_count > 0)
    {
        uint64_t end_ts = pdm_network_wait_monotonic_ns();

        if (pdm_db_insert_network_wait_evidence(
                (int)pid,
                remaining.window_start_ns,
                end_ts,
                PDM_NETWORK_DIRECTION_SEND,
                remaining.total_send_wait_ns,
                remaining.max_send_wait_ns,
                remaining.send_wait_event_count) != 0)
        {
            LOG_ERROR(
                "NETWORK_WAIT: failed to persist SEND evidence for PID %u",
                pid);
            return -1;
        }

        remaining.total_send_wait_ns = 0;
        remaining.max_send_wait_ns = 0;
        remaining.send_wait_event_count = 0;

        if (bpf_map_update_elem(map_fd, &pid, &remaining, BPF_ANY) != 0)
        {
            LOG_ERROR(
                "NETWORK_WAIT: failed to checkpoint SEND evidence for PID %u: %s",
                pid, strerror(errno));
            return -1;
        }
    }

    return 0;
}

/* ---------------------------------------------------------
 * Flush completed window
 * --------------------------------------------------------- */

static int pdm_network_wait_flush_window(int completed_window)
{
    int map_fd = (completed_window == 0)
        ? network_wait_window_a_map_fd
        : network_wait_window_b_map_fd;

    if (map_fd < 0)
        return -1;

    /* Always process the first remaining key. A failed persistence leaves
     * that key intact and stops the flush so it can be retried. */
    for (;;)
    {
        uint32_t pid_key;
        struct pdm_network_wait_window window;

        if (bpf_map_get_next_key(map_fd, NULL, &pid_key) != 0)
        {
            if (errno == ENOENT)
                return 0;

            LOG_ERROR("NETWORK_WAIT: map iteration failed: %s",
                      strerror(errno));
            return -1;
        }

        memset(&window, 0, sizeof(window));
        if (bpf_map_lookup_elem(map_fd, &pid_key, &window) != 0)
        {
            LOG_ERROR("NETWORK_WAIT: failed to read PID %u: %s",
                      pid_key, strerror(errno));
            return -1;
        }

        if (pdm_network_wait_flush_pid(map_fd, pid_key, &window) != 0)
        {
            LOG_ERROR("NETWORK_WAIT: retaining PID %u bucket for retry",
                      pid_key);
            return -1;
        }

        if (bpf_map_delete_elem(map_fd, &pid_key) != 0)
        {
            LOG_ERROR("NETWORK_WAIT: failed to delete flushed PID %u: %s",
                      pid_key, strerror(errno));
            return -1;
        }
    }
}


/* Caller must hold network_wait_provider_mutex. */
static int pdm_network_wait_wait_for_writers(int window_index)
{
    uint32_t key = (uint32_t)window_index;
    struct timespec pause = { .tv_sec = 0,
                              .tv_nsec = PDM_NETWORK_WAIT_DRAIN_POLL_NS };

    for (unsigned int elapsed = 0;
         elapsed < PDM_NETWORK_WAIT_DRAIN_TIMEOUT_MS;
         ++elapsed)
    {
        uint64_t inflight = 0;

        if (bpf_map_lookup_elem(
                window_inflight_map_fd, &key, &inflight) != 0)
        {
            LOG_ERROR("NETWORK_WAIT: failed to read in-flight counter %d: %s",
                      window_index, strerror(errno));
            return -1;
        }

        if (inflight == 0)
            return 0;

        nanosleep(&pause, NULL);
    }

    LOG_ERROR("NETWORK_WAIT: timed out waiting for window %d writers",
              window_index);
    return -1;
}


/* Caller must hold network_wait_provider_mutex. */
static int pdm_network_wait_flush_pending_window(void)
{
    if (network_wait_pending_window < 0)
        return 0;

    if (pdm_network_wait_wait_for_writers(network_wait_pending_window) != 0)
        return -1;

    if (pdm_network_wait_flush_window(network_wait_pending_window) != 0)
        return -1;

    network_wait_pending_window = -1;
    return 0;
}


/* Caller must hold network_wait_provider_mutex. */
static int pdm_network_wait_rotate_window_locked(void)
{
    uint32_t key = 0;
    uint32_t active = 0;
    uint32_t next_window;

    if (network_wait_pending_window >= 0)
        return pdm_network_wait_flush_pending_window();

    if (bpf_map_lookup_elem(active_window_map_fd, &key, &active) != 0)
    {
        LOG_ERROR("NETWORK_WAIT: failed to read active window: %s",
                  strerror(errno));
        return -1;
    }

    if (active > 1)
    {
        LOG_ERROR("NETWORK_WAIT: invalid active window index %u", active);
        return -1;
    }

    next_window = active ^ 1U;
    if (bpf_map_update_elem(
            active_window_map_fd, &key, &next_window, BPF_ANY) != 0)
    {
        LOG_ERROR("NETWORK_WAIT: failed to switch active window: %s",
                  strerror(errno));
        return -1;
    }

    /* Record ownership before any drain or persistence operation can fail. */
    network_wait_pending_window = (int)active;
    return pdm_network_wait_flush_pending_window();
}


/* Caller must hold network_wait_provider_mutex. Producers must be detached. */
static int pdm_network_wait_flush_all_windows_locked(void)
{
    uint32_t key = 0;
    uint32_t active = 0;

    if (network_wait_pending_window >= 0 &&
        pdm_network_wait_flush_pending_window() != 0)
        return -1;

    if (bpf_map_lookup_elem(active_window_map_fd, &key, &active) != 0 ||
        active > 1)
        return -1;

    /* Flip and drain the formerly active window. */
    if (pdm_network_wait_rotate_window_locked() != 0)
        return -1;

    /* Flip once more to drain the other window as well. */
    return pdm_network_wait_rotate_window_locked();
}


static int pdm_network_wait_rotate_window(void)
{
    int result;

    if (pthread_mutex_lock(&network_wait_provider_mutex) != 0)
        return -1;

    result = pdm_network_wait_rotate_window_locked();
    pthread_mutex_unlock(&network_wait_provider_mutex);
    return result;
}


/* ---------------------------------------------------------
 * Window thread
 * --------------------------------------------------------- */

static void *pdm_network_wait_window_thread_main(void *arg)
{
    (void)arg;

    while (atomic_load_explicit(
               &network_wait_window_thread_running,
               memory_order_acquire))
    {
        unsigned int remaining = PDM_NETWORK_WAIT_WINDOW_SEC;

        while (remaining > 0 &&
               atomic_load_explicit(
                   &network_wait_window_thread_running,
                   memory_order_acquire))
            remaining = sleep(remaining);

        if (!atomic_load_explicit(
                &network_wait_window_thread_running,
                memory_order_acquire))
            break;

        if (pdm_network_wait_rotate_window() != 0)
            LOG_ERROR("NETWORK_WAIT: rotation failed; pending window retained for retry");
    }

    return NULL;
}


static int pdm_network_wait_start_window_thread(void)
{
    atomic_store_explicit(
        &network_wait_window_thread_running, 1, memory_order_release);

    if (pthread_create(
            &network_wait_window_thread,
            NULL,
            pdm_network_wait_window_thread_main,
            NULL) != 0)
    {
        atomic_store_explicit(
            &network_wait_window_thread_running, 0, memory_order_release);
        LOG_ERROR("NETWORK_WAIT: failed to create window thread");
        return -1;
    }

    network_wait_window_thread_started = 1;
    return 0;
}


static void pdm_network_wait_stop_window_thread(void)
{
    if (!network_wait_window_thread_started)
        return;

    atomic_store_explicit(
        &network_wait_window_thread_running, 0, memory_order_release);
    pthread_join(network_wait_window_thread, NULL);
    network_wait_window_thread_started = 0;
}

/* ---------------------------------------------------------
 * Provider probe
 * --------------------------------------------------------- */

static int pdm_network_wait_provider_probe(void)
{
    /*
     * Traditional kprobes + raw tracepoints.
     *
     * No tp_btf dependency.
     */
    return 0;
}


/* ---------------------------------------------------------
 * Provider start
 * --------------------------------------------------------- */

static int pdm_network_wait_provider_start(void)
{
    if (network_wait_bpf != NULL)
        return 0;

    network_wait_bpf =
        network_wait_bpf__open();

    if (!network_wait_bpf)
    {
        LOG_ERROR(
            "NETWORK_WAIT: failed to open BPF skeleton");

        return -1;
    }

    if (network_wait_bpf__load(
            network_wait_bpf) != 0)
    {
        LOG_ERROR(
            "NETWORK_WAIT: failed to load BPF program");

        network_wait_bpf__destroy(
            network_wait_bpf);

        network_wait_bpf = NULL;

        return -1;
    }

    if (network_wait_bpf__attach(
            network_wait_bpf) != 0)
    {
        LOG_ERROR(
            "NETWORK_WAIT: failed to attach BPF programs");

        network_wait_bpf__destroy(
            network_wait_bpf);

        network_wait_bpf = NULL;

        return -1;
    }

    monitored_pids_map_fd =
        bpf_map__fd(
            network_wait_bpf->maps.monitored_pids);

    monitored_tids_map_fd =
        bpf_map__fd(
            network_wait_bpf->maps.monitored_tids);

    active_window_map_fd =
        bpf_map__fd(
            network_wait_bpf->maps.active_window);

    window_inflight_map_fd =
        bpf_map__fd(
            network_wait_bpf->maps.window_inflight);

    network_wait_window_a_map_fd =
        bpf_map__fd(
            network_wait_bpf->maps.network_wait_window_a);

    network_wait_window_b_map_fd =
        bpf_map__fd(
            network_wait_bpf->maps.network_wait_window_b);

    if (monitored_pids_map_fd < 0 ||
        monitored_tids_map_fd < 0 ||
        active_window_map_fd < 0 ||
        window_inflight_map_fd < 0 ||
        network_wait_window_a_map_fd < 0 ||
        network_wait_window_b_map_fd < 0)
    {
        LOG_ERROR(
            "NETWORK_WAIT: invalid BPF map FD");

        network_wait_bpf__destroy(
            network_wait_bpf);

        network_wait_bpf = NULL;

        return -1;
    }

    /*
     * Clear any stale state.
     */
    if (pdm_network_wait_reset_window(network_wait_window_a_map_fd) != 0 ||
        pdm_network_wait_reset_window(network_wait_window_b_map_fd) != 0)
    {
        LOG_ERROR("NETWORK_WAIT: failed to clear aggregation maps at startup");
        network_wait_bpf__detach(network_wait_bpf);
        network_wait_bpf__destroy(network_wait_bpf);
        network_wait_bpf = NULL;
        monitored_pids_map_fd = -1;
        monitored_tids_map_fd = -1;
        active_window_map_fd = -1;
        window_inflight_map_fd = -1;
        network_wait_window_a_map_fd = -1;
        network_wait_window_b_map_fd = -1;
        return -1;
    }

    network_wait_pending_window = -1;
    for (uint32_t inflight_key = 0; inflight_key < 2; ++inflight_key)
    {
        uint64_t zero = 0;
        if (bpf_map_update_elem(
                window_inflight_map_fd,
                &inflight_key,
                &zero,
                BPF_ANY) != 0)
        {
            LOG_ERROR("NETWORK_WAIT: failed to initialize in-flight counter");
            network_wait_bpf__detach(network_wait_bpf);
            network_wait_bpf__destroy(network_wait_bpf);
            network_wait_bpf = NULL;
            return -1;
        }
    }

    /*
     * Initialize active window.
     */
    uint32_t active = 0;
    uint32_t key = 0;

    if (bpf_map_update_elem(
            active_window_map_fd,
            &key,
            &active,
            BPF_ANY) != 0)
    {
        LOG_ERROR(
            "NETWORK_WAIT: failed to initialize active window");

        network_wait_bpf__detach(network_wait_bpf);
        network_wait_bpf__destroy(network_wait_bpf);
        network_wait_bpf = NULL;
        monitored_pids_map_fd = -1;
        monitored_tids_map_fd = -1;
        active_window_map_fd = -1;
        window_inflight_map_fd = -1;
        network_wait_window_a_map_fd = -1;
        network_wait_window_b_map_fd = -1;
        return -1;
    }

    if (pdm_network_wait_start_window_thread() != 0)
    {
        network_wait_bpf__detach(network_wait_bpf);
        network_wait_bpf__destroy(network_wait_bpf);
        network_wait_bpf = NULL;
        monitored_pids_map_fd = -1;
        monitored_tids_map_fd = -1;
        active_window_map_fd = -1;
        window_inflight_map_fd = -1;
        network_wait_window_a_map_fd = -1;
        network_wait_window_b_map_fd = -1;
        return -1;
    }

    LOG_INFO(
        "Started provider 'PDM NETWORK_WAIT Provider'");

    return 0;
}


/* ---------------------------------------------------------
 * Provider stop
 * --------------------------------------------------------- */

static int pdm_network_wait_provider_stop(void)
{
    int flush_result = 0;

    pdm_network_wait_stop_window_thread();

    /* Stop the producer exactly once; retain its maps if persistence fails. */
    if (network_wait_bpf != NULL && !network_wait_bpf_detached)
    {
        network_wait_bpf__detach(network_wait_bpf);
        network_wait_bpf_detached = 1;
    }

    if (network_wait_bpf != NULL && active_window_map_fd >= 0)
    {
        if (pthread_mutex_lock(&network_wait_provider_mutex) != 0)
        {
            LOG_ERROR("NETWORK_WAIT: failed to acquire provider mutex during stop");
            flush_result = -1;
        }
        else
        {
            flush_result = pdm_network_wait_flush_all_windows_locked();
            pthread_mutex_unlock(&network_wait_provider_mutex);
        }
    }

    if (flush_result != 0)
    {
        /*
         * Keep the detached skeleton, map FDs and pending-window marker.
         * The resolver may retry stop while the SQLite connection remains
         * open. Destroying the maps here would discard unpersisted evidence.
         */
        LOG_ERROR("NETWORK_WAIT: final window flush failed; resources retained for retry");
        return -1;
    }

    monitored_pids_map_fd = -1;
    monitored_tids_map_fd = -1;
    active_window_map_fd = -1;
    window_inflight_map_fd = -1;
    network_wait_window_a_map_fd = -1;
    network_wait_window_b_map_fd = -1;
    network_wait_pending_window = -1;

    if (network_wait_bpf != NULL)
    {
        network_wait_bpf__destroy(network_wait_bpf);
        network_wait_bpf = NULL;
    }
    network_wait_bpf_detached = 0;

    LOG_INFO("Stopped provider 'PDM NETWORK_WAIT Provider'");
    return 0;
}

/* ---------------------------------------------------------
 * Add monitored PID
 * --------------------------------------------------------- */

static int pdm_network_wait_provider_add_pid(int pid)
{
    int result;

    if (pid <= 0)
        return -1;

    if (pthread_mutex_lock(&network_wait_provider_mutex) != 0)
        return -1;

    result = pdm_network_wait_add_monitored_pid(pid);
    pthread_mutex_unlock(&network_wait_provider_mutex);
    return result;
}


/* ---------------------------------------------------------
 * Remove monitored PID
 * --------------------------------------------------------- */

static int pdm_network_wait_provider_remove_pid(int pid)
{
    int result;

    if (pid <= 0)
        return -1;

    if (pthread_mutex_lock(&network_wait_provider_mutex) != 0)
        return -1;

    /* Stop new evidence for this PID before removing its TIDs. */
    result = pdm_network_wait_remove_monitored_pid(pid);
    pthread_mutex_unlock(&network_wait_provider_mutex);
    return result;
}


/* ---------------------------------------------------------
 * Provider definition
 * --------------------------------------------------------- */

static const pdm_evidence_provider_t pdm_network_wait_provider = {
    .name =
        "PDM NETWORK_WAIT Provider",

    .evidence =
        PDM_EVIDENCE_NETWORK_WAIT,

    .required_capabilities =
    PDM_CAP_KPROBE |
    PDM_CAP_SCHED_TRACEPOINT,

    .priority =
        PDM_PROVIDER_PRIORITY_NORMAL,

    .probe =
        pdm_network_wait_provider_probe,

    .start =
        pdm_network_wait_provider_start,

    .stop =
        pdm_network_wait_provider_stop,

    .collect =
        NULL,

    .add_pid =
        pdm_network_wait_provider_add_pid,

    .remove_pid =
        pdm_network_wait_provider_remove_pid
};


/* ---------------------------------------------------------
 * Provider accessor
 * --------------------------------------------------------- */

const pdm_evidence_provider_t *
pdm_network_wait_provider_get(void)
{
    return &pdm_network_wait_provider;
}
