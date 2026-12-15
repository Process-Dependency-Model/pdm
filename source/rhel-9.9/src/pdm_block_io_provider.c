/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <sys/types.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <pthread.h>
#include <stdatomic.h>
#include <time.h>
#include <unistd.h>

#include "io_wait.skel.h"

#include "pdm_block_io_provider.h"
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


/* =========================================================================
 * Configuration
 * =========================================================================
 */

#define PDM_IO_WAIT_WINDOW_SEC 5
#define PDM_IO_WAIT_DRAIN_TIMEOUT_MS 1000
#define PDM_IO_WAIT_DRAIN_POLL_NS 1000000L


/* =========================================================================
 * IO_WAIT aggregation structure
 *
 * Must match io_wait.bpf.c.
 * =========================================================================
 */

struct pdm_io_wait_window
{
    __u64 window_start_ns;

    __u64 total_io_wait_ns;

    __u64 max_io_wait_ns;

    __u64 io_wait_event_count;
};


/* =========================================================================
 * Provider state
 * =========================================================================
 */

static struct io_wait_bpf *io_wait_bpf = NULL;
static int io_wait_bpf_detached = 0;


/*
 * monitored_tids:
 *
 *     TID -> TGID
 */
static int monitored_tids_map_fd = -1;


/*
 * monitored_pids:
 *
 *     TGID -> enabled
 *
 * Multiple PIDs can be monitored simultaneously.
 */
static int monitored_pids_map_fd = -1;


/*
 * Active aggregation window.
 *
 *     key 0 -> 0 / 1
 */
static int active_window_map_fd = -1;


/*
 * Double-buffered aggregation maps.
 */
static int io_wait_window_a_map_fd = -1;
static int io_wait_window_b_map_fd = -1;
static int window_inflight_map_fd = -1;

/* Serializes worker rotation, PID changes, and final flushing. */
static pthread_mutex_t provider_mutex = PTHREAD_MUTEX_INITIALIZER;

/* -1 means there is no window awaiting a successful flush. */
static int pending_window = -1;



/* =========================================================================
 * Window thread
 * =========================================================================
 */

static pthread_t window_thread;

static atomic_int window_thread_running = ATOMIC_VAR_INIT(0);

static int window_thread_started = 0;


/* =========================================================================
 * PID / TID population
 * =========================================================================
 */

static int pdm_block_io_populate_tids(pid_t pid)
{
    char task_path[PATH_MAX];

    DIR *dir;
    struct dirent *entry;

    if (monitored_tids_map_fd < 0)
    {
        LOG_ERROR(
            "Block IO Provider monitored_tids map is not initialized");

        return -1;
    }

    if (pid <= 0)
    {
        LOG_ERROR(
            "Invalid PID %d",
            pid);

        return -1;
    }

    snprintf(
        task_path,
        sizeof(task_path),
        "/proc/%d/task",
        pid);

    dir = opendir(task_path);

    if (!dir)
    {
        LOG_ERROR(
            "Failed to open %s: %s",
            task_path,
            strerror(errno));

        return -1;
    }

    while ((entry = readdir(dir)) != NULL)
    {
        char *endptr;
        unsigned long tid_ul;

        __u32 tid;
        __u32 tgid;

        if (entry->d_name[0] == '.')
            continue;

        errno = 0;

        tid_ul =
            strtoul(
                entry->d_name,
                &endptr,
                10);

        if (errno != 0 ||
            endptr == entry->d_name ||
            *endptr != '\0' ||
            tid_ul > UINT32_MAX)
        {
            continue;
        }

        tid = (__u32)tid_ul;
        tgid = (__u32)pid;

        if (bpf_map_update_elem(
                monitored_tids_map_fd,
                &tid,
                &tgid,
                BPF_ANY) != 0)
        {
            LOG_ERROR(
                "Failed to add TID %u for PID %u: %s",
                tid,
                tgid,
                strerror(errno));

            closedir(dir);

            return -1;
        }

        LOG_INFO(
            "Block IO Provider: added TID %u for PID %u",
            tid,
            tgid);
    }

    closedir(dir);

    return 0;
}


/* =========================================================================
 * PID / TID cleanup
 * =========================================================================
 */

static int pdm_block_io_remove_tids(pid_t pid)
{
    char task_path[PATH_MAX];

    DIR *dir;
    struct dirent *entry;

    int result = 0;

    if (monitored_tids_map_fd < 0)
        return -1;

    if (pid <= 0)
        return -1;

    snprintf(
        task_path,
        sizeof(task_path),
        "/proc/%d/task",
        pid);

    dir = opendir(task_path);

    if (!dir)
    {
        if (errno == ENOENT)
            return 0;

        LOG_ERROR(
            "Failed to open %s: %s",
            task_path,
            strerror(errno));

        return -1;
    }

    while ((entry = readdir(dir)) != NULL)
    {
        char *endptr;
        unsigned long tid_ul;

        __u32 tid;

        if (entry->d_name[0] == '.')
            continue;

        errno = 0;

        tid_ul =
            strtoul(
                entry->d_name,
                &endptr,
                10);

        if (errno != 0 ||
            endptr == entry->d_name ||
            *endptr != '\0' ||
            tid_ul > UINT32_MAX)
        {
            continue;
        }

        tid = (__u32)tid_ul;

        if (bpf_map_delete_elem(
                monitored_tids_map_fd,
                &tid) != 0)
        {
            if (errno != ENOENT)
            {
                LOG_ERROR(
                    "Failed to remove TID %u: %s",
                    tid,
                    strerror(errno));

                result = -1;
            }
        }
    }

    closedir(dir);

    return result;
}


/* =========================================================================
 * Monitored PID set
 * =========================================================================
 */

static int pdm_block_io_add_monitored_pid(pid_t pid)
{
    __u32 key;
    __u8 enabled = 1;

    if (monitored_pids_map_fd < 0)
        return -1;

    key = (__u32)pid;

    if (bpf_map_update_elem(
            monitored_pids_map_fd,
            &key,
            &enabled,
            BPF_ANY) != 0)
    {
        LOG_ERROR(
            "Failed to add monitored IO_WAIT PID %u: %s",
            key,
            strerror(errno));

        return -1;
    }

    return 0;
}


static int pdm_block_io_remove_monitored_pid(pid_t pid)
{
    __u32 key;

    if (monitored_pids_map_fd < 0)
        return -1;

    key = (__u32)pid;

    if (bpf_map_delete_elem(
            monitored_pids_map_fd,
            &key) != 0)
    {
        if (errno != ENOENT)
        {
            LOG_ERROR(
                "Failed to remove monitored IO_WAIT PID %u: %s",
                key,
                strerror(errno));

            return -1;
        }
    }

    return 0;
}


/* =========================================================================
 * Window helpers
 * =========================================================================
 */

static int pdm_block_io_reset_window_pid(
        int map_fd,
        __u32 pid)
{
    struct pdm_io_wait_window zero;

    memset(
        &zero,
        0,
        sizeof(zero));

    if (bpf_map_update_elem(
            map_fd,
            &pid,
            &zero,
            BPF_ANY) != 0)
    {
        LOG_ERROR(
            "Failed to reset IO_WAIT window for PID %u: %s",
            pid,
            strerror(errno));

        return -1;
    }

    return 0;
}


/*
 * Read completed IO_WAIT aggregation.
 *
 * IMPORTANT:
 *
 * The caller has already switched active_window
 * before calling this function.
 */
static int pdm_block_io_flush_window(
        int completed_window)
{
    int map_fd;
    __u32 current_pid;
    __u32 next_pid;
    int have_current_pid = 0;
    struct pdm_io_wait_window window;

    if (completed_window == 0)
        map_fd = io_wait_window_a_map_fd;
    else
        map_fd = io_wait_window_b_map_fd;

    /*
     * Iterate over the completed window. Each key is a TGID.
     */
while (1)
{
    const __u32 *current_key = have_current_pid
                                   ? &current_pid
                                   : NULL;

    if (bpf_map_get_next_key(map_fd, current_key, &next_pid) != 0)
    {
        int saved_errno = errno;

        if (saved_errno == ENOENT)
            break;

        LOG_ERROR("Failed to iterate IO_WAIT window map: %s",
                  strerror(saved_errno));
        return -1;
    }

    /*
     * Maintain cursor storage for the next iteration.
     */
    current_pid = next_pid;
    have_current_pid = 1;

    __u32 pid = next_pid;

    memset(&window, 0, sizeof(window));

    if (bpf_map_lookup_elem(map_fd, &pid, &window) != 0)
    {
        LOG_ERROR("Failed to read IO_WAIT window for PID %u", pid);
        return -1;
    }

    if (window.io_wait_event_count == 0)
    {
        if (pdm_block_io_reset_window_pid(map_fd, pid) != 0)
            return -1;

        continue;
    }

    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
    {
        LOG_ERROR("Failed to read monotonic clock");
        return -1;
    }

    uint64_t window_end_ts =
        ((uint64_t)ts.tv_sec * 1000000000ULL) + ts.tv_nsec;

    LOG_INFO("IO_WAIT PID=%u start=%llu end=%llu events=%llu "
         "total_wait_ns=%llu max_wait_ns=%llu",
         pid,
         (unsigned long long)window.window_start_ns,
         (unsigned long long)window_end_ts,
         (unsigned long long)window.io_wait_event_count,
         (unsigned long long)window.total_io_wait_ns,
         (unsigned long long)window.max_io_wait_ns);

    if (pdm_db_insert_io_wait_evidence(
            (int)pid,
            window.window_start_ns,
            window_end_ts,
            window.total_io_wait_ns,
            window.max_io_wait_ns,
            window.io_wait_event_count) != 0)
    {
        return -1;
    }

    if (pdm_block_io_reset_window_pid(map_fd, pid) != 0)
        return -1;
}

    return 0;
}


/* =========================================================================
 * Window rotation and handoff
 * =========================================================================
 */

/* Caller must hold provider_mutex. */
static int pdm_block_io_wait_for_window_writers(int window_index)
{
    __u32 key = (__u32)window_index;
    struct timespec pause;
    unsigned int elapsed_ms;

    pause.tv_sec = 0;
    pause.tv_nsec = PDM_IO_WAIT_DRAIN_POLL_NS;

    for (elapsed_ms = 0;
         elapsed_ms < PDM_IO_WAIT_DRAIN_TIMEOUT_MS;
         elapsed_ms++)
    {
        __u64 inflight = 0;

        if (bpf_map_lookup_elem(
                window_inflight_map_fd,
                &key,
                &inflight) != 0)
        {
            LOG_ERROR(
                "Failed to read IO_WAIT in-flight counter for window %d: %s",
                window_index,
                strerror(errno));
            return -1;
        }

        if (inflight == 0)
            return 0;

        nanosleep(&pause, NULL);
    }

    LOG_ERROR(
        "Timed out waiting for IO_WAIT window %d writers to drain",
        window_index);

    return -1;
}


/* Caller must hold provider_mutex. */
static int pdm_block_io_flush_pending_window(void)
{
    if (pending_window < 0)
        return 0;

    if (pdm_block_io_wait_for_window_writers(pending_window) != 0)
        return -1;

    if (pdm_block_io_flush_window(pending_window) != 0)
    {
        LOG_ERROR(
            "IO_WAIT window %d flush failed; retaining it for retry",
            pending_window);
        return -1;
    }

    pending_window = -1;
    return 0;
}


/* Caller must hold provider_mutex. */
static int pdm_block_io_rotate_window_locked(void)
{
    __u32 key = 0;
    __u32 active;
    __u32 new_active;

    /* Never rotate again while an older window remains unflushed. */
    if (pending_window >= 0)
        return pdm_block_io_flush_pending_window();

    if (bpf_map_lookup_elem(
            active_window_map_fd,
            &key,
            &active) != 0)
    {
        LOG_ERROR(
            "Failed to read active IO_WAIT window: %s",
            strerror(errno));
        return -1;
    }

    if (active > 1)
    {
        LOG_ERROR(
            "Invalid active IO_WAIT window index: %u",
            active);
        return -1;
    }

    new_active = (active == 0) ? 1 : 0;

    if (bpf_map_update_elem(
            active_window_map_fd,
            &key,
            &new_active,
            BPF_ANY) != 0)
    {
        LOG_ERROR(
            "Failed to switch active IO_WAIT window: %s",
            strerror(errno));
        return -1;
    }

    /* Record ownership before attempting any operation that can fail. */
    pending_window = (int)active;

    return pdm_block_io_flush_pending_window();
}


/* Caller must hold provider_mutex. Drain a pending window first, then
 * rotate and drain the currently active window. Used for PID removal
 * and shutdown so both buffers are known to be empty before teardown. */
static int pdm_block_io_flush_all_windows_locked(void)
{
    if (pending_window >= 0 &&
        pdm_block_io_flush_pending_window() != 0)
        return -1;

    return pdm_block_io_rotate_window_locked();
}


static int pdm_block_io_rotate_window(void)
{
    int result;

    if (pthread_mutex_lock(&provider_mutex) != 0)
    {
        LOG_ERROR("Failed to acquire IO_WAIT provider mutex");
        return -1;
    }

    result = pdm_block_io_rotate_window_locked();

    pthread_mutex_unlock(&provider_mutex);
    return result;
}


/* =========================================================================
 * Window thread
 * =========================================================================
 */

static void *pdm_block_io_window_thread(void *arg)
{
    (void)arg;

    while (atomic_load_explicit(
               &window_thread_running,
               memory_order_acquire))
    {
        unsigned int remaining = PDM_IO_WAIT_WINDOW_SEC;

        while (remaining > 0 &&
               atomic_load_explicit(
                   &window_thread_running,
                   memory_order_acquire))
        {
            remaining = sleep(remaining);
        }

        if (!atomic_load_explicit(
                &window_thread_running,
                memory_order_acquire))
            break;

        if (pdm_block_io_rotate_window() != 0)
        {
            LOG_ERROR(
                "IO_WAIT periodic window rotation failed; pending window will be retried");
        }
    }

    return NULL;
}


static int pdm_block_io_start_window_thread(void)
{
    atomic_store_explicit(
        &window_thread_running,
        1,
        memory_order_release);

    if (pthread_create(
            &window_thread,
            NULL,
            pdm_block_io_window_thread,
            NULL) != 0)
    {
        LOG_ERROR("Failed to create IO_WAIT window thread");
        atomic_store_explicit(
            &window_thread_running,
            0,
            memory_order_release);
        return -1;
    }

    window_thread_started = 1;
    return 0;
}


static void pdm_block_io_stop_window_thread(void)
{
    if (!window_thread_started)
        return;

    atomic_store_explicit(
        &window_thread_running,
        0,
        memory_order_release);

    pthread_join(window_thread, NULL);
    window_thread_started = 0;
}


/* =========================================================================
 * Provider probe
 * =========================================================================
 */

static int pdm_block_io_provider_probe(void)
{
    LOG_INFO(
        "IO_WAIT Provider available");

    return 0;
}


/* =========================================================================
 * Provider start
 * =========================================================================
 */

static int pdm_block_io_provider_start(void)
{
    int err;

    LOG_INFO(
        "Starting IO_WAIT Provider");


    if (io_wait_bpf != NULL)
    {
        LOG_ERROR(
            "IO_WAIT Provider is already started");

        return -1;
    }


    /*
     * Open skeleton.
     */
    io_wait_bpf =
        io_wait_bpf__open();

    if (!io_wait_bpf)
    {
        LOG_ERROR(
            "Failed to open IO_WAIT BPF skeleton");

        return -1;
    }


    /*
     * Load BPF programs/maps.
     */
    err =
        io_wait_bpf__load(
            io_wait_bpf);

    if (err)
    {
        LOG_ERROR(
            "Failed to load IO_WAIT BPF program: %d",
            err);

        goto cleanup;
    }


    /*
     * Attach raw tracepoints.
     */
    err =
        io_wait_bpf__attach(
            io_wait_bpf);

    if (err)
    {
        LOG_ERROR(
            "Failed to attach IO_WAIT BPF programs: %d",
            err);

        goto cleanup;
    }


    /*
     * Obtain map FDs.
     */
    monitored_tids_map_fd =
        bpf_map__fd(
            io_wait_bpf->maps.monitored_tids);

    monitored_pids_map_fd =
        bpf_map__fd(
            io_wait_bpf->maps.monitored_pids);

    active_window_map_fd =
        bpf_map__fd(
            io_wait_bpf->maps.active_window);

    io_wait_window_a_map_fd =
        bpf_map__fd(
            io_wait_bpf->maps.io_wait_window_a);

    io_wait_window_b_map_fd =
        bpf_map__fd(
            io_wait_bpf->maps.io_wait_window_b);

    window_inflight_map_fd =
        bpf_map__fd(
            io_wait_bpf->maps.window_inflight);


    if (monitored_tids_map_fd < 0 ||
        monitored_pids_map_fd < 0 ||
        active_window_map_fd < 0 ||
        io_wait_window_a_map_fd < 0 ||
        io_wait_window_b_map_fd < 0 ||
        window_inflight_map_fd < 0)
    {
        LOG_ERROR(
            "Failed to obtain one or more IO_WAIT BPF map FDs");

        err = -1;

        goto cleanup;
    }


    /* Initialize both in-flight counters and pending-window state. */
    {
        __u32 index;
        __u64 zero = 0;

        for (index = 0; index < 2; index++)
        {
            if (bpf_map_update_elem(
                    window_inflight_map_fd,
                    &index,
                    &zero,
                    BPF_ANY) != 0)
            {
                LOG_ERROR(
                    "Failed to initialize IO_WAIT in-flight counter %u: %s",
                    index,
                    strerror(errno));
                err = -1;
                goto cleanup;
            }
        }

        pending_window = -1;
    }

    /*
     * Start with window A active.
     */
    {
        __u32 key = 0;
        __u32 active = 0;

        if (bpf_map_update_elem(
                active_window_map_fd,
                &key,
                &active,
                BPF_ANY) != 0)
        {
            LOG_ERROR(
                "Failed to initialize active IO_WAIT window");

            err = -1;

            goto cleanup;
        }
    }


    /*
     * Aggregation HASH maps start empty. PIDs are inserted
     * into both windows when they are added for monitoring.
     */


    /*
     * Start five-second aggregation rotation.
     */
    if (pdm_block_io_start_window_thread() != 0)
    {
        err = -1;

        goto cleanup;
    }


    LOG_INFO(
        "IO_WAIT Provider started successfully");

    LOG_INFO(
        "IO_WAIT window: %d seconds",
        PDM_IO_WAIT_WINDOW_SEC);

    return 0;


cleanup:

    pdm_block_io_stop_window_thread();

    monitored_tids_map_fd = -1;
    monitored_pids_map_fd = -1;
    active_window_map_fd = -1;
    io_wait_window_a_map_fd = -1;
    io_wait_window_b_map_fd = -1;
    window_inflight_map_fd = -1;
    pending_window = -1;

    io_wait_bpf__destroy(
        io_wait_bpf);

    io_wait_bpf = NULL;

    return err;
}


/* =========================================================================
 * Provider stop
 * =========================================================================
 */

static int pdm_block_io_provider_stop(void)
{
    int flush_result = 0;

    LOG_INFO("Stopping IO_WAIT Provider");

    /* The worker must be gone before the final drain or map teardown. */
    pdm_block_io_stop_window_thread();

    /* Stop new tracepoint invocations exactly once. */
    if (io_wait_bpf != NULL && !io_wait_bpf_detached)
    {
        io_wait_bpf__detach(io_wait_bpf);
        io_wait_bpf_detached = 1;
    }

    if (io_wait_bpf != NULL && active_window_map_fd >= 0)
    {
        if (pthread_mutex_lock(&provider_mutex) != 0)
        {
            LOG_ERROR("Failed to acquire IO_WAIT mutex during stop");
            flush_result = -1;
        }
        else
        {
            flush_result = pdm_block_io_flush_all_windows_locked();
            pthread_mutex_unlock(&provider_mutex);
        }
    }

    if (flush_result != 0)
    {
        /* Retain detached maps and pending-window state for a stop retry. */
        LOG_ERROR("IO_WAIT final window flush failed; resources retained for retry");
        return -1;
    }

    monitored_tids_map_fd = -1;
    monitored_pids_map_fd = -1;
    active_window_map_fd = -1;
    io_wait_window_a_map_fd = -1;
    io_wait_window_b_map_fd = -1;
    window_inflight_map_fd = -1;
    pending_window = -1;

    if (io_wait_bpf)
    {
        io_wait_bpf__destroy(io_wait_bpf);
        io_wait_bpf = NULL;
    }
    io_wait_bpf_detached = 0;

    LOG_INFO("IO_WAIT Provider stopped");
    return 0;
}

/* =========================================================================
 * Add monitored PID
 * =========================================================================
 */

static int pdm_block_io_provider_add_pid_locked(pid_t pid)
{
    __u32 key;
    struct pdm_io_wait_window zero;

    if (monitored_tids_map_fd < 0 ||
        monitored_pids_map_fd < 0)
    {
        LOG_ERROR(
            "IO_WAIT Provider is not started");

        return -1;
    }

    if (pid <= 0)
    {
        LOG_ERROR(
            "Invalid PID %d",
            pid);

        return -1;
    }

    /*
     * Add PID to the monitored set before scanning
     * /proc/<pid>/task.
     *
     * Threads created after this point are caught by
     * sched_process_fork.
     */
    if (pdm_block_io_add_monitored_pid(pid) != 0)
        return -1;

    /*
     * Populate existing TIDs.
     */
    if (pdm_block_io_populate_tids(pid) != 0)
    {
        pdm_block_io_remove_monitored_pid(pid);
        return -1;
    }

    /*
     * Create a per-PID aggregation entry in both buffers.
     */
    key = (__u32)pid;

    memset(
        &zero,
        0,
        sizeof(zero));

    if (bpf_map_update_elem(
            io_wait_window_a_map_fd,
            &key,
            &zero,
            BPF_ANY) != 0)
    {
        LOG_ERROR(
            "Failed to initialize IO_WAIT window A for PID %d: %s",
            pid,
            strerror(errno));

        pdm_block_io_remove_monitored_pid(pid);
        pdm_block_io_remove_tids(pid);

        return -1;
    }

    if (bpf_map_update_elem(
            io_wait_window_b_map_fd,
            &key,
            &zero,
            BPF_ANY) != 0)
    {
        LOG_ERROR(
            "Failed to initialize IO_WAIT window B for PID %d: %s",
            pid,
            strerror(errno));

        pdm_block_io_remove_monitored_pid(pid);
        pdm_block_io_remove_tids(pid);

        bpf_map_delete_elem(
            io_wait_window_a_map_fd,
            &key);

        return -1;
    }

    LOG_INFO(
        "IO_WAIT Provider monitoring PID %d",
        pid);

    return 0;
}


static int pdm_block_io_provider_remove_pid_locked(pid_t pid)
{
    __u32 key;

    if (monitored_pids_map_fd < 0 ||
        monitored_tids_map_fd < 0)
    {
        LOG_ERROR(
            "IO_WAIT Provider is not started");

        return -1;
    }

    if (pid <= 0)
        return -1;

    /*
     * Stop accepting newly-created threads.
     */
    if (pdm_block_io_remove_monitored_pid(pid) != 0)
        return -1;

    /*
     * Remove current TIDs.
     */
    if (pdm_block_io_remove_tids(pid) != 0)
    {
        LOG_ERROR(
            "Failed to remove TIDs for PID %d",
            pid);

        return -1;
    }

    /*
     * Flush the current window so evidence accumulated
     * before removal is not lost.
     */
    if (active_window_map_fd >= 0 &&
        pdm_block_io_flush_all_windows_locked() != 0)
    {
        LOG_ERROR(
            "Unable to flush IO_WAIT evidence before removing PID %d; retaining aggregation entries",
            pid);
        return -1;
    }

    /*
     * Remove the PID's aggregation entries only after both windows
     * have been successfully drained.
     */
    key = (__u32)pid;

    if (bpf_map_delete_elem(
            io_wait_window_a_map_fd,
            &key) != 0 &&
        errno != ENOENT)
    {
        LOG_ERROR(
            "Failed to remove IO_WAIT window A for PID %d: %s",
            pid,
            strerror(errno));

        return -1;
    }

    if (bpf_map_delete_elem(
            io_wait_window_b_map_fd,
            &key) != 0 &&
        errno != ENOENT)
    {
        LOG_ERROR(
            "Failed to remove IO_WAIT window B for PID %d: %s",
            pid,
            strerror(errno));

        return -1;
    }

    LOG_INFO(
        "Removed PID %d from IO_WAIT Provider",
        pid);

    return 0;
}


static int pdm_block_io_provider_add_pid(pid_t pid)
{
    int result;

    if (pthread_mutex_lock(&provider_mutex) != 0)
        return -1;

    result = pdm_block_io_provider_add_pid_locked(pid);

    pthread_mutex_unlock(&provider_mutex);
    return result;
}


static int pdm_block_io_provider_remove_pid(pid_t pid)
{
    int result;

    if (pthread_mutex_lock(&provider_mutex) != 0)
        return -1;

    result = pdm_block_io_provider_remove_pid_locked(pid);

    pthread_mutex_unlock(&provider_mutex);
    return result;
}


/* =========================================================================
 * Provider definition
 * =========================================================================
 */

const pdm_evidence_provider_t pdm_block_io_provider =
{
    .name =
        "PDM IO_WAIT Provider",

    .evidence =
        PDM_EVIDENCE_BLOCK_IO,

    .required_capabilities =
        PDM_CAP_SCHED_TRACEPOINT,

    .priority =
        PDM_PROVIDER_PRIORITY_NORMAL,

    .probe =
        pdm_block_io_provider_probe,

    .start =
        pdm_block_io_provider_start,

    .stop =
        pdm_block_io_provider_stop,

    .collect =
        NULL,

    .add_pid =
        pdm_block_io_provider_add_pid,

    .remove_pid =
        pdm_block_io_provider_remove_pid
};


/* =========================================================================
 * Provider accessor
 * =========================================================================
 */

const pdm_evidence_provider_t *
pdm_block_io_provider_get(void)
{
    return &pdm_block_io_provider;
}