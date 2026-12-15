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
#include <time.h>

#include <unistd.h>

#include "cpu_delay.skel.h"

#include "pdm_cpu_delay_provider.h"
#include "pdm_log.h"
#include "pdm_capability_manager.h"
#include "pdm_time.h"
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

#define PDM_CPU_DELAY_WINDOW_SEC 5


/* =========================================================================
 * CPU Delay aggregation structure
 *
 * Must match the structure defined in cpu_delay.bpf.c.
 * =========================================================================
 */

struct pdm_cpu_delay_window
{
    __u64 window_start_ns;

    __u64 total_delay_ns;

    __u64 max_delay_ns;

    __u64 delay_event_count;
};


/* =========================================================================
 * Provider state
 * =========================================================================
 */

static struct cpu_delay_bpf *cpu_delay_bpf = NULL;
static int cpu_delay_bpf_detached = 0;


/*
 * monitored_tids:
 *
 *     TID -> TGID
 */
static int monitored_tids_map_fd = -1;


/*
 * monitored_pids:
 *
 *     TGID -> 1
 *
 * BPF uses this map to determine which processes
 * should have newly-created threads added to
 * monitored_tids.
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
static int cpu_delay_window_a_map_fd = -1;
static int cpu_delay_window_b_map_fd = -1;

/* BPF in-flight writer counters, indexed by window A/B. */
static int cpu_delay_window_inflight_map_fd = -1;

/* A switched window remains pending until quiescent and flushed. */
static int cpu_delay_pending_window = -1;

#define PDM_CPU_DELAY_DRAIN_TIMEOUT_MS 1000

/*
 * Last completed CPU-delay window boundary.
 *
 * The resolver may call provider->collect() more frequently
 * than the CPU-delay aggregation interval. This timestamp
 * prevents every resolver collection from rotating the
 * aggregation buffers.
 */
static uint64_t cpu_delay_last_window_ns = 0;


/* =========================================================================
 * PID / TID population
 * =========================================================================
 */

static int pdm_cpu_delay_populate_tids(pid_t pid)
{
    char task_path[PATH_MAX];

    DIR *dir;
    struct dirent *entry;

    if (monitored_tids_map_fd < 0)
    {
        LOG_ERROR(
            "CPU Delay Provider monitored_tids map is not initialized");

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
            "CPU Delay Provider: added TID %u for PID %u",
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

static int pdm_cpu_delay_remove_tids(pid_t pid)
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

        /*
         * The BPF exit handler may already have removed it.
         */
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
 * Monitored PID map
 * =========================================================================
 */

static int pdm_cpu_delay_add_monitored_pid(pid_t pid)
{
    __u32 tgid = (__u32)pid;
    __u32 value = 1;

    if (monitored_pids_map_fd < 0)
        return -1;

    if (bpf_map_update_elem(
            monitored_pids_map_fd,
            &tgid,
            &value,
            BPF_ANY) != 0)
    {
        LOG_ERROR(
            "Failed to add monitored PID %u: %s",
            tgid,
            strerror(errno));

        return -1;
    }

    return 0;
}


static int pdm_cpu_delay_remove_monitored_pid(pid_t pid)
{
    __u32 tgid = (__u32)pid;

    if (monitored_pids_map_fd < 0)
        return -1;

    if (bpf_map_delete_elem(
            monitored_pids_map_fd,
            &tgid) != 0)
    {
        if (errno == ENOENT)
            return 0;

        LOG_ERROR(
            "Failed to remove monitored PID %u: %s",
            tgid,
            strerror(errno));

        return -1;
    }

    return 0;
}


/* =========================================================================
 * Aggregation window helpers
 * =========================================================================
 */

static int pdm_cpu_delay_reset_window(
        int map_fd)
{
    __u32 key;

    /*
     * Aggregation maps are HASH maps keyed by TGID.
     *
     * Reset by repeatedly deleting the first key. This helper is
     * used only during provider startup/cleanup, not in the hot path.
     */
    while (bpf_map_get_next_key(
               map_fd,
               NULL,
               &key) == 0)
    {
        if (bpf_map_delete_elem(
                map_fd,
                &key) != 0)
        {
            if (errno == ENOENT)
                continue;

            LOG_ERROR(
                "Failed to clear CPU-delay window key %u: %s",
                key,
                strerror(errno));

            return -1;
        }
    }

    return 0;
}


/*
 * Wait until BPF has stopped writing to the specified window.
 *
 * The BPF side increments its in-flight counter before validating
 * the active selector. After userspace flips the selector, this
 * counter reaching zero proves that no BPF invocation can still
 * update the completed window.
 */
static int pdm_cpu_delay_wait_window_quiescent(int window_index)
{
    __u32 key;
    __u64 in_flight;
    struct timespec pause = { .tv_sec = 0, .tv_nsec = 1000000L };
    int elapsed_ms;

    if (cpu_delay_window_inflight_map_fd < 0 ||
        window_index < 0 || window_index > 1)
        return -1;

    key = (__u32)window_index;

    for (elapsed_ms = 0;
         elapsed_ms < PDM_CPU_DELAY_DRAIN_TIMEOUT_MS;
         elapsed_ms++)
    {
        if (bpf_map_lookup_elem(
                cpu_delay_window_inflight_map_fd,
                &key,
                &in_flight) != 0)
        {
            LOG_ERROR(
                "Failed to read CPU-delay in-flight counter for window %d: %s",
                window_index,
                strerror(errno));
            return -1;
        }

        if (in_flight == 0)
            return 0;

        nanosleep(&pause, NULL);
    }

    LOG_ERROR(
        "Timed out waiting for CPU-delay window %d writers to drain",
        window_index);

    return -1;
}


/*
 * Read and persist all completed per-TGID windows.
 *
 * IMPORTANT:
 *
 * The caller has switched active_window and confirmed that the
 * completed buffer's BPF in-flight writer count is zero before
 * calling this function. Only then is the map safe to consume.
 */
static int pdm_cpu_delay_flush_window(
        int completed_window)
{
    int map_fd;

    __u32 pid;
    __u32 next_pid;

    struct pdm_cpu_delay_window window;

    if (completed_window == 0)
        map_fd = cpu_delay_window_a_map_fd;
    else
        map_fd = cpu_delay_window_b_map_fd;

    if (map_fd < 0)
        return -1;

    /*
     * Iterate over every TGID present in the completed hash map.
     *
     * Each entry represents one process aggregation.
     */
    pid = 0;

    while (bpf_map_get_next_key(
               map_fd,
               NULL,
               &pid) == 0)
    {
        int have_next =
            (bpf_map_get_next_key(
                 map_fd,
                 &pid,
                 &next_pid) == 0);

        memset(
            &window,
            0,
            sizeof(window));

        if (bpf_map_lookup_elem(
                map_fd,
                &pid,
                &window) != 0)
        {
            if (errno == ENOENT)
            {
                /*
                 * The entry disappeared between iteration and lookup.
                 */
                if (have_next)
                {
                    pid = next_pid;
                    continue;
                }

                break;
            }

            LOG_ERROR(
                "Failed to read CPU-delay window %d for PID %u: %s",
                completed_window,
                pid,
                strerror(errno));

            return -1;
        }

        /*
         * Nothing observed for this PID.
         */
        if (window.delay_event_count == 0)
        {
            if (bpf_map_delete_elem(
                    map_fd,
                    &pid) != 0 &&
                errno != ENOENT)
            {
                LOG_ERROR(
                    "Failed to clear empty CPU-delay window "
                    "for PID %u: %s",
                    pid,
                    strerror(errno));

                return -1;
            }

            if (have_next)
            {
                pid = next_pid;
                continue;
            }

            break;
        }

        uint64_t window_start_ts =
            window.window_start_ns;


        uint64_t window_end_ts = pdm_monotonic_ns();

        LOG_INFO(
            "CPU Delay window: "
            "PID=%u "
            "start=%llu "
            "end=%llu "
            "events=%llu "
            "total_delay_ns=%llu "
            "max_delay_ns=%llu",
            pid,
            (unsigned long long)window_start_ts,
            (unsigned long long)window_end_ts,
            (unsigned long long)window.delay_event_count,
            (unsigned long long)window.total_delay_ns,
            (unsigned long long)window.max_delay_ns);

        /*
         * Persist ONE aggregated evidence record for this PID.
         */
        if (pdm_db_insert_cpu_delay_evidence(
                (pid_t)pid,
                window_start_ts,
                window_end_ts,
                window.total_delay_ns,
                window.max_delay_ns,
                window.delay_event_count) != 0)
        {
            LOG_ERROR(
                "Failed to persist CPU-delay evidence "
                "for PID %u",
                pid);

            /*
             * Do NOT delete the entry on database failure.
             * This preserves the aggregation for retry.
             */
            return -1;
        }

        /*
         * Reset only after successful persistence.
         */
        if (bpf_map_delete_elem(
                map_fd,
                &pid) != 0 &&
            errno != ENOENT)
        {
            LOG_ERROR(
                "Failed to clear completed CPU-delay window "
                "for PID %u: %s",
                pid,
                strerror(errno));

            return -1;
        }

        if (have_next)
        {
            pid = next_pid;
            continue;
        }

        break;
    }

    return 0;
}


/* =========================================================================
 * Window rotation
 * =========================================================================
 */

static int pdm_cpu_delay_rotate_window(void)
{
    __u32 key = 0;
    __u32 active;
    __u32 new_active;

    /*
     * Complete any previous handoff first. A timed-out or failed
     * flush must not allow the selector to rotate back onto a
     * window that still contains unconsumed evidence.
     */
    if (cpu_delay_pending_window >= 0)
    {
        if (pdm_cpu_delay_wait_window_quiescent(
                cpu_delay_pending_window) != 0)
            return -1;

        if (pdm_cpu_delay_flush_window(
                cpu_delay_pending_window) != 0)
            return -1;

        cpu_delay_pending_window = -1;
    }

    if (bpf_map_lookup_elem(
            active_window_map_fd,
            &key,
            &active) != 0)
    {
        LOG_ERROR(
            "Failed to read active CPU-delay window: %s",
            strerror(errno));
        return -1;
    }

    if (active > 1)
    {
        LOG_ERROR(
            "Invalid active CPU-delay window index: %u",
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
            "Failed to switch active CPU-delay window: %s",
            strerror(errno));
        return -1;
    }

    /* Record ownership immediately so failures remain retryable. */
    cpu_delay_pending_window = (int)active;

    if (pdm_cpu_delay_wait_window_quiescent(
            cpu_delay_pending_window) != 0)
        return -1;

    if (pdm_cpu_delay_flush_window(
            cpu_delay_pending_window) != 0)
        return -1;

    cpu_delay_pending_window = -1;
    return 0;
}


/* =========================================================================
 * Provider probe
 * =========================================================================
 */

static int pdm_cpu_delay_provider_probe(void)
{
    LOG_INFO(
        "CPU Delay Provider available");

    return 0;
}


/* =========================================================================
 * Provider start
 * =========================================================================
 */

static int pdm_cpu_delay_provider_start(void)
{
    int err;

    LOG_INFO(
        "Starting CPU Delay Provider");

    if (cpu_delay_bpf != NULL)
    {
        LOG_ERROR(
            "CPU Delay Provider is already started");

        return -1;
    }


    /*
     * Open skeleton.
     */
    cpu_delay_bpf =
        cpu_delay_bpf__open();

    if (!cpu_delay_bpf)
    {
        LOG_ERROR(
            "Failed to open CPU Delay BPF skeleton");

        return -1;
    }


    /*
     * Load BPF programs/maps.
     */
    err =
        cpu_delay_bpf__load(
            cpu_delay_bpf);

    if (err)
    {
        LOG_ERROR(
            "Failed to load CPU Delay BPF program: %d",
            err);

        goto cleanup;
    }


    /*
     * Attach raw tracepoints.
     */
    err =
        cpu_delay_bpf__attach(
            cpu_delay_bpf);

    if (err)
    {
        LOG_ERROR(
            "Failed to attach CPU Delay BPF programs: %d",
            err);

        goto cleanup;
    }


    /*
     * Obtain map FDs.
     */
    monitored_tids_map_fd =
        bpf_map__fd(
            cpu_delay_bpf->maps.monitored_tids);

    monitored_pids_map_fd =
        bpf_map__fd(
            cpu_delay_bpf->maps.monitored_pids);

    active_window_map_fd =
        bpf_map__fd(
            cpu_delay_bpf->maps.active_window);

    cpu_delay_window_a_map_fd =
        bpf_map__fd(
            cpu_delay_bpf->maps.cpu_delay_window_a);

    cpu_delay_window_b_map_fd =
        bpf_map__fd(
            cpu_delay_bpf->maps.cpu_delay_window_b);

    cpu_delay_window_inflight_map_fd =
        bpf_map__fd(
            cpu_delay_bpf->maps.window_inflight);


    if (monitored_tids_map_fd < 0 ||
        monitored_pids_map_fd < 0 ||
        active_window_map_fd < 0 ||
        cpu_delay_window_a_map_fd < 0 ||
        cpu_delay_window_b_map_fd < 0 ||
        cpu_delay_window_inflight_map_fd < 0)
    {
        LOG_ERROR(
            "Failed to obtain one or more CPU Delay BPF map FDs");

        err = -1;

        goto cleanup;
    }


    /*
     * monitored_pids starts empty.
     */
    if (monitored_pids_map_fd < 0)
    {
        err = -1;

        goto cleanup;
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
                "Failed to initialize active CPU-delay window");

            err = -1;

            goto cleanup;
        }
    }


    /*
     * Clear both aggregation buffers.
     */
    if (pdm_cpu_delay_reset_window(
            cpu_delay_window_a_map_fd) != 0)
    {
        err = -1;

        goto cleanup;
    }

    if (pdm_cpu_delay_reset_window(
            cpu_delay_window_b_map_fd) != 0)
    {
        err = -1;

        goto cleanup;
    }


    /*
     * Start the provider-owned observation interval.
     */
    cpu_delay_pending_window = -1;
    cpu_delay_last_window_ns =
        pdm_monotonic_ns();


    LOG_INFO(
        "CPU Delay Provider started successfully");

    LOG_INFO(
        "CPU Delay window: %d seconds",
        PDM_CPU_DELAY_WINDOW_SEC);

    LOG_INFO(
        "monitored_tids map FD: %d",
        monitored_tids_map_fd);

    LOG_INFO(
        "monitored_pids map FD: %d",
        monitored_pids_map_fd);

    LOG_INFO(
        "active_window map FD: %d",
        active_window_map_fd);

    return 0;


cleanup:

    monitored_tids_map_fd = -1;
    monitored_pids_map_fd = -1;
    active_window_map_fd = -1;
    cpu_delay_window_a_map_fd = -1;
    cpu_delay_window_b_map_fd = -1;
    cpu_delay_window_inflight_map_fd = -1;
    cpu_delay_pending_window = -1;
    cpu_delay_last_window_ns = 0;

    cpu_delay_bpf__destroy(
        cpu_delay_bpf);

    cpu_delay_bpf = NULL;

    return err;
}


/* =========================================================================
 * Provider stop
 * =========================================================================
 */

static int pdm_cpu_delay_provider_stop(void)
{
    int flush_rc = 0;

    LOG_INFO("Stopping CPU Delay Provider");

    if (cpu_delay_bpf == NULL)
        return 0;

    /* Stop new BPF invocations before draining the final windows. */
    if (!cpu_delay_bpf_detached)
    {
        cpu_delay_bpf__detach(cpu_delay_bpf);
        cpu_delay_bpf_detached = 1;
    }

    /*
     * Drain both aggregation windows. If a previous stop attempt left a
     * pending window, one rotation first retries it and then drains the
     * other window. Otherwise two rotations drain both buffers.
     */
    if (cpu_delay_pending_window >= 0)
    {
        flush_rc = pdm_cpu_delay_rotate_window();
    }
    else
    {
        flush_rc = pdm_cpu_delay_rotate_window();
        if (flush_rc == 0)
            flush_rc = pdm_cpu_delay_rotate_window();
    }

    if (flush_rc != 0)
    {
        /* Keep the detached skeleton/maps so resolver stop can be retried. */
        LOG_ERROR("CPU-delay final window flush failed; resources retained for retry");
        return -1;
    }

    monitored_tids_map_fd = -1;
    monitored_pids_map_fd = -1;
    active_window_map_fd = -1;
    cpu_delay_window_a_map_fd = -1;
    cpu_delay_window_b_map_fd = -1;
    cpu_delay_window_inflight_map_fd = -1;
    cpu_delay_pending_window = -1;
    cpu_delay_last_window_ns = 0;

    cpu_delay_bpf__destroy(cpu_delay_bpf);
    cpu_delay_bpf = NULL;
    cpu_delay_bpf_detached = 0;

    return 0;
}

/* =========================================================================
 * Add monitored PID
 * =========================================================================
 */

static int pdm_cpu_delay_provider_add_pid(
        pid_t pid)
{
    /*
     * Multiple PIDs are supported by the monitored_pids map.
     */
    if (monitored_tids_map_fd < 0 ||
        monitored_pids_map_fd < 0)
    {
        LOG_ERROR(
            "CPU Delay Provider is not started");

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
     * Add PID to the monitored-PID set BEFORE scanning
     * /proc/<pid>/task.
     *
     * Any thread created after this point is caught by
     * sched_process_fork.
     */
    if (pdm_cpu_delay_add_monitored_pid(pid) != 0)
    {
        return -1;
    }


    /*
     * Populate initial TID map.
     */
    if (pdm_cpu_delay_populate_tids(pid) != 0)
    {
        pdm_cpu_delay_remove_monitored_pid(pid);

        return -1;
    }


    LOG_INFO(
        "CPU Delay Provider initialized PID %d",
        pid);


    return 0;
}


/* =========================================================================
 * Remove monitored PID
 * =========================================================================
 */

static int pdm_cpu_delay_provider_remove_pid(
        pid_t pid)
{
    if (monitored_pids_map_fd < 0 ||
        monitored_tids_map_fd < 0)
    {
        LOG_ERROR(
            "CPU Delay Provider is not started");

        return -1;
    }


    if (pid <= 0)
        return -1;


    /*
     * Stop accepting newly-created threads for this PID.
     */
    if (pdm_cpu_delay_remove_monitored_pid(pid) != 0)
    {
        return -1;
    }


    /*
     * Flush any evidence accumulated so far.
     */
    if (active_window_map_fd >= 0)
    {
        if (pdm_cpu_delay_rotate_window() == 0)
        {
            cpu_delay_last_window_ns =
                pdm_monotonic_ns();
        }
    }


    /*
     * Remove current TIDs.
     */
    if (pdm_cpu_delay_remove_tids(pid) != 0)
    {
        LOG_ERROR(
            "Failed to remove TIDs for PID %d",
            pid);

        return -1;
    }


    LOG_INFO(
        "Removed PID %d from CPU Delay Provider",
        pid);


    return 0;
}


/* =========================================================================
 * Provider collection
 * =========================================================================
 */

/*
 * Periodic evidence collection entry point used by the provider resolver.
 *
 * The resolver may invoke this function more frequently than the
 * CPU-delay aggregation interval. Therefore collection is only a
 * scheduling opportunity; the provider owns the five-second window.
 *
 * No additional worker thread is required.
 */
static int pdm_cpu_delay_provider_collect(void)
{
    uint64_t now_ns;
    uint64_t elapsed_ns;

    if (active_window_map_fd < 0)
    {
        LOG_ERROR(
            "CPU Delay Provider is not started");

        return -1;
    }

    now_ns = pdm_monotonic_ns();

    if (cpu_delay_last_window_ns == 0)
    {
        cpu_delay_last_window_ns = now_ns;

        return 0;
    }

    elapsed_ns =
        now_ns - cpu_delay_last_window_ns;

    if (elapsed_ns <
        ((uint64_t)PDM_CPU_DELAY_WINDOW_SEC *
         1000000000ULL))
    {
        return 0;
    }

    if (pdm_cpu_delay_rotate_window() != 0)
    {
        return -1;
    }

    /*
     * Start the next observation interval from the actual
     * rotation point. This avoids repeated immediate rotations
     * if the resolver was delayed for longer than one window.
     */
    cpu_delay_last_window_ns = now_ns;

    return 0;
}


/* =========================================================================
 * Provider definition
 * =========================================================================
 */

const pdm_evidence_provider_t pdm_cpu_delay_provider =
{
    .name =
        "PDM CPU Delay Provider",

    .evidence =
        PDM_EVIDENCE_CPU_DELAY,

    .required_capabilities =
        PDM_CAP_TRACEPOINT,

    .priority =
        PDM_PROVIDER_PRIORITY_NORMAL,

    .probe =
        pdm_cpu_delay_provider_probe,

    .start =
        pdm_cpu_delay_provider_start,

    .stop =
        pdm_cpu_delay_provider_stop,

    .collect =
        pdm_cpu_delay_provider_collect,

    .add_pid =
        pdm_cpu_delay_provider_add_pid,

    .remove_pid =
        pdm_cpu_delay_provider_remove_pid
};


/* =========================================================================
 * Provider accessor
 * =========================================================================
 */

const pdm_evidence_provider_t *
pdm_cpu_delay_provider_get(void)
{
    return &pdm_cpu_delay_provider;
}