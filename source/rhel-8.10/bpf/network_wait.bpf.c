/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * network_wait.bpf.c
 *
 * PDM Network Wait Evidence Provider
 *
 * Multi-PID implementation.
 *
 * Tracks actual network-related blocking for all selected PIDs.
 *
 * RECEIVE:
 *   sk_wait_data()
 *
 * SEND:
 *   sk_stream_wait_memory()
 *
 * Network wait observations are aggregated in kernel space.
 * Userspace periodically flips the active aggregation window
 * and consumes the completed window.
 *
 * No ring-buffer event is generated for every network wait.
 *
 * Evidence is aggregated independently per TGID and per direction.
 */

#include "vmlinux.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#include "pdm_bpf_common.h"

char LICENSE[] SEC("license") = "GPL";


/* =========================================================================
 * Configuration
 * =========================================================================
 */

#define PDM_NETWORK_WAIT_RECEIVE 1
#define PDM_NETWORK_WAIT_SEND    2


/* =========================================================================
 * Monitored processes
 * =========================================================================
 */

/*
 * TGID -> enabled
 *
 * Presence of a TGID means that the process is currently monitored.
 */
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);

    __type(key, __u32);
    __type(value, __u32);

} monitored_pids SEC(".maps");


/*
 * TID -> TGID
 *
 * Tracks all threads belonging to monitored processes.
 */
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);

    __type(key, __u32);
    __type(value, __u32);

} monitored_tids SEC(".maps");


/* =========================================================================
 * Wait state
 * =========================================================================
 */

/*
 * TID -> RECEIVE wait start timestamp.
 */
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);

    __type(key, __u32);
    __type(value, __u64);

} receive_wait_tids SEC(".maps");


/*
 * TID -> SEND wait start timestamp.
 */
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);

    __type(key, __u32);
    __type(value, __u64);

} send_wait_tids SEC(".maps");


/* =========================================================================
 * Aggregation
 * =========================================================================
 */

struct pdm_network_wait_window
{
    __u64 window_start_ns;

    /* RECEIVE */
    __u64 total_receive_wait_ns;
    __u64 max_receive_wait_ns;
    __u64 receive_wait_event_count;

    /* SEND */
    __u64 total_send_wait_ns;
    __u64 max_send_wait_ns;
    __u64 send_wait_event_count;
};


/*
 * Active aggregation window.
 *
 *     0 = window_a
 *     1 = window_b
 *
 * Userspace owns the window flip.
 */
struct
{
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);

    __type(key, __u32);
    __type(value, __u32);

} active_window SEC(".maps");


/*
 * Number of BPF invocations currently updating each aggregation window.
 * Userspace flips active_window and waits for the previous window's
 * writers to drain before reading or deleting its buckets.
 */
struct
{
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);

    __type(key, __u32);
    __type(value, __u64);

} window_inflight SEC(".maps");


static __always_inline int pdm_network_wait_window_acquire(
        __u32 *window_index)
{
    __u32 active_key = 0;

#pragma unroll
    for (int attempt = 0; attempt < 2; attempt++)
    {
        __u32 selected;
        __u32 *active;
        __u64 *inflight;

        active = bpf_map_lookup_elem(&active_window, &active_key);
        if (!active)
            return -1;

        selected = *active;
        if (selected > 1)
            return -1;

        inflight = bpf_map_lookup_elem(&window_inflight, &selected);
        if (!inflight)
            return -1;

        __sync_fetch_and_add(inflight, 1);

        active = bpf_map_lookup_elem(&active_window, &active_key);
        if (active && *active == selected)
        {
            *window_index = selected;
            return 0;
        }

        __sync_fetch_and_sub(inflight, 1);
    }

    return -1;
}


static __always_inline void pdm_network_wait_window_release(
        __u32 window_index)
{
    __u64 *inflight =
        bpf_map_lookup_elem(&window_inflight, &window_index);

    if (inflight)
        __sync_fetch_and_sub(inflight, 1);
}


/*
 * Window A:
 *
 *     TGID -> network wait aggregation
 */
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);

    __type(key, __u32);
    __type(value, struct pdm_network_wait_window);

} network_wait_window_a SEC(".maps");


/*
 * Window B:
 *
 *     TGID -> network wait aggregation
 */
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);

    __type(key, __u32);
    __type(value, struct pdm_network_wait_window);

} network_wait_window_b SEC(".maps");


/* =========================================================================
 * sched_process_fork
 * =========================================================================
 */

SEC("raw_tracepoint/sched_process_fork")
int trace_sched_process_fork(
    struct bpf_raw_tracepoint_args *ctx)
{
    struct task_struct *child;

    __u32 child_tid;
    __u32 child_tgid;

    __u32 *monitored;

    /*
     * sched_process_fork:
     *
     *   arg0 = parent
     *   arg1 = child
     */
    child =
        (struct task_struct *)ctx->args[1];

    if (!child)
        return 0;

    child_tid =
        BPF_CORE_READ(child, pid);

    child_tgid =
        BPF_CORE_READ(child, tgid);

    /*
     * Only inherit monitoring when the child TGID itself
     * belongs to an already monitored process.
     *
     * This preserves the existing process/thread model:
     * threads of a monitored process are represented by
     * monitored_tids.
     */
    monitored =
        bpf_map_lookup_elem(
            &monitored_pids,
            &child_tgid);

    if (!monitored)
        return 0;

    if (*monitored == 0)
        return 0;

    bpf_map_update_elem(
        &monitored_tids,
        &child_tid,
        &child_tgid,
        BPF_ANY);

    return 0;
}


/* =========================================================================
 * sched_process_exit
 * =========================================================================
 */

SEC("raw_tracepoint/sched_process_exit")
int trace_sched_process_exit(
    struct bpf_raw_tracepoint_args *ctx)
{
    struct task_struct *task;

    __u32 tid;

    task =
        (struct task_struct *)ctx->args[0];

    if (!task)
        return 0;

    tid =
        BPF_CORE_READ(task, pid);

    /*
     * Always clear per-thread wait state. The thread may already have
     * been explicitly unmonitored, in which case monitored_tids no
     * longer contains its TID.
     */
    bpf_map_delete_elem(
        &receive_wait_tids,
        &tid);

    bpf_map_delete_elem(
        &send_wait_tids,
        &tid);

    /* Remove monitoring membership if it is still present. */
    bpf_map_delete_elem(
        &monitored_tids,
        &tid);

    return 0;
}


/* =========================================================================
 * RECEIVE WAIT
 *
 * sk_wait_data()
 * =========================================================================
 */

SEC("kprobe/sk_wait_data")
int BPF_KPROBE(
    pdm_network_wait_receive_start)
{
    __u64 pid_tgid;

    __u32 tid;
    __u32 pid;

    __u32 *tgid;

    pid_tgid =
        bpf_get_current_pid_tgid();

    tid =
        (__u32)pid_tgid;

    pid =
        (__u32)(pid_tgid >> 32);

    /*
     * Fast membership check.
     *
     * monitored_tids contains the TGID associated
     * with every monitored TID.
     */
    tgid =
        bpf_map_lookup_elem(
            &monitored_tids,
            &tid);

    if (!tgid)
        return 0;

    /*
     * Defensive process-level validation.
     */
    if (*tgid != pid)
        return 0;

    /*
     * Record wait beginning.
     */
    __u64 now =
        bpf_ktime_get_ns();

    bpf_map_update_elem(
        &receive_wait_tids,
        &tid,
        &now,
        BPF_ANY);

    return 0;
}


/* =========================================================================
 * RECEIVE WAIT RETURN
 * =========================================================================
 */

SEC("kretprobe/sk_wait_data")
int BPF_KRETPROBE(
    pdm_network_wait_receive_end)
{
    __u64 pid_tgid;

    __u32 tid;
    __u32 pid;

    __u32 *tgid;

    __u64 *start;
    __u64 start_ns;

    __u64 now;
    __u64 wait_ns;

    struct pdm_network_wait_window *window;

    pid_tgid =
        bpf_get_current_pid_tgid();

    tid =
        (__u32)pid_tgid;

    pid =
        (__u32)(pid_tgid >> 32);

    /*
     * Retrieve and consume the wait state before checking current
     * monitoring membership. This also cleans up waits that began
     * immediately before the process was explicitly unmonitored.
     */
    start =
        bpf_map_lookup_elem(
            &receive_wait_tids,
            &tid);

    if (!start)
        return 0;

    start_ns = *start;

    bpf_map_delete_elem(
        &receive_wait_tids,
        &tid);

    now =
        bpf_ktime_get_ns();

    /*
     * Defensive timestamp validation.
     */
    if (now < start_ns)
        return 0;

    wait_ns =
        now - start_ns;

    if (wait_ns == 0)
        return 0;

    /* Do not aggregate evidence for a process no longer monitored. */
    tgid =
        bpf_map_lookup_elem(
            &monitored_tids,
            &tid);

    if (!tgid)
        return 0;

    if (*tgid != pid)
        return 0;

    __u32 tgid_value = *tgid;

    /*
     * Acquire a stable aggregation window before touching its map.
     */
    __u32 window_index = 0;

    if (pdm_network_wait_window_acquire(&window_index) != 0)
        return 0;

    if (window_index == 0)
    {
        window = bpf_map_lookup_elem(
            &network_wait_window_a,
            &tgid_value);
    }
    else
    {
        window = bpf_map_lookup_elem(
            &network_wait_window_b,
            &tgid_value);
    }

    /* Create the per-TGID bucket on first event. */
    if (!window)
    {
        struct pdm_network_wait_window zero = {};

        if (window_index == 0)
        {
            bpf_map_update_elem(
                &network_wait_window_a,
                &tgid_value,
                &zero,
                BPF_NOEXIST);

            window = bpf_map_lookup_elem(
                &network_wait_window_a,
                &tgid_value);
        }
        else
        {
            bpf_map_update_elem(
                &network_wait_window_b,
                &tgid_value,
                &zero,
                BPF_NOEXIST);

            window = bpf_map_lookup_elem(
                &network_wait_window_b,
                &tgid_value);
        }
    }

    if (!window)
    {
        pdm_network_wait_window_release(window_index);
        return 0;
    }

    if (window->window_start_ns == 0)
        window->window_start_ns = start_ns;

    window->total_receive_wait_ns += wait_ns;
    window->receive_wait_event_count++;

    if (wait_ns > window->max_receive_wait_ns)
        window->max_receive_wait_ns = wait_ns;

    pdm_network_wait_window_release(window_index);

    return 0;
}


/* =========================================================================
 * SEND WAIT
 *
 * sk_stream_wait_memory()
 * =========================================================================
 */

SEC("kprobe/sk_stream_wait_memory")
int BPF_KPROBE(
    pdm_network_wait_send_start)
{
    __u64 pid_tgid;

    __u32 tid;
    __u32 pid;

    __u32 *tgid;

    pid_tgid =
        bpf_get_current_pid_tgid();

    tid =
        (__u32)pid_tgid;

    pid =
        (__u32)(pid_tgid >> 32);

    /*
     * Fast membership check.
     */
    tgid =
        bpf_map_lookup_elem(
            &monitored_tids,
            &tid);

    if (!tgid)
        return 0;

    if (*tgid != pid)
        return 0;

    /*
     * Record wait beginning.
     */
    __u64 now =
        bpf_ktime_get_ns();

    bpf_map_update_elem(
        &send_wait_tids,
        &tid,
        &now,
        BPF_ANY);

    return 0;
}


/* =========================================================================
 * SEND WAIT RETURN
 * =========================================================================
 */

SEC("kretprobe/sk_stream_wait_memory")
int BPF_KRETPROBE(
    pdm_network_wait_send_end)
{
    __u64 pid_tgid;

    __u32 tid;
    __u32 pid;

    __u32 *tgid;

    __u64 *start;
    __u64 start_ns;

    __u64 now;
    __u64 wait_ns;

    struct pdm_network_wait_window *window;

    pid_tgid =
        bpf_get_current_pid_tgid();

    tid =
        (__u32)pid_tgid;

    pid =
        (__u32)(pid_tgid >> 32);

    /*
     * Retrieve and consume the wait state before checking current
     * monitoring membership. This also cleans up waits that began
     * immediately before the process was explicitly unmonitored.
     */
    start =
        bpf_map_lookup_elem(
            &send_wait_tids,
            &tid);

    if (!start)
        return 0;

    start_ns = *start;

    bpf_map_delete_elem(
        &send_wait_tids,
        &tid);

    now =
        bpf_ktime_get_ns();

    /*
     * Defensive timestamp validation.
     */
    if (now < start_ns)
        return 0;

    wait_ns =
        now - start_ns;

    if (wait_ns == 0)
        return 0;

    /* Do not aggregate evidence for a process no longer monitored. */
    tgid =
        bpf_map_lookup_elem(
            &monitored_tids,
            &tid);

    if (!tgid)
        return 0;

    if (*tgid != pid)
        return 0;

    __u32 tgid_value = *tgid;

    /* Acquire a stable aggregation window before touching its map. */
    __u32 window_index = 0;

    if (pdm_network_wait_window_acquire(&window_index) != 0)
        return 0;

    if (window_index == 0)
    {
        window = bpf_map_lookup_elem(
            &network_wait_window_a,
            &tgid_value);
    }
    else
    {
        window = bpf_map_lookup_elem(
            &network_wait_window_b,
            &tgid_value);
    }

    if (!window)
    {
        struct pdm_network_wait_window zero = {};

        if (window_index == 0)
        {
            bpf_map_update_elem(
                &network_wait_window_a,
                &tgid_value,
                &zero,
                BPF_NOEXIST);

            window = bpf_map_lookup_elem(
                &network_wait_window_a,
                &tgid_value);
        }
        else
        {
            bpf_map_update_elem(
                &network_wait_window_b,
                &tgid_value,
                &zero,
                BPF_NOEXIST);

            window = bpf_map_lookup_elem(
                &network_wait_window_b,
                &tgid_value);
        }
    }

    if (!window)
    {
        pdm_network_wait_window_release(window_index);
        return 0;
    }

    if (window->window_start_ns == 0)
        window->window_start_ns = start_ns;

    window->total_send_wait_ns += wait_ns;
    window->send_wait_event_count++;

    if (wait_ns > window->max_send_wait_ns)
        window->max_send_wait_ns = wait_ns;

    pdm_network_wait_window_release(window_index);

    return 0;
}
