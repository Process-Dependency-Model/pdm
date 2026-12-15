/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * io_wait.bpf.c
 *
 * PDM I/O Wait Evidence Provider
 *
 * Raw tracepoint implementation.
 *
 * COLD:
 *   sched_process_fork
 *   sched_process_exit
 *
 * WARM:
 *   sched_wakeup
 *
 * HOT:
 *   sched_switch
 *
 * I/O wait observations are aggregated in kernel space.
 * Userspace periodically flips the active aggregation window
 * and consumes the completed window.
 *
 * No ring-buffer event is generated for every I/O wait.
 *
 * Evidence collected per window:
 *
 *   - total_io_wait_ns
 *   - max_io_wait_ns
 *   - io_wait_event_count
 *
 * Signal interpretation is performed by userspace.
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

#define PDM_IO_WAIT_WINDOW_NS 5000000000ULL

/*
 * Linux TASK_UNINTERRUPTIBLE state bit.
 *
 * sched_switch provides prev_state directly.
 */
#define PDM_TASK_UNINTERRUPTIBLE 2


/* =========================================================================
 * Maps
 * =========================================================================
 */

/*
 * TID -> TGID
 *
 * Tracks all threads belonging to the selected process.
 */
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);

    __type(key, __u32);
    __type(value, __u32);

} monitored_tids SEC(".maps");


/*
 * Monitored PID / TGID set.
 *
 * PID/TGID -> enabled
 *
 * Userspace controls this map. Multiple processes
 * can be monitored simultaneously.
 */
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);

    __type(key, __u32);
    __type(value, __u8);

} monitored_pids SEC(".maps");


/*
 * TID -> I/O wait start timestamp.
 *
 * An entry exists while the monitored thread is in
 * scheduler-visible I/O wait.
 */
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);

    __type(key, __u32);
    __type(value, __u64);

} io_wait_tids SEC(".maps");


/* =========================================================================
 * Aggregation
 * =========================================================================
 */

struct pdm_io_wait_window
{
    /*
     * Timestamp of the first I/O-wait observation
     * recorded in this window.
     */
    __u64 window_start_ns;

    /*
     * Sum of completed I/O-wait intervals.
     */
    __u64 total_io_wait_ns;

    /*
     * Longest individual I/O-wait interval.
     */
    __u64 max_io_wait_ns;

    /*
     * Number of completed I/O-wait intervals.
     */
    __u64 io_wait_event_count;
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
 * Number of BPF invocations currently writing to each aggregation
 * window. Userspace flips active_window, then waits for the old
 * window's counter to reach zero before reading or resetting it.
 */
struct
{
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);

    __type(key, __u32);
    __type(value, __u64);

} window_inflight SEC(".maps");


/*
 * Acquire a stable active window. A writer increments the selected
 * window's in-flight counter and rechecks active_window before it
 * touches the aggregation map. If userspace flipped the window in
 * between, the writer releases the counter and drops this sample.
 */
static __always_inline int pdm_io_wait_window_acquire(__u32 *window_index)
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

static __always_inline void pdm_io_wait_window_release(__u32 window_index)
{
    __u64 *inflight =
        bpf_map_lookup_elem(&window_inflight, &window_index);

    if (inflight)
        __sync_fetch_and_sub(inflight, 1);
}


/*
 * Window A.
 */
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);

    __type(key, __u32); /* TGID */
    __type(value, struct pdm_io_wait_window);

} io_wait_window_a SEC(".maps");


/*
 * Window B.
 */
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);

    __type(key, __u32); /* TGID */
    __type(value, struct pdm_io_wait_window);

} io_wait_window_b SEC(".maps");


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

    __u32 *enabled;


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


    enabled =
        bpf_map_lookup_elem(
            &monitored_pids,
            &child_tgid);

    if (!enabled)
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
    __u32 *tgid;


    task =
        (struct task_struct *)ctx->args[0];

    if (!task)
        return 0;


    tid =
        BPF_CORE_READ(task, pid);


    tgid =
        bpf_map_lookup_elem(
            &monitored_tids,
            &tid);

    if (!tgid)
        return 0;


    /*
     * Remove monitoring state.
     */
    bpf_map_delete_elem(
        &monitored_tids,
        &tid);

    /*
     * Prevent stale I/O-wait state from surviving
     * the lifetime of the TID.
     */
    bpf_map_delete_elem(
        &io_wait_tids,
        &tid);


    return 0;
}


/* =========================================================================
 * sched_wakeup
 * =========================================================================
 *
 * WARM PATH
 *
 * Records the end of an I/O-wait interval.
 *
 * No ring-buffer operation.
 *
 * The completed interval is directly aggregated into
 * the currently active kernel window.
 */

SEC("raw_tracepoint/sched_wakeup")
int trace_sched_wakeup(
    struct bpf_raw_tracepoint_args *ctx)
{
    struct task_struct *task;

    __u32 tid;
    __u32 *tgid;

    __u64 *start;
    __u64 start_ns;
    __u64 now;
    __u64 wait_ns;

    __u32 tgid_value;
    struct pdm_io_wait_window *window;


    /*
     * sched_wakeup:
     *
     *   arg0 = task being woken
     */
    task =
        (struct task_struct *)ctx->args[0];

    if (!task)
        return 0;


    tid =
        BPF_CORE_READ(task, pid);


    /*
     * Warm-path membership filter.
     */
    tgid =
        bpf_map_lookup_elem(
            &monitored_tids,
            &tid);

    if (!tgid)
        return 0;

    tgid_value = *tgid;

    /*
     * Was this TID previously observed entering
     * scheduler-visible I/O wait?
     */
    start =
        bpf_map_lookup_elem(
            &io_wait_tids,
            &tid);

    if (!start)
        return 0;


    now =
        bpf_ktime_get_ns();


    /*
     * Defensive timestamp validation.
     */
    start_ns = *start;

    if (now < start_ns)
    {
        bpf_map_delete_elem(
            &io_wait_tids,
            &tid);

        return 0;
    }


    wait_ns =
        now - start_ns;


    /*
     * Consume the per-TID wait state.
     *
     * The interval is complete.
     */
    bpf_map_delete_elem(
        &io_wait_tids,
        &tid);


    /* =====================================================================
     * Acquire a stable aggregation window.
     * =====================================================================
     */

    __u32 window_index;

    if (pdm_io_wait_window_acquire(&window_index) != 0)
        return 0;

    /*
     * Revalidate membership after acquiring the window. This closes
     * the remove-PID race where an invocation passed the first lookup
     * just before userspace deleted the TID, but had not yet joined
     * the selected window's in-flight set.
     */
    {
        __u32 *current_tgid =
            bpf_map_lookup_elem(&monitored_tids, &tid);

        if (!current_tgid || *current_tgid != tgid_value)
        {
            pdm_io_wait_window_release(window_index);
            return 0;
        }
    }

    if (window_index == 0)
    {
        window = bpf_map_lookup_elem(&io_wait_window_a, &tgid_value);
    }
    else
    {
        window = bpf_map_lookup_elem(&io_wait_window_b, &tgid_value);
    }

    if (!window)
    {
        pdm_io_wait_window_release(window_index);
        return 0;
    }


    /* =====================================================================
     * Initialize window
     * =====================================================================
     */

    if (window->window_start_ns == 0)
    {
        window->window_start_ns = start_ns;
    }


    /* =====================================================================
     * Aggregate evidence
     * =====================================================================
 */

    window->total_io_wait_ns += wait_ns;

    window->io_wait_event_count++;


    if (wait_ns > window->max_io_wait_ns)
    {
        window->max_io_wait_ns = wait_ns;
    }

    pdm_io_wait_window_release(window_index);

    return 0;
}


/* =========================================================================
 * sched_switch
 * =========================================================================
 *
 * HOT PATH
 *
 * Detects the beginning of scheduler-visible I/O wait.
 *
 * Raw tracepoint sched_switch arguments:
 *
 *   arg0 = preempt
 *   arg1 = prev task_struct *
 *   arg2 = next task_struct *
 *   arg3 = prev_state
 *
 * No ring-buffer operation.
 * No aggregation operation.
 *
 * Only:
 *
 *     monitored TID lookup
 *     state check
 *     timestamp
 *     map update
 */

SEC("raw_tracepoint/sched_switch")
int trace_sched_switch(
    struct bpf_raw_tracepoint_args *ctx)
{
    struct task_struct *prev;

    __u32 prev_tid;
    __u32 *prev_tgid;

    __u32 prev_state;

    __u64 now;


    /*
     * sched_switch raw tracepoint:
     *
     *   arg0 = preempt
     *   arg1 = prev
     *   arg2 = next
     *   arg3 = prev_state
     */
    prev =
        (struct task_struct *)ctx->args[1];

    /*prev_state =
        (__u32)ctx->args[3];
   */

    if (!prev)
        return 0;
    
    prev_state = BPF_CORE_READ(prev, __state);

    /*
     * Task being switched out.
     */
    prev_tid =
        BPF_CORE_READ(prev, pid);


    /*
     * Warm-path membership filter.
     */
    prev_tgid =
        bpf_map_lookup_elem(
            &monitored_tids,
            &prev_tid);

    if (!prev_tgid)
        return 0;


    /*
     * We only care about a task entering
     * uninterruptible sleep.
     */
    if (!(prev_state & PDM_TASK_UNINTERRUPTIBLE))
        return 0;
    
    if (!BPF_CORE_READ_BITFIELD_PROBED(prev, in_iowait))
        return 0;

    /*
     * Capture the beginning of the interval.
     */
    now =
        bpf_ktime_get_ns();


    /*
     * Record the beginning of the I/O-wait interval.
     *
     * No ring-buffer activity occurs here.
     */
    bpf_map_update_elem(
        &io_wait_tids,
        &prev_tid,
        &now,
        BPF_ANY);


    return 0;
}