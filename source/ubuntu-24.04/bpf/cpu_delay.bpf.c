/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

// cpu_delay.bpf.c
//
// PDM CPU Delay Evidence Provider
//
// Raw tracepoint implementation.
//
// COLD:
//   sched_process_fork
//   sched_process_exit
//
// WARM:
//   sched_wakeup
//
// HOT:
//   sched_switch
//
// CPU delay observations are aggregated in kernel space.
// Userspace periodically flips the active aggregation window
// and consumes the completed window.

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

/*
 * Default aggregation window.
 *
 * Userspace owns the actual flush cadence.
 * This constant documents the intended default.
 */
#define PDM_CPU_DELAY_WINDOW_NS 5000000000ULL


/* =========================================================================
 * Maps
 * =========================================================================
 */

/*
 * TID -> TGID
 */
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);

    __type(key, __u32);
    __type(value, __u32);

} monitored_tids SEC(".maps");


/*
 * Monitored PIDs / TGIDs.
 *
 * key   -> monitored TGID
 * value -> 1
 *
 * Userspace owns this map and may monitor multiple
 * processes simultaneously.
 */
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);

    __type(key, __u32);
    __type(value, __u32);

} monitored_pids SEC(".maps");


/*
 * TID -> runnable timestamp.
 */
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);

    __type(key, __u32);
    __type(value, __u64);

} runnable_tids SEC(".maps");


/*
 * Active aggregation window.
 *
 * key 0 -> active buffer index
 *
 *     0 = window_a
 *     1 = window_b
 *
 * sched_switch reads this map.
 */
struct
{
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);

    __type(key, __u32);
    __type(value, __u32);

} active_window SEC(".maps");


/*
 * In-flight writers for each aggregation window.
 *
 * BPF increments the selected counter before validating that the
 * selector still points to that window. Userspace switches the
 * selector, then waits for the old window's counter to reach zero
 * before reading or resetting that window.
 */
struct
{
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);

    __type(key, __u32);
    __type(value, __u64);

} window_inflight SEC(".maps");


/*
 * CPU delay aggregate.
 */
struct pdm_cpu_delay_window
{
    __u64 window_start_ns;

    __u64 total_delay_ns;

    __u64 max_delay_ns;

    __u64 delay_event_count;
};


/*
 * Double-buffered aggregation state.
 *
 * Each buffer is keyed by TGID. One entry therefore
 * represents one PID/TGID for one aggregation window.
 * Userspace flips active_window, consumes the completed
 * buffer, and persists one evidence event per TGID.
 */
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);

    __type(key, __u32);
    __type(value, struct pdm_cpu_delay_window);

} cpu_delay_window_a SEC(".maps");


/*
 * Second aggregation buffer.
 */
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);

    __type(key, __u32);
    __type(value, struct pdm_cpu_delay_window);

} cpu_delay_window_b SEC(".maps");


/*
 * Aggregated CPU-delay evidence.
 *
 * The BPF program emits ONE event per completed window.
 */
struct
{
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);

} events SEC(".maps");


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

    child =
        (struct task_struct *)ctx->args[1];

    if (!child)
        return 0;

    child_tid =
        BPF_CORE_READ(child, pid);

    child_tgid =
        BPF_CORE_READ(child, tgid);

    /*
     * A child thread belongs to a monitored process
     * when its TGID is present in monitored_pids.
     */
    monitored =
        bpf_map_lookup_elem(
            &monitored_pids,
            &child_tgid);

    if (!monitored)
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

    bpf_map_delete_elem(
        &monitored_tids,
        &tid);

    bpf_map_delete_elem(
        &runnable_tids,
        &tid);

    return 0;
}


/* =========================================================================
 * sched_wakeup
 * =========================================================================
 */

SEC("raw_tracepoint/sched_wakeup")
int trace_sched_wakeup(
    struct bpf_raw_tracepoint_args *ctx)
{
    struct task_struct *task;

    __u32 tid;
    __u32 *tgid;

    __u64 now;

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

    now =
        bpf_ktime_get_ns();

    bpf_map_update_elem(
        &runnable_tids,
        &tid,
        &now,
        BPF_ANY);

    return 0;
}


/* =========================================================================
 * sched_switch
 * =========================================================================
 *
 * HOT PATH
 *
 * No ring-buffer activity occurs here.
 *
 * Only:
 *
 *     lookup
 *     lookup
 *     timestamp arithmetic
 *     aggregate update
 *
 */

SEC("raw_tracepoint/sched_switch")
int trace_sched_switch(
    struct bpf_raw_tracepoint_args *ctx)
{
    struct task_struct *prev;
    struct task_struct *next;

    __u32 prev_tid;
    __u32 next_tid;

    __u32 *prev_tgid;
    __u32 *next_tgid;

    __u32 prev_state;

    __u32 selector_key = 0;
    __u32 *active;
    __u32 tgid;

    __u64 now;
    __u64 *runnable_ts;
    __u64 delay_ns;

    struct pdm_cpu_delay_window *window;


    prev =
        (struct task_struct *)ctx->args[0];

    prev_state =
        (__u32)ctx->args[1];

    next =
        (struct task_struct *)ctx->args[2];

    if (!prev || !next)
        return 0;

    now =
        bpf_ktime_get_ns();


    /* =====================================================================
     * PREEMPTION PATH
     * =====================================================================
     */

    if (prev_state == UTASK_RUNNING)
    {
        prev_tid =
            BPF_CORE_READ(prev, pid);

        prev_tgid =
            bpf_map_lookup_elem(
                &monitored_tids,
                &prev_tid);

        if (prev_tgid)
        {
            bpf_map_update_elem(
                &runnable_tids,
                &prev_tid,
                &now,
                BPF_ANY);
        }
    }


    /* =====================================================================
     * SCHEDULE-IN PATH
     * =====================================================================
     */

    next_tid =
        BPF_CORE_READ(next, pid);

    next_tgid =
        bpf_map_lookup_elem(
            &monitored_tids,
            &next_tid);

    if (!next_tgid)
        return 0;

    /* Aggregate CPU-delay evidence under the monitored process TGID. */
    tgid = *next_tgid;

    runnable_ts =
        bpf_map_lookup_elem(
            &runnable_tids,
            &next_tid);

    if (!runnable_ts)
        return 0;

    if (now < *runnable_ts)
    {
        bpf_map_delete_elem(
            &runnable_tids,
            &next_tid);

        return 0;
    }

    delay_ns =
        now - *runnable_ts;

    /*
     * Consume runnable interval.
     */
    bpf_map_delete_elem(
        &runnable_tids,
        &next_tid);


    /* =====================================================================
     * AGGREGATION
     * =====================================================================
     */

    /*
     * Acquire a stable aggregation-window slot.
     *
     * Increment the candidate window's in-flight counter, then
     * re-read active_window. If userspace switched the selector
     * between the first read and the increment, release the
     * counter and retry. Once validated, userspace must wait for
     * this counter to drain before consuming that window.
     */
    {
        __u32 window_index = 0;
        __u32 attempt;
        __u64 *inflight = NULL;
        int acquired = 0;

#pragma unroll
        for (attempt = 0; attempt < 3; attempt++)
        {
            active = bpf_map_lookup_elem(
                &active_window,
                &selector_key);

            if (!active || *active > 1)
                return 0;

            window_index = *active;

            inflight = bpf_map_lookup_elem(
                &window_inflight,
                &window_index);

            if (!inflight)
                return 0;

            __sync_fetch_and_add(inflight, 1);

            active = bpf_map_lookup_elem(
                &active_window,
                &selector_key);

            if (active && *active == window_index)
            {
                acquired = 1;
                break;
            }

            __sync_fetch_and_sub(inflight, 1);
        }

        if (!acquired)
            return 0;

        /*
         * Update only the window whose in-flight reference we own.
         */
        if (window_index == 0)
        {
            window = bpf_map_lookup_elem(
                &cpu_delay_window_a,
                &tgid);

            if (!window)
            {
                struct pdm_cpu_delay_window initial = {};
                initial.window_start_ns = now;

                if (bpf_map_update_elem(
                        &cpu_delay_window_a,
                        &tgid,
                        &initial,
                        BPF_NOEXIST) == 0)
                {
                    window = bpf_map_lookup_elem(
                        &cpu_delay_window_a,
                        &tgid);
                }
                else
                {
                    /* Another CPU may have inserted the entry. */
                    window = bpf_map_lookup_elem(
                        &cpu_delay_window_a,
                        &tgid);
                }
            }
        }
        else
        {
            window = bpf_map_lookup_elem(
                &cpu_delay_window_b,
                &tgid);

            if (!window)
            {
                struct pdm_cpu_delay_window initial = {};
                initial.window_start_ns = now;

                if (bpf_map_update_elem(
                        &cpu_delay_window_b,
                        &tgid,
                        &initial,
                        BPF_NOEXIST) == 0)
                {
                    window = bpf_map_lookup_elem(
                        &cpu_delay_window_b,
                        &tgid);
                }
                else
                {
                    /* Another CPU may have inserted the entry. */
                    window = bpf_map_lookup_elem(
                        &cpu_delay_window_b,
                        &tgid);
                }
            }
        }

        if (window)
        {
            if (window->window_start_ns == 0)
                window->window_start_ns = now;

            window->total_delay_ns += delay_ns;
            window->delay_event_count++;

            if (delay_ns > window->max_delay_ns)
                window->max_delay_ns = delay_ns;
        }

        /* Release on every path after successful acquisition. */
        __sync_fetch_and_sub(inflight, 1);
    }

    return 0;
}