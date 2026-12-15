// SPDX-License-Identifier: GPL-2.0

#include "vmlinux.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#include "pdm_bpf_common.h"


/* =========================================================
 * License
 * =========================================================
 */

char LICENSE[] SEC("license") = "GPL";


/* =========================================================
 * Ring Buffer
 * =========================================================
 */

struct
{
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);   /* 16 MB */
}
events SEC(".maps");


/* =========================================================
 * Monitored PID Filter
 * =========================================================
 *
 * PID/TGID -> enabled
 *
 * The userspace FUTEX provider controls this map.
 */

struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);

    __type(key, __u32);     /* PID/TGID */
    __type(value, __u8);    /* 1 = monitored */
}
monitored_pids SEC(".maps");


/* =========================================================
 * PID Filter
 * =========================================================
 */

static __always_inline int
is_monitored_pid(__u32 pid)
{
    __u8 *enabled;

    enabled =
        bpf_map_lookup_elem(
            &monitored_pids,
            &pid);

    return enabled != NULL;
}


/* =========================================================
 * Futex Wait Tracking
 * =========================================================
 *
 * TID -> futex syscall entry timestamp
 *
 * We use PID/TID as the key so that concurrent threads
 * performing futex syscalls are tracked independently.
 */

struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);

    __type(key, __u64);
    __type(value, __u64);
}
futex_wait_start SEC(".maps");


/* =========================================================
 * Futex Enter
 * =========================================================
 */

SEC("tracepoint/syscalls/sys_enter_futex")
int trace_enter_futex(
        struct trace_event_raw_sys_enter *ctx)
{
    __u64 pid_tgid;
    __u64 ts;
    __u32 pid;

    pid_tgid =
        bpf_get_current_pid_tgid();

    pid =
        pid_tgid >> 32;

    if (!is_monitored_pid(pid))
        return 0;

    ts =
        bpf_ktime_get_ns();

    bpf_map_update_elem(
            &futex_wait_start,
            &pid_tgid,
            &ts,
            BPF_ANY);

    return 0;
}


/* =========================================================
 * Futex Exit
 * =========================================================
 */

SEC("tracepoint/syscalls/sys_exit_futex")
int trace_exit_futex(
        struct trace_event_raw_sys_exit *ctx)
{
    __u64 pid_tgid;
    __u64 *start_ts;
    __u64 duration;

    __u32 pid;

    struct pdm_event *e;

    pid_tgid =
        bpf_get_current_pid_tgid();

    pid =
        pid_tgid >> 32;

    /*
     * Ignore unmonitored processes.
     */
    if (!is_monitored_pid(pid))
        return 0;

    start_ts =
        bpf_map_lookup_elem(
            &futex_wait_start,
            &pid_tgid);

    if (!start_ts)
        return 0;

    duration =
        bpf_ktime_get_ns() - *start_ts;

    bpf_map_delete_elem(
            &futex_wait_start,
            &pid_tgid);

    /*
     * Ignore extremely short waits
     * (< 1 ms).
     */
    if (duration < 1000000)
        return 0;

    /*
     * Reserve event from ring buffer.
     */
    e =
        bpf_ringbuf_reserve(
            &events,
            sizeof(*e),
            0);

    if (!e)
        return 0;

    __builtin_memset(
        e,
        0,
        sizeof(*e));

    /*
     * Populate event.
     */
    e->ts =
        bpf_ktime_get_ns();

    e->pid =
        pid;

    e->tid =
        (__u32)pid_tgid;

    e->source_type =
        PDM_SOURCE_FUTEX;

    e->event_type =
        PDM_EVENT_FUTEX_WAIT;

    e->lock_wait_ns =
        duration;

    /*
     * Publish event.
     */
    bpf_ringbuf_submit(
        e,
        0);

    return 0;
}