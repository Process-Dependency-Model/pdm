/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_BPF_COMMON_H
#define PDM_BPF_COMMON_H

/* =========================================================
 * PDM - Process Dependency Model
 * Shared BPF / Userspace Definitions
 * ========================================================= */

#ifndef __u8
typedef unsigned char      __u8;
#endif

#ifndef __u16
typedef unsigned short     __u16;
#endif

#ifndef __u32
typedef unsigned int       __u32;
#endif

#ifndef __u64
typedef unsigned long long __u64;
#endif

#ifndef __s32
typedef signed int         __s32;
#endif
/* =========================================================
 * Evidence Sources
 * ========================================================= */
#define PDM_SOURCE_UNKNOWN      0
#define PDM_SOURCE_NETWORK      1
#define PDM_SOURCE_FUTEX        2
#define PDM_SOURCE_SCHED        3
#define PDM_SOURCE_BLOCK_IO     4
#define PDM_SOURCE_PROCESS      5

/* =========================================================
 * Event Types
 * ========================================================= */
typedef enum
{
    PDM_EVENT_UNKNOWN         = 0,

    PDM_EVENT_NETWORK_WAIT    = 1,

    PDM_EVENT_FUTEX_WAIT      = 2,

    PDM_EVENT_CPU_DELAY       = 3,

    PDM_EVENT_IO_WAIT         = 4,

    PDM_EVENT_MEMORY_SAMPLE   = 5,

    PDM_EVENT_PROCESS_SAMPLE  = 6

} pdm_event_type_t;

/* =========================================================
 * Runtime State Types
 * ========================================================= */
typedef enum
{
    PDM_STATE_NONE      = 0,

    PDM_STATE_RUNQUEUE  = 1,

    PDM_STATE_FUTEX     = 2,

    PDM_STATE_IOWAIT    = 3,

    PDM_STATE_MEMORY    = 4

} pdm_state_type_t;

/* =========================================================
 * Diagnostic Flags
 * ========================================================= */
#define PDM_FLAG_READ_SEEN        (1 << 0)
#define PDM_FLAG_WRITE_SEEN       (1 << 1)

#define PDM_FLAG_REMOTE_RST       (1 << 2)
#define PDM_FLAG_RETRANSMIT       (1 << 3)

#define PDM_FLAG_FUTEX_BLOCK      (1 << 4)

#define PDM_FLAG_CPU_STARVED      (1 << 5)

#define PDM_FLAG_IO_WAIT          (1 << 6)

#define PDM_FLAG_MEMORY_PRESSURE  (1 << 7)

/* =========================================================
 * Unified Evidence Event
 * ========================================================= */
struct pdm_event
{
    /* -----------------------------------------
     * Identity
     * ----------------------------------------- */
    __u32 node_id;

    __u32 pid;
    __u32 tid;

    __u64 ts;

    /* -----------------------------------------
     * Classification
     * ----------------------------------------- */
    __u16 source_type;
    __u16 event_type;
    __u16 state_type;
    __u16 reserved;

    __u32 flags;

    /* -----------------------------------------
     * Resource Identity
     * ----------------------------------------- */
    __u64 resource_id;

    /*
     * Generic resource value.
     *
     * FUTEX   -> reserved
     * NETWORK -> RTT
     * IO      -> queue depth
     * CPU     -> runqueue length
     */
    __u64 resource_value;

    /* -----------------------------------------
     * Network Evidence
     * ----------------------------------------- */
    __u32 daddr;

    __u16 dport;
    __u16 reserved2;

    __u64 latency_ns;

    __s32 ret_code;

    __u32 bytes_transferred;

    /* -----------------------------------------
     * CPU Evidence
     * ----------------------------------------- */
    __u64 cpu_delay_ns;

    __u64 cpu_runtime_ns;

    /* -----------------------------------------
     * Synchronization Evidence
     * ----------------------------------------- */
    __u64 lock_wait_ns;

    /* -----------------------------------------
     * Memory Evidence
     * ----------------------------------------- */
    __u64 rss_bytes;

    __u64 page_faults;

    /* -----------------------------------------
     * Storage Evidence
     * ----------------------------------------- */
    __u64 io_wait_ns;
};

enum pdm_network_direction {
    PDM_NETWORK_DIRECTION_RECEIVE = 1,
    PDM_NETWORK_DIRECTION_SEND    = 2
};

#define PDM_EVENT_SIZE sizeof(struct pdm_event)

#endif /* PDM_BPF_COMMON_H */