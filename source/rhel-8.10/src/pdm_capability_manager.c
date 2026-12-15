/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/utsname.h>
#include <limits.h>

#include "pdm_capability_manager.h"
#include "pdm_log.h"


/*
 * Platform paths
 */
#define PDM_PROCFS_PATH                  "/proc"

#define PDM_TRACEFS_EVENTS               "/sys/kernel/tracing/events"
#define PDM_DEBUGFS_EVENTS               "/sys/kernel/debug/tracing/events"

#define PDM_TRACEFS_KPROBE_EVENTS        "/sys/kernel/tracing/kprobe_events"
#define PDM_DEBUGFS_KPROBE_EVENTS        "/sys/kernel/debug/tracing/kprobe_events"

#define PDM_BTF_VMLINUX                  "/sys/kernel/btf/vmlinux"


/*
 * Global platform capability bitmap.
 */
static uint64_t g_capabilities = PDM_CAP_NONE;


/*
 * Check whether a file or directory exists.
 */
static int path_exists(const char *path)
{
    return (access(path, F_OK) == 0);
}


/*
 * Detect procfs support.
 */
static int procfs_available(void)
{
    return path_exists(PDM_PROCFS_PATH);
}


/*
 * Detect tracepoint support.
 */
static int tracepoint_available(void)
{
    return path_exists(PDM_TRACEFS_EVENTS) ||
           path_exists(PDM_DEBUGFS_EVENTS);
}


/*
 * Detect scheduler tracepoint support.
 *
 * PDM scheduler-based providers currently require:
 *
 *     sched_switch
 *     sched_wakeup
 *
 * Both tracepoints must be available.
 */
static int sched_tracepoint_available(void)
{
    char path[PATH_MAX];


    /*
     * Check tracefs.
     */
    snprintf(path,
             sizeof(path),
             "%s/sched/sched_switch",
             PDM_TRACEFS_EVENTS);

    if (path_exists(path))
    {
        snprintf(path,
                 sizeof(path),
                 "%s/sched/sched_wakeup",
                 PDM_TRACEFS_EVENTS);

        if (path_exists(path))
            return 1;
    }


    /*
     * Check debugfs tracing.
     */
    snprintf(path,
             sizeof(path),
             "%s/sched/sched_switch",
             PDM_DEBUGFS_EVENTS);

    if (path_exists(path))
    {
        snprintf(path,
                 sizeof(path),
                 "%s/sched/sched_wakeup",
                 PDM_DEBUGFS_EVENTS);

        if (path_exists(path))
            return 1;
    }


    return 0;
}


/*
 * Detect kprobe support.
 */
static int kprobe_available(void)
{
    return path_exists(PDM_TRACEFS_KPROBE_EVENTS) ||
           path_exists(PDM_DEBUGFS_KPROBE_EVENTS);
}


/*
 * Detect BTF support.
 */
static int btf_available(void)
{
    return path_exists(PDM_BTF_VMLINUX);
}


/*
 * Detect tp_btf support.
 *
 * tp_btf requires:
 *
 *   - BTF support
 *   - Kernel 5.14+
 */
static int tp_btf_available(void)
{
    struct utsname uts;

    int major;
    int minor;


    if (!btf_available())
        return 0;


    if (uname(&uts) != 0)
        return 0;


    if (sscanf(uts.release,
               "%d.%d",
               &major,
               &minor) != 2)
    {
        return 0;
    }


    if (major > 5)
        return 1;


    if (major == 5 && minor >= 14)
        return 1;


    return 0;
}


/*
 * Detect all platform capabilities.
 */
static int detect_capabilities(void)
{
    g_capabilities = PDM_CAP_NONE;


    /*
     * PROCFS
     */
    if (procfs_available())
        g_capabilities |= PDM_CAP_PROCFS;


    /*
     * Generic tracepoint infrastructure.
     */
    if (tracepoint_available())
        g_capabilities |= PDM_CAP_TRACEPOINT;


    /*
     * Scheduler tracepoints.
     *
     * Required by scheduler-based evidence providers such as:
     *
     *     CPU_DELAY
     *     IO_WAIT
     */
    if (sched_tracepoint_available())
        g_capabilities |= PDM_CAP_SCHED_TRACEPOINT;


    /*
     * KPROBE
     */
    if (kprobe_available())
        g_capabilities |= PDM_CAP_KPROBE;


    /*
     * BTF / CO-RE.
     */
    if (btf_available())
    {
        g_capabilities |= PDM_CAP_BTF;

        /*
         * All supported CO-RE platforms are assumed
         * to support BPF ring buffers.
         */
        g_capabilities |= PDM_CAP_RINGBUF;
    }


    /*
     * TP_BTF
     */
    if (tp_btf_available())
        g_capabilities |= PDM_CAP_TP_BTF;


    /*
     * BTF is mandatory for the current PDM SDK.
     */
    if (!(g_capabilities & PDM_CAP_BTF))
    {
        LOG_ERROR("BTF not found. Kernel does not support CO-RE");
        return -1;
    }


    return 0;
}


/*
 * Initialize capability manager.
 */
int pdm_capability_manager_init(void)
{
    if (detect_capabilities() != 0)
    {
        LOG_ERROR("Failed to detect platform capabilities");
        return -1;
    }


    pdm_dump_capabilities();


    return 0;
}


/*
 * Shutdown capability manager.
 */
void pdm_capability_manager_shutdown(void)
{
    g_capabilities = PDM_CAP_NONE;
}


/*
 * Return platform capability bitmap.
 */
uint64_t pdm_get_capabilities(void)
{
    return g_capabilities;
}


/*
 * Check whether a capability is available.
 */
int pdm_has_capability(uint64_t capability)
{
    return ((g_capabilities & capability) == capability);
}


uint64_t
pdm_capability_manager_get_capabilities(void)
{
    return g_capabilities;
}


/*
 * Dump detected platform capabilities.
 */
void pdm_dump_capabilities(void)
{
    struct utsname uts;


    LOG_INFO("========== Platform Capabilities ==========");


    if (uname(&uts) == 0)
    {
        LOG_INFO("Kernel      : %s", uts.release);
    }


    LOG_INFO("TRACEPOINT  : %s",
             pdm_has_capability(PDM_CAP_TRACEPOINT)
                 ? "YES"
                 : "NO");


    LOG_INFO("SCHED_TP    : %s",
             pdm_has_capability(PDM_CAP_SCHED_TRACEPOINT)
                 ? "YES"
                 : "NO");


    LOG_INFO("TP_BTF      : %s",
             pdm_has_capability(PDM_CAP_TP_BTF)
                 ? "YES"
                 : "NO");


    LOG_INFO("KPROBE      : %s",
             pdm_has_capability(PDM_CAP_KPROBE)
                 ? "YES"
                 : "NO");


    LOG_INFO("PROCFS      : %s",
             pdm_has_capability(PDM_CAP_PROCFS)
                 ? "YES"
                 : "NO");


    LOG_INFO("BTF         : %s",
             pdm_has_capability(PDM_CAP_BTF)
                 ? "YES"
                 : "NO");


    LOG_INFO("RINGBUF     : %s",
             pdm_has_capability(PDM_CAP_RINGBUF)
                 ? "YES"
                 : "NO");


    LOG_INFO("===========================================");
}

size_t pdm_capability_manager_get_capability_info(pdm_capability_info_t *rows,size_t capacity)
{
 static const pdm_capability_info_t caps[]={ {"TRACEPOINT",PDM_CAP_TRACEPOINT},{"SCHED_TP",PDM_CAP_SCHED_TRACEPOINT},
 {"TP_BTF",PDM_CAP_TP_BTF},{"KPROBE",PDM_CAP_KPROBE},{"PROCFS",PDM_CAP_PROCFS},{"BTF",PDM_CAP_BTF},{"RINGBUF",PDM_CAP_RINGBUF} };
 size_t i,n=sizeof(caps)/sizeof(caps[0]),lim=capacity<n?capacity:n;
 if(rows)for(i=0;i<lim;i++)rows[i]=caps[i];return n;
}
