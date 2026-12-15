/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include "signal_engine.h"

#include "memory_growth_detector.h"
#include "thread_growth_detector.h"
#include "cpu_saturation_detector.h"
#include "futex_block_detector.h"
#include "cpu_starvation_detector.h"
#include "io_wait_detector.h"
#include "network_wait_detector.h"
/*
 * Execute one signal engine cycle.
 *
 * Current detectors:
 *   - MEMORY_GROWTH
 *
 * Future detectors:
 *   - THREAD_GROWTH
 *   - CPU_SPIKE
 *   - FD_LEAK
 *   - IO_STALL
 */
void pdm_run_signal_engine(void)
{

     /* MEMORY_GROWTH */
    pdm_detect_memory_growth();

     /* THREAD_GROWTH */
    pdm_detect_thread_growth();

     /* CPU_SATURATION */
    pdm_detect_cpu_saturation();

     /* FUTEX_BLOCK */
    pdm_detect_futex_block();

     /* CPU_STARVATION */
    pdm_detect_cpu_starvation();

     /* IO_WAIT */
     pdm_detect_io_wait();

     /* NETWORK_WAIT */
     pdm_detect_network_wait();

}