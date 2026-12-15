/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

/* pdm_thread_util.h */

#ifndef PDM_THREAD_UTIL_H
#define PDM_THREAD_UTIL_H

void pdm_interruptible_sleep(
        int seconds,
        volatile int *running);

#endif