/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

/* pdm_thread_util.c */

#include <unistd.h>

void pdm_interruptible_sleep(
        int seconds,
        volatile int *running)
{
    for (int i = 0;
         i < seconds * 10 &&
         *running;
         i++)
    {
        usleep(100000);
    }
}