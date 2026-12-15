/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_MEMORY_GROWTH_DETECTOR_H
#define PDM_MEMORY_GROWTH_DETECTOR_H

/*
 * MEMORY_GROWTH Detector
 *
 * Analyzes process memory history from
 * pdm_process_resource_snapshot and generates
 * MEMORY_GROWTH signals when sustained growth
 * is detected.
 */

/*
 * Execute MEMORY_GROWTH detection for all
 * monitored processes.
 *
 * Returns:
 *   0  Success
 *  -1  Failure
 */
int pdm_detect_memory_growth(void);

#endif /* PDM_MEMORY_GROWTH_DETECTOR_H */