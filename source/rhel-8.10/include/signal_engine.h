/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_SIGNAL_ENGINE_H
#define PDM_SIGNAL_ENGINE_H

/*
 * Signal Engine
 *
 * Responsible for generating higher-level RCA signals
 * from collected telemetry snapshots.
 */

/*
 * Execute one signal-engine cycle.
 *
 * This function:
 *   1. Enumerates monitored processes
 *   2. Runs all registered detectors
 *   3. Persists generated signals
 */
void pdm_run_signal_engine(void);

#endif /* PDM_SIGNAL_ENGINE_H */