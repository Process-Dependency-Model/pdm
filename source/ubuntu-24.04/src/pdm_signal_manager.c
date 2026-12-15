/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdio.h>
#include <string.h>
#include <time.h>

#include "pdm_signal_manager.h"
#include "pdm_time.h"
#include "pdm_storage_db.h"
#include "pdm_storage_event.h"
#include "pdm_storage_health.h"
#include "pdm_storage_process.h"
#include "pdm_storage_resource.h"
#include "pdm_storage_signal.h"
#include "pdm_storage_query.h"
#include "pdm_storage_internal.h"
#include "pdm_signal.h"
#include "pdm_log.h"


/*
 * =========================================================
 * Raise Signal
 *
 * Insert new signal OR update existing active signal.
 *
 * Detector owns:
 *  - signal calculation
 *  - severity decision
 *  - message generation
 *
 * Manager owns:
 *  - deduplication
 *  - lifecycle
 *  - peak tracking
 * =========================================================
 */
int pdm_signal_raise(
        pdm_signal_t *signal)
{
    pdm_signal_t existing_signal;

    int found;

    if (!signal)
        return -1;

    found =
        pdm_db_find_active_signal(
            signal->source_type,
            signal->source_id,
            signal->signal_type,
            signal->network_direction,
            &existing_signal);

    if (found < 0)
    {
        return -1;
    }

    /*
     * Existing active signal.
     * Refresh lifecycle state.
     */
    if (found == 1)
    {

        existing_signal.severity =
            signal->severity;

        existing_signal.current_value =
            signal->current_value;

        /*
         * Preserve historical peak.
         */
        if (signal->peak_value >
            existing_signal.peak_value)
        {
            existing_signal.peak_value =
                signal->peak_value;
        }

        existing_signal.evidence_end_ts =
            signal->evidence_end_ts;

        strncpy(
            existing_signal.message,
            signal->message,
            sizeof(existing_signal.message) - 1);

        existing_signal.message[
            sizeof(existing_signal.message) - 1] =
                '\0';

        LOG_INFO(
            "Updating signal %s source=%s",
            existing_signal.signal_type,
            existing_signal.source_id);

        return pdm_db_update_signal(
                &existing_signal);
    }


    /*
     * New signal.
     */
    signal->active = 1;

    LOG_INFO(
        "Creating signal %s source=%s",
        signal->signal_type,
        signal->source_id);

    return pdm_db_insert_signal(
            signal);
}


/*
 * =========================================================
 * Clear Signal
 *
 * Clear active signal if present.
 * =========================================================
 */
int pdm_signal_clear(
    uint16_t source_type,
    const char *source_id,
    const char *signal_type,
    int network_direction)
{
    pdm_signal_t existing_signal;

    int found;

    if (!source_type ||
        !source_id ||
        !signal_type)
    {
        return -1;
    }

    found =
        pdm_db_find_active_signal(
            source_type,
            source_id,
            signal_type,
            network_direction,
            &existing_signal);

    if (found < 0)
    {
        return -1;
    }

    /*
     * Nothing to clear.
     */
    if (found == 0)
    {
        return 0;
    }


    LOG_INFO(
        "Clearing signal %s source=%s",
        signal_type,
        source_id);

    return pdm_db_clear_signal(
            existing_signal.id,
            pdm_monotonic_ns());
}