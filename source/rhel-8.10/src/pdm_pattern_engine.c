/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include "pdm_pattern_engine.h"
#include "pdm_pattern_storage.h"
#include "pdm_interpretation.h"
#include "pdm_storage_query.h"
#include "pdm_log.h"

#define PDM_PATTERN_MAX_SIGNALS 64
#define PDM_PATTERN_TEXT_SIZE   4096
#define PDM_PATTERN_COOCCURRENCE_WINDOW_NS 100000000ULL

static pthread_t pattern_thread;
static pthread_mutex_t pattern_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t pattern_cond = PTHREAD_COND_INITIALIZER;

static int pattern_running = 0;
static int pattern_triggered = 0;


/*
 * Build the base pattern representation from
 * signal changes observed since the previous
 * pattern watermark.
 *
 * signals_identified example:
 *
 *     FUTEX_BLOCK:ACTIVE,CPU_STARVATION:ACTIVE
 *
 * signal_provenance example:
 *
 *     FUTEX_BLOCK:[11823],CPU_STARVATION:[11823]
 *
 * The Pattern Layer does not interpret the
 * semantic meaning of these combinations here.
 */
static int pdm_pattern_build_base(
        struct pdm_signal_change *signals,
        int signal_count,
        char *signals_identified,
        size_t signals_identified_size,
        char *signal_provenance,
        size_t signal_provenance_size,
        uint64_t *pattern_start_ts,
        uint64_t *pattern_end_ts)
{
    size_t identified_offset = 0;
    size_t provenance_offset = 0;

    if (!signals ||
        signal_count <= 0 ||
        !signals_identified ||
        !signal_provenance ||
        !pattern_start_ts ||
        !pattern_end_ts)
    {
        return -1;
    }

    signals_identified[0] = '\0';
    signal_provenance[0] = '\0';

    *pattern_start_ts = signals[0].change_ts;
    *pattern_end_ts = signals[0].change_ts;

    for (int i = 0; i < signal_count; i++)
    {
        int written;


        /*
         * ---------------------------------------------------------
         * Pattern boundaries
         * ---------------------------------------------------------
         */

        if (signals[i].change_ts < *pattern_start_ts)
        {
            *pattern_start_ts = signals[i].change_ts;
        }

        if (signals[i].change_ts > *pattern_end_ts)
        {
            *pattern_end_ts = signals[i].change_ts;
        }


        /*
         * ---------------------------------------------------------
         * signals_identified
         *
         * Example:
         *
         * FUTEX_BLOCK:ACTIVE,
         * CPU_STARVATION:ACTIVE
         * ---------------------------------------------------------
         */

        written = snprintf(
            signals_identified + identified_offset,
            signals_identified_size - identified_offset,
            "%s%s:%s",
            (i == 0) ? "" : ",",
            signals[i].signal_type,
            signals[i].active ? "ACTIVE" : "CLEARED");

        if (written < 0 ||
            (size_t)written >=
                signals_identified_size - identified_offset)
        {
            return -1;
        }

        identified_offset += (size_t)written;


        /*
         * ---------------------------------------------------------
         * signal_provenance
         *
         * Example:
         *
         * FUTEX_BLOCK:[11823],
         * CPU_STARVATION:[11823]
         * ---------------------------------------------------------
         */

        written = snprintf(
            signal_provenance + provenance_offset,
            signal_provenance_size - provenance_offset,
            "%s%s:[%s]",
            (i == 0) ? "" : ",",
            signals[i].signal_type,
            signals[i].source_id);

        if (written < 0 ||
            (size_t)written >=
                signal_provenance_size - provenance_offset)
        {
            return -1;
        }

        provenance_offset += (size_t)written;
    }

    return 0;
}

static int pdm_pattern_build_cooccurrence(
        struct pdm_signal_change *signals,
        int signal_count,
        char *cooccurrence,
        size_t cooccurrence_size,
        uint64_t *cooc_start_ts)
{
    size_t offset = 0;
    int cooccurrence_count = 0;
    int group_start = 0;

    if (!signals ||
        signal_count <= 1 ||
        !cooccurrence ||
        cooccurrence_size == 0 ||
        !cooc_start_ts)
    {
        if (cooccurrence && cooccurrence_size > 0)
        {
            cooccurrence[0] = '\0';
        }

        if (cooc_start_ts)
        {
            *cooc_start_ts = 0;
        }

        return 0;
    }

    cooccurrence[0] = '\0';
    *cooc_start_ts = 0;

    /*
     * Signals are returned ordered by:
     *
     *     change_ts ASC, id ASC
     *
     * Build the same temporal groups used by the
     * sequence primitive. A group contains signal
     * changes whose timestamps are within the
     * configured co-occurrence window from the
     * beginning of that group.
     *
     * Co-occurrence is the grouping primitive;
     * sequence is the ordering of those groups.
     *
     * Both primitives therefore operate on the
     * same event set, including ACTIVE and CLEARED
     * signal changes.
     *
     * Example:
     *
     *     A@0ms, B@50ms, C@300ms, D@350ms
     *
     * produces:
     *
     *     cooccurrence = A,B;C,D
     *     sequence     = [A,B]>[C,D]
     */
    for (int i = 1; i <= signal_count; i++)
    {
        int new_group = 0;

        if (i == signal_count)
        {
            new_group = 1;
        }
        else
        {
            uint64_t previous_ts = signals[i - 1].change_ts;
            uint64_t current_ts = signals[i].change_ts;

            if ((current_ts - signals[group_start].change_ts) >
                PDM_PATTERN_COOCCURRENCE_WINDOW_NS)
            {
                new_group = 1;
            }
        }

        if (!new_group)
        {
            continue;
        }

        int group_end = i - 1;
        int group_size = group_end - group_start + 1;

        if (group_size >= 2)
        {
            if (cooccurrence_count > 0)
            {
                if (offset + 1 >= cooccurrence_size)
                {
                    return -1;
                }

                cooccurrence[offset++] = ';';
                cooccurrence[offset] = '\0';
            }

            if (*cooc_start_ts == 0)
            {
                *cooc_start_ts = signals[group_start].change_ts;
            }

            for (int j = group_start; j <= group_end; j++)
            {
                if (j > group_start)
                {
                    if (offset + 1 >= cooccurrence_size)
                    {
                        return -1;
                    }

                    cooccurrence[offset++] = ',';
                    cooccurrence[offset] = '\0';
                }

                int written = snprintf(
                    cooccurrence + offset,
                    cooccurrence_size - offset,
                    "%s",
                    signals[j].signal_type);

                if (written < 0 ||
                    (size_t)written >=
                        cooccurrence_size - offset)
                {
                    return -1;
                }

                offset += (size_t)written;
            }

            cooccurrence_count++;
        }

        group_start = i;
    }

    if (cooccurrence_count == 0)
    {
        cooccurrence[0] = '\0';
        *cooc_start_ts = 0;
    }

    return 0;
}

static int pdm_pattern_build_sequence(
        struct pdm_signal_change *signals,
        int signal_count,
        char *sequence,
        size_t sequence_size)
{
    size_t offset = 0;
    int group_count = 0;
    int group_start = 0;

    if (!signals ||
        signal_count <= 1 ||
        !sequence ||
        sequence_size == 0)
    {
        if (sequence && sequence_size > 0)
        {
            sequence[0] = '\0';
        }

        return 0;
    }

    sequence[0] = '\0';

    /*
     * Signals are ordered by:
     *
     *     change_ts ASC, id ASC
     *
     * Signals whose timestamps are within 100 ms
     * from the beginning of the current group belong
     * to the same temporal group.
     *
     * Example:
     *
     *     A@0ms, B@50ms, C@300ms, D@350ms, E@700ms
     *
     * becomes:
     *
     *     [A,B]>[C,D]>[E]
     */
    for (int i = 1; i <= signal_count; i++)
    {
        int new_group = 0;

        if (i == signal_count)
        {
            new_group = 1;
        }
        else
        {
            uint64_t current_ts = signals[i].change_ts;

            if ((current_ts - signals[group_start].change_ts) >
                PDM_PATTERN_COOCCURRENCE_WINDOW_NS)
            {
                new_group = 1;
            }
        }

        if (!new_group)
        {
            continue;
        }

        int group_end = i - 1;

        if (group_count > 0)
        {
            if (offset + 1 >= sequence_size)
            {
                return -1;
            }

            sequence[offset++] = '>';
            sequence[offset] = '\0';
        }

        if (offset + 1 >= sequence_size)
        {
            return -1;
        }

        sequence[offset++] = '[';
        sequence[offset] = '\0';

        for (int j = group_start; j <= group_end; j++)
        {
            if (j > group_start)
            {
                if (offset + 1 >= sequence_size)
                {
                    return -1;
                }

                sequence[offset++] = ',';
                sequence[offset] = '\0';
            }

            int written = snprintf(
                sequence + offset,
                sequence_size - offset,
                "%s",
                signals[j].signal_type);

            if (written < 0 ||
                (size_t)written >= sequence_size - offset)
            {
                return -1;
            }

            offset += (size_t)written;
        }

        if (offset + 1 >= sequence_size)
        {
            return -1;
        }

        sequence[offset++] = ']';
        sequence[offset] = '\0';

        group_count++;
        group_start = i;
    }

    /*
     * A single temporal group is not a sequence.
     * It is represented by co-occurrence instead.
     */
    if (group_count < 2)
    {
        sequence[0] = '\0';
    }

    return 0;
}



/*
 * -------------------------------------------------------------
 * Pattern Weight
 * -------------------------------------------------------------
 *
 * The Pattern Layer calculates only the local pattern weight.
 * Interpretation-layer concerns such as persistence/recurrence
 * are intentionally excluded.
 *
 *     W_local = 0.40*S + 0.40*T + 0.20*R
 *
 * S = signal strength / severity, normalized to [0,1]
 * T = temporal proximity, normalized to [0,1]
 * R = relationship strength, normalized to [0,1]
 *
 * Temporal proximity:
 *
 *     T = 1 - (T_end - T_start) / W
 *
 * where W is the Pattern observation window (100 ms here).
 * A pattern whose signals occur together gets T=1.0; a pattern
 * spanning the full window gets T=0.0.
 *
 * Relationship strength is derived from the temporal grouping
 * already produced by the Pattern primitives. It is the fraction
 * of signal changes participating in a multi-signal temporal group.
 * A single signal therefore has no relationship strength (R=0),
 * while a pattern in which all signal changes co-occur has R=1.
 *
 * Co-existence is deliberately not treated as a separate Pattern
 * primitive or weight component. It remains available to the
 * downstream interpretation layer.
 */
static double pdm_pattern_calculate_weight(
        struct pdm_signal_change *signals,
        int signal_count,
        uint64_t pattern_start_ts,
        uint64_t pattern_end_ts)
{
    double signal_strength;
    double temporal_proximity;
    double relationship_strength = 0.0;
    double pattern_weight;
    int distinct_signal_count = 0;
    int related_signal_count = 0;
    int group_start = 0;

    if (!signals || signal_count <= 0)
    {
        return 0.0;
    }

    /*
     * S: signal strength.
     *
     * pdm_signal_change intentionally contains pattern-layer
     * information only; severity belongs to pdm_signal and is not
     * available here. Therefore S is based on the number of
     * distinct signal types participating in the pattern.
     *
     * 1 distinct signal -> 0.33
     * 2 distinct signals -> 0.67
     * 3 or more         -> 1.00
     */
    for (int i = 0; i < signal_count; i++)
    {
        int already_seen = 0;

        for (int j = 0; j < i; j++)
        {
            if (strcmp(
                    signals[i].signal_type,
                    signals[j].signal_type) == 0)
            {
                already_seen = 1;
                break;
            }
        }

        if (!already_seen)
        {
            distinct_signal_count++;
        }
    }

    signal_strength =
        (double)distinct_signal_count / 3.0;

    /*
     * T: temporal proximity.
     *
     * T = 1 - (pattern span / co-occurrence window),
     * clamped to [0,1].
     */
    if (pattern_end_ts <= pattern_start_ts)
    {
        temporal_proximity = 1.0;
    }
    else
    {
        uint64_t span = pattern_end_ts - pattern_start_ts;

        if (span >= PDM_PATTERN_COOCCURRENCE_WINDOW_NS)
        {
            temporal_proximity = 0.0;
        }
        else
        {
            temporal_proximity =
                1.0 - ((double)span /
                       (double)PDM_PATTERN_COOCCURRENCE_WINDOW_NS);
        }
    }

    /*
     * R: relationship strength.
     *
     * A temporal group containing two or more signal changes is
     * a relationship. Count the signal changes participating in
     * such groups and normalize by the total number of changes.
     */
    for (int i = 1; i <= signal_count; i++)
    {
        int new_group = 0;

        if (i == signal_count)
        {
            new_group = 1;
        }
        else if ((signals[i].change_ts -
                  signals[group_start].change_ts) >
                 PDM_PATTERN_COOCCURRENCE_WINDOW_NS)
        {
            new_group = 1;
        }

        if (!new_group)
            continue;

        int group_end = i - 1;
        int group_size = group_end - group_start + 1;

        if (group_size >= 2)
            related_signal_count += group_size;

        group_start = i;
    }

    relationship_strength =
        (double)related_signal_count / (double)signal_count;

    /* Defensive normalization. */
    if (signal_strength < 0.0) signal_strength = 0.0;
    if (signal_strength > 1.0) signal_strength = 1.0;
    if (temporal_proximity < 0.0) temporal_proximity = 0.0;
    if (temporal_proximity > 1.0) temporal_proximity = 1.0;
    if (relationship_strength < 0.0) relationship_strength = 0.0;
    if (relationship_strength > 1.0) relationship_strength = 1.0;

    pattern_weight =
        (0.40 * signal_strength) +
        (0.40 * temporal_proximity) +
        (0.20 * relationship_strength);

    LOG_DEBUG(
        "Pattern weight: S=%.3f T=%.3f R=%.3f W=%.3f",
        signal_strength,
        temporal_proximity,
        relationship_strength,
        pattern_weight);

    return pattern_weight;
}

/*
 * Pattern Engine worker
 *
 * Signal Engine cycle
 *        |
 *        v
 * Pattern Engine wake-up
 *        |
 *        v
 * Read latest pattern timestamp
 *        |
 *        v
 * Query signal changes after timestamp
 *        |
 *        v
 * Build base pattern
 *        |
 *        v
 * Persist pattern
 */
static void *pdm_pattern_engine_worker(void *arg)
{
    (void)arg;

    while (1)
    {
        pthread_mutex_lock(&pattern_mutex);

        while (!pattern_triggered && pattern_running)
        {
            pthread_cond_wait(
                &pattern_cond,
                &pattern_mutex);
        }

        if (!pattern_running)
        {
            pthread_mutex_unlock(&pattern_mutex);

            break;
        }

        pattern_triggered = 0;

        pthread_mutex_unlock(&pattern_mutex);


        /*
         * ---------------------------------------------------------
         * Step 1:
         * Get the timestamp of the latest persisted pattern.
         * ---------------------------------------------------------
         */

        uint64_t latest_pattern_ts = 0;

        if (pdm_db_get_latest_pattern_ts(
                &latest_pattern_ts) != 0)
        {
            LOG_ERROR(
                "Failed to get latest pattern timestamp");

            continue;
        }


        /*
         * ---------------------------------------------------------
         * Step 2:
         * Fetch signal changes observed after the pattern
         * watermark.
         * ---------------------------------------------------------
         */

        struct pdm_signal_change signals[
            PDM_PATTERN_MAX_SIGNALS];

        int signal_count;

        signal_count = pdm_db_get_signal_changes_after(
            latest_pattern_ts,
            signals,
            PDM_PATTERN_MAX_SIGNALS);

        if (signal_count < 0)
        {
            LOG_ERROR(
                "Failed to get signal changes");

            continue;
        }


        /*
         * ---------------------------------------------------------
         * Step 3:
         * Nothing changed since the last pattern.
         * ---------------------------------------------------------
         */

        if (signal_count == 0)
        {
            LOG_DEBUG(
                "No signal changes after pattern timestamp %llu",
                (unsigned long long)latest_pattern_ts);

            continue;
        }


        /*
         * ---------------------------------------------------------
         * Step 4:
         * Build the base pattern representation.
         * ---------------------------------------------------------
         */

        char signals_identified[
            PDM_PATTERN_TEXT_SIZE];

        char signal_provenance[
            PDM_PATTERN_TEXT_SIZE];

        uint64_t pattern_start_ts;
        uint64_t pattern_end_ts;
        uint64_t pattern_ts;
        uint64_t cooc_start_ts;
        char cooccurrence[PDM_PATTERN_TEXT_SIZE];
        char sequence[PDM_PATTERN_TEXT_SIZE];
        double pattern_weight;


        if (pdm_pattern_build_base(
                signals,
                signal_count,
                signals_identified,
                sizeof(signals_identified),
                signal_provenance,
                sizeof(signal_provenance),
                &pattern_start_ts,
                &pattern_end_ts) != 0)
        {
            LOG_ERROR(
                "Failed to build base pattern");

            continue;
        }

        if (pdm_pattern_build_cooccurrence(
            signals,
            signal_count,
            cooccurrence,
            sizeof(cooccurrence),
            &cooc_start_ts) != 0)
        {
            LOG_ERROR(
                "Failed to build co-occurrence");

            continue;
        }

        if (pdm_pattern_build_sequence(
                signals,
                signal_count,
                sequence,
                sizeof(sequence)) != 0)
        {
            LOG_ERROR(
                "Failed to build sequence");

            continue;
        }
        /*
         * The latest relevant signal change becomes
         * the pattern observation timestamp / watermark.
         */
        pattern_ts = pattern_end_ts;

        pattern_weight = pdm_pattern_calculate_weight(
            signals,
            signal_count,
            pattern_start_ts,
            pattern_end_ts);
    

        LOG_DEBUG(
            "Pattern constructed: signals=%s "
            "provenance=%s sequence=%s "
            "cooccurrence=%s "
            "start=%llu end=%llu ts=%llu",
            signals_identified,
            signal_provenance,
            sequence[0] ? sequence : "NULL",
            cooccurrence[0] ? cooccurrence : "NULL",
            (unsigned long long)pattern_start_ts,
            (unsigned long long)pattern_end_ts,
            (unsigned long long)pattern_ts);


        /*
         * ---------------------------------------------------------
         * Step 5:
         * Persist the pattern.
         *
         * Temporal primitives are intentionally NULL for now.
         * ---------------------------------------------------------
         */

        int64_t pattern_id = pdm_db_insert_pattern(
        signals_identified,
        signal_provenance,
        sequence[0] ? sequence : NULL,
        cooccurrence[0] ? cooccurrence : NULL,
        NULL,
        cooc_start_ts,
        0,
        pattern_start_ts,
        pattern_end_ts,
        pattern_ts,
        pattern_weight);

        if (pattern_id <= 0)
        {
            LOG_ERROR(
                "Failed to persist pattern");

            continue;
        }

        LOG_DEBUG(
            "Pattern persisted successfully: pattern_id=%lld",
            (long long)pattern_id);

        /*
         * ---------------------------------------------------------
         * Step 5A:
         * Calculate observation-driven persistence and create the
         * interpretation row for this persisted pattern.
         * ---------------------------------------------------------
         */
        if (pdm_interpretation_process(pattern_id) != 0)
        {
            /*
             * The pattern is already persisted. A persistence failure
             * must not roll back or suppress the pattern observation.
             * Log the failure and continue with the next observation.
             */
            LOG_ERROR(
                "Persistence processing failed for pattern_id=%lld",
                (long long)pattern_id);
        }


        /*
         * ---------------------------------------------------------
         * Step 6:
         * Pattern successfully committed.
         *
         * The persisted pattern_ts now becomes the watermark
         * for the next Pattern Engine observation.
         * ---------------------------------------------------------
         */

        LOG_DEBUG(
            "Pattern persisted successfully at timestamp %llu "
            "with weight %.3f",
            (unsigned long long)pattern_ts,
            pattern_weight);
    }

    return NULL;
}


int pdm_pattern_engine_start(void)
{
    pthread_mutex_lock(&pattern_mutex);

    if (pattern_running)
    {
        pthread_mutex_unlock(&pattern_mutex);

        return 0;
    }

    pattern_running = 1;
    pattern_triggered = 0;

    pthread_mutex_unlock(&pattern_mutex);


    if (pthread_create(
            &pattern_thread,
            NULL,
            pdm_pattern_engine_worker,
            NULL) != 0)
    {
        LOG_ERROR(
            "Failed to create Pattern Engine thread");

        pthread_mutex_lock(&pattern_mutex);

        pattern_running = 0;

        pthread_mutex_unlock(&pattern_mutex);

        return -1;
    }

    LOG_INFO("Pattern Engine started");

    return 0;
}


void pdm_pattern_engine_trigger(void)
{
    pthread_mutex_lock(&pattern_mutex);

    if (pattern_running)
    {
        pattern_triggered = 1;

        pthread_cond_signal(&pattern_cond);
    }

    pthread_mutex_unlock(&pattern_mutex);
}


void pdm_pattern_engine_stop(void)
{
    pthread_mutex_lock(&pattern_mutex);

    if (!pattern_running)
    {
        pthread_mutex_unlock(&pattern_mutex);

        return;
    }

    pattern_running = 0;
    pattern_triggered = 1;

    pthread_cond_signal(&pattern_cond);

    pthread_mutex_unlock(&pattern_mutex);


    pthread_join(
        pattern_thread,
        NULL);

    LOG_INFO("Pattern Engine stopped");
}