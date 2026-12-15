/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_INTERPRETATION_STORAGE_H
#define PDM_INTERPRETATION_STORAGE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Lifecycle states persisted in pdm_interpretation.state. */
typedef enum
{
    PDM_INTERPRETATION_PERSISTENCE_READY = 1,
    PDM_INTERPRETATION_GENERATED = 2,
    PDM_INTERPRETATION_FINALIZED = 3
} pdm_interpretation_state_t;

/*
 * Fixed-capacity storage record. Text fields are NUL-terminated when returned
 * by pdm_db_get_interpretation(). Values that do not fit are truncated.
 * Keep capacities aligned with expected PDM payload sizes.
 */
#define PDM_INTERPRETATION_DATA_MAX 4096
#define PDM_INTERPRETATION_TEXT_MAX 8192
#define PDM_INTERPRETATION_DIMENSION_MAX 4096

typedef struct
{
    int64_t id;
    int64_t pattern_id;
    char persistence_data[PDM_INTERPRETATION_DATA_MAX];
    char interpretation[PDM_INTERPRETATION_TEXT_MAX];
    char health_dimension[PDM_INTERPRETATION_DIMENSION_MAX];
    char mset_dimension[PDM_INTERPRETATION_DIMENSION_MAX];
    pdm_interpretation_state_t state;
    int64_t created_at;
    int has_finalized_at;
    int64_t finalized_at;
} pdm_interpretation_record_t;

/* Create exactly one interpretation row for a pattern. */
int pdm_db_insert_interpretation(
    int64_t pattern_id,
    const char *persistence_data,
    int64_t created_at);

/* Returns 0 on success, 1 if not found, and -1 on error. */
int pdm_db_get_interpretation(
    int64_t pattern_id,
    pdm_interpretation_record_t *record);

/* Updates return 0 if one row was changed, -1 otherwise. */
int pdm_db_update_interpretation_text(
    int64_t pattern_id,
    const char *interpretation);

int pdm_db_update_health_dimension(
    int64_t pattern_id,
    const char *health_dimension);

int pdm_db_update_mset_dimension(
    int64_t pattern_id,
    const char *mset_dimension);

int pdm_db_finalize_interpretation(
    int64_t pattern_id,
    int64_t finalized_at);

#ifdef __cplusplus
}
#endif

#endif /* PDM_INTERPRETATION_STORAGE_H */
