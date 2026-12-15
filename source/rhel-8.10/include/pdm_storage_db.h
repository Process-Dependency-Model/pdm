/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_STORAGE_DB_H
#define PDM_STORAGE_DB_H

#ifdef __cplusplus
extern "C" {
#endif

int pdm_db_init(
        const char *db_path);

void pdm_db_close(void);

#ifdef __cplusplus
}
#endif

#endif /* PDM_STORAGE_DB_H */