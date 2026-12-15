/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_MSET_LOADER_H
#define PDM_MSET_LOADER_H
/* Loads the fixed PDM Linux diagnostic catalogue into transient SQLite. */
int pdm_mset_load(const char *xml_path);
#endif
