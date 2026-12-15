/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PDM_BLOCK_IO_PROVIDER_H
#define PDM_BLOCK_IO_PROVIDER_H

#include "pdm_evidence_provider.h"

const pdm_evidence_provider_t *
pdm_block_io_provider_get(void);

#endif