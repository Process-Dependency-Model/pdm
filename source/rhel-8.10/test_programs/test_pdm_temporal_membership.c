/*
 * Copyright 2026 Kiran Prasad
 * SPDX-License-Identifier: Apache-2.0
 */

#include "pdm_temporal_membership.h"
#include <assert.h>
#include <stdio.h>

static struct pdm_signal_membership parse(const char *s) {
    struct pdm_signal_membership m = {0};
    assert(pdm_temporal_membership_parse(s, &m) == 0);
    return m;
}
int main(void) {
    struct pdm_signal_membership a = parse("FUTEX_BLOCK:ACTIVE,CPU_SATURATION:ACTIVE,CPU_SATURATION:ACTIVE");
    struct pdm_signal_membership b = parse("CPU_SATURATION:CLEARED,FUTEX_BLOCK:OTHER,CPU_SATURATION:ACTIVE");
    struct pdm_signal_membership c = parse("FUTEX_BLOCK:ACTIVE,CPU_SATURATION:ACTIVE");
    struct pdm_signal_membership d = parse("FUTEX_BLOCK:ACTIVE,FUTEX_BLOCK:ACTIVE");
    struct pdm_signal_membership e = parse("NETWORK_WAIT:ACTIVE");
    assert(pdm_temporal_membership_compare(&a, &b) == 0); /* ordering/state ignored; duplicates retained */
    assert(pdm_temporal_membership_relationship(&c, &a) == PDM_TEMPORAL_EXPANSION);
    assert(pdm_temporal_membership_relationship(&a, &c) == PDM_TEMPORAL_CONTRACTION);
    assert(pdm_temporal_membership_relationship(&c, &d) == PDM_TEMPORAL_UNRELATED);
    assert(pdm_temporal_membership_relationship(&c, &e) == PDM_TEMPORAL_UNRELATED);
    assert(pdm_temporal_membership_relationship(&a, &b) == PDM_TEMPORAL_CONTINUITY);
    pdm_temporal_membership_free(&a); pdm_temporal_membership_free(&b);
    pdm_temporal_membership_free(&c); pdm_temporal_membership_free(&d);
    pdm_temporal_membership_free(&e);
    puts("temporal membership tests: PASS");
    return 0;
}
