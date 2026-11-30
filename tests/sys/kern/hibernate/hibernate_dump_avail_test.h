/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Lewis Lakerink
 */

#ifndef _HIBERNATE_DUMP_AVAIL_TEST_H_
#define _HIBERNATE_DUMP_AVAIL_TEST_H_

/*
 * Test-only fallback matching the amd64 PHYS_AVAIL_COUNT used by the
 * production translation.  Kernel headers remain authoritative when present.
 */
#ifndef PHYS_AVAIL_COUNT
#define PHYS_AVAIL_COUNT 128
#endif

extern vm_paddr_t dump_avail[PHYS_AVAIL_COUNT];

#endif /* _HIBERNATE_DUMP_AVAIL_TEST_H_ */
