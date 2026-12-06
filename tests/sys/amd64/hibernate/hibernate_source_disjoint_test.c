/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Lewis Lakerink
 *
 * Direct regression coverage of the production source-vector sort and
 * destination merge walk in sys/amd64/amd64/hibernate_machdep.c.
 */

#include <atf-c.h>

#define _HIBERNATE_SOURCE_DISJOINT_TEST
#include "hibernate_machdep.c"

#define SOURCE_COUNT   UINT64_C(1000000)
#define SOURCE_BASE    UINT64_C(0x100000000)
#define TEST_PAGE_SIZE UINT64_C(4096)

static void
shuffle(vm_paddr_t *vector, uint64_t count)
{
	uint64_t i, j, state;
	vm_paddr_t tmp;

	state = UINT64_C(0x9e3779b97f4a7c15);
	for (i = count - 1; i > 0; i--) {
		state = state * UINT64_C(6364136223846793005) + 1;
		j = state % (i + 1);
		tmp = vector[i];
		vector[i] = vector[j];
		vector[j] = tmp;
	}
}

ATF_TC(shuffled_million);
ATF_TC_HEAD(shuffled_million, tc)
{
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(shuffled_million, tc)
{
	struct hibernate_attempt ha = HIBERNATE_ATTEMPT_INIT;
	vm_paddr_t intervals[4] = {
		UINT64_C(0x200000),
		UINT64_C(0x400000),
		UINT64_C(0x800000),
		UINT64_C(0xa00000),
	};
	vm_paddr_t *scratch, *vector;
	uint64_t i;

	vector = malloc(SOURCE_COUNT * sizeof(*vector));
	scratch = malloc(SOURCE_COUNT * sizeof(*scratch));
	ATF_REQUIRE(vector != NULL);
	ATF_REQUIRE(scratch != NULL);
	for (i = 0; i < SOURCE_COUNT; i++)
		vector[i] = SOURCE_BASE + i * TEST_PAGE_SIZE;
	shuffle(vector, SOURCE_COUNT);

	ha.ha_dst_intervals = intervals;
	ha.ha_dst_count = nitems(intervals) / 2;
	ATF_CHECK_EQ(0,
	    hibernate_md_source_disjoint(vector, SOURCE_COUNT, scratch, &ha,
		UINT64_C(0x1000000), UINT64_C(0x1200000)));

	free(scratch);
	free(vector);
}

ATF_TC_WITHOUT_HEAD(destination_overlap);
ATF_TC_BODY(destination_overlap, tc)
{
	struct hibernate_attempt ha = HIBERNATE_ATTEMPT_INIT;
	vm_paddr_t intervals[4] = {
		UINT64_C(0x200000),
		UINT64_C(0x204000),
		UINT64_C(0x800000),
		UINT64_C(0x804000),
	};
	vm_paddr_t scratch[5];
	vm_paddr_t vector[5] = {
		UINT64_C(0x900000),
		UINT64_C(0x100000),
		UINT64_C(0x802000),
		UINT64_C(0x500000),
		UINT64_C(0x300000),
	};

	ha.ha_dst_intervals = intervals;
	ha.ha_dst_count = nitems(intervals) / 2;
	ATF_CHECK_EQ(EINVAL,
	    hibernate_md_source_disjoint(vector, nitems(vector), scratch, &ha,
		UINT64_C(0xa00000), UINT64_C(0xc00000)));
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, shuffled_million);
	ATF_TP_ADD_TC(tp, destination_overlap);

	return (atf_no_error());
}
