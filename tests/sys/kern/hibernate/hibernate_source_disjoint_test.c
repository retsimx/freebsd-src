/*
 * Copyright (c) 2026 Lewis Lakerink <lewis@retsim.com>
 * Copyright (c) 2026 Swinburne University of Technology
 *
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Direct regression coverage of hibernate_md_source_validate() in
 * sys/amd64/amd64/hibernate_machdep.c: source-vector sort, ordered
 * source rules, and destination-interval binary search.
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

static void
source_attempt_init(struct hibernate_attempt *ha, vm_paddr_t *intervals,
    size_t interval_count)
{
	*ha = (struct hibernate_attempt)HIBERNATE_ATTEMPT_INIT;
	ha->ha_dst_intervals = intervals;
	ha->ha_dst_count = interval_count / 2;
}

ATF_TC(shuffled_million);
ATF_TC_HEAD(shuffled_million, tc)
{
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(shuffled_million, tc)
{
	struct hibernate_attempt ha;
	struct hibernate_md_run runs[1] = {
		{ .hmr_pa = UINT64_C(0x200000), .hmr_count = SOURCE_COUNT },
	};
	vm_paddr_t intervals[2] = {
		UINT64_C(0x200000),
		UINT64_C(0x200000) + SOURCE_COUNT * TEST_PAGE_SIZE,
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
	source_attempt_init(&ha, intervals, nitems(intervals));
	ATF_CHECK_EQ(0,
	    hibernate_md_source_validate(runs, nitems(runs), vector,
		SOURCE_COUNT, scratch, &ha, UINT64_C(0x180000),
		UINT64_C(0x1a0000)));
	free(scratch);
	free(vector);
}

ATF_TC_WITHOUT_HEAD(ordered_source_rules);
ATF_TC_BODY(ordered_source_rules, tc)
{
	struct hibernate_attempt ha;
	struct hibernate_md_run runs[2] = {
		{ .hmr_pa = UINT64_C(0x200000), .hmr_count = 2 },
		{ .hmr_pa = UINT64_C(0x800000), .hmr_count = 2 },
	};
	vm_paddr_t intervals[4] = {
		UINT64_C(0x200000),
		UINT64_C(0x202000),
		UINT64_C(0x800000),
		UINT64_C(0x802000),
	};
	vm_paddr_t scratch[4];
	vm_paddr_t vector[4] = {
		UINT64_C(0x200000),
		UINT64_C(0x900000),
		UINT64_C(0x800000),
		UINT64_C(0xa00000),
	};

	source_attempt_init(&ha, intervals, nitems(intervals));
	ATF_CHECK_EQ(0,
	    hibernate_md_source_validate(runs, nitems(runs), vector,
		nitems(vector), scratch, &ha, UINT64_C(0xc00000),
		UINT64_C(0xd00000)));

	/* Another index's destination. */
	vector[1] = UINT64_C(0x800000);
	ATF_CHECK_EQ(EINVAL,
	    hibernate_md_source_validate(runs, nitems(runs), vector,
		nitems(vector), scratch, &ha, UINT64_C(0xc00000),
		UINT64_C(0xd00000)));

	/* Staged source in D, duplicate staged, and mixed duplicate. */
	vector[1] = UINT64_C(0x801000);
	ATF_CHECK_EQ(EINVAL,
	    hibernate_md_source_validate(runs, nitems(runs), vector,
		nitems(vector), scratch, &ha, UINT64_C(0xc00000),
		UINT64_C(0xd00000)));
	vector[1] = vector[3] = UINT64_C(0x900000);
	ATF_CHECK_EQ(EINVAL,
	    hibernate_md_source_validate(runs, nitems(runs), vector,
		nitems(vector), scratch, &ha, UINT64_C(0xc00000),
		UINT64_C(0xd00000)));
	vector[1] = vector[0];
	vector[3] = UINT64_C(0xa00000);
	ATF_CHECK_EQ(EINVAL,
	    hibernate_md_source_validate(runs, nitems(runs), vector,
		nitems(vector), scratch, &ha, UINT64_C(0xc00000),
		UINT64_C(0xd00000)));

	/* Arena source. */
	vector[1] = UINT64_C(0xc01000);
	ATF_CHECK_EQ(EINVAL,
	    hibernate_md_source_validate(runs, nitems(runs), vector,
		nitems(vector), scratch, &ha, UINT64_C(0xc00000),
		UINT64_C(0xd00000)));
}

ATF_TC_WITHOUT_HEAD(many_interval_boundaries);
ATF_TC_BODY(many_interval_boundaries, tc)
{
	static struct hibernate_md_run runs[1000];
	static vm_paddr_t intervals[2000];
	static const uint64_t probes[] = { 0, 499, 999 };
	static vm_paddr_t scratch[2000];
	static vm_paddr_t vector[2000];
	struct hibernate_attempt ha;
	vm_paddr_t end, start;
	uint64_t i, k;
	int expected;

	for (k = 0; k < nitems(runs); k++) {
		start = UINT64_C(0x200000) + k * UINT64_C(0x10000);
		end = start + 2 * TEST_PAGE_SIZE;
		intervals[k * 2] = start;
		intervals[k * 2 + 1] = end;
		runs[k].hmr_pa = start;
		runs[k].hmr_count = 2;
		vector[k * 2] = start;
		vector[k * 2 + 1] = UINT64_C(0x40000000) + k * TEST_PAGE_SIZE;
	}
	source_attempt_init(&ha, intervals, nitems(intervals));
	ATF_REQUIRE_EQ(0,
	    hibernate_md_source_validate(runs, nitems(runs), vector,
		nitems(vector), scratch, &ha, UINT64_C(0x180000),
		UINT64_C(0x1a0000)));

	vector[0] = UINT64_C(0x1f0000);
	ATF_CHECK_EQ(0,
	    hibernate_md_source_validate(runs, nitems(runs), vector,
		nitems(vector), scratch, &ha, UINT64_C(0x180000),
		UINT64_C(0x1a0000)));
	vector[0] = intervals[nitems(intervals) - 1] + UINT64_C(0x100000);
	ATF_CHECK_EQ(0,
	    hibernate_md_source_validate(runs, nitems(runs), vector,
		nitems(vector), scratch, &ha, UINT64_C(0x180000),
		UINT64_C(0x1a0000)));

	for (i = 0; i < nitems(probes); i++) {
		k = probes[i];
		start = intervals[k * 2];
		end = intervals[k * 2 + 1];

		vector[0] = start + TEST_PAGE_SIZE;
		expected = EINVAL;
		ATF_CHECK_EQ(expected,
		    hibernate_md_source_validate(runs, nitems(runs), vector,
			nitems(vector), scratch, &ha, UINT64_C(0x180000),
			UINT64_C(0x1a0000)));

		vector[0] = end;
		expected = 0;
		ATF_CHECK_EQ(expected,
		    hibernate_md_source_validate(runs, nitems(runs), vector,
			nitems(vector), scratch, &ha, UINT64_C(0x180000),
			UINT64_C(0x1a0000)));

		vector[0] = end + TEST_PAGE_SIZE;
		ATF_CHECK_EQ(expected,
		    hibernate_md_source_validate(runs, nitems(runs), vector,
			nitems(vector), scratch, &ha, UINT64_C(0x180000),
			UINT64_C(0x1a0000)));
	}
	vector[0] = UINT64_C(0x200000);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, shuffled_million);
	ATF_TP_ADD_TC(tp, ordered_source_rules);
	ATF_TP_ADD_TC(tp, many_interval_boundaries);

	return (atf_no_error());
}
