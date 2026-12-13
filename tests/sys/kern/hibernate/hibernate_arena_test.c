/*
 * Copyright (c) 2026 Lewis Lakerink <lewis@retsim.com>
 * Copyright (c) 2026 Swinburne University of Technology
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/param.h>
#include <sys/hibernate.h>

#include <atf-c.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>

/* The amount of dumpable memory every selection fixture sizes for. */
#define TEST_MEMORY_BYTES (UINT64_C(4) << 30)
/* Arena bytes are independent of memory size. */
#define TEST_REQUIRED_1G  HIBERNATE_ARENA_REQUIRED_BYTES
#define TEST_REQUIRED_4G  HIBERNATE_ARENA_REQUIRED_BYTES
#define TEST_REQUIRED_16G HIBERNATE_ARENA_REQUIRED_BYTES
#define TEST_GIB	  (UINT64_C(1) << 30)
/* The policy bound of the selection fixtures: room for a 4 GiB arena. */
#define TEST_POLICY_BYTES (UINT64_C(32) << 20)

ATF_TC_WITHOUT_HEAD(required_golden);
ATF_TC_BODY(required_golden, tc)
{
	struct hibernate_arena_sizing sizing;

	ATF_REQUIRE_EQ(0, hibernate_arena_required(TEST_MEMORY_BYTES, &sizing));
	ATF_CHECK_EQ(0, sizing.has_memory_steps);
	ATF_CHECK_EQ(0, sizing.has_private_pd_pages);
	ATF_CHECK_EQ(0, sizing.has_private_leaf_pages);
	ATF_CHECK_EQ(UINT64_C(4096), sizing.has_private_page_tables);
	ATF_CHECK_EQ(UINT64_C(24576), sizing.has_identity_map_pages);
	ATF_CHECK_EQ(UINT64_C(1024), sizing.has_aux_descriptor_storage);
	ATF_CHECK_EQ(UINT64_C(4096), sizing.has_descriptor_storage);
	ATF_CHECK_EQ(UINT64_C(28665), sizing.has_alignment_allowance);
	ATF_CHECK_EQ(UINT64_C(212985), sizing.has_raw_required);
	ATF_CHECK_EQ(HIBERNATE_ARENA_REQUIRED_BYTES, sizing.has_required);
	ATF_CHECK_EQ(1, HCB_VERSION);
	ATF_CHECK_EQ(0x040, HIBERNATE_CB_OFF_ARENA_START);
	ATF_CHECK_EQ(0x048, HIBERNATE_CB_OFF_ARENA_SIZE);

	ATF_CHECK_EQ(EINVAL, hibernate_arena_required(0, &sizing));
	ATF_CHECK_EQ(0, sizing.has_required);
	ATF_CHECK_EQ(EINVAL, hibernate_arena_required(TEST_MEMORY_BYTES, NULL));
}

ATF_TC_WITHOUT_HEAD(constant_arena_size);
ATF_TC_BODY(constant_arena_size, tc)
{
	static const uint64_t sizes[] = { 1, UINT64_C(1) << 30,
		UINT64_C(4) << 30, UINT64_C(8) << 30, UINT64_C(1) << 40,
		UINT64_MAX };
	struct hibernate_arena_sizing sizing;
	size_t i;

	for (i = 0; i < nitems(sizes); i++) {
		ATF_REQUIRE_EQ(0, hibernate_arena_required(sizes[i], &sizing));
		ATF_CHECK_EQ(HIBERNATE_ARENA_REQUIRED_BYTES,
		    sizing.has_required);
	}
}

ATF_TC_WITHOUT_HEAD(policy_default);
ATF_TC_BODY(policy_default, tc)
{
	struct hibernate_arena_interval interval = { 0x1780000,
		UINT64_C(0x1780000) + UINT64_C(1920331776), HAIC_ELIGIBLE };
	(void)interval;
	ATF_CHECK_EQ(UINT64_C(0x80000000),
	    HIBERNATE_ARENA_POLICY_DEFAULT_BYTES);
}

ATF_TC_WITHOUT_HEAD(arena_no_source_vector_component);
ATF_TC_BODY(arena_no_source_vector_component, tc)
{
	struct hibernate_arena_sizing sizing;

	ATF_REQUIRE_EQ(0,
	    hibernate_arena_required(UINT64_C(16) << 30, &sizing));
	ATF_CHECK_EQ(0, sizing.has_memory_steps);
	ATF_CHECK_EQ(HIBERNATE_ARENA_REQUIRED_BYTES, sizing.has_required);
	ATF_CHECK_EQ(UINT64_C(4096), sizing.has_descriptor_storage);
}

ATF_TC_WITHOUT_HEAD(layout_sizing_from_arena_size);
ATF_TC_BODY(layout_sizing_from_arena_size, tc)
{
	struct hibernate_arena_sizing sizing;

	ATF_REQUIRE_EQ(0,
	    hibernate_arena_layout_sizing(HIBERNATE_ARENA_REQUIRED_BYTES,
		&sizing));
	ATF_CHECK_EQ(HIBERNATE_ARENA_REQUIRED_BYTES, sizing.has_required);
	ATF_CHECK_EQ(EINVAL,
	    hibernate_arena_layout_sizing(HIBERNATE_ARENA_REQUIRED_BYTES -
		    HIBERNATE_ARENA_ALIGNMENT,
		&sizing));
	ATF_CHECK_EQ(0, sizing.has_required);
	ATF_CHECK_EQ(EINVAL,
	    hibernate_arena_layout_sizing(HIBERNATE_ARENA_REQUIRED_BYTES +
		    HIBERNATE_ARENA_ALIGNMENT,
		&sizing));
	ATF_CHECK_EQ(0, sizing.has_required);
	ATF_CHECK_EQ(EINVAL,
	    hibernate_arena_layout_sizing(HIBERNATE_ARENA_REQUIRED_BYTES,
		NULL));
}

static void
check_split(const vm_paddr_t *input, size_t input_count, vm_paddr_t arena_start,
    vm_paddr_t arena_end, const vm_paddr_t *expected, size_t expected_count)
{
	vm_paddr_t output[12];
	size_t count;

	memset(output, 0, sizeof(output));
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_split_pairs(input, input_count, arena_start,
		arena_end, output, nitems(output), &count));
	ATF_REQUIRE_EQ(expected_count, count);
	ATF_CHECK_EQ(0,
	    memcmp(output, expected, expected_count * sizeof(expected[0])));
}

ATF_TC_WITHOUT_HEAD(split_five_cases);
ATF_TC_BODY(split_five_cases, tc)
{
	const vm_paddr_t disjoint_in[] = { 0x1000, 0x2000 };
	const vm_paddr_t disjoint_out[] = { 0x1000, 0x2000 };
	const vm_paddr_t exact_in[] = { 0x3000, 0x5000 };
	const vm_paddr_t left_out[] = { 0x4000, 0x5000 };
	const vm_paddr_t right_out[] = { 0x3000, 0x4000 };
	const vm_paddr_t interior_in[] = { 0x2000, 0x6000 };
	const vm_paddr_t interior_out[] = { 0x2000, 0x3000, 0x5000, 0x6000 };
	vm_paddr_t output[2];
	size_t count;

	check_split(disjoint_in, nitems(disjoint_in), 0x3000, 0x5000,
	    disjoint_out, nitems(disjoint_out));
	check_split(exact_in, nitems(exact_in), 0x3000, 0x5000, NULL, 0);
	check_split(exact_in, nitems(exact_in), 0x3000, 0x4000, left_out,
	    nitems(left_out));
	check_split(exact_in, nitems(exact_in), 0x4000, 0x5000, right_out,
	    nitems(right_out));
	check_split(interior_in, nitems(interior_in), 0x3000, 0x5000,
	    interior_out, nitems(interior_out));
	ATF_CHECK_EQ(EOVERFLOW,
	    hibernate_arena_split_pairs(interior_in, nitems(interior_in),
		0x3000, 0x5000, output, nitems(output), &count));
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, required_golden);
	ATF_TP_ADD_TC(tp, constant_arena_size);
	ATF_TP_ADD_TC(tp, policy_default);
	ATF_TP_ADD_TC(tp, arena_no_source_vector_component);
	ATF_TP_ADD_TC(tp, layout_sizing_from_arena_size);
	ATF_TP_ADD_TC(tp, split_five_cases);
	return (atf_no_error());
}
