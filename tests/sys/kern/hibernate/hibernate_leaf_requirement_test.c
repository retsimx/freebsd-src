/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Lewis Lakerink
 *
 * Direct regression coverage of the authoritative production
 * hibernate_md_private_requirement() calculation in
 * sys/amd64/amd64/hibernate_machdep.c.
 *
 * This file compiles the real production function by defining
 * _HIBERNATE_LEAF_REQUIREMENT_TEST and including hibernate_machdep.c
 * directly.  No copy of the arithmetic lives here; the test exercises
 * the identical code path the kernel uses to measure the private CR3
 * tree's page-table requirement before any page-table allocation.
 *
 * hibernate_compat.h (force-included via the Makefile, same seam
 * hibernate_arena_test.c and friends already use) supplies struct
 * hibernate_attempt, vm_paddr_t, and every other type this function
 * needs; hibernate_machdep.c itself needs nothing beyond that under
 * _HIBERNATE_LEAF_REQUIREMENT_TEST, since every other declaration in
 * the file is skipped by the test-seam guard.
 */

#include <machine/param.h> /* NBPDR: 2 MiB region size, host-safe. */

#define _HIBERNATE_LEAF_REQUIREMENT_TEST
#include <atf-c.h>

#include "hibernate_machdep.c"

#define TEST_GIB (UINT64_C(1) << 30)

/* The arena's leaf and PD budgets for a boot with gib GiB of memory. */
#define TEST_LEAF_BUDGET(gib)                 \
	(HIBERNATE_ARENA_PT_LEAF_BASE_PAGES + \
	    (gib) * HIBERNATE_ARENA_PT_LEAF_STEP_PAGES)
#define TEST_PD_BUDGET(gib)                 \
	(HIBERNATE_ARENA_PT_PD_BASE_PAGES + \
	    (gib) * HIBERNATE_ARENA_PT_PD_STEP_PAGES)

/*
 * Build a minimal, valid struct hibernate_attempt destination-interval
 * view: ha_dst_valid, ha_dst_intervals, ha_dst_count set directly, every
 * other field left zeroed (HIBERNATE_ATTEMPT_INIT), matching the real
 * caller's contract documented at hibernate_md_private_requirement()
 * itself ("callers must not reach here before VALIDATE has published
 * it").
 */
static void
make_attempt(struct hibernate_attempt *ha, vm_paddr_t *intervals,
    uint64_t count, vm_paddr_t arena_start)
{
	*ha = (struct hibernate_attempt)HIBERNATE_ATTEMPT_INIT;
	ha->ha_dst_valid = true;
	ha->ha_dst_intervals = intervals;
	ha->ha_dst_count = count;
	ha->ha_arena_start = arena_start;
}

ATF_TC_WITHOUT_HEAD(unpublished_view_refused);
ATF_TC_BODY(unpublished_view_refused, tc)
{
	struct hibernate_attempt ha = HIBERNATE_ATTEMPT_INIT;
	struct hibernate_md_private_requirement req;
	vm_paddr_t intervals[2] = { 0x100000, 0x200000 };

	/* ha_dst_valid left false: must refuse, not read ha_dst_intervals. */
	ATF_CHECK_EQ(EINVAL,
	    hibernate_md_private_requirement(&ha, 0x400000, NULL, 0, 0x300000,
		1, &req));

	/* ha_dst_valid true but intervals NULL: must still refuse. */
	ha.ha_dst_valid = true;
	ha.ha_dst_count = 1;
	ATF_CHECK_EQ(EINVAL,
	    hibernate_md_private_requirement(&ha, 0x400000, NULL, 0, 0x300000,
		1, &req));

	/* ha_dst_valid true, intervals set, but count zero: must refuse. */
	ha.ha_dst_intervals = intervals;
	ha.ha_dst_count = 0;
	ATF_CHECK_EQ(EINVAL,
	    hibernate_md_private_requirement(&ha, 0x400000, NULL, 0, 0x300000,
		1, &req));
}

ATF_TC_WITHOUT_HEAD(malformed_range_refused);
ATF_TC_BODY(malformed_range_refused, tc)
{
	struct hibernate_attempt ha;
	struct hibernate_md_private_requirement req;
	/* end <= start: a zero-length or backward interval. */
	vm_paddr_t bad[2] = { 0x200000, 0x200000 };
	vm_paddr_t good[2] = { 0x200000, 0x201000 };

	make_attempt(&ha, bad, 1, 0x400000);
	ATF_CHECK_EQ(EINVAL,
	    hibernate_md_private_requirement(&ha, 0x600000, NULL, 0, 0, 0,
		&req));

	/* An arena that ends at or before its start. */
	make_attempt(&ha, good, 1, 0x400000);
	ATF_CHECK_EQ(EINVAL,
	    hibernate_md_private_requirement(&ha, 0x400000, NULL, 0, 0, 0,
		&req));
	ATF_CHECK_EQ(EINVAL,
	    hibernate_md_private_requirement(&ha, 0x3ff000, NULL, 0, 0, 0,
		&req));
	ATF_CHECK_EQ(0, hibernate_md_test_region_map_live);
}

ATF_TC_WITHOUT_HEAD(single_region_minimum);
ATF_TC_BODY(single_region_minimum, tc)
{
	struct hibernate_attempt ha;
	struct hibernate_md_private_requirement req;
	/* One page, entirely inside one 2 MiB region. */
	vm_paddr_t intervals[2] = { 0x200000, 0x201000 };

	make_attempt(&ha, intervals, 1, 0x400000);
	ATF_REQUIRE_EQ(0,
	    hibernate_md_private_requirement(&ha, 0x600000, NULL, 0, 0x800000,
		1, &req));
	/*
	 * Leaf pages: the destination region, the vector-storage region,
	 * and the landing page.  The arena is mapped by a superpage.  PD and
	 * PDPT pages: one for the low GiB and one for the landing page.
	 */
	ATF_CHECK_EQ(3, req.hmq_leaf);
	ATF_CHECK_EQ(2, req.hmq_pd);
	ATF_CHECK_EQ(2, req.hmq_pdpt);

	/* vector_pages == 0: the storage range is not counted. */
	ATF_REQUIRE_EQ(0,
	    hibernate_md_private_requirement(&ha, 0x600000, NULL, 0, 0x800000,
		0, &req));
	ATF_CHECK_EQ(2, req.hmq_leaf);
}

ATF_TC_WITHOUT_HEAD(table_pages_landing_counted_once);
ATF_TC_BODY(table_pages_landing_counted_once, tc)
{
	struct hibernate_attempt ha;
	struct hibernate_md_private_requirement req;
	vm_paddr_t intervals[2] = { 0x200000, 0x201000 };
	uint64_t pages;

	make_attempt(&ha, intervals, 1, 0x400000);
	ha.ha_arena_size = 0x200000;
	ATF_REQUIRE_EQ(0,
	    hibernate_md_private_requirement(&ha, 0x600000, NULL, 0, 0, 0,
		&req));
	ATF_REQUIRE_EQ(0,
	    hibernate_md_table_pages(&ha, NULL, 0, 0, &pages));

	/*
	 * The requirement already includes the landing leaf, PD and PDPT.
	 * The hook adds only the arena-owned PML4 root when the window is
	 * empty.
	 */
	ATF_CHECK_EQ(1 + req.hmq_pdpt + req.hmq_pd + req.hmq_leaf, pages);
}

ATF_TC_WITHOUT_HEAD(table_pages_window_formula);
ATF_TC_BODY(table_pages_window_formula, tc)
{
	struct hibernate_attempt ha;
	vm_paddr_t intervals[2] = { 0x200000, 0x201000 };
	uint64_t base, pages;

	make_attempt(&ha, intervals, 1, 0x400000);
	ha.ha_arena_size = 0x200000;
	ATF_REQUIRE_EQ(0,
	    hibernate_md_table_pages(&ha, NULL, 0, 0, &base));
	ATF_REQUIRE_EQ(0,
	    hibernate_md_table_pages(&ha, NULL, 0, 513, &pages));
	ATF_CHECK_EQ(base + 1 + 2, pages);
}

ATF_TC_WITHOUT_HEAD(destination_regions);
ATF_TC_BODY(destination_regions, tc)
{
	struct hibernate_attempt ha;
	struct hibernate_md_private_requirement req;
	/* [0x1ff000, 0x201000) straddles the 0x200000 2 MiB boundary. */
	vm_paddr_t straddle[2] = { 0x1ff000, 0x201000 };
	/* Two separate runs that both land in the same 2 MiB region. */
	vm_paddr_t shared[4] = { 0x800000, 0x801000, 0x9ff000, 0xa00000 };

	make_attempt(&ha, straddle, 1, 0x400000);
	ATF_REQUIRE_EQ(0,
	    hibernate_md_private_requirement(&ha, 0x600000, NULL, 0, 0, 0,
		&req));
	/* 2 destination regions + landing. */
	ATF_CHECK_EQ(3, req.hmq_leaf);

	make_attempt(&ha, shared, 2, 0x400000);
	ATF_REQUIRE_EQ(0,
	    hibernate_md_private_requirement(&ha, 0x600000, NULL, 0, 0, 0,
		&req));
	/* 1 destination region + landing. */
	ATF_CHECK_EQ(2, req.hmq_leaf);
}

/*
 * The arena is mapped by 2 MiB superpages.  Its regions need no leaf
 * page, and neither does a page outside the arena that shares one of them.
 */
ATF_TC_WITHOUT_HEAD(arena_regions_need_no_leaf);
ATF_TC_BODY(arena_regions_need_no_leaf, tc)
{
	struct hibernate_attempt ha;
	struct hibernate_md_private_requirement req;
	/* The arena [0x500000, 0x900000) touches regions 2, 3 and 4. */
	vm_paddr_t intervals[4] = { 0x400000, 0x401000, 0xc00000, 0xc01000 };
	vm_paddr_t vector[2] = { 0x9ff000, 0xe00000 };

	make_attempt(&ha, intervals, 2, 0x500000);
	ATF_REQUIRE_EQ(0,
	    hibernate_md_private_requirement(&ha, 0x900000, NULL, 0, 0, 0,
		&req));
	/* The 0xc00000 destination and the landing page. */
	ATF_CHECK_EQ(2, req.hmq_leaf);
	ATF_REQUIRE_EQ(0,
	    hibernate_md_private_requirement(&ha, 0x900000, vector,
		nitems(vector), 0, 0, &req));
	/* Only the 0xe00000 source page adds a region. */
	ATF_CHECK_EQ(3, req.hmq_leaf);

	/* A larger arena does not raise the leaf requirement. */
	make_attempt(&ha, intervals + 2, 1, 0x4000000);
	ATF_REQUIRE_EQ(0,
	    hibernate_md_private_requirement(&ha, 0x8000000, NULL, 0, 0, 0,
		&req));
	ATF_CHECK_EQ(2, req.hmq_leaf);
}

#define REGION_COUNT 502

/*
 * Construct a destination-interval fixture spanning 502 distinct,
 * non-adjacent 2 MiB regions, entirely host-runnable and QEMU-free.
 * Every entry is skipped by one full 2 MiB region, so no two consecutive
 * one-page intervals ever land in the same leaf region.
 */
static void
fill_many_regions(struct hibernate_attempt *ha, vm_paddr_t *intervals)
{
	uint64_t i;

	for (i = 0; i < REGION_COUNT; i++) {
		vm_paddr_t base = 0x10000000 + i * (vm_paddr_t)(2 * NBPDR);
		intervals[i * 2] = base;
		intervals[i * 2 + 1] = base + HIB_PAGE_SIZE;
	}
	make_attempt(ha, intervals, REGION_COUNT, 0x400000);
}

ATF_TC_WITHOUT_HEAD(many_regions_measured);
ATF_TC_BODY(many_regions_measured, tc)
{
	static struct hibernate_attempt ha;
	static vm_paddr_t intervals[REGION_COUNT * 2];
	struct hibernate_md_private_requirement req;
	const uint64_t measured = REGION_COUNT + 1;

	fill_many_regions(&ha, intervals);
	ATF_REQUIRE_EQ(0,
	    hibernate_md_private_requirement(&ha, 0x600000, NULL, 0, 0, 0,
		&req));
	/* 502 destination regions + landing. */
	ATF_CHECK_EQ(measured, req.hmq_leaf);
	/* 0x10000000 + 502 * 4 MiB spans the GiB 0, 1 and 2; + landing. */
	ATF_CHECK_EQ(4, req.hmq_pd);

	/* The refusal predicate at its boundary. */
	ATF_CHECK(hibernate_md_leaf_budget_ok(req.hmq_leaf, measured));
	ATF_CHECK(!hibernate_md_leaf_budget_ok(req.hmq_leaf, measured - 1));
}
#undef REGION_COUNT

ATF_TC_WITHOUT_HEAD(scattered_vector_increases_requirement);
ATF_TC_BODY(scattered_vector_increases_requirement, tc)
{
	struct hibernate_attempt ha;
	struct hibernate_md_private_requirement without, with;
	vm_paddr_t intervals[2] = { 0x200000, 0x201000 };
	vm_paddr_t vector[3] = { 0x800000, 0xa00000, 0xc00000 };

	make_attempt(&ha, intervals, 1, 0x400000);
	ATF_REQUIRE_EQ(0,
	    hibernate_md_private_requirement(&ha, 0x600000, NULL, 0, 0, 0,
		&without));
	ATF_REQUIRE_EQ(0,
	    hibernate_md_private_requirement(&ha, 0x600000, vector,
		nitems(vector), 0, 0, &with));
	ATF_CHECK_EQ(without.hmq_leaf + nitems(vector), with.hmq_leaf);
}

/*
 * The source vector is in destination order, so its source addresses
 * follow the staging allocator and need not ascend.  The count is of
 * distinct 2 MiB regions whatever the order, and the vector is only read.
 */
ATF_TC_WITHOUT_HEAD(unordered_vector_counts_regions);
ATF_TC_BODY(unordered_vector_counts_regions, tc)
{
	struct hibernate_attempt ha;
	struct hibernate_md_private_requirement without, with;
	vm_paddr_t intervals[2] = { 0x200000, 0x201000 };
	/* Three regions, descending and interleaved. */
	vm_paddr_t vector[6] = { 0xc00000, 0x801000, 0xa00000, 0x800000,
		0xc05000, 0xa1f000 };
	vm_paddr_t saved[nitems(vector)];

	memcpy(saved, vector, sizeof(saved));
	make_attempt(&ha, intervals, 1, 0x400000);
	ATF_REQUIRE_EQ(0,
	    hibernate_md_private_requirement(&ha, 0x600000, NULL, 0, 0, 0,
		&without));
	ATF_REQUIRE_EQ(0,
	    hibernate_md_private_requirement(&ha, 0x600000, vector,
		nitems(vector), 0, 0, &with));
	ATF_CHECK_EQ(without.hmq_leaf + 3, with.hmq_leaf);
	ATF_CHECK_EQ(0, memcmp(saved, vector, sizeof(saved)));
	ATF_CHECK_EQ(0, hibernate_md_test_region_map_live);
}

ATF_TC_WITHOUT_HEAD(duplicate_vector_regions_counted_once);
ATF_TC_BODY(duplicate_vector_regions_counted_once, tc)
{
	struct hibernate_attempt ha;
	struct hibernate_md_private_requirement without, with;
	vm_paddr_t intervals[2] = { 0x200000, 0x201000 };
	/* The same region revisited after another, and one page twice. */
	vm_paddr_t vector[5] = { 0x800000, 0xa00000, 0x9ff000, 0x800000,
		0xa01000 };

	make_attempt(&ha, intervals, 1, 0x400000);
	ATF_REQUIRE_EQ(0,
	    hibernate_md_private_requirement(&ha, 0x600000, NULL, 0, 0, 0,
		&without));
	ATF_REQUIRE_EQ(0,
	    hibernate_md_private_requirement(&ha, 0x600000, vector,
		nitems(vector), 0, 0, &with));
	ATF_CHECK_EQ(without.hmq_leaf + 2, with.hmq_leaf);
}

ATF_TC_WITHOUT_HEAD(vector_shares_destination_regions);
ATF_TC_BODY(vector_shares_destination_regions, tc)
{
	struct hibernate_attempt ha;
	struct hibernate_md_private_requirement without, with;
	/* Destination regions 0x200000 and 0x400000. */
	vm_paddr_t intervals[2] = { 0x3ff000, 0x401000 };
	/* Two pages in destination regions, one in a region of its own. */
	vm_paddr_t vector[3] = { 0x5ff000, 0x200000, 0x1000000 };

	make_attempt(&ha, intervals, 1, 0x4000000);
	ATF_REQUIRE_EQ(0,
	    hibernate_md_private_requirement(&ha, 0x4200000, NULL, 0, 0, 0,
		&without));
	/* 2 destination regions + landing. */
	ATF_CHECK_EQ(3, without.hmq_leaf);
	ATF_REQUIRE_EQ(0,
	    hibernate_md_private_requirement(&ha, 0x4200000, vector,
		nitems(vector), 0, 0, &with));
	ATF_CHECK_EQ(without.hmq_leaf + 1, with.hmq_leaf);
}

/*
 * The shape that used to refuse: a 16 GiB image of 331,857 destination
 * pages whose source vector does not ascend.  The pages fall in 3,000
 * regions, taken in a scattered order, so the requirement is 3,000 regions
 * and not one per page.
 */
#define LARGE_PAGES   UINT64_C(331857)
#define LARGE_REGIONS UINT64_C(3000)
#define LARGE_BASE    UINT64_C(0x100000000)

ATF_TC_WITHOUT_HEAD(large_unordered_vector_measured);
ATF_TC_BODY(large_unordered_vector_measured, tc)
{
	struct hibernate_attempt ha;
	struct hibernate_md_private_requirement req;
	vm_paddr_t intervals[2] = { 0x200000, 0x201000 };
	vm_paddr_t *vector;
	uint64_t i, region;

	vector = calloc(LARGE_PAGES, sizeof(*vector));
	ATF_REQUIRE(vector != NULL);
	for (i = 0; i < LARGE_PAGES; i++) {
		/* 1,009 is coprime to 3,000: every region is visited. */
		region = (i * 1009) % LARGE_REGIONS;
		vector[i] = LARGE_BASE + region * NBPDR +
		    (i % 512) * HIB_PAGE_SIZE;
	}
	ATF_REQUIRE(vector[1] > vector[3]);
	make_attempt(&ha, intervals, 1, 0x400000);
	ATF_REQUIRE_EQ(0,
	    hibernate_md_private_requirement(&ha, 0x600000, vector, LARGE_PAGES,
		0, 0, &req));
	/* 3,000 source regions + destination + landing. */
	ATF_CHECK_EQ(LARGE_REGIONS + 2, req.hmq_leaf);
	/* It fits the 16 GiB budget with room to spare. */
	ATF_CHECK(
	    hibernate_md_leaf_budget_ok(req.hmq_leaf, TEST_LEAF_BUDGET(16)));
	ATF_CHECK_EQ(0, hibernate_md_test_region_map_live);
	free(vector);
}
#undef LARGE_PAGES
#undef LARGE_REGIONS
#undef LARGE_BASE

/*
 * A memory map in the shape of a QEMU q35 guest: low memory up to 2 GiB
 * and the rest from 4 GiB.  Fill intervals with one page in every 2 MiB
 * region of gib GiB of memory, and vector with one page in every region in
 * descending order: the image that touches every region of memory.
 */
static uint64_t
fill_every_region(vm_paddr_t *intervals, vm_paddr_t *vector, uint64_t gib)
{
	vm_paddr_t base;
	uint64_t i, regions;

	regions = gib * (TEST_GIB / NBPDR);
	for (i = 0; i < regions; i++) {
		base = i * (vm_paddr_t)NBPDR;
		if (base >= 2 * TEST_GIB)
			base += 2 * TEST_GIB;
		intervals[i * 2] = base;
		intervals[i * 2 + 1] = base + HIB_PAGE_SIZE;
		vector[regions - 1 - i] = base + 511 * HIB_PAGE_SIZE;
	}
	return (regions);
}

/*
 * The worst case the budgets are sized for: an image whose pages touch
 * every 2 MiB region of memory.  It exceeds the fixed 4096-page budget of
 * rule version 6 at 16 GiB and fits the scaled budget at every size.
 */
ATF_TC_WITHOUT_HEAD(worst_case_fits_scaled_budget);
ATF_TC_BODY(worst_case_fits_scaled_budget, tc)
{
	static const uint64_t sizes[] = { 4, 16, 64 };
	struct hibernate_attempt ha;
	struct hibernate_md_private_requirement req;
	vm_paddr_t *intervals, *vector;
	uint64_t arena_bytes, arena_regions, gib, i, regions;

	for (i = 0; i < nitems(sizes); i++) {
		gib = sizes[i];
		regions = gib * (TEST_GIB / NBPDR);
		intervals = calloc(regions * 2, sizeof(*intervals));
		vector = calloc(regions, sizeof(*vector));
		ATF_REQUIRE(intervals != NULL && vector != NULL);
		ATF_REQUIRE_EQ(regions,
		    fill_every_region(intervals, vector, gib));

		/* The arena the rule derives for this much memory. */
		arena_bytes = UINT64_C(13369344) +
		    (gib - 1) * HIBERNATE_ARENA_MEMORY_STEP_BYTES;
		arena_regions = howmany(UINT64_C(0x1780000) + arena_bytes,
				    NBPDR) -
		    UINT64_C(0x1780000) / NBPDR;
		make_attempt(&ha, intervals, regions, 0x1780000);
		ATF_REQUIRE_EQ(0,
		    hibernate_md_private_requirement(&ha,
			UINT64_C(0x1780000) + arena_bytes, vector, regions, 0,
			0, &req));

		/* Every region of memory but the arena's, and the landing. */
		ATF_CHECK_EQ(regions - arena_regions + 1, req.hmq_leaf);
		/* Every GiB of memory and the landing. */
		ATF_CHECK_EQ(gib + 1, req.hmq_pd);
		ATF_CHECK_EQ(2, req.hmq_pdpt);

		ATF_CHECK(
		    howmany(gib * TEST_GIB, NBPDR) < TEST_LEAF_BUDGET(gib));
		ATF_CHECK(hibernate_md_leaf_budget_ok(req.hmq_leaf,
		    TEST_LEAF_BUDGET(gib)));
		ATF_CHECK(hibernate_md_leaf_budget_ok(req.hmq_pd,
		    TEST_PD_BUDGET(gib)));
		ATF_CHECK(hibernate_md_leaf_budget_ok(req.hmq_pdpt,
		    HIBERNATE_ARENA_PT_PDPT_PAGES));
		if (gib >= 16)
			ATF_CHECK(
			    !hibernate_md_leaf_budget_ok(req.hmq_leaf, 4096));
		ATF_CHECK_EQ(0, hibernate_md_test_region_map_live);
		free(intervals);
		free(vector);
	}
	/* A 4 GiB boot keeps at least the budget it had. */
	ATF_CHECK_EQ(4096, TEST_LEAF_BUDGET(4));
	ATF_CHECK_EQ(10240, TEST_LEAF_BUDGET(16));
}

/*
 * Fill a vector with one page in each of count regions, highest region
 * first, starting at 4 GiB.
 */
static void
fill_descending_regions(vm_paddr_t *vector, uint64_t count)
{
	uint64_t i;

	for (i = 0; i < count; i++)
		vector[i] = UINT64_C(0x100000000) +
		    (count - 1 - i) * (vm_paddr_t)NBPDR;
}

/*
 * The 16 GiB budget against the production measurement: the measured
 * 16 GiB requirement fits, a requirement of exactly the budget fits, and
 * one region more is refused.
 */
ATF_TC_WITHOUT_HEAD(scaled_budget_bounds);
ATF_TC_BODY(scaled_budget_bounds, tc)
{
	static vm_paddr_t vector[TEST_LEAF_BUDGET(16)];
	struct hibernate_attempt ha;
	struct hibernate_md_private_requirement req;
	vm_paddr_t intervals[2] = { 0x200000, 0x201000 };
	const uint64_t budget = TEST_LEAF_BUDGET(16);
	const uint64_t fixed = 2; /* Destination and landing page. */
	const uint64_t measured_16g = 1280;

	make_attempt(&ha, intervals, 1, 0x400000);

	fill_descending_regions(vector, measured_16g - fixed);
	ATF_REQUIRE_EQ(0,
	    hibernate_md_private_requirement(&ha, 0x600000, vector,
		measured_16g - fixed, 0, 0, &req));
	ATF_CHECK_EQ(measured_16g, req.hmq_leaf);
	ATF_CHECK(hibernate_md_leaf_budget_ok(req.hmq_leaf, budget));

	fill_descending_regions(vector, budget - fixed);
	ATF_REQUIRE_EQ(0,
	    hibernate_md_private_requirement(&ha, 0x600000, vector,
		budget - fixed, 0, 0, &req));
	ATF_CHECK_EQ(budget, req.hmq_leaf);
	ATF_CHECK(hibernate_md_leaf_budget_ok(req.hmq_leaf, budget));

	fill_descending_regions(vector, budget - fixed + 1);
	ATF_REQUIRE_EQ(0,
	    hibernate_md_private_requirement(&ha, 0x600000, vector,
		budget - fixed + 1, 0, 0, &req));
	ATF_CHECK_EQ(budget + 1, req.hmq_leaf);
	ATF_CHECK(!hibernate_md_leaf_budget_ok(req.hmq_leaf, budget));
	ATF_CHECK_EQ(0, hibernate_md_test_region_map_live);
}

/* PD and PDPT pages follow the 1 GiB and 512 GiB regions that are touched. */
ATF_TC_WITHOUT_HEAD(upper_level_requirement);
ATF_TC_BODY(upper_level_requirement, tc)
{
	struct hibernate_attempt ha;
	struct hibernate_md_private_requirement req;
	vm_paddr_t intervals[2] = { 0x200000, 0x201000 };
	/* GiB 1, GiB 1 again, GiB 5, GiB 512 and GiB 1535. */
	vm_paddr_t vector[5] = { 1 * TEST_GIB, 2 * TEST_GIB - HIB_PAGE_SIZE,
		5 * TEST_GIB + NBPDR, 512 * TEST_GIB, 1535 * TEST_GIB };

	make_attempt(&ha, intervals, 1, 0x400000);
	ATF_REQUIRE_EQ(0,
	    hibernate_md_private_requirement(&ha, 0x600000, NULL, 0, 0, 0,
		&req));
	ATF_CHECK_EQ(2, req.hmq_pd);
	ATF_CHECK_EQ(2, req.hmq_pdpt);

	ATF_REQUIRE_EQ(0,
	    hibernate_md_private_requirement(&ha, 0x600000, vector,
		nitems(vector), 0, 0, &req));
	/* 1 destination + 5 source regions + landing. */
	ATF_CHECK_EQ(7, req.hmq_leaf);
	/* GiB 0, 1, 5, 512 and 1535, and the landing page. */
	ATF_CHECK_EQ(6, req.hmq_pd);
	/* The 512 GiB regions 0, 1 and 2, and the landing page. */
	ATF_CHECK_EQ(4, req.hmq_pdpt);
	ATF_CHECK(hibernate_md_leaf_budget_ok(req.hmq_pdpt,
	    HIBERNATE_ARENA_PT_PDPT_PAGES));

	/* A fourth 512 GiB region exceeds the PDPT budget. */
	vector[0] = 1536 * TEST_GIB;
	ATF_REQUIRE_EQ(0,
	    hibernate_md_private_requirement(&ha, 0x600000, vector,
		nitems(vector), 0, 0, &req));
	ATF_CHECK_EQ(5, req.hmq_pdpt);
	ATF_CHECK(!hibernate_md_leaf_budget_ok(req.hmq_pdpt,
	    HIBERNATE_ARENA_PT_PDPT_PAGES));
}

/*
 * The region map is sized from the highest address named, not from a fixed
 * bound: addresses above 4 TiB are measured, and only an address the
 * four-level identity map cannot reach is refused.
 */
ATF_TC_WITHOUT_HEAD(region_map_follows_addresses);
ATF_TC_BODY(region_map_follows_addresses, tc)
{
	struct hibernate_attempt ha;
	struct hibernate_md_private_requirement req;
	const vm_paddr_t limit = HIBERNATE_MD_PRIVATE_PA_LIMIT;
	vm_paddr_t intervals[2] = { 0x200000, 0x201000 };
	vm_paddr_t vector[1];

	make_attempt(&ha, intervals, 1, 0x400000);

	/* Nothing above the arena: three regions, one word. */
	ATF_REQUIRE_EQ(0,
	    hibernate_md_private_requirement(&ha, 0x600000, NULL, 0, 0, 0,
		&req));
	ATF_CHECK_EQ(1, hibernate_md_test_region_map_words);

	/* The top of an 18 GiB address space: 9,216 regions, 144 words. */
	vector[0] = 18 * TEST_GIB - HIB_PAGE_SIZE;
	ATF_REQUIRE_EQ(0,
	    hibernate_md_private_requirement(&ha, 0x600000, vector, 1, 0, 0,
		&req));
	ATF_CHECK_EQ(144, hibernate_md_test_region_map_words);
	ATF_CHECK_EQ(3, req.hmq_leaf);

	/* 8 TiB, above the bound the map used to have. */
	vector[0] = 8192 * TEST_GIB;
	ATF_REQUIRE_EQ(0,
	    hibernate_md_private_requirement(&ha, 0x600000, vector, 1, 0, 0,
		&req));
	ATF_CHECK_EQ(8192 * 8 + 1, hibernate_md_test_region_map_words);
	ATF_CHECK_EQ(3, req.hmq_leaf);
	ATF_CHECK_EQ(3, req.hmq_pd);
	ATF_CHECK_EQ(3, req.hmq_pdpt);

	/* The last page the identity map reaches is measured. */
	vector[0] = limit - HIB_PAGE_SIZE;
	ATF_REQUIRE_EQ(0,
	    hibernate_md_private_requirement(&ha, 0x600000, vector, 1, 0, 0,
		&req));
	ATF_CHECK_EQ(3, req.hmq_leaf);

	/* The first page beyond it is refused, as a source ... */
	vector[0] = limit;
	ATF_CHECK_EQ(E2BIG,
	    hibernate_md_private_requirement(&ha, 0x600000, vector, 1, 0, 0,
		&req));
	/* ... as a destination, even at the top of the address space ... */
	intervals[0] = limit;
	intervals[1] = limit + HIB_PAGE_SIZE;
	ATF_CHECK_EQ(E2BIG,
	    hibernate_md_private_requirement(&ha, 0x600000, NULL, 0, 0, 0,
		&req));
	intervals[0] = UINT64_MAX - HIB_PAGE_SIZE;
	intervals[1] = UINT64_MAX;
	ATF_CHECK_EQ(E2BIG,
	    hibernate_md_private_requirement(&ha, 0x600000, NULL, 0, 0, 0,
		&req));
	/* ... and as vector storage. */
	intervals[0] = 0x200000;
	intervals[1] = 0x201000;
	ATF_CHECK_EQ(E2BIG,
	    hibernate_md_private_requirement(&ha, 0x600000, NULL, 0, limit, 1,
		&req));
	ATF_CHECK_EQ(0, hibernate_md_test_region_map_live);
}

ATF_TC_WITHOUT_HEAD(vector_refusals);
ATF_TC_BODY(vector_refusals, tc)
{
	struct hibernate_attempt ha;
	struct hibernate_md_private_requirement req;
	vm_paddr_t intervals[2] = { 0x200000, 0x201000 };
	vm_paddr_t vector[2] = { 0x800000, UINT64_MAX - HIB_PAGE_SIZE + 1 };

	make_attempt(&ha, intervals, 1, 0x400000);

	/* A counted vector that is not supplied. */
	ATF_CHECK_EQ(EINVAL,
	    hibernate_md_private_requirement(&ha, 0x600000, NULL, 1, 0, 0,
		&req));

	/* A source page whose end wraps the address space. */
	ATF_CHECK_EQ(EOVERFLOW,
	    hibernate_md_private_requirement(&ha, 0x600000, vector,
		nitems(vector), 0, 0, &req));

	/* A storage range whose end wraps the address space. */
	ATF_CHECK_EQ(EOVERFLOW,
	    hibernate_md_private_requirement(&ha, 0x600000, vector, 1,
		UINT64_MAX - HIB_PAGE_SIZE, 2, &req));
	ATF_CHECK_EQ(EOVERFLOW,
	    hibernate_md_private_requirement(&ha, 0x600000, vector, 1, 0,
		UINT64_MAX, &req));

	/* The region map cannot be allocated. */
	hibernate_md_test_region_map_fail = true;
	ATF_CHECK_EQ(ENOMEM,
	    hibernate_md_private_requirement(&ha, 0x600000, vector, 1, 0, 0,
		&req));
	hibernate_md_test_region_map_fail = false;
	ATF_CHECK_EQ(0, hibernate_md_test_region_map_live);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, unpublished_view_refused);
	ATF_TP_ADD_TC(tp, malformed_range_refused);
	ATF_TP_ADD_TC(tp, single_region_minimum);
	ATF_TP_ADD_TC(tp, table_pages_landing_counted_once);
	ATF_TP_ADD_TC(tp, table_pages_window_formula);
	ATF_TP_ADD_TC(tp, destination_regions);
	ATF_TP_ADD_TC(tp, arena_regions_need_no_leaf);
	ATF_TP_ADD_TC(tp, many_regions_measured);
	ATF_TP_ADD_TC(tp, scattered_vector_increases_requirement);
	ATF_TP_ADD_TC(tp, unordered_vector_counts_regions);
	ATF_TP_ADD_TC(tp, duplicate_vector_regions_counted_once);
	ATF_TP_ADD_TC(tp, vector_shares_destination_regions);
	ATF_TP_ADD_TC(tp, large_unordered_vector_measured);
	ATF_TP_ADD_TC(tp, worst_case_fits_scaled_budget);
	ATF_TP_ADD_TC(tp, scaled_budget_bounds);
	ATF_TP_ADD_TC(tp, upper_level_requirement);
	ATF_TP_ADD_TC(tp, region_map_follows_addresses);
	ATF_TP_ADD_TC(tp, vector_refusals);
	return (atf_no_error());
}
