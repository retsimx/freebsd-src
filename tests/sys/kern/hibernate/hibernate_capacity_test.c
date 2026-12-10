/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Lewis Lakerink
 *
 * ATF tests for capacity arithmetic, footprint constants,
 * and per-page record bounds.
 *
 * kern_hibernate.c is compiled as a separate translation unit (via the
 * Makefile SRCS list) so that hibernate_capacity_check() exercises the
 * identical production code used by the kernel.
 * hibernate_restore_footprint_derive() is static; its arithmetic is
 * verified here by replicating the seven-component formula from the
 * documented contract.
 *
 * Test inventory:
 *   hcb_version_is_one           — HCB_VERSION == 1 compile-time check
 *   capacity_null_budget         — null budget pointer → EINVAL
 *   capacity_null_result         — null result pointer → EINVAL
 *   capacity_zero_physmem        — zero physmem → EINVAL
 *   capacity_zero_destination    — zero destination_union → EINVAL
 *   capacity_arena_exceeds_phys  — arena > physmem → EINVAL
 *   capacity_dst_exceeds_phys    — destination > physmem → EINVAL
 *   capacity_footprint_exceeds   — footprint > physmem → ENOMEM
 *   capacity_4gib_exact          — 4 GiB exact equality → 0
 *   capacity_4gib_minus_one      — 4 GiB exact minus-one eligible → 0
 *   capacity_4gib_plus_one       — 4 GiB one-page shortfall → ENOMEM
 *   capacity_16gib_exact         — 16 GiB exact equality → 0
 *   capacity_16gib_minus_one     — 16 GiB minus-one → 0
 *   capacity_16gib_plus_one      — 16 GiB plus-one shortfall → ENOMEM
 *   capacity_1tib_exact          — 1 TiB exact equality → 0
 *   capacity_1tib_minus_one      — 1 TiB minus-one → 0
 *   capacity_1tib_plus_one       — 1 TiB plus-one shortfall → ENOMEM
 *   capacity_2tib_exact          — 2 TiB exact equality → 0
 *   capacity_2tib_minus_one      — 2 TiB minus-one → 0
 *   capacity_2tib_plus_one       — 2 TiB plus-one shortfall → ENOMEM
 *   capacity_arena_deduction     — arena deduction produces correct shortfall
 *   capacity_footprint_shortfall — footprint consumes all eligible → ENOMEM
 *   capacity_result_fields_ok    — eligible/required/shortfall on success
 *   capacity_result_fields_enomem— result fields populated on ENOMEM
 *   capacity_result_zeroed_einval— result zeroed on every EINVAL path
 *   footprint_check_before_sample — pre-sample status is EINVAL
 *   footprint_default_is_zero    — HIB_FOOTPRINT_DEFAULT == 0
 *   footprint_max_is_16777216    — HIB_FOOTPRINT_MAX == 16777216
 *   footprint_frag_pct_25        — 25% margin formula (ceiling division)
 *   record_bytes_4gib            — 72-byte workspace plus fixed page
 *   record_bytes_16gib           — 72-byte workspace plus fixed page
 *   record_bytes_2tib            — 72-byte workspace plus fixed page
 *   struct_capacity_budget_size  — hibernate_capacity_budget ≥ 32 bytes
 *   struct_capacity_result_size  — hibernate_capacity_result ≥ 24 bytes
 */

#include <sys/param.h>
#include <sys/endian.h>
#include <sys/hibernate.h>

#include <atf-c.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* Compile-time constants mirroring kern_hibernate.c internal defines.  */
/* These are documented public contracts (§3.3, §7.3).                  */
/* ------------------------------------------------------------------ */
#define TC_HIB_FOOTPRINT_DEFAULT	0UL
#define	TC_HIB_FOOTPRINT_MAX		16777216UL
#define	TC_HIB_FRAG_PCT			25UL
#define	TC_HIB_FRAG_DIV			100UL

/* Merged per-destination-page workspace rate. */
#define TC_HIB_WORKSPACE_BYTES 72UL

/* Pages per GiB / TiB for amd64 (PAGE_SIZE == 4096). */
#define	TC_PAGES_PER_GIB	((uint64_t)(1ULL << 30) / 4096)
#define	TC_PAGES_PER_TIB	((uint64_t)(1ULL << 40) / 4096)

/* ------------------------------------------------------------------ */
/* Helper: build a budget with all four fields.                         */
/* ------------------------------------------------------------------ */
static struct hibernate_capacity_budget
make_budget(uint64_t physmem, uint64_t dst, uint64_t arena,
    uint64_t footprint)
{
	struct hibernate_capacity_budget b;

	memset(&b, 0, sizeof(b));
	b.physmem_pages = physmem;
	b.destination_union_pages = dst;
	b.arena_pages = arena;
	b.restore_kernel_footprint_budget = footprint;
	return (b);
}

/* ------------------------------------------------------------------ */
/* HCB_VERSION                                                          */
/* ------------------------------------------------------------------ */

ATF_TC_WITHOUT_HEAD(hcb_version_is_one);
ATF_TC_BODY(hcb_version_is_one, tc)
{
	ATF_CHECK_EQ(1, HCB_VERSION);
}

/* ------------------------------------------------------------------ */
/* Save-workspace sizing                                                */
/* ------------------------------------------------------------------ */

ATF_TC_WITHOUT_HEAD(save_workspace_size_exact);
ATF_TC_BODY(save_workspace_size_exact, tc)
{
	size_t table_bytes, total_bytes;

	ATF_REQUIRE_EQ(0, hibernate_save_workspace_size(1024, &table_bytes,
	    &total_bytes));
	ATF_CHECK_EQ(1024 * sizeof(uint64_t), table_bytes);
	ATF_CHECK_EQ(1024 * 2 * sizeof(uint64_t), total_bytes);
}

ATF_TC_WITHOUT_HEAD(save_workspace_size_table_overflow);
ATF_TC_BODY(save_workspace_size_table_overflow, tc)
{
	size_t table_bytes, total_bytes;

	table_bytes = total_bytes = SIZE_MAX;
	ATF_CHECK_EQ(EOVERFLOW, hibernate_save_workspace_size(
	    SIZE_MAX / sizeof(uint64_t) + 1, &table_bytes, &total_bytes));
	ATF_CHECK_EQ(0, table_bytes);
	ATF_CHECK_EQ(0, total_bytes);
}

ATF_TC_WITHOUT_HEAD(save_workspace_size_total_overflow);
ATF_TC_BODY(save_workspace_size_total_overflow, tc)
{
	size_t table_bytes, total_bytes;

	table_bytes = total_bytes = SIZE_MAX;
	ATF_CHECK_EQ(EOVERFLOW, hibernate_save_workspace_size(
	    SIZE_MAX / (2 * sizeof(uint64_t)) + 1, &table_bytes,
	    &total_bytes));
	ATF_CHECK_EQ(0, table_bytes);
	ATF_CHECK_EQ(0, total_bytes);
}

ATF_TC_WITHOUT_HEAD(save_workspace_size_null);
ATF_TC_BODY(save_workspace_size_null, tc)
{
	size_t bytes;

	ATF_CHECK_EQ(EINVAL,
	    hibernate_save_workspace_size(1, NULL, &bytes));
	ATF_CHECK_EQ(EINVAL,
	    hibernate_save_workspace_size(1, &bytes, NULL));
}

/* ------------------------------------------------------------------ */
/* Null-pointer EINVAL paths                                            */
/* ------------------------------------------------------------------ */

ATF_TC_WITHOUT_HEAD(capacity_null_budget);
ATF_TC_BODY(capacity_null_budget, tc)
{
	struct hibernate_capacity_result r;

	memset(&r, 0xa5, sizeof(r));
	ATF_CHECK_EQ(EINVAL, hibernate_capacity_check(NULL, &r));
	ATF_CHECK_EQ(0, r.eligible_source_pages);
	ATF_CHECK_EQ(0, r.required_source_pages);
	ATF_CHECK_EQ(0, r.shortfall_pages);
}

ATF_TC_WITHOUT_HEAD(capacity_null_result);
ATF_TC_BODY(capacity_null_result, tc)
{
	struct hibernate_capacity_budget b = make_budget(100, 50, 0, 0);

	ATF_CHECK_EQ(EINVAL, hibernate_capacity_check(&b, NULL));
}

/* ------------------------------------------------------------------ */
/* Zero-cardinality EINVAL paths                                        */
/* ------------------------------------------------------------------ */

ATF_TC_WITHOUT_HEAD(capacity_zero_physmem);
ATF_TC_BODY(capacity_zero_physmem, tc)
{
	struct hibernate_capacity_budget b = make_budget(0, 50, 0, 0);
	struct hibernate_capacity_result r;

	ATF_CHECK_EQ(EINVAL, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(0, r.eligible_source_pages);
}

ATF_TC_WITHOUT_HEAD(capacity_zero_destination);
ATF_TC_BODY(capacity_zero_destination, tc)
{
	struct hibernate_capacity_budget b = make_budget(1000, 0, 0, 0);
	struct hibernate_capacity_result r;

	ATF_CHECK_EQ(EINVAL, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(0, r.eligible_source_pages);
}

/* ------------------------------------------------------------------ */
/* Impossible set-size EINVAL paths                                     */
/* ------------------------------------------------------------------ */

ATF_TC_WITHOUT_HEAD(capacity_arena_exceeds_phys);
ATF_TC_BODY(capacity_arena_exceeds_phys, tc)
{
	struct hibernate_capacity_budget b = make_budget(1000, 100, 1001, 0);
	struct hibernate_capacity_result r;

	ATF_CHECK_EQ(EINVAL, hibernate_capacity_check(&b, &r));
}

ATF_TC_WITHOUT_HEAD(capacity_dst_exceeds_phys);
ATF_TC_BODY(capacity_dst_exceeds_phys, tc)
{
	struct hibernate_capacity_budget b = make_budget(1000, 1001, 0, 0);
	struct hibernate_capacity_result r;

	ATF_CHECK_EQ(EINVAL, hibernate_capacity_check(&b, &r));
}

ATF_TC_WITHOUT_HEAD(capacity_footprint_exceeds);
ATF_TC_BODY(capacity_footprint_exceeds, tc)
{
	struct hibernate_capacity_budget b;
	struct hibernate_capacity_result r;

	/*
	 * The configured 1 GiB restore footprint is representable but cannot
	 * fit in 768 MiB of physical memory.  This is a valid
	 * capacity shortage, not malformed input.
	 */
	b = make_budget(196608, 1, 0, 262144);
	ATF_CHECK_EQ(ENOMEM, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(0, r.eligible_source_pages);
	ATF_CHECK_EQ(0, r.required_source_pages);
	ATF_CHECK_EQ(65537, r.shortfall_pages);
}

/* ------------------------------------------------------------------ */
/* Reservation reclaim target projection                               */
/* ------------------------------------------------------------------ */

ATF_TC_WITHOUT_HEAD(reclaim_target_positive_shortfall_margin);
ATF_TC_BODY(reclaim_target_positive_shortfall_margin, tc)
{
	struct hibernate_capacity_budget b;
	uint64_t shortfall, target;

	b = make_budget(1000, 900, 52, 48);
	b.transition_table_pages = 10;
	ATF_REQUIRE_EQ(0, hibernate_reclaim_target(&b, 512, 0, &shortfall,
	    &target));
	ATF_CHECK_EQ(10, shortfall);
	ATF_CHECK_EQ(522, target);
}

ATF_TC_WITHOUT_HEAD(reclaim_target_adds_capture_gap);
ATF_TC_BODY(reclaim_target_adds_capture_gap, tc)
{
	struct hibernate_capacity_budget b;
	uint64_t shortfall, target;

	b = make_budget(1000, 900, 52, 48);
	b.transition_table_pages = 10;
	ATF_REQUIRE_EQ(0, hibernate_reclaim_target(&b, 512, 42838,
	    &shortfall, &target));
	ATF_CHECK_EQ(10, shortfall);
	ATF_CHECK_EQ(10 + 512 + 42838, target);
}

ATF_TC_WITHOUT_HEAD(reclaim_target_zero_shortfall_no_margin);
ATF_TC_BODY(reclaim_target_zero_shortfall_no_margin, tc)
{
	struct hibernate_capacity_budget b;
	uint64_t shortfall, target;

	/* Equality is sufficient; neither the margin nor the gap applies. */
	b = make_budget(1000, 800, 52, 128);
	b.transition_table_pages = 20;
	ATF_REQUIRE_EQ(0, hibernate_reclaim_target(&b, 512, 42838,
	    &shortfall, &target));
	ATF_CHECK_EQ(0, shortfall);
	ATF_CHECK_EQ(0, target);
}

ATF_TC_WITHOUT_HEAD(reclaim_target_destination_above_physmem);
ATF_TC_BODY(reclaim_target_destination_above_physmem, tc)
{
	struct hibernate_capacity_budget b;
	struct hibernate_capacity_result r;
	uint64_t shortfall, target;

	/*
	 * A projected D above physmem is refused by the authoritative check
	 * but is exactly the state reclaim can repair, so it yields a target.
	 */
	b = make_budget(1000, 1010, 52, 48);
	b.transition_table_pages = 10;
	ATF_CHECK_EQ(EINVAL, hibernate_capacity_check(&b, &r));
	ATF_REQUIRE_EQ(0, hibernate_reclaim_target(&b, 512, 0, &shortfall,
	    &target));
	ATF_CHECK_EQ(120, shortfall);
	ATF_CHECK_EQ(632, target);
}

ATF_TC_WITHOUT_HEAD(reclaim_target_overflow_refuses);
ATF_TC_BODY(reclaim_target_overflow_refuses, tc)
{
	struct hibernate_capacity_budget b;
	uint64_t shortfall, target;

	b = make_budget(1000, UINT64_MAX, 1, 0);
	shortfall = target = 123;
	ATF_CHECK_EQ(EOVERFLOW,
	    hibernate_reclaim_target(&b, 512, 0, &shortfall, &target));
	ATF_CHECK_EQ(0, shortfall);
	ATF_CHECK_EQ(0, target);

	b = make_budget(1000, 900, 52, 48);
	b.transition_table_pages = 10;
	shortfall = target = 123;
	ATF_CHECK_EQ(EOVERFLOW, hibernate_reclaim_target(&b, 512,
	    UINT64_MAX, &shortfall, &target));
	ATF_CHECK_EQ(0, shortfall);
	ATF_CHECK_EQ(0, target);
}

ATF_TC_WITHOUT_HEAD(reclaim_target_invalid_refuses);
ATF_TC_BODY(reclaim_target_invalid_refuses, tc)
{
	struct hibernate_capacity_budget b;
	uint64_t shortfall, target;

	b = make_budget(1000, 900, 52, 48);
	ATF_CHECK_EQ(EINVAL,
	    hibernate_reclaim_target(NULL, 512, 0, &shortfall, &target));
	ATF_CHECK_EQ(EINVAL,
	    hibernate_reclaim_target(&b, 512, 0, NULL, &target));
	ATF_CHECK_EQ(EINVAL,
	    hibernate_reclaim_target(&b, 512, 0, &shortfall, NULL));
	b.physmem_pages = 0;
	ATF_CHECK_EQ(EINVAL,
	    hibernate_reclaim_target(&b, 512, 0, &shortfall, &target));
}

/* ------------------------------------------------------------------ */
/* Restore-staging capacity boundaries                                 */
/* ------------------------------------------------------------------ */

ATF_TC_WITHOUT_HEAD(capacity_exact_equality);
ATF_TC_BODY(capacity_exact_equality, tc)
{
	struct hibernate_capacity_budget b = make_budget(1000, 600, 50, 300);
	struct hibernate_capacity_result r;

	b.transition_table_pages = 50;
	ATF_CHECK_EQ(0, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(50, r.eligible_source_pages);
	ATF_CHECK_EQ(50, r.required_source_pages);
	ATF_CHECK_EQ(0, r.shortfall_pages);
}

ATF_TC_WITHOUT_HEAD(capacity_destination_one_page_excess);
ATF_TC_BODY(capacity_destination_one_page_excess, tc)
{
	struct hibernate_capacity_budget b = make_budget(1000, 601, 50, 300);
	struct hibernate_capacity_result r;

	b.transition_table_pages = 50;
	ATF_CHECK_EQ(ENOMEM, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(49, r.eligible_source_pages);
	ATF_CHECK_EQ(50, r.required_source_pages);
	ATF_CHECK_EQ(1, r.shortfall_pages);
}

ATF_TC_WITHOUT_HEAD(capacity_footprint_one_page_excess);
ATF_TC_BODY(capacity_footprint_one_page_excess, tc)
{
	struct hibernate_capacity_budget b = make_budget(1000, 600, 50, 301);
	struct hibernate_capacity_result r;

	b.transition_table_pages = 50;
	ATF_CHECK_EQ(ENOMEM, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(49, r.eligible_source_pages);
	ATF_CHECK_EQ(50, r.required_source_pages);
	ATF_CHECK_EQ(1, r.shortfall_pages);
}

ATF_TC_WITHOUT_HEAD(capacity_tables_only_required);
ATF_TC_BODY(capacity_tables_only_required, tc)
{
	struct hibernate_capacity_budget b = make_budget(1000, 600, 50, 300);
	struct hibernate_capacity_result r;

	b.transition_table_pages = 50;
	ATF_REQUIRE_EQ(0, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(50, r.required_source_pages);

	b.transition_table_pages = 51;
	ATF_CHECK_EQ(ENOMEM, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(51, r.required_source_pages);
	ATF_CHECK_EQ(1, r.shortfall_pages);
}

/* ------------------------------------------------------------------ */
/* 4 GiB boundary fixtures                                              */
/* ------------------------------------------------------------------ */

ATF_TC_WITHOUT_HEAD(capacity_4gib_exact);
ATF_TC_BODY(capacity_4gib_exact, tc)
{
	/*
	 * physmem = 2 × dst, dst = 4 GiB pages, arena = 0, footprint = 0.
	 * D exactly fits within physmem; no transition tables are required.
	 */
	uint64_t dst = 4 * TC_PAGES_PER_GIB;
	uint64_t physmem = dst * 2;
	struct hibernate_capacity_budget b = make_budget(physmem, dst, 0, 0);
	struct hibernate_capacity_result r;

	ATF_CHECK_EQ(0, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(dst, r.eligible_source_pages);
	ATF_CHECK_EQ(0, r.required_source_pages);
	ATF_CHECK_EQ(0, r.shortfall_pages);
}

ATF_TC_WITHOUT_HEAD(capacity_4gib_minus_one);
ATF_TC_BODY(capacity_4gib_minus_one, tc)
{
	/*
	 * dst = 4 GiB - 1 page; physmem = 2 × dst.
	 * D fits within physmem and no transition tables are required.
	 */
	uint64_t dst = 4 * TC_PAGES_PER_GIB - 1;
	uint64_t physmem = dst * 2;
	struct hibernate_capacity_budget b = make_budget(physmem, dst, 0, 0);
	struct hibernate_capacity_result r;

	ATF_CHECK_EQ(0, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(0, r.shortfall_pages);
}

ATF_TC_WITHOUT_HEAD(capacity_4gib_plus_one);
ATF_TC_BODY(capacity_4gib_plus_one, tc)
{
	/*
	 * dst = 4 GiB + 1 page; physmem = 2 × dst; footprint = 1.
	 * D + footprint exceeds physmem by one page.
	 */
	uint64_t dst = 4 * TC_PAGES_PER_GIB + 1;
	uint64_t physmem = dst;
	struct hibernate_capacity_budget b = make_budget(physmem, dst, 0, 1);
	struct hibernate_capacity_result r;

	ATF_CHECK_EQ(ENOMEM, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(1, r.shortfall_pages);
}

/* ------------------------------------------------------------------ */
/* 16 GiB boundary fixtures                                             */
/* ------------------------------------------------------------------ */

ATF_TC_WITHOUT_HEAD(capacity_16gib_exact);
ATF_TC_BODY(capacity_16gib_exact, tc)
{
	uint64_t dst = 16 * TC_PAGES_PER_GIB;
	uint64_t physmem = dst * 2;
	struct hibernate_capacity_budget b = make_budget(physmem, dst, 0, 0);
	struct hibernate_capacity_result r;

	ATF_CHECK_EQ(0, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(dst, r.eligible_source_pages);
	ATF_CHECK_EQ(0, r.required_source_pages);
	ATF_CHECK_EQ(0, r.shortfall_pages);
}

ATF_TC_WITHOUT_HEAD(capacity_16gib_minus_one);
ATF_TC_BODY(capacity_16gib_minus_one, tc)
{
	uint64_t dst = 16 * TC_PAGES_PER_GIB - 1;
	uint64_t physmem = dst * 2;
	struct hibernate_capacity_budget b = make_budget(physmem, dst, 0, 0);
	struct hibernate_capacity_result r;

	ATF_CHECK_EQ(0, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(0, r.shortfall_pages);
}

ATF_TC_WITHOUT_HEAD(capacity_16gib_plus_one);
ATF_TC_BODY(capacity_16gib_plus_one, tc)
{
	uint64_t dst = 16 * TC_PAGES_PER_GIB + 1;
	uint64_t physmem = dst;
	struct hibernate_capacity_budget b = make_budget(physmem, dst, 0, 1);
	struct hibernate_capacity_result r;

	ATF_CHECK_EQ(ENOMEM, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(1, r.shortfall_pages);
}

/* ------------------------------------------------------------------ */
/* 1 TiB boundary fixtures                                              */
/* ------------------------------------------------------------------ */

ATF_TC_WITHOUT_HEAD(capacity_1tib_exact);
ATF_TC_BODY(capacity_1tib_exact, tc)
{
	uint64_t dst = TC_PAGES_PER_TIB;
	uint64_t physmem = dst * 2;
	struct hibernate_capacity_budget b = make_budget(physmem, dst, 0, 0);
	struct hibernate_capacity_result r;

	ATF_CHECK_EQ(0, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(dst, r.eligible_source_pages);
	ATF_CHECK_EQ(0, r.required_source_pages);
	ATF_CHECK_EQ(0, r.shortfall_pages);
}

ATF_TC_WITHOUT_HEAD(capacity_1tib_minus_one);
ATF_TC_BODY(capacity_1tib_minus_one, tc)
{
	uint64_t dst = TC_PAGES_PER_TIB - 1;
	uint64_t physmem = dst * 2;
	struct hibernate_capacity_budget b = make_budget(physmem, dst, 0, 0);
	struct hibernate_capacity_result r;

	ATF_CHECK_EQ(0, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(0, r.shortfall_pages);
}

ATF_TC_WITHOUT_HEAD(capacity_1tib_plus_one);
ATF_TC_BODY(capacity_1tib_plus_one, tc)
{
	uint64_t dst = TC_PAGES_PER_TIB + 1;
	uint64_t physmem = dst;
	struct hibernate_capacity_budget b = make_budget(physmem, dst, 0, 1);
	struct hibernate_capacity_result r;

	ATF_CHECK_EQ(ENOMEM, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(1, r.shortfall_pages);
}

/* ------------------------------------------------------------------ */
/* 2 TiB boundary fixtures                                              */
/* ------------------------------------------------------------------ */

ATF_TC_WITHOUT_HEAD(capacity_2tib_exact);
ATF_TC_BODY(capacity_2tib_exact, tc)
{
	/*
	 * 2 TiB = 536,870,912 pages.  2 × that = 1,073,741,824 pages.
	 * Both fit in uint64_t with room to spare.
	 */
	uint64_t dst = 2 * TC_PAGES_PER_TIB;
	uint64_t physmem = dst * 2;
	struct hibernate_capacity_budget b = make_budget(physmem, dst, 0, 0);
	struct hibernate_capacity_result r;

	ATF_CHECK_EQ(0, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(dst, r.eligible_source_pages);
	ATF_CHECK_EQ(0, r.required_source_pages);
	ATF_CHECK_EQ(0, r.shortfall_pages);
}

ATF_TC_WITHOUT_HEAD(capacity_2tib_minus_one);
ATF_TC_BODY(capacity_2tib_minus_one, tc)
{
	uint64_t dst = 2 * TC_PAGES_PER_TIB - 1;
	uint64_t physmem = dst * 2;
	struct hibernate_capacity_budget b = make_budget(physmem, dst, 0, 0);
	struct hibernate_capacity_result r;

	ATF_CHECK_EQ(0, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(0, r.shortfall_pages);
}

ATF_TC_WITHOUT_HEAD(capacity_2tib_plus_one);
ATF_TC_BODY(capacity_2tib_plus_one, tc)
{
	uint64_t dst = 2 * TC_PAGES_PER_TIB + 1;
	uint64_t physmem = dst;
	struct hibernate_capacity_budget b = make_budget(physmem, dst, 0, 1);
	struct hibernate_capacity_result r;

	ATF_CHECK_EQ(ENOMEM, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(1, r.shortfall_pages);
}

/* ------------------------------------------------------------------ */
/* Arena deduction                                                       */
/* ------------------------------------------------------------------ */

ATF_TC_WITHOUT_HEAD(capacity_arena_deduction);
ATF_TC_BODY(capacity_arena_deduction, tc)
{
	/*
	 * physmem = 100, arena = 10, destination = 80, footprint = 0.
	 * eligible = 100 - 10 - 80 = 10; required tables = 0.
	 */
	struct hibernate_capacity_budget b = make_budget(100, 80, 10, 0);
	struct hibernate_capacity_result r;

	ATF_CHECK_EQ(0, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(10, r.eligible_source_pages);
	ATF_CHECK_EQ(0, r.required_source_pages);
	ATF_CHECK_EQ(0, r.shortfall_pages);
}

/* ------------------------------------------------------------------ */
/* Footprint shortfall                                                   */
/* ------------------------------------------------------------------ */

ATF_TC_WITHOUT_HEAD(capacity_footprint_shortfall);
ATF_TC_BODY(capacity_footprint_shortfall, tc)
{
	/*
	 * physmem = 200, arena = 0, destination = 100, footprint = 120.
	 * After dst: eligible = 100.  footprint 120 > 100 → ENOMEM.
	 * eligible_out = 0, shortfall = 20.
	 */
	struct hibernate_capacity_budget b = make_budget(200, 100, 0, 120);
	struct hibernate_capacity_result r;

	ATF_CHECK_EQ(ENOMEM, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(0, r.eligible_source_pages);
	ATF_CHECK_EQ(0, r.required_source_pages);
	ATF_CHECK_EQ(20, r.shortfall_pages);
}

/* ------------------------------------------------------------------ */
/* Result fields on success                                              */
/* ------------------------------------------------------------------ */

ATF_TC_WITHOUT_HEAD(capacity_result_fields_ok);
ATF_TC_BODY(capacity_result_fields_ok, tc)
{
	/*
	 * physmem = 1000, arena = 50, destination = 200, footprint = 100.
	 * eligible = 1000 - 50 - 200 - 100 = 650 >= 200 → 0.
	 */
	struct hibernate_capacity_budget b = make_budget(1000, 200, 50, 100);
	struct hibernate_capacity_result r;

	memset(&r, 0xa5, sizeof(r));
	ATF_CHECK_EQ(0, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(650, r.eligible_source_pages);
	ATF_CHECK_EQ(0, r.required_source_pages);
	ATF_CHECK_EQ(0, r.shortfall_pages);
}

/* ------------------------------------------------------------------ */
/* Result fields on ENOMEM                                              */
/* ------------------------------------------------------------------ */

ATF_TC_WITHOUT_HEAD(capacity_result_fields_enomem);
ATF_TC_BODY(capacity_result_fields_enomem, tc)
{
	/*
	 * D exactly consumes physmem and one transition-table page remains,
	 * so the valid restore-staging shortfall is one page.
	 */
	struct hibernate_capacity_budget b = make_budget(200, 200, 0, 0);
	struct hibernate_capacity_result r;

	b.transition_table_pages = 1;
	memset(&r, 0, sizeof(r));
	ATF_CHECK_EQ(ENOMEM, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(0, r.eligible_source_pages);
	ATF_CHECK_EQ(1, r.required_source_pages);
	ATF_CHECK_EQ(1, r.shortfall_pages);
}

/* ------------------------------------------------------------------ */
/* Result zeroed on EINVAL (every EINVAL path must zero the result)     */
/* ------------------------------------------------------------------ */

ATF_TC_WITHOUT_HEAD(capacity_result_zeroed_einval);
ATF_TC_BODY(capacity_result_zeroed_einval, tc)
{
	struct hibernate_capacity_result r;
	struct hibernate_capacity_budget b;

	/* zero physmem */
	b = make_budget(0, 100, 0, 0);
	memset(&r, 0xa5, sizeof(r));
	ATF_CHECK_EQ(EINVAL, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(0, r.eligible_source_pages);
	ATF_CHECK_EQ(0, r.required_source_pages);
	ATF_CHECK_EQ(0, r.shortfall_pages);

	/* zero destination */
	b = make_budget(1000, 0, 0, 0);
	memset(&r, 0xa5, sizeof(r));
	ATF_CHECK_EQ(EINVAL, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(0, r.eligible_source_pages);

	/* arena > physmem */
	b = make_budget(1000, 100, 1001, 0);
	memset(&r, 0xa5, sizeof(r));
	ATF_CHECK_EQ(EINVAL, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(0, r.eligible_source_pages);
}

/* ------------------------------------------------------------------ */
/* Footprint constants (behavioral contract verification)               */
/* ------------------------------------------------------------------ */

ATF_TC_WITHOUT_HEAD(footprint_check_before_sample);
ATF_TC_BODY(footprint_check_before_sample, tc)
{
	ATF_CHECK_EQ(EINVAL, hibernate_footprint_check());
}

ATF_TC_WITHOUT_HEAD(footprint_default_is_zero);
ATF_TC_BODY(footprint_default_is_zero, tc)
{
	const uint64_t derived_pages = 100;
	const uint64_t dst = 1000;
	const uint64_t physmem = dst + derived_pages;
	struct hibernate_capacity_budget b = make_budget(physmem, dst, 0,
	    derived_pages);
	struct hibernate_capacity_result r;

	ATF_CHECK_EQ(0UL, TC_HIB_FOOTPRINT_DEFAULT);
	ATF_CHECK_EQ(0UL, HIB_FOOTPRINT_DEFAULT);
	ATF_CHECK_EQ(0, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(0, r.eligible_source_pages);
	ATF_CHECK_EQ(0, r.shortfall_pages);
}

ATF_TC_WITHOUT_HEAD(footprint_max_is_16777216);
ATF_TC_BODY(footprint_max_is_16777216, tc)
{
	const uint64_t max_pages = TC_HIB_FOOTPRINT_MAX;
	const uint64_t dst = 1000;
	const uint64_t physmem = dst + max_pages;
	struct hibernate_capacity_budget b =
	    make_budget(physmem, dst, 0, max_pages);
	struct hibernate_capacity_result r;

	ATF_CHECK_EQ(16777216UL, max_pages);
	ATF_CHECK_EQ(0, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(0, r.eligible_source_pages);

	/* max + 1 with same physmem → one-page shortfall */
	b.restore_kernel_footprint_budget = max_pages + 1;
	ATF_CHECK_EQ(ENOMEM, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(1, r.shortfall_pages);
}

ATF_TC_WITHOUT_HEAD(footprint_frag_pct_25);
ATF_TC_BODY(footprint_frag_pct_25, tc)
{
	uint64_t total, margin;

	/*
	 * For a 4 GiB destination, the fixed terms and page-rounded 72-byte
	 * workspace produce 18,497 pages before fragmentation.
	 */
	total = 18497;
	margin = (total * TC_HIB_FRAG_PCT + TC_HIB_FRAG_DIV - 1) /
	    TC_HIB_FRAG_DIV;
	ATF_CHECK_EQ(4625UL, margin);
	ATF_CHECK_EQ(23122UL, total + margin);
}

/* ------------------------------------------------------------------ */
/* Merged per-page workspace bounds plus the fixed record page          */
/* ------------------------------------------------------------------ */

ATF_TC_WITHOUT_HEAD(record_bytes_4gib);
ATF_TC_BODY(record_bytes_4gib, tc)
{
	const uint64_t pages = 4 * TC_PAGES_PER_GIB;
	const uint64_t record_bytes = pages * TC_HIB_WORKSPACE_BYTES +
	    HIB_PAGE_SIZE;

	ATF_CHECK_EQ(1048576UL, pages);
	ATF_CHECK_EQ(75501568UL, record_bytes);
}

ATF_TC_WITHOUT_HEAD(record_bytes_16gib);
ATF_TC_BODY(record_bytes_16gib, tc)
{
	const uint64_t pages = 16 * TC_PAGES_PER_GIB;
	const uint64_t record_bytes = pages * TC_HIB_WORKSPACE_BYTES +
	    HIB_PAGE_SIZE;

	ATF_CHECK_EQ(4194304UL, pages);
	ATF_CHECK_EQ(301993984UL, record_bytes);
}

ATF_TC_WITHOUT_HEAD(record_bytes_2tib);
ATF_TC_BODY(record_bytes_2tib, tc)
{
	const uint64_t pages = 2 * TC_PAGES_PER_TIB;
	const uint64_t record_bytes = pages * TC_HIB_WORKSPACE_BYTES +
	    HIB_PAGE_SIZE;

	ATF_CHECK_EQ(536870912UL, pages);
	ATF_CHECK_EQ(38654709760ULL, record_bytes);
}

/* ------------------------------------------------------------------ */
/* Rule-9 transition-table and run-buffer capacity bound                */
/* ------------------------------------------------------------------ */

ATF_TC_WITHOUT_HEAD(table_page_bound_4gib);
ATF_TC_BODY(table_page_bound_4gib, tc)
{
	uint64_t pages;

	/*
	 * steps = 4, leaf = 2048 + 4*512, PD = 128 + 4,
	 * PDPT = 1, plus the window PDPT/PD/leaf and pages(64*R).
	 */
	ATF_REQUIRE_EQ(0,
	    hibernate_table_page_bound(UINT64_C(4) << 30,
		(vm_paddr_t)(UINT64_C(4) << 30), 1, 1, &pages));
	ATF_CHECK_EQ(UINT64_C(4233), pages);
}

ATF_TC_WITHOUT_HEAD(table_page_bound_sparse_high_maxpa);
ATF_TC_BODY(table_page_bound_sparse_high_maxpa, tc)
{
	uint64_t pages;

	/*
	 * The dumpable byte total still gives one memory step, while maxpa
	 * spans three 512 GiB identity regions.  This proves the upper-level
	 * term is
	 * based on address span rather than installed RAM.
	 */
	ATF_REQUIRE_EQ(0,
	    hibernate_table_page_bound(UINT64_C(1) << 30,
		(vm_paddr_t)((UINT64_C(2) << 39) + 1), 1, 1, &pages));
	ATF_CHECK_EQ(UINT64_C(2696), pages);
}

ATF_TC_WITHOUT_HEAD(table_page_bound_refusals);
ATF_TC_BODY(table_page_bound_refusals, tc)
{
	uint64_t pages;

	pages = 1;
	ATF_CHECK_EQ(EINVAL,
	    hibernate_table_page_bound(0, HIB_PAGE_SIZE, 1, 1, &pages));
	ATF_CHECK_EQ(0, pages);
	ATF_CHECK_EQ(EINVAL,
	    hibernate_table_page_bound(HIB_PAGE_SIZE, 0, 1, 1, &pages));
	ATF_CHECK_EQ(EINVAL,
	    hibernate_table_page_bound(HIB_PAGE_SIZE, HIB_PAGE_SIZE, 1, 1,
		NULL));

	/* Checked vector and run arithmetic refuses unrepresentable counts. */
	ATF_CHECK_EQ(EOVERFLOW,
	    hibernate_table_page_bound(UINT64_MAX, UINT64_MAX, UINT64_MAX,
		UINT64_MAX, &pages));
	ATF_CHECK_EQ(0, pages);
}

ATF_TC_WITHOUT_HEAD(capacity_transition_tables_required);
ATF_TC_BODY(capacity_transition_tables_required, tc)
{
	struct hibernate_capacity_budget b;
	struct hibernate_capacity_result r;

	b = make_budget(110, 100, 0, 0);
	b.transition_table_pages = 10;
	ATF_REQUIRE_EQ(0, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(10, r.required_source_pages);
	ATF_CHECK_EQ(10, r.eligible_source_pages);

	b.physmem_pages--;
	ATF_CHECK_EQ(ENOMEM, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(10, r.required_source_pages);
	ATF_CHECK_EQ(1, r.shortfall_pages);

	b = make_budget(UINT64_MAX, UINT64_MAX, 0, 0);
	b.transition_table_pages = 1;
	ATF_CHECK_EQ(EOVERFLOW, hibernate_capacity_check(&b, &r));
	ATF_CHECK_EQ(0, r.required_source_pages);
}

/* ------------------------------------------------------------------ */
/* Struct size compile checks                                            */
/* ------------------------------------------------------------------ */

ATF_TC_WITHOUT_HEAD(struct_capacity_budget_size);
ATF_TC_BODY(struct_capacity_budget_size, tc)
{
	/* Four uint64_t fields = 32 bytes minimum. */
	ATF_CHECK(sizeof(struct hibernate_capacity_budget) >= 32);
}

ATF_TC_WITHOUT_HEAD(struct_capacity_result_size);
ATF_TC_BODY(struct_capacity_result_size, tc)
{
	/* Three uint64_t fields = 24 bytes minimum. */
	ATF_CHECK(sizeof(struct hibernate_capacity_result) >= 24);
}

/* ------------------------------------------------------------------ */
/* N7: exercise production footprint derivation directly                 */
/* ------------------------------------------------------------------ */

/*
 * footprint_compute_4gib: call the production
 * hibernate_restore_footprint_compute() with a 4 GiB destination count
 * and known wired_pages=0 (isolates the formula components other than
 * wired pages).  This exercises the real seven-component formula rather
 * than a duplicated constant, satisfying N7.
 */
ATF_TC_WITHOUT_HEAD(footprint_derive_production_4gib);
ATF_TC_BODY(footprint_derive_production_4gib, tc)
{
	uint64_t derived = 0;
	int error;

	/*
	 * wired_pages=0 isolates the six remaining components.
	 * 4 GiB destination is well within supported range.
	 */
	error = hibernate_restore_footprint_compute(TC_PAGES_PER_GIB * 4, 0,
	    123, &derived);
	ATF_CHECK_EQ_MSG(0, error,
	    "hibernate_restore_footprint_compute(4GiB) returned %d", error);
	ATF_CHECK_EQ(23245UL, derived);
	ATF_CHECK_MSG(derived <= TC_HIB_FOOTPRINT_MAX,
	    "derived footprint %llu exceeds max %lu",
	    (unsigned long long)derived, TC_HIB_FOOTPRINT_MAX);
}

ATF_TC_WITHOUT_HEAD(footprint_derive_production_1tib);
ATF_TC_BODY(footprint_derive_production_1tib, tc)
{
	uint64_t derived = 0;
	int error;

	/* 1 TiB destination with a fixed free-page target. */
	error = hibernate_restore_footprint_compute(TC_PAGES_PER_TIB, 0, 321,
	    &derived);
	ATF_CHECK_EQ_MSG(0, error,
	    "unexpected error %d from footprint_compute(1TiB)", error);
	ATF_CHECK_EQ(5898643UL, derived);
}

ATF_TC_WITHOUT_HEAD(footprint_derive_zero_dst);
ATF_TC_BODY(footprint_derive_zero_dst, tc)
{
	uint64_t derived = 0;
	int error;

	/*
	 * With no destination or occupancy pages, fixed terms total 65 pages,
	 * the margin adds 17 pages, and the free target adds seven.
	 */
	error = hibernate_restore_footprint_compute(0, 0, 7, &derived);
	ATF_CHECK_EQ_MSG(0, error, "footprint_compute(0, 0, 7) returned %d",
	    error);
	ATF_CHECK_EQ(89UL, derived);
}

ATF_TC_WITHOUT_HEAD(boot_occupancy_compute);
ATF_TC_BODY(boot_occupancy_compute, tc)
{
	uint64_t occupancy;

	ATF_REQUIRE_EQ(0,
	    hibernate_boot_occupancy_compute(1000, 100, 250, &occupancy));
	ATF_CHECK_EQ(650UL, occupancy);
	ATF_CHECK_EQ(EOVERFLOW,
	    hibernate_boot_occupancy_compute(1000, 1001, 0, &occupancy));
	ATF_CHECK_EQ(EOVERFLOW,
	    hibernate_boot_occupancy_compute(1000, 800, 201, &occupancy));
}

/* ------------------------------------------------------------------ */
/* ATF_TP registration                                                  */
/* ------------------------------------------------------------------ */

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, hcb_version_is_one);
	ATF_TP_ADD_TC(tp, save_workspace_size_exact);
	ATF_TP_ADD_TC(tp, save_workspace_size_table_overflow);
	ATF_TP_ADD_TC(tp, save_workspace_size_total_overflow);
	ATF_TP_ADD_TC(tp, save_workspace_size_null);
	ATF_TP_ADD_TC(tp, capacity_null_budget);
	ATF_TP_ADD_TC(tp, capacity_null_result);
	ATF_TP_ADD_TC(tp, capacity_zero_physmem);
	ATF_TP_ADD_TC(tp, capacity_zero_destination);
	ATF_TP_ADD_TC(tp, capacity_arena_exceeds_phys);
	ATF_TP_ADD_TC(tp, capacity_dst_exceeds_phys);
	ATF_TP_ADD_TC(tp, capacity_footprint_exceeds);
	ATF_TP_ADD_TC(tp, reclaim_target_positive_shortfall_margin);
	ATF_TP_ADD_TC(tp, reclaim_target_adds_capture_gap);
	ATF_TP_ADD_TC(tp, reclaim_target_zero_shortfall_no_margin);
	ATF_TP_ADD_TC(tp, reclaim_target_destination_above_physmem);
	ATF_TP_ADD_TC(tp, reclaim_target_overflow_refuses);
	ATF_TP_ADD_TC(tp, reclaim_target_invalid_refuses);
	ATF_TP_ADD_TC(tp, capacity_exact_equality);
	ATF_TP_ADD_TC(tp, capacity_destination_one_page_excess);
	ATF_TP_ADD_TC(tp, capacity_footprint_one_page_excess);
	ATF_TP_ADD_TC(tp, capacity_tables_only_required);
	ATF_TP_ADD_TC(tp, capacity_4gib_exact);
	ATF_TP_ADD_TC(tp, capacity_4gib_minus_one);
	ATF_TP_ADD_TC(tp, capacity_4gib_plus_one);
	ATF_TP_ADD_TC(tp, capacity_16gib_exact);
	ATF_TP_ADD_TC(tp, capacity_16gib_minus_one);
	ATF_TP_ADD_TC(tp, capacity_16gib_plus_one);
	ATF_TP_ADD_TC(tp, capacity_1tib_exact);
	ATF_TP_ADD_TC(tp, capacity_1tib_minus_one);
	ATF_TP_ADD_TC(tp, capacity_1tib_plus_one);
	ATF_TP_ADD_TC(tp, capacity_2tib_exact);
	ATF_TP_ADD_TC(tp, capacity_2tib_minus_one);
	ATF_TP_ADD_TC(tp, capacity_2tib_plus_one);
	ATF_TP_ADD_TC(tp, capacity_arena_deduction);
	ATF_TP_ADD_TC(tp, capacity_footprint_shortfall);
	ATF_TP_ADD_TC(tp, capacity_result_fields_ok);
	ATF_TP_ADD_TC(tp, capacity_result_fields_enomem);
	ATF_TP_ADD_TC(tp, capacity_result_zeroed_einval);
	ATF_TP_ADD_TC(tp, footprint_check_before_sample);
	ATF_TP_ADD_TC(tp, footprint_default_is_zero);
	ATF_TP_ADD_TC(tp, footprint_max_is_16777216);
	ATF_TP_ADD_TC(tp, footprint_frag_pct_25);
	ATF_TP_ADD_TC(tp, record_bytes_4gib);
	ATF_TP_ADD_TC(tp, record_bytes_16gib);
	ATF_TP_ADD_TC(tp, record_bytes_2tib);
	ATF_TP_ADD_TC(tp, table_page_bound_4gib);
	ATF_TP_ADD_TC(tp, table_page_bound_sparse_high_maxpa);
	ATF_TP_ADD_TC(tp, table_page_bound_refusals);
	ATF_TP_ADD_TC(tp, capacity_transition_tables_required);
	ATF_TP_ADD_TC(tp, struct_capacity_budget_size);
	ATF_TP_ADD_TC(tp, struct_capacity_result_size);
	ATF_TP_ADD_TC(tp, footprint_derive_production_4gib);
	ATF_TP_ADD_TC(tp, footprint_derive_production_1tib);
	ATF_TP_ADD_TC(tp, footprint_derive_zero_dst);
	ATF_TP_ADD_TC(tp, boot_occupancy_compute);
	return (atf_no_error());
}
