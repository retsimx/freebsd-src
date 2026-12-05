/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Lewis Lakerink
 */

#include <sys/param.h>
#include <sys/hibernate.h>

#include <atf-c.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>

/* The amount of dumpable memory every selection fixture sizes for. */
#define TEST_MEMORY_BYTES (UINT64_C(4) << 30)
/* Rule-version-7 arena bytes for 1 GiB, 4 GiB and 16 GiB of memory. */
#define TEST_REQUIRED_1G  UINT64_C(13369344)
#define TEST_REQUIRED_4G  UINT64_C(25964544)
#define TEST_REQUIRED_16G UINT64_C(76345344)
#define TEST_GIB	  (UINT64_C(1) << 30)
/* The policy bound of the selection fixtures: room for a 4 GiB arena. */
#define TEST_POLICY_BYTES (UINT64_C(32) << 20)

ATF_TC_WITHOUT_HEAD(required_golden);
ATF_TC_BODY(required_golden, tc)
{
	struct hibernate_arena_sizing sizing;

	ATF_REQUIRE_EQ(0, hibernate_arena_required(UINT64_C(8388608), &sizing));
	ATF_CHECK_EQ(4, sizing.has_memory_steps);
	ATF_CHECK_EQ(132, sizing.has_private_pd_pages);
	ATF_CHECK_EQ(4096, sizing.has_private_leaf_pages);
	ATF_CHECK_EQ(UINT64_C(17338368), sizing.has_private_page_tables);
	ATF_CHECK_EQ(UINT64_C(24576), sizing.has_identity_map_pages);
	ATF_CHECK_EQ(UINT64_C(8388608), sizing.has_source_vector_storage);
	ATF_CHECK_EQ(UINT64_C(28800), sizing.has_copy_run_storage);
	ATF_CHECK_EQ(UINT64_C(1024), sizing.has_aux_descriptor_storage);
	ATF_CHECK_EQ(UINT64_C(32768), sizing.has_descriptor_storage);
	ATF_CHECK_EQ(UINT64_C(28665), sizing.has_alignment_allowance);
	ATF_CHECK_EQ(UINT64_C(25964537), sizing.has_raw_required);
	ATF_CHECK_EQ(TEST_REQUIRED_4G, sizing.has_required);
	ATF_CHECK_EQ(7, HIBERNATE_ARENA_RULE_VERSION);
	ATF_CHECK_EQ(1, HCB_VERSION);
	ATF_CHECK_EQ(0x040, HIBERNATE_CB_OFF_ARENA_START);
	ATF_CHECK_EQ(0x048, HIBERNATE_CB_OFF_ARENA_SIZE);

	/* The storage and the page tables both grow with memory. */
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_required(UINT64_C(33554432), &sizing));
	ATF_CHECK_EQ(16, sizing.has_memory_steps);
	ATF_CHECK_EQ(UINT64_C(33554432), sizing.has_source_vector_storage);
	ATF_CHECK_EQ(144, sizing.has_private_pd_pages);
	ATF_CHECK_EQ(10240, sizing.has_private_leaf_pages);
	ATF_CHECK_EQ(UINT64_C(42553344), sizing.has_private_page_tables);
	ATF_CHECK_EQ(TEST_REQUIRED_16G, sizing.has_required);

	/* Storage must be a nonzero whole number of steps. */
	ATF_CHECK_EQ(EINVAL, hibernate_arena_required(0, &sizing));
	ATF_CHECK_EQ(0, sizing.has_required);
	ATF_CHECK_EQ(EINVAL,
	    hibernate_arena_required(UINT64_C(8388608) + 4096, &sizing));
	ATF_CHECK_EQ(EINVAL, hibernate_arena_required(UINT64_C(8388608), NULL));
}

/*
 * The private page-table budgets cover the worst case of the memory they
 * are sized for: one leaf page per 2 MiB and one PD page per GiB, above a
 * fixed margin, at every size and without a fixed cap.
 */
ATF_TC_WITHOUT_HEAD(private_page_tables_scale);
ATF_TC_BODY(private_page_tables_scale, tc)
{
	static const uint64_t sizes[] = { 1, 4, 8, 16, 64, 509, 1020, 4096 };
	struct hibernate_arena_sizing sizing;
	uint64_t gib, i, storage;

	ATF_CHECK_EQ(UINT64_C(4198400), HIBERNATE_ARENA_MEMORY_STEP_BYTES);
	for (i = 0; i < nitems(sizes); i++) {
		gib = sizes[i];
		ATF_REQUIRE_EQ(0,
		    hibernate_arena_source_vector_storage(gib * TEST_GIB,
			&storage));
		ATF_REQUIRE_EQ(0, hibernate_arena_required(storage, &sizing));
		ATF_CHECK_EQ(gib, sizing.has_memory_steps);

		/* ceil(memory / 2 MiB) regions, plus the margin. */
		ATF_CHECK_EQ(gib * TEST_GIB / (2 * 1024 * 1024) +
			HIBERNATE_ARENA_PT_LEAF_BASE_PAGES,
		    sizing.has_private_leaf_pages);
		ATF_CHECK_EQ(gib + HIBERNATE_ARENA_PT_PD_BASE_PAGES,
		    sizing.has_private_pd_pages);
		ATF_CHECK_EQ((HIBERNATE_ARENA_PT_PML4_PAGES +
				 HIBERNATE_ARENA_PT_PDPT_PAGES +
				 sizing.has_private_pd_pages +
				 sizing.has_private_leaf_pages) *
			HIBERNATE_ARENA_ALIGNMENT,
		    sizing.has_private_page_tables);

		/* The arena grows by exactly one step's bytes per GiB. */
		ATF_CHECK_EQ(TEST_REQUIRED_1G +
			(gib - 1) * HIBERNATE_ARENA_MEMORY_STEP_BYTES,
		    sizing.has_required);

		/* A partly filled last GiB is sized as a whole one. */
		ATF_REQUIRE_EQ(0,
		    hibernate_arena_source_vector_storage(gib * TEST_GIB - 4096,
			&storage));
		ATF_REQUIRE_EQ(0, hibernate_arena_required(storage, &sizing));
		ATF_CHECK_EQ(gib, sizing.has_memory_steps);
	}

	/* A 4 GiB boot keeps the leaf budget rule version 6 fixed. */
	ATF_REQUIRE_EQ(0, hibernate_arena_required(UINT64_C(8388608), &sizing));
	ATF_CHECK_EQ(4096, sizing.has_private_leaf_pages);
	/* A 16 GiB boot covers all 8192 regions of its memory. */
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_required(UINT64_C(33554432), &sizing));
	ATF_CHECK(sizing.has_private_leaf_pages > 8192);
}

/*
 * No amount of memory is refused by a constant: the size is computed with
 * checked arithmetic for any memory, and what refuses is a memory map with
 * no run that holds it.  The largest eligible run below 4 GiB bounds the
 * memory a boot can hibernate.
 */
ATF_TC_WITHOUT_HEAD(capacity_ceiling);
ATF_TC_BODY(capacity_ceiling, tc)
{
	struct hibernate_arena_interval interval;
	struct hibernate_arena_sizing sizing;
	vm_paddr_t pa;
	vm_size_t size;
	uint64_t storage;

	/* Sizes beyond 4 GiB are computed, not refused or wrapped. */
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_source_vector_storage(1021 * TEST_GIB, &storage));
	ATF_REQUIRE_EQ(0, hibernate_arena_required(storage, &sizing));
	ATF_CHECK_EQ(UINT64_C(4295737344), sizing.has_required);
	ATF_CHECK(sizing.has_required > HIBERNATE_ARENA_PHYS_LIMIT);
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_source_vector_storage(UINT64_C(1) << 50, &storage));
	ATF_REQUIRE_EQ(0, hibernate_arena_required(storage, &sizing));
	ATF_CHECK_EQ(TEST_REQUIRED_1G +
		((UINT64_C(1) << 20) - 1) * HIBERNATE_ARENA_MEMORY_STEP_BYTES,
	    sizing.has_required);
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_source_vector_storage(UINT64_MAX, &storage));
	ATF_REQUIRE_EQ(0, hibernate_arena_required(storage, &sizing));
	ATF_CHECK_EQ(UINT64_C(1) << 34, sizing.has_memory_steps);
	ATF_CHECK(sizing.has_required > (UINT64_C(1) << 56));
	/* Only arithmetic that cannot be represented is an error. */
	ATF_CHECK_EQ(EOVERFLOW,
	    hibernate_arena_required(UINT64_MAX -
		    UINT64_MAX % HIBERNATE_ARENA_SOURCE_VECTOR_STEP_BYTES,
		&sizing));
	ATF_CHECK_EQ(0, sizing.has_required);

	/* The theoretical edge: all of the low 4 GiB as one run. */
	interval = (struct hibernate_arena_interval) { 0,
		HIBERNATE_ARENA_PHYS_LIMIT, HAIC_ELIGIBLE };
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_select(&interval, 1, HIBERNATE_ARENA_PHYS_LIMIT,
		1020 * TEST_GIB, &pa, &size));
	ATF_CHECK_EQ(0, pa);
	ATF_CHECK_EQ(UINT64_C(4291538944), size);
	pa = size = 1;
	ATF_CHECK_EQ(ENOMEM,
	    hibernate_arena_select(&interval, 1, HIBERNATE_ARENA_PHYS_LIMIT,
		1020 * TEST_GIB + 1, &pa, &size));
	ATF_CHECK_EQ(0, pa);
	ATF_CHECK_EQ(0, size);
	hibernate_arena_unavailable(ENOMEM);
	ATF_CHECK_STREQ(
	    "transition arena capacity exceeded (required "
	    "4295737344 bytes, largest eligible run 4294967296 bytes, "
	    "ram 1095216660481)",
	    hibernate_arena_refusal());

	/* A 2 GiB run holds 509 GiB and a 3 GiB run 765 GiB. */
	interval.hai_end = 2 * TEST_GIB;
	ATF_CHECK_EQ(0,
	    hibernate_arena_select(&interval, 1, HIBERNATE_ARENA_PHYS_LIMIT,
		509 * TEST_GIB, &pa, &size));
	ATF_CHECK_EQ(ENOMEM,
	    hibernate_arena_select(&interval, 1, HIBERNATE_ARENA_PHYS_LIMIT,
		510 * TEST_GIB, &pa, &size));
	hibernate_arena_unavailable(ENOMEM);
	ATF_CHECK_STREQ(
	    "transition arena capacity exceeded (required "
	    "2150354944 bytes, largest eligible run 2147483648 bytes, "
	    "ram 547608330240)",
	    hibernate_arena_refusal());
	interval.hai_end = 3 * TEST_GIB;
	ATF_CHECK_EQ(0,
	    hibernate_arena_select(&interval, 1, HIBERNATE_ARENA_PHYS_LIMIT,
		765 * TEST_GIB, &pa, &size));
	ATF_CHECK_EQ(ENOMEM,
	    hibernate_arena_select(&interval, 1, HIBERNATE_ARENA_PHYS_LIMIT,
		766 * TEST_GIB, &pa, &size));

	/* Memory far beyond any run refuses the same way, without wrapping. */
	ATF_CHECK_EQ(ENOMEM,
	    hibernate_arena_select(&interval, 1, HIBERNATE_ARENA_PHYS_LIMIT,
		UINT64_C(1) << 50, &pa, &size));
	ATF_CHECK_EQ(ENOMEM,
	    hibernate_arena_select(&interval, 1, HIBERNATE_ARENA_PHYS_LIMIT,
		UINT64_MAX, &pa, &size));
	ATF_CHECK_EQ(0, pa);
	ATF_CHECK_EQ(0, size);

	/* The run is measured from the aligned edge the arena would use. */
	interval = (struct hibernate_arena_interval) { 0x1780001,
		0x1780001 + TEST_REQUIRED_4G, HAIC_ELIGIBLE };
	ATF_CHECK_EQ(ENOMEM,
	    hibernate_arena_select(&interval, 1, HIBERNATE_ARENA_PHYS_LIMIT,
		4 * TEST_GIB, &pa, &size));
	hibernate_arena_unavailable(ENOMEM);
	ATF_CHECK_STREQ("transition arena capacity exceeded (required "
			"25964544 bytes, largest eligible run 25960449 bytes, "
			"ram 4294967296)",
	    hibernate_arena_refusal());
}

/*
 * The policy bound refuses by name when it is the smaller limit, and a
 * successful or unrelated outcome leaves the generic reason.
 */
ATF_TC_WITHOUT_HEAD(policy_and_refusal_reason);
ATF_TC_BODY(policy_and_refusal_reason, tc)
{
	struct hibernate_arena_interval interval = { 0x1780000, 0x70000000,
		HAIC_ELIGIBLE };
	vm_paddr_t pa;
	vm_size_t size;

	hibernate_arena_reset();
	ATF_CHECK_STREQ("transition arena unavailable",
	    hibernate_arena_refusal());

	/* A bound lowered to 64 MiB holds 13 GiB and refuses 16 GiB. */
	ATF_CHECK_EQ(0,
	    hibernate_arena_select(&interval, 1, UINT64_C(0x4000000),
		13 * TEST_GIB, &pa, &size));
	ATF_CHECK_EQ(E2BIG,
	    hibernate_arena_select(&interval, 1, UINT64_C(0x4000000),
		16 * TEST_GIB, &pa, &size));
	ATF_CHECK_EQ(0, size);
	hibernate_arena_unavailable(E2BIG);
	ATF_CHECK_STREQ(
	    "transition arena policy exceeded (required "
	    "76345344 bytes, debug.hibernate.arena_size 67108864 bytes, "
	    "ram 17179869184)",
	    hibernate_arena_refusal());

	/* A bound of 128 MiB holds 16 GiB, and up to 29 GiB. */
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_select(&interval, 1, UINT64_C(0x8000000),
		16 * TEST_GIB, &pa, &size));
	ATF_CHECK_EQ(UINT64_C(0x1780000), pa);
	ATF_CHECK_EQ(TEST_REQUIRED_16G, size);
	ATF_CHECK_EQ(0,
	    hibernate_arena_select(&interval, 1, UINT64_C(0x8000000),
		29 * TEST_GIB, &pa, &size));
	ATF_CHECK_EQ(E2BIG,
	    hibernate_arena_select(&interval, 1, UINT64_C(0x8000000),
		30 * TEST_GIB, &pa, &size));

	/* Capacity is reported ahead of policy when both fall short. */
	ATF_CHECK_EQ(ENOMEM,
	    hibernate_arena_select(&interval, 1, UINT64_C(0x8000000),
		510 * TEST_GIB, &pa, &size));

	/* Other errors, and a reset, leave the generic reason. */
	hibernate_arena_unavailable(EINVAL);
	ATF_CHECK_STREQ("transition arena unavailable",
	    hibernate_arena_refusal());
	hibernate_arena_unavailable(E2BIG);
	hibernate_arena_reset();
	ATF_CHECK_STREQ("transition arena unavailable",
	    hibernate_arena_refusal());
}

/*
 * The default policy bound is an upper limit, not a reservation, and it is
 * not what limits a machine: the arena is the size the memory requires,
 * and the run refuses before the default bound does.
 */
ATF_TC_WITHOUT_HEAD(policy_default);
ATF_TC_BODY(policy_default, tc)
{
	/* The run a QEMU q35 guest under OVMF offers. */
	struct hibernate_arena_interval interval = { 0x1780000,
		UINT64_C(0x1780000) + UINT64_C(1920331776), HAIC_ELIGIBLE };
	const uint64_t policy = HIBERNATE_ARENA_POLICY_DEFAULT_BYTES;
	vm_paddr_t pa;
	vm_size_t size;

	ATF_CHECK_EQ(UINT64_C(0x80000000), policy);
	ATF_CHECK_EQ(0, policy % HIBERNATE_ARENA_ALIGNMENT);
	ATF_CHECK(policy <= HIBERNATE_ARENA_PHYS_LIMIT);

	/* A 4 GiB boot gets its 24.8 MiB arena, not the bound. */
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_select(&interval, 1, policy, 4 * TEST_GIB, &pa,
		&size));
	ATF_CHECK_EQ(UINT64_C(0x1780000), pa);
	ATF_CHECK_EQ(TEST_REQUIRED_4G, size);
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_select(&interval, 1, policy, 16 * TEST_GIB, &pa,
		&size));
	ATF_CHECK_EQ(TEST_REQUIRED_16G, size);

	/* 32 GiB and 128 GiB fit under the default. */
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_select(&interval, 1, policy, 32 * TEST_GIB, &pa,
		&size));
	ATF_CHECK_EQ(UINT64_C(143519744), size);
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_select(&interval, 1, policy, 128 * TEST_GIB, &pa,
		&size));
	ATF_CHECK_EQ(UINT64_C(546566144), size);

	/* The run, not the policy, is the ceiling: 455 GiB fits, 456 not. */
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_select(&interval, 1, policy, 455 * TEST_GIB, &pa,
		&size));
	ATF_CHECK_EQ(UINT64_C(1919442944), size);
	ATF_CHECK_EQ(ENOMEM,
	    hibernate_arena_select(&interval, 1, policy, 456 * TEST_GIB, &pa,
		&size));
	ATF_CHECK_EQ(0, size);
	hibernate_arena_unavailable(ENOMEM);
	ATF_CHECK_STREQ("transition arena capacity exceeded (required "
			"1923641344 bytes, largest eligible run 1920331776 "
			"bytes, ram 489626271744)",
	    hibernate_arena_refusal());

	/* With a larger run the default bound admits 509 GiB and no more. */
	interval = (struct hibernate_arena_interval) { 0,
		HIBERNATE_ARENA_PHYS_LIMIT, HAIC_ELIGIBLE };
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_select(&interval, 1, policy, 509 * TEST_GIB, &pa,
		&size));
	ATF_CHECK_EQ(UINT64_C(2146156544), size);
	ATF_CHECK(size <= policy);
	ATF_CHECK_EQ(E2BIG,
	    hibernate_arena_select(&interval, 1, policy, 510 * TEST_GIB, &pa,
		&size));
	hibernate_arena_unavailable(E2BIG);
	ATF_CHECK_STREQ("transition arena policy exceeded (required "
			"2150354944 bytes, debug.hibernate.arena_size "
			"2147483648 bytes, ram 547608330240)",
	    hibernate_arena_refusal());
}

ATF_TC_WITHOUT_HEAD(source_vector_storage_from_memory);
ATF_TC_BODY(source_vector_storage_from_memory, tc)
{
	const uint64_t gib = UINT64_C(1) << 30;
	const uint64_t step = HIBERNATE_ARENA_SOURCE_VECTOR_STEP_BYTES;
	uint64_t storage;

	/* One 8-byte entry per 4 KiB page: 2 MiB of vector per GiB. */
	ATF_CHECK_EQ(UINT64_C(2097152), step);

	storage = 1;
	ATF_CHECK_EQ(EINVAL,
	    hibernate_arena_source_vector_storage(0, &storage));
	ATF_CHECK_EQ(0, storage);
	ATF_CHECK_EQ(EINVAL, hibernate_arena_source_vector_storage(gib, NULL));

	ATF_REQUIRE_EQ(0, hibernate_arena_source_vector_storage(1, &storage));
	ATF_CHECK_EQ(step, storage);
	ATF_REQUIRE_EQ(0, hibernate_arena_source_vector_storage(gib, &storage));
	ATF_CHECK_EQ(step, storage);
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_source_vector_storage(gib + 1, &storage));
	ATF_CHECK_EQ(2 * step, storage);

	/* A 4 GiB machine reserves 8 MiB, with or without firmware holes. */
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_source_vector_storage(4 * gib, &storage));
	ATF_CHECK_EQ(UINT64_C(8388608), storage);
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_source_vector_storage(4 * gib - 0x2000, &storage));
	ATF_CHECK_EQ(UINT64_C(8388608), storage);
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_source_vector_storage(UINT64_C(4063039488),
		&storage));
	ATF_CHECK_EQ(UINT64_C(8388608), storage);

	/* A 16 GiB machine reserves proportionally more. */
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_source_vector_storage(16 * gib, &storage));
	ATF_CHECK_EQ(UINT64_C(33554432), storage);

	/* The storage always holds one entry per page of the memory. */
	ATF_CHECK(storage / HIBERNATE_ARENA_SOURCE_VECTOR_ENTRY_BYTES >=
	    16 * gib / HIBERNATE_ARENA_ALIGNMENT);

	/*
	 * The largest memory still yields a representable storage size; it
	 * is the arena selection that refuses what no run below 4 GiB holds.
	 */
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_source_vector_storage(UINT64_MAX, &storage));
	ATF_CHECK_EQ(UINT64_C(1) << 55, storage);
}

ATF_TC_WITHOUT_HEAD(layout_sizing_from_arena_size);
ATF_TC_BODY(layout_sizing_from_arena_size, tc)
{
	struct hibernate_arena_sizing sizing;

	ATF_REQUIRE_EQ(0,
	    hibernate_arena_layout_sizing(TEST_REQUIRED_4G, &sizing));
	ATF_CHECK_EQ(UINT64_C(8388608), sizing.has_source_vector_storage);
	ATF_CHECK_EQ(TEST_REQUIRED_4G, sizing.has_required);
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_layout_sizing(TEST_REQUIRED_16G, &sizing));
	ATF_CHECK_EQ(UINT64_C(33554432), sizing.has_source_vector_storage);
	ATF_CHECK_EQ(TEST_REQUIRED_16G, sizing.has_required);

	ATF_CHECK_EQ(144, sizing.has_private_pd_pages);
	ATF_CHECK_EQ(10240, sizing.has_private_leaf_pages);

	/* The smallest arena carries exactly one step. */
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_layout_sizing(TEST_REQUIRED_1G, &sizing));
	ATF_CHECK_EQ(HIBERNATE_ARENA_SOURCE_VECTOR_STEP_BYTES,
	    sizing.has_source_vector_storage);
	ATF_CHECK_EQ(1, sizing.has_memory_steps);

	/* A large arena recovers its step count exactly. */
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_layout_sizing(TEST_REQUIRED_1G +
		    508 * HIBERNATE_ARENA_MEMORY_STEP_BYTES,
		&sizing));
	ATF_CHECK_EQ(509, sizing.has_memory_steps);

	/*
	 * Sizes the rule cannot produce are refused, including those of
	 * rule 5 and of rule 6 for 4 GiB and 16 GiB.
	 */
	ATF_CHECK_EQ(EINVAL, hibernate_arena_layout_sizing(0, &sizing));
	ATF_CHECK_EQ(0, sizing.has_required);
	ATF_CHECK_EQ(EINVAL,
	    hibernate_arena_layout_sizing(UINT64_C(17559552), &sizing));
	ATF_CHECK_EQ(EINVAL,
	    hibernate_arena_layout_sizing(UINT64_C(25948160), &sizing));
	ATF_CHECK_EQ(EINVAL,
	    hibernate_arena_layout_sizing(UINT64_C(51113984), &sizing));
	ATF_CHECK_EQ(EINVAL,
	    hibernate_arena_layout_sizing(TEST_REQUIRED_1G - 4096, &sizing));
	ATF_CHECK_EQ(EINVAL,
	    hibernate_arena_layout_sizing(TEST_REQUIRED_4G +
		    HIBERNATE_ARENA_SOURCE_VECTOR_STEP_BYTES,
		&sizing));
	ATF_CHECK_EQ(EINVAL,
	    hibernate_arena_layout_sizing(TEST_REQUIRED_4G + 4096, &sizing));
	ATF_CHECK_EQ(EINVAL,
	    hibernate_arena_layout_sizing(TEST_REQUIRED_4G - 4096, &sizing));
	ATF_CHECK_EQ(EINVAL,
	    hibernate_arena_layout_sizing(TEST_REQUIRED_4G + 1, &sizing));
	ATF_CHECK_EQ(EINVAL,
	    hibernate_arena_layout_sizing(TEST_REQUIRED_4G, NULL));
	ATF_CHECK(hibernate_arena_layout_sizing(UINT64_MAX, &sizing) != 0);
	ATF_CHECK_EQ(0, sizing.has_required);
}

ATF_TC_WITHOUT_HEAD(source_vector_size_bounds);
ATF_TC_BODY(source_vector_size_bounds, tc)
{
	const uint64_t capacity = UINT64_C(8388608);
	uint64_t bytes, storage;

	bytes = storage = 1;
	ATF_CHECK_EQ(EINVAL,
	    hibernate_source_vector_size(0, capacity, &bytes, &storage));
	ATF_CHECK_EQ(0, bytes);
	ATF_CHECK_EQ(0, storage);

	ATF_REQUIRE_EQ(0,
	    hibernate_source_vector_size(1, capacity, &bytes, &storage));
	ATF_CHECK_EQ(8, bytes);
	ATF_CHECK_EQ(4096, storage);

	/* The failing m4-c2-core image: 191,770 pages need 375 pages. */
	ATF_REQUIRE_EQ(0,
	    hibernate_source_vector_size(191770, capacity, &bytes, &storage));
	ATF_CHECK_EQ(UINT64_C(1534160), bytes);
	ATF_CHECK_EQ(UINT64_C(375) * 4096, storage);

	/* Exactly full, then one entry and one page over. */
	ATF_REQUIRE_EQ(0,
	    hibernate_source_vector_size(capacity / 8, capacity, &bytes,
		&storage));
	ATF_CHECK_EQ(capacity, bytes);
	ATF_CHECK_EQ(capacity, storage);
	ATF_CHECK_EQ(E2BIG,
	    hibernate_source_vector_size(capacity / 8 + 1, capacity, &bytes,
		&storage));
	ATF_CHECK_EQ(0, bytes);
	ATF_CHECK_EQ(0, storage);
	ATF_CHECK_EQ(E2BIG,
	    hibernate_source_vector_size(513, 4096, &bytes, &storage));
	ATF_CHECK_EQ(0,
	    hibernate_source_vector_size(512, 4096, &bytes, &storage));

	ATF_CHECK_EQ(EOVERFLOW,
	    hibernate_source_vector_size(UINT64_MAX / 8 + 1, capacity, &bytes,
		&storage));
	ATF_CHECK_EQ(EOVERFLOW,
	    hibernate_source_vector_size(UINT64_MAX / 8, UINT64_MAX, &bytes,
		&storage));
	ATF_CHECK_EQ(EINVAL,
	    hibernate_source_vector_size(1, capacity, NULL, &storage));
	ATF_CHECK_EQ(EINVAL,
	    hibernate_source_vector_size(1, capacity, &bytes, NULL));
}

ATF_TC_WITHOUT_HEAD(normalize_precedence);
ATF_TC_BODY(normalize_precedence, tc)
{
	struct hibernate_arena_interval input[] = {
		{ 0x3000, 0x9000, HAIC_ELIGIBLE },
		{ 0x1000, 0x5000, HAIC_ELIGIBLE },
		{ 0x4000, 0x6000, HAIC_INELIGIBLE_FIRMWARE },
	};
	struct hibernate_arena_interval output[8];
	size_t count;

	ATF_REQUIRE_EQ(0,
	    hibernate_arena_normalize(input, nitems(input), output,
		nitems(output), &count));
	ATF_REQUIRE_EQ(3, count);
	ATF_CHECK_EQ(0x1000, output[0].hai_start);
	ATF_CHECK_EQ(0x4000, output[0].hai_end);
	ATF_CHECK_EQ(HAIC_ELIGIBLE, output[0].hai_class);
	ATF_CHECK_EQ(0x4000, output[1].hai_start);
	ATF_CHECK_EQ(0x6000, output[1].hai_end);
	ATF_CHECK_EQ(HAIC_INELIGIBLE_FIRMWARE, output[1].hai_class);
	ATF_CHECK_EQ(0x6000, output[2].hai_start);
	ATF_CHECK_EQ(0x9000, output[2].hai_end);
	ATF_CHECK_EQ(HAIC_ELIGIBLE, output[2].hai_class);
}

ATF_TC_WITHOUT_HEAD(live_exclusion);
ATF_TC_BODY(live_exclusion, tc)
{
	struct hibernate_arena_interval intervals[4] = {
		{ 0x1000, 0x9000, HAIC_ELIGIBLE },
	};
	size_t count;

	count = 1;
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_exclude_live(intervals, &count, nitems(intervals),
		0x3000, 0x5000));
	ATF_REQUIRE_EQ(2, count);
	ATF_CHECK_EQ(0x1000, intervals[0].hai_start);
	ATF_CHECK_EQ(0x3000, intervals[0].hai_end);
	ATF_CHECK_EQ(0x5000, intervals[1].hai_start);
	ATF_CHECK_EQ(0x9000, intervals[1].hai_end);
}

ATF_TC_WITHOUT_HEAD(selection_highest);
ATF_TC_BODY(selection_highest, tc)
{
	/*
	 * Intervals sized above the rule-version-7 required bytes for 4 GiB
	 * (25,964,544, driven by the private page tables, the arena-resident
	 * identity-map backing pages, and the source-vector storage; see
	 * hibernate.h), unlike rule version 1's much smaller requirement.
	 */
	struct hibernate_arena_interval intervals[] = {
		{ 0x1000000, 0x3000000, HAIC_ELIGIBLE },
		{ 0x8000000, 0xa000000, HAIC_ELIGIBLE },
		{ 0xb000000, 0xc000000, HAIC_INELIGIBLE_FIRMWARE },
	};
	vm_paddr_t pa;
	vm_size_t size;

	ATF_REQUIRE_EQ(0,
	    hibernate_arena_select(intervals, nitems(intervals),
		TEST_POLICY_BYTES, TEST_MEMORY_BYTES, &pa, &size));
	ATF_CHECK_EQ(TEST_REQUIRED_4G, size);
	ATF_CHECK_EQ(UINT64_C(0x1000000), pa);
	ATF_CHECK_EQ(E2BIG,
	    hibernate_arena_select(intervals, nitems(intervals),
		TEST_REQUIRED_4G - 4096, TEST_MEMORY_BYTES, &pa, &size));
	ATF_CHECK_EQ(EINVAL,
	    hibernate_arena_select(intervals, nitems(intervals),
		TEST_REQUIRED_4G + 1, TEST_MEMORY_BYTES, &pa, &size));

	/* More memory needs a larger arena, which must still fit. */
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_select(intervals, nitems(intervals),
		TEST_POLICY_BYTES, TEST_MEMORY_BYTES + 1, &pa, &size));
	ATF_CHECK_EQ(TEST_REQUIRED_4G + HIBERNATE_ARENA_MEMORY_STEP_BYTES,
	    size);
	ATF_CHECK_EQ(ENOMEM,
	    hibernate_arena_select(intervals, nitems(intervals),
		TEST_POLICY_BYTES, UINT64_C(16) << 30, &pa, &size));
	ATF_CHECK_EQ(EINVAL,
	    hibernate_arena_select(intervals, nitems(intervals),
		TEST_POLICY_BYTES, 0, &pa, &size));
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

ATF_TC_WITHOUT_HEAD(ownership);
ATF_TC_BODY(ownership, tc)
{
	struct hibernate_attempt first = HIBERNATE_ATTEMPT_INIT;
	struct hibernate_attempt second = HIBERNATE_ATTEMPT_INIT;

	hibernate_arena_reset();
	ATF_CHECK_EQ(EINVAL, hibernate_arena_claim(&first));
	ATF_CHECK_EQ(EINVAL, hibernate_arena_reserve(0x1000, 0));
	ATF_REQUIRE_EQ(0, hibernate_arena_reserve(0x100000, 323584));
	ATF_CHECK_EQ(0, hibernate_arena_reserve(0x100000, 323584));
	ATF_CHECK_EQ(EBUSY, hibernate_arena_reserve(0x200000, 323584));
	ATF_REQUIRE_EQ(0, hibernate_arena_claim(&first));
	ATF_CHECK_EQ(0, hibernate_arena_claim(&first));
	ATF_CHECK_EQ(EBUSY, hibernate_arena_claim(&second));
	hibernate_arena_release(&second);
	ATF_CHECK_EQ(UINT64_C(0x100000), first.ha_arena_start);
	hibernate_arena_release(&first);
	ATF_CHECK_EQ(0, first.ha_arena_start);
	ATF_CHECK_EQ(0, first.ha_arena_size);
	hibernate_arena_release(&first);
	ATF_REQUIRE_EQ(0, hibernate_arena_claim(&second));
	hibernate_arena_release(&second);
}

static uint64_t
pair_bytes(const vm_paddr_t *pairs, size_t count)
{
	uint64_t total;
	size_t i;

	if (count % 2 != 0)
		return (UINT64_MAX);
	total = 0;
	for (i = 0; i < count; i += 2) {
		if (pairs[i] >= pairs[i + 1] ||
		    __builtin_add_overflow(total, pairs[i + 1] - pairs[i],
			&total))
			return (UINT64_MAX);
	}
	return (total);
}

static bool
pairs_overlap(const vm_paddr_t *pairs, size_t count, vm_paddr_t start,
    vm_paddr_t end)
{
	size_t i;

	for (i = 0; i < count; i += 2) {
		if (pairs[i] < end && start < pairs[i + 1])
			return (true);
	}
	return (false);
}

ATF_TC_WITHOUT_HEAD(normalize_matrix);
ATF_TC_BODY(normalize_matrix, tc)
{
	const struct hibernate_arena_interval ordered[] = {
		{ 0x1000, 0x3000, HAIC_ELIGIBLE },
		{ 0x3000, 0x5000, HAIC_ELIGIBLE },
		{ 0x7000, 0x9000, HAIC_INELIGIBLE_FIRMWARE },
	};
	const struct hibernate_arena_interval reordered[] = {
		{ 0x7000, 0x9000, HAIC_INELIGIBLE_FIRMWARE },
		{ 0x3000, 0x5000, HAIC_ELIGIBLE },
		{ 0x1000, 0x3000, HAIC_ELIGIBLE },
	};
	struct hibernate_arena_interval a[8], b[8], malformed[1];
	size_t ac, bc;

	ATF_REQUIRE_EQ(0,
	    hibernate_arena_normalize(ordered, nitems(ordered), a, nitems(a),
		&ac));
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_normalize(reordered, nitems(reordered), b,
		nitems(b), &bc));
	ATF_REQUIRE_EQ(ac, bc);
	for (size_t i = 0; i < ac; i++) {
		ATF_CHECK_EQ(a[i].hai_start, b[i].hai_start);
		ATF_CHECK_EQ(a[i].hai_end, b[i].hai_end);
		ATF_CHECK_EQ(a[i].hai_class, b[i].hai_class);
	}
	ATF_REQUIRE_EQ(2, ac);
	ATF_CHECK_EQ(UINT64_C(0x1000), a[0].hai_start);
	ATF_CHECK_EQ(UINT64_C(0x5000), a[0].hai_end);

	malformed[0] = (struct hibernate_arena_interval) { 0x1000, 0x1000,
		HAIC_ELIGIBLE };
	ATF_CHECK_EQ(EINVAL,
	    hibernate_arena_normalize(malformed, 1, a, nitems(a), &ac));
	malformed[0] = (struct hibernate_arena_interval) { 0x1000, 0x2000,
		(enum hibernate_arena_interval_class)(
		    HAIC_INELIGIBLE_LIVE + 1) };
	ATF_CHECK_EQ(EINVAL,
	    hibernate_arena_normalize(malformed, 1, a, nitems(a), &ac));
	ATF_CHECK_EQ(EOVERFLOW,
	    hibernate_arena_normalize(ordered, nitems(ordered), a, 1, &ac));
}

ATF_TC_WITHOUT_HEAD(live_range_matrix);
ATF_TC_BODY(live_range_matrix, tc)
{
	struct hibernate_arena_interval intervals[8];
	size_t count;

	intervals[0] = (struct hibernate_arena_interval) { 0x1000, 0x9000,
		HAIC_ELIGIBLE };
	count = 1;
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_exclude_live(intervals, &count, nitems(intervals),
		0x1000, 0x3000));
	ATF_REQUIRE_EQ(1, count);
	ATF_CHECK_EQ(UINT64_C(0x3000), intervals[0].hai_start);

	ATF_REQUIRE_EQ(0,
	    hibernate_arena_exclude_live(intervals, &count, nitems(intervals),
		0x7000, 0x9000));
	ATF_REQUIRE_EQ(1, count);
	ATF_CHECK_EQ(UINT64_C(0x7000), intervals[0].hai_end);

	ATF_REQUIRE_EQ(0,
	    hibernate_arena_exclude_live(intervals, &count, nitems(intervals),
		0x4000, 0x5000));
	ATF_REQUIRE_EQ(2, count);
	ATF_CHECK_EQ(UINT64_C(0x4000), intervals[0].hai_end);
	ATF_CHECK_EQ(UINT64_C(0x5000), intervals[1].hai_start);
	ATF_CHECK_EQ(EINVAL,
	    hibernate_arena_exclude_live(intervals, &count, nitems(intervals),
		UINT64_MAX - 1, 0));
}

ATF_TC_WITHOUT_HEAD(selection_boundaries);
ATF_TC_BODY(selection_boundaries, tc)
{
	/*
	 * Rule version 7's required bytes for 4 GiB (hibernate.h: the
	 * private page tables plus the arena-resident identity-map backing
	 * pages and source-vector storage).
	 */
	const uint64_t required = TEST_REQUIRED_4G;
	struct hibernate_arena_interval interval;
	vm_paddr_t pa;
	vm_size_t size;

	interval = (struct hibernate_arena_interval) { 0x100000,
		0x100000 + required, HAIC_ELIGIBLE };
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_select(&interval, 1, TEST_POLICY_BYTES,
		TEST_MEMORY_BYTES, &pa, &size));
	ATF_CHECK_EQ(UINT64_C(0x100000), pa);
	ATF_CHECK_EQ(required, size);

	interval.hai_end--;
	ATF_CHECK_EQ(ENOMEM,
	    hibernate_arena_select(&interval, 1, TEST_POLICY_BYTES,
		TEST_MEMORY_BYTES, &pa, &size));

	interval = (struct hibernate_arena_interval) {
		HIBERNATE_ARENA_PHYS_LIMIT - required,
		HIBERNATE_ARENA_PHYS_LIMIT, HAIC_ELIGIBLE
	};
	ATF_CHECK_EQ(0,
	    hibernate_arena_select(&interval, 1, TEST_POLICY_BYTES,
		TEST_MEMORY_BYTES, &pa, &size));
	interval.hai_end++;
	ATF_CHECK_EQ(ENOMEM,
	    hibernate_arena_select(&interval, 1, TEST_POLICY_BYTES,
		TEST_MEMORY_BYTES, &pa, &size));

	interval = (struct hibernate_arena_interval) { 0x100000,
		0x100000 + required, HAIC_ELIGIBLE };
	ATF_CHECK_EQ(0,
	    hibernate_arena_select(&interval, 1, required, TEST_MEMORY_BYTES,
		&pa, &size));
	ATF_CHECK_EQ(0,
	    hibernate_arena_select(&interval, 1,
		required + HIBERNATE_ARENA_ALIGNMENT, TEST_MEMORY_BYTES, &pa,
		&size));
	ATF_CHECK_EQ(E2BIG,
	    hibernate_arena_select(&interval, 1,
		required - HIBERNATE_ARENA_ALIGNMENT, TEST_MEMORY_BYTES, &pa,
		&size));
	ATF_CHECK_EQ(EINVAL,
	    hibernate_arena_select(&interval, 1, 0, TEST_MEMORY_BYTES, &pa,
		&size));
	ATF_CHECK_EQ(EINVAL,
	    hibernate_arena_select(&interval, 1, required + 1,
		TEST_MEMORY_BYTES, &pa, &size));
}

ATF_TC_WITHOUT_HEAD(selection_reorder_equivalence);
ATF_TC_BODY(selection_reorder_equivalence, tc)
{
	/*
	 * Intervals sized above the rule-version-7 required bytes for 4 GiB
	 * (25,964,544; see hibernate.h's page-table budget rationale),
	 * unlike rule version 1's much smaller requirement.
	 */
	const struct hibernate_arena_interval a[] = {
		{ 0x1000000, 0x3000000, HAIC_ELIGIBLE },
		{ 0x8000000, 0xa000000, HAIC_ELIGIBLE },
	};
	const struct hibernate_arena_interval b[] = {
		{ 0x8000000, 0xa000000, HAIC_ELIGIBLE },
		{ 0x1000000, 0x3000000, HAIC_ELIGIBLE },
	};
	vm_paddr_t pa_a, pa_b;
	vm_size_t size_a, size_b;

	ATF_REQUIRE_EQ(0,
	    hibernate_arena_select(a, nitems(a), TEST_POLICY_BYTES,
		TEST_MEMORY_BYTES, &pa_a, &size_a));
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_select(b, nitems(b), TEST_POLICY_BYTES,
		TEST_MEMORY_BYTES, &pa_b, &size_b));
	ATF_CHECK_EQ(pa_a, pa_b);
	ATF_CHECK_EQ(size_a, size_b);
}

ATF_TC_WITHOUT_HEAD(both_map_accounting);
ATF_TC_BODY(both_map_accounting, tc)
{
	const vm_paddr_t phys[] = { 0x100000, 0x500000, 0x800000, 0xc00000 };
	const vm_paddr_t dump[] = { 0x100000, 0x300000, 0x400000, 0xc00000 };
	const vm_paddr_t arena_start = 0x480000;
	const vm_paddr_t arena_end = 0x4c0000;
	vm_paddr_t phys_out[8], dump_out[8];
	size_t phys_count, dump_count;
	uint64_t arena_size;

	arena_size = arena_end - arena_start;
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_split_pairs(phys, nitems(phys), arena_start,
		arena_end, phys_out, nitems(phys_out), &phys_count));
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_split_pairs(dump, nitems(dump), arena_start,
		arena_end, dump_out, nitems(dump_out), &dump_count));
	ATF_CHECK_EQ(arena_size,
	    pair_bytes(phys, nitems(phys)) - pair_bytes(phys_out, phys_count));
	ATF_CHECK_EQ(arena_size,
	    pair_bytes(dump, nitems(dump)) - pair_bytes(dump_out, dump_count));
	ATF_CHECK(!pairs_overlap(phys_out, phys_count, arena_start, arena_end));
	ATF_CHECK(!pairs_overlap(dump_out, dump_count, arena_start, arena_end));
	/* Post-split dump pairs are the PT_LOAD source seam. */
	ATF_CHECK_EQ(phys[nitems(phys) - 1],
	    phys_out[phys_count - 1]); /* Maxmem invariant. */
	ATF_CHECK_EQ(pair_bytes(phys, nitems(phys)),
	    pair_bytes(phys_out, phys_count) + arena_size);
}

ATF_TC_WITHOUT_HEAD(complete_removal_refusal);
ATF_TC_BODY(complete_removal_refusal, tc)
{
	const vm_paddr_t map[] = { 0x1000, 0x9000 };
	vm_paddr_t output[4];
	size_t count;

	ATF_REQUIRE_EQ(0,
	    hibernate_arena_split_pairs(map, nitems(map), 0x1000, 0x9000,
		output, nitems(output), &count));
	ATF_CHECK_EQ(0, count);
	ATF_CHECK_EQ(EOVERFLOW,
	    hibernate_arena_split_pairs(map, nitems(map), 0x3000, 0x5000,
		output, 2, &count));
	ATF_CHECK_EQ(EINVAL,
	    hibernate_arena_split_pairs(map, 1, 0x3000, 0x5000, output,
		nitems(output), &count));
}

ATF_TC_WITHOUT_HEAD(ownership_boundaries);
ATF_TC_BODY(ownership_boundaries, tc)
{
	struct hibernate_attempt owner = HIBERNATE_ATTEMPT_INIT;
	struct hibernate_attempt malformed = HIBERNATE_ATTEMPT_INIT;

	hibernate_arena_reset();
	ATF_CHECK_EQ(EINVAL, hibernate_arena_reserve(0, 0));
	ATF_CHECK_EQ(EINVAL, hibernate_arena_reserve(0x1001, 0x1000));
	ATF_CHECK_EQ(EINVAL, hibernate_arena_reserve(0x1000, 0x1001));
	ATF_CHECK_EQ(EOVERFLOW,
	    hibernate_arena_reserve(UINT64_MAX - UINT64_C(0xfff), 0x2000));
	ATF_CHECK_EQ(EINVAL,
	    hibernate_arena_reserve(HIBERNATE_ARENA_PHYS_LIMIT, 0x1000));
	ATF_CHECK_EQ(EINVAL, hibernate_arena_claim(NULL));
	hibernate_arena_release(NULL);
	hibernate_arena_release(&owner);

	ATF_REQUIRE_EQ(0, hibernate_arena_reserve(0x100000, 323584));
	malformed.ha_arena_start = 0x100000;
	ATF_CHECK_EQ(EINVAL, hibernate_arena_claim(&malformed));
	ATF_REQUIRE_EQ(0, hibernate_arena_claim(&owner));
	hibernate_arena_release(&owner);
	hibernate_arena_release(&owner);
	ATF_REQUIRE_EQ(0, hibernate_arena_claim(&owner));
	hibernate_arena_release(&owner);
}

/*
 * OVMF's QEMU q35 EFI map can exceed 128 descriptors.  Exercise the shared
 * normalisation storage beyond that former limit without placing the fixture
 * arrays on the test stack.
 */
#define MANY_INTERVAL_COUNT 129
static struct hibernate_arena_interval many_interval_input[MANY_INTERVAL_COUNT];
static struct hibernate_arena_interval
    many_interval_output[MANY_INTERVAL_COUNT];

ATF_TC_WITHOUT_HEAD(normalize_more_than_128_intervals);
ATF_TC_BODY(normalize_more_than_128_intervals, tc)
{
	size_t count, i;

	for (i = 0; i < nitems(many_interval_input); i++) {
		many_interval_input[i].hai_start = UINT64_C(0x1000) +
		    i * UINT64_C(0x2000);
		many_interval_input[i].hai_end =
		    many_interval_input[i].hai_start + UINT64_C(0x1000);
		many_interval_input[i].hai_class = HAIC_ELIGIBLE;
	}
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_normalize(many_interval_input,
		nitems(many_interval_input), many_interval_output,
		nitems(many_interval_output), &count));
	ATF_REQUIRE_EQ(nitems(many_interval_input), count);
	for (i = 0; i < count; i++) {
		ATF_CHECK_EQ(many_interval_input[i].hai_start,
		    many_interval_output[i].hai_start);
		ATF_CHECK_EQ(many_interval_input[i].hai_end,
		    many_interval_output[i].hai_end);
		ATF_CHECK_EQ(many_interval_input[i].hai_class,
		    many_interval_output[i].hai_class);
	}
}
#undef MANY_INTERVAL_COUNT

ATF_TC_WITHOUT_HEAD(selection_low_edge_stable);
ATF_TC_BODY(selection_low_edge_stable, tc)
{
	/*
	 * Equivalent-capacity intervals whose upper endpoint moved by 8 KiB
	 * (the observed EFI loader shift) must select the same tuple.
	 */
	struct hibernate_arena_interval a[] = {
		{ 0x1000000, 0x3000000, HAIC_ELIGIBLE },
	};
	struct hibernate_arena_interval b[] = {
		{ 0x1000000, 0x3002000, HAIC_ELIGIBLE },
	};
	vm_paddr_t pa_a, pa_b;
	vm_size_t size_a, size_b;

	ATF_REQUIRE_EQ(0,
	    hibernate_arena_select(a, nitems(a), TEST_POLICY_BYTES,
		TEST_MEMORY_BYTES, &pa_a, &size_a));
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_select(b, nitems(b), TEST_POLICY_BYTES,
		TEST_MEMORY_BYTES, &pa_b, &size_b));
	ATF_CHECK_EQ(pa_a, pa_b);
	ATF_CHECK_EQ(size_a, size_b);
	ATF_CHECK_EQ(UINT64_C(0x1000000), pa_a);
}

ATF_TC_WITHOUT_HEAD(selection_low_edge_align);
ATF_TC_BODY(selection_low_edge_align, tc)
{
	struct hibernate_arena_interval interval = {
		0x1001800, 0x3000000, HAIC_ELIGIBLE
	};
	vm_paddr_t pa;
	vm_size_t size;

	ATF_REQUIRE_EQ(0,
	    hibernate_arena_select(&interval, 1, TEST_POLICY_BYTES,
		TEST_MEMORY_BYTES, &pa, &size));
	ATF_CHECK_EQ(UINT64_C(0x1002000), pa);
}

ATF_TC_WITHOUT_HEAD(selection_low_edge_overflow);
ATF_TC_BODY(selection_low_edge_overflow, tc)
{
	struct hibernate_arena_interval interval = {
		UINT64_MAX - UINT64_C(0x800), UINT64_MAX, HAIC_ELIGIBLE
	};
	vm_paddr_t pa;
	vm_size_t size;

	ATF_CHECK_EQ(ENOMEM,
	    hibernate_arena_select(&interval, 1, TEST_POLICY_BYTES,
		TEST_MEMORY_BYTES, &pa, &size));
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, required_golden);
	ATF_TP_ADD_TC(tp, private_page_tables_scale);
	ATF_TP_ADD_TC(tp, capacity_ceiling);
	ATF_TP_ADD_TC(tp, policy_and_refusal_reason);
	ATF_TP_ADD_TC(tp, policy_default);
	ATF_TP_ADD_TC(tp, source_vector_storage_from_memory);
	ATF_TP_ADD_TC(tp, layout_sizing_from_arena_size);
	ATF_TP_ADD_TC(tp, source_vector_size_bounds);
	ATF_TP_ADD_TC(tp, normalize_precedence);
	ATF_TP_ADD_TC(tp, live_exclusion);
	ATF_TP_ADD_TC(tp, selection_highest);
	ATF_TP_ADD_TC(tp, selection_low_edge_stable);
	ATF_TP_ADD_TC(tp, selection_low_edge_align);
	ATF_TP_ADD_TC(tp, selection_low_edge_overflow);
	ATF_TP_ADD_TC(tp, split_five_cases);
	ATF_TP_ADD_TC(tp, ownership);
	ATF_TP_ADD_TC(tp, normalize_matrix);
	ATF_TP_ADD_TC(tp, live_range_matrix);
	ATF_TP_ADD_TC(tp, selection_boundaries);
	ATF_TP_ADD_TC(tp, selection_reorder_equivalence);
	ATF_TP_ADD_TC(tp, both_map_accounting);
	ATF_TP_ADD_TC(tp, complete_removal_refusal);
	ATF_TP_ADD_TC(tp, ownership_boundaries);
	ATF_TP_ADD_TC(tp, normalize_more_than_128_intervals);
	return (atf_no_error());
}
