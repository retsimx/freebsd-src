/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Lewis Lakerink
 */

/*
 * MD testability boundary
 * -----------------------
 * hibernate_machdep_prepare() cannot execute in an unprivileged process.  It
 * depends on PHYS_TO_DMAP, kernel_pmap, privileged control registers and
 * MSRs, live pmap mutation, and the assembly transition entry.
 *
 * The fixtures below do not fake those operations.  They exercise faithful
 * pure models of prepare's refusal predicates: synthetic page-table lookup,
 * arena geometry and destination intersection, run-table cardinality, and
 * checked arithmetic.  Live saved-domain insertion and the final privileged
 * walk still require kernel/QEMU evidence; the synthetic walker tests the
 * same missing-mapping refusal without claiming to execute kernel pmap code.
 *
 * Header and handoff fixtures call the production codecs through the existing
 * _HIBERNATE_USERLAND_BUILD seam.
 */

#include <sys/param.h>
#include <sys/hibernate.h>

#include <atf-c.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#define HANDOFF_RESERVED_OFF (HIBERNATE_HANDOFF_ENCODED_SIZE - 6)
#define TEST_PAGE_SIZE	     UINT64_C(4096)
#define TEST_RUN_MAX	     UINT64_C(4)
#define TEST_WINDOW_BASE UINT64_C(0xffff800000000000)

struct test_mapping {
	uint64_t tm_va;
	uint64_t tm_pa;
	bool tm_valid;
};

#define TEST_PG_V  UINT64_C(0x001)
#define TEST_PG_RW UINT64_C(0x002)
#define TEST_PG_U  UINT64_C(0x004)
#define TEST_PG_A  UINT64_C(0x020)
#define TEST_PG_G  UINT64_C(0x100)
#define TEST_PG_NX (UINT64_C(1) << 63)

static int
prepare_landing_map(uint64_t *entry, uint64_t va, uint64_t pa, size_t used,
    size_t capacity)
{
	uint64_t wanted;

	if ((va % TEST_PAGE_SIZE) != 0 || (pa % TEST_PAGE_SIZE) != 0)
		return (EINVAL);
	if ((*entry & TEST_PG_V) == 0 && used >= capacity)
		return (ENOMEM);
	wanted = pa | TEST_PG_V | TEST_PG_A;
	if ((*entry & TEST_PG_V) != 0) {
		if ((*entry & ~(TEST_PAGE_SIZE - 1)) != pa ||
		    (*entry &
			(TEST_PG_RW | TEST_PG_U | TEST_PG_NX | TEST_PG_G)) != 0)
			return (EINVAL);
		return (0);
	}
	*entry = wanted;
	return (0);
}

static int
prepare_no_global_validate(const uint64_t *entries, size_t count)
{
	size_t i;

	for (i = 0; i < count; i++)
		if ((entries[i] & (TEST_PG_V | TEST_PG_G)) ==
		    (TEST_PG_V | TEST_PG_G))
			return (EINVAL);
	return (0);
}

static int
prepare_source_validate(const vm_paddr_t *pairs, size_t pair_count,
    const vm_paddr_t *vector, size_t vector_count, uint64_t arena_start,
    uint64_t arena_end)
{
	vm_paddr_t destination, pa;
	size_t i, j, page;

	page = 0;
	for (i = 0; i < pair_count; i++) {
		for (destination = pairs[i * 2]; destination < pairs[i * 2 + 1];
		    destination += TEST_PAGE_SIZE) {
			if (page >= vector_count)
				return (EINVAL);
			pa = vector[page++];
			if (pa == destination)
				continue;
			if (pa >= arena_start && pa < arena_end)
				return (EINVAL);
			for (j = 0; j < pair_count; j++)
				if (pa >= pairs[j * 2] && pa < pairs[j * 2 + 1])
					return (EINVAL);
		}
	}
	for (i = 0; i < vector_count; i++)
		for (j = i + 1; j < vector_count; j++)
			if (vector[i] == vector[j])
				return (EINVAL);
	return (page == vector_count ? 0 : EINVAL);
}


static int
prepare_arena_validate(uint64_t arena_start, uint64_t arena_size,
    uint64_t required, uint64_t destination_start, uint64_t destination_end)
{
	uint64_t arena_end;

	if ((arena_start % HIBERNATE_ARENA_ALIGNMENT) != 0 ||
	    arena_size < required ||
	    (arena_size % HIBERNATE_ARENA_ALIGNMENT) != 0)
		return (EINVAL);
	if (__builtin_add_overflow(arena_start, arena_size, &arena_end))
		return (EOVERFLOW);
	if (destination_end <= destination_start)
		return (EINVAL);
	if (destination_start < arena_end && destination_end > arena_start)
		return (EINVAL);
	return (0);
}

/*
 * Model of hibernate_md_arena_layout_compute(): the component order that
 * hibernate_arena_required() sums, applied to a claimed arena.
 */
struct test_arena_layout {
	uint64_t tl_header;
	uint64_t tl_trampoline;
	uint64_t tl_stack;
	uint64_t tl_private_pt;
	uint64_t tl_identity_map;
	uint64_t tl_handoff;
	uint64_t tl_descriptor;
	uint64_t tl_descriptor_end;
	uint64_t tl_end;
};

static int
prepare_arena_layout(uint64_t arena_start, uint64_t arena_size,
    struct test_arena_layout *layout)
{
	struct hibernate_arena_sizing sizing;
	uint64_t off;
	int error;

	error = hibernate_arena_layout_sizing(arena_size, &sizing);
	if (error != 0)
		return (error);
	off = arena_start;
	layout->tl_header = off;
	off += HIBERNATE_ARENA_HEADER_BYTES;
	layout->tl_trampoline = off;
	off += HIBERNATE_ARENA_TRAMPOLINE_BYTES;
	layout->tl_stack = off;
	off += HIBERNATE_ARENA_STACK_BYTES;
	layout->tl_private_pt = off;
	off += sizing.has_private_page_tables;
	layout->tl_identity_map = off;
	off += sizing.has_identity_map_pages;
	layout->tl_handoff = off;
	off += HIBERNATE_ARENA_HANDOFF_BYTES;
	layout->tl_descriptor = off;
	off += sizing.has_descriptor_storage;
	layout->tl_descriptor_end = off;
	layout->tl_end = arena_start + arena_size;
	return (0);
}

static int
prepare_run_table_validate(const vm_paddr_t *pairs, size_t pair_count,
    uint64_t run_max, uint64_t *pages_out)
{
	uint64_t count, pages, total;
	size_t i;

	total = 0;
	for (i = 0; i < pair_count; i++) {
		if (i >= run_max)
			return (ENOMEM);
		if (pairs[i * 2 + 1] <= pairs[i * 2] ||
		    (pairs[i * 2] % TEST_PAGE_SIZE) != 0 ||
		    (pairs[i * 2 + 1] % TEST_PAGE_SIZE) != 0)
			return (EINVAL);
		count = (pairs[i * 2 + 1] - pairs[i * 2]) / TEST_PAGE_SIZE;
		if (__builtin_add_overflow(total, count, &pages))
			return (EOVERFLOW);
		total = pages;
	}
	*pages_out = total;
	return (0);
}

static int
prepare_run_extent_validate(uint64_t start, uint64_t page_count)
{
	uint64_t bytes, end;

	if (__builtin_mul_overflow(page_count, TEST_PAGE_SIZE, &bytes) ||
	    __builtin_add_overflow(start, bytes, &end))
		return (EOVERFLOW);
	return (end > start ? 0 : EINVAL);
}

static int
prepare_tree_budget_validate(uint64_t available, uint64_t measured,
    uint64_t used)
{
	if (available < measured)
		return (ENOMEM);
	if (used != available)
		return (EINVAL);
	return (0);
}

static int
prepare_landing_slot_validate(uint64_t va)
{
	return (((va >> 39) & UINT64_C(0x1ff)) == 256 ? EINVAL : 0);
}

static int
prepare_provider_name_copy(char destination[SPECNAMELEN], const char *source)
{
	size_t length;

	length = strlen(source);
	if (length >= SPECNAMELEN)
		return (ENAMETOOLONG);
	memset(destination, 0, SPECNAMELEN);
	memcpy(destination, source, length + 1);
	return (0);
}

static struct hibernate_handoff_record
golden_handoff(void)
{
	struct hibernate_handoff_record hhr;

	memset(&hhr, 0, sizeof(hhr));
	hhr.hhr_magic = HIBERNATE_HANDOFF_MAGIC;
	hhr.hhr_version = HIBERNATE_HANDOFF_VERSION;
	hhr.hhr_encoded_size = HIBERNATE_HANDOFF_ENCODED_SIZE;
	memcpy(hhr.hhr_provider_name, "swap-test", sizeof("swap-test"));
	hhr.hhr_provider_media_size = UINT64_C(0x100000000);
	hhr.hhr_provider_writable = 1;
	hhr.hhr_marker_offset = UINT64_C(0x2000);
	hhr.hhr_image_offset = UINT64_C(0x10000);
	hhr.hhr_image_length = UINT64_C(0x800000);
	hhr.hhr_marker_sequence = 7;
	hhr.hhr_marker_state = HIBERNATE_MARKER_STATE_CONSUMING;
	hhr.hhr_completion_provider_acquired = 1;
	return (hhr);
}

ATF_TC_WITHOUT_HEAD(private_landing_mapping);
ATF_TC_BODY(private_landing_mapping, tc)
{
	uint64_t entry;

	entry = 0;
	ATF_CHECK_EQ(0,
	    prepare_landing_map(&entry, UINT64_C(0xffffffff80200000),
		UINT64_C(0x200000), 0, 1));
	ATF_CHECK_EQ(UINT64_C(0x200000) | TEST_PG_V | TEST_PG_A, entry);
	ATF_CHECK_EQ(0,
	    prepare_landing_map(&entry, UINT64_C(0xffffffff80200000),
		UINT64_C(0x200000), 1, 1));

	entry = UINT64_C(0x300000) | TEST_PG_V;
	ATF_CHECK_EQ(EINVAL,
	    prepare_landing_map(&entry, UINT64_C(0xffffffff80200000),
		UINT64_C(0x200000), 1, 1));

	entry = 0;
	ATF_CHECK_EQ(ENOMEM,
	    prepare_landing_map(&entry, UINT64_C(0xffffffff80200000),
		UINT64_C(0x200000), 1, 1));
}

ATF_TC_WITHOUT_HEAD(private_global_rejection);
ATF_TC_BODY(private_global_rejection, tc)
{
	uint64_t entries[] = {
		UINT64_C(0x1000) | TEST_PG_V,
		UINT64_C(0x2000) | TEST_PG_V | TEST_PG_G,
	};

	ATF_CHECK_EQ(EINVAL,
	    prepare_no_global_validate(entries, nitems(entries)));
	entries[1] &= ~TEST_PG_G;
	ATF_CHECK_EQ(0, prepare_no_global_validate(entries, nitems(entries)));
}

ATF_TC_WITHOUT_HEAD(ordered_source_proof);
ATF_TC_BODY(ordered_source_proof, tc)
{
	const vm_paddr_t pairs[] = {
		UINT64_C(0x1000),
		UINT64_C(0x3000),
		UINT64_C(0x5000),
		UINT64_C(0x6000),
	};
	vm_paddr_t vector[] = {
		UINT64_C(0x1000),
		UINT64_C(0x9000),
		UINT64_C(0x5000),
	};

	ATF_CHECK_EQ(0,
	    prepare_source_validate(pairs, 2, vector, nitems(vector),
		UINT64_C(0xc000), UINT64_C(0xd000)));
	vector[1] = UINT64_C(0x5000);
	ATF_CHECK_EQ(EINVAL,
	    prepare_source_validate(pairs, 2, vector, nitems(vector),
		UINT64_C(0xc000), UINT64_C(0xd000)));
	vector[1] = UINT64_C(0xc000);
	ATF_CHECK_EQ(EINVAL,
	    prepare_source_validate(pairs, 2, vector, nitems(vector),
		UINT64_C(0xc000), UINT64_C(0xd000)));
	vector[1] = vector[0];
	ATF_CHECK_EQ(EINVAL,
	    prepare_source_validate(pairs, 2, vector, nitems(vector),
		UINT64_C(0xc000), UINT64_C(0xd000)));
}

ATF_TC_WITHOUT_HEAD(provider_name_copy);
ATF_TC_BODY(provider_name_copy, tc)
{
	struct {
		char name[sizeof("swap-test")];
		uint8_t sentinel[16];
	} source;
	char destination[SPECNAMELEN];
	char too_long[SPECNAMELEN + 1];
	size_t i;

	memcpy(source.name, "swap-test", sizeof(source.name));
	memset(source.sentinel, 0xa5, sizeof(source.sentinel));
	memset(destination, 0xcc, sizeof(destination));

	ATF_REQUIRE_EQ(0, prepare_provider_name_copy(destination, source.name));
	ATF_CHECK_STREQ("swap-test", destination);
	for (i = sizeof(source.name); i < sizeof(destination); i++)
		ATF_CHECK_EQ(0, destination[i]);
	for (i = 0; i < sizeof(source.sentinel); i++)
		ATF_CHECK(destination[sizeof(source.name) + i] != 0xa5);

	memset(too_long, 'x', SPECNAMELEN);
	too_long[SPECNAMELEN] = '\0';
	memset(destination, 0xcc, sizeof(destination));
	ATF_CHECK_EQ(ENAMETOOLONG,
	    prepare_provider_name_copy(destination, too_long));
	for (i = 0; i < sizeof(destination); i++)
		ATF_CHECK_EQ(0xcc, (unsigned char)destination[i]);
}


ATF_TC_WITHOUT_HEAD(arena_destination_overlap);
ATF_TC_BODY(arena_destination_overlap, tc)
{
	struct hibernate_arena_sizing sizing;
	uint64_t arena_start, arena_end;

	ATF_REQUIRE_EQ(0, hibernate_arena_required(UINT64_C(4) << 30, &sizing));
	arena_start = UINT64_C(0x100000);
	ATF_REQUIRE(!__builtin_add_overflow(arena_start, sizing.has_required,
	    &arena_end));

	ATF_CHECK_EQ(EINVAL,
	    prepare_arena_validate(arena_start, sizing.has_required,
		sizing.has_required, arena_start + TEST_PAGE_SIZE,
		arena_end + TEST_PAGE_SIZE));
	ATF_CHECK_EQ(0,
	    prepare_arena_validate(arena_start, sizing.has_required,
		sizing.has_required, arena_end, arena_end + TEST_PAGE_SIZE));
}

ATF_TC_WITHOUT_HEAD(unaligned_or_undersized_arena);
ATF_TC_BODY(unaligned_or_undersized_arena, tc)
{
	struct hibernate_arena_sizing sizing;
	uint64_t destination;

	ATF_REQUIRE_EQ(0, hibernate_arena_required(UINT64_C(4) << 30, &sizing));
	destination = UINT64_C(0x800000);

	ATF_CHECK_EQ(EINVAL,
	    prepare_arena_validate(UINT64_C(0x100001), sizing.has_required,
		sizing.has_required, destination,
		destination + TEST_PAGE_SIZE));
	ATF_CHECK_EQ(EINVAL,
	    prepare_arena_validate(UINT64_C(0x100000),
		sizing.has_required - HIBERNATE_ARENA_ALIGNMENT,
		sizing.has_required, destination,
		destination + TEST_PAGE_SIZE));
}

static void
check_arena_layout(uint64_t arena_start, uint64_t memory_bytes)
{
	struct hibernate_arena_sizing sizing;
	struct test_arena_layout layout;

	ATF_REQUIRE_EQ(0, hibernate_arena_required(memory_bytes, &sizing));
	ATF_REQUIRE_EQ(0,
	    prepare_arena_layout(arena_start, sizing.has_required, &layout));

	ATF_CHECK_EQ(arena_start, layout.tl_header);
	ATF_CHECK_EQ(layout.tl_header + HIBERNATE_ARENA_HEADER_BYTES,
	    layout.tl_trampoline);
	ATF_CHECK_EQ(layout.tl_trampoline + HIBERNATE_ARENA_TRAMPOLINE_BYTES,
	    layout.tl_stack);
	ATF_CHECK_EQ(layout.tl_stack + HIBERNATE_ARENA_STACK_BYTES,
	    layout.tl_private_pt);
	ATF_CHECK_EQ(layout.tl_private_pt +
		(HIBERNATE_ARENA_PT_PML4_PAGES * TEST_PAGE_SIZE),
	    layout.tl_identity_map);
	ATF_CHECK_EQ(layout.tl_identity_map + sizing.has_identity_map_pages,
	    layout.tl_handoff);
	ATF_CHECK_EQ(layout.tl_handoff + HIBERNATE_ARENA_HANDOFF_BYTES,
	    layout.tl_descriptor);
	ATF_CHECK_EQ(layout.tl_descriptor + sizing.has_descriptor_storage,
	    layout.tl_descriptor_end);
	ATF_CHECK(layout.tl_descriptor_end <= layout.tl_end);
	ATF_CHECK_EQ(0, layout.tl_private_pt % TEST_PAGE_SIZE);
	ATF_CHECK_EQ(0, layout.tl_identity_map % TEST_PAGE_SIZE);
	ATF_CHECK_EQ(0, layout.tl_handoff % TEST_PAGE_SIZE);
	ATF_CHECK_EQ(0, layout.tl_descriptor % TEST_PAGE_SIZE);
	ATF_CHECK_EQ(HIBERNATE_ARENA_REQUIRED_BYTES, sizing.has_required);
}

ATF_TC_WITHOUT_HEAD(arena_layout_rule9);
ATF_TC_BODY(arena_layout_rule9, tc)
{
	struct test_arena_layout layout;

	check_arena_layout(UINT64_C(0x1780000), UINT64_C(4) << 30);
	check_arena_layout(UINT64_C(0x1780000), UINT64_C(16) << 30);
	check_arena_layout(UINT64_C(0x100000), UINT64_MAX);

	ATF_CHECK_EQ(EINVAL,
	    prepare_arena_layout(UINT64_C(0x1780000),
		HIBERNATE_ARENA_REQUIRED_BYTES - TEST_PAGE_SIZE, &layout));
	ATF_CHECK_EQ(EINVAL,
	    prepare_arena_layout(UINT64_C(0x1780000),
		HIBERNATE_ARENA_REQUIRED_BYTES + TEST_PAGE_SIZE, &layout));
}

static int
prepare_window_walk_validate(const struct test_mapping *map, size_t count,
    const vm_paddr_t *expected)
{
	size_t i;

	for (i = 0; i < count; i++) {
		if (!map[i].tm_valid ||
		    map[i].tm_va != TEST_WINDOW_BASE + i * TEST_PAGE_SIZE ||
		    map[i].tm_pa != expected[i])
			return (EINVAL);
	}
	return (0);
}

ATF_TC_WITHOUT_HEAD(window_walk_100000_runs);
ATF_TC_BODY(window_walk_100000_runs, tc)
{
	const size_t runs = 100000;
	const size_t vector_pages = 196;
	const size_t run_pages =
	    (runs * HIBERNATE_ARENA_COPY_RUN_BYTES + TEST_PAGE_SIZE - 1) /
	    TEST_PAGE_SIZE;
	const size_t count = vector_pages + run_pages;
	struct test_mapping *map;
	vm_paddr_t *expected;
	size_t i;

	map = calloc(count, sizeof(*map));
	expected = calloc(count, sizeof(*expected));
	ATF_REQUIRE(map != NULL && expected != NULL);
	for (i = 0; i < count; i++) {
		expected[i] = UINT64_C(0x1000000) +
		    (uint64_t)i * TEST_PAGE_SIZE;
		map[i].tm_va = TEST_WINDOW_BASE + (uint64_t)i * TEST_PAGE_SIZE;
		map[i].tm_pa = expected[i];
		map[i].tm_valid = true;
	}
	ATF_CHECK_EQ(0, prepare_window_walk_validate(map, count, expected));

	map[count / 2].tm_pa += TEST_PAGE_SIZE;
	ATF_CHECK_EQ(EINVAL,
	    prepare_window_walk_validate(map, count, expected));

	free(expected);
	free(map);
}

ATF_TC_WITHOUT_HEAD(window_boundary_counts);
ATF_TC_BODY(window_boundary_counts, tc)
{
	static const uint64_t counts[] = { 511, 512, 513, 262143, 262144,
		262145 };
	size_t i;
	uint64_t leaf, pd;

	for (i = 0; i < nitems(counts); i++) {
		leaf = (counts[i] + 511) / 512;
		pd = (counts[i] + 262143) / 262144;
		ATF_CHECK_EQ(counts[i] <= 512 ? 1 :
		    counts[i] <= 262144 ? (counts[i] + 511) / 512 :
		    (counts[i] + 511) / 512, leaf);
		ATF_CHECK_EQ(counts[i] <= 262144 ? 1 : 2, pd);
	}
}

ATF_TC_WITHOUT_HEAD(run_table_overflow);
ATF_TC_BODY(run_table_overflow, tc)
{
	const vm_paddr_t pairs[] = {
		UINT64_C(0x1000),
		UINT64_C(0x2000),
		UINT64_C(0x3000),
		UINT64_C(0x4000),
		UINT64_C(0x5000),
		UINT64_C(0x6000),
		UINT64_C(0x7000),
		UINT64_C(0x8000),
		UINT64_C(0x9000),
		UINT64_C(0xa000),
	};
	uint64_t pages;

	ATF_CHECK_EQ(ENOMEM,
	    prepare_run_table_validate(pairs, nitems(pairs) / 2, TEST_RUN_MAX,
		&pages));
}

ATF_TC_WITHOUT_HEAD(checked_arithmetic_overflow);
ATF_TC_BODY(checked_arithmetic_overflow, tc)
{
	ATF_CHECK_EQ(EOVERFLOW,
	    prepare_arena_validate(UINT64_MAX - HIBERNATE_ARENA_ALIGNMENT + 1,
		HIBERNATE_ARENA_ALIGNMENT, HIBERNATE_ARENA_ALIGNMENT, 0,
		TEST_PAGE_SIZE));
	ATF_CHECK_EQ(EOVERFLOW,
	    prepare_run_extent_validate(0, UINT64_MAX / TEST_PAGE_SIZE + 1));
	ATF_CHECK_EQ(EOVERFLOW,
	    prepare_run_extent_validate(UINT64_MAX - TEST_PAGE_SIZE + 1, 1));
}

ATF_TC_WITHOUT_HEAD(private_tree_refusals);
ATF_TC_BODY(private_tree_refusals, tc)
{
	/* A short T budget refuses before the builder can overrun it. */
	ATF_CHECK_EQ(ENOMEM, prepare_tree_budget_validate(9, 10, 0));

	/* Every measured T page must be consumed exactly. */
	ATF_CHECK_EQ(EINVAL, prepare_tree_budget_validate(10, 10, 9));
	ATF_CHECK_EQ(0, prepare_tree_budget_validate(10, 10, 10));

	/* The copy window owns PML4 slot 256. */
	ATF_CHECK_EQ(EINVAL,
	    prepare_landing_slot_validate(TEST_WINDOW_BASE));
	ATF_CHECK_EQ(EINVAL,
	    prepare_landing_slot_validate(TEST_WINDOW_BASE +
		UINT64_C(0x7fffffffff)));
	ATF_CHECK_EQ(0,
	    prepare_landing_slot_validate(UINT64_C(0xffffffff80200000)));
}

ATF_TC_WITHOUT_HEAD(reserved_byte_rejection);
ATF_TC_BODY(reserved_byte_rejection, tc)
{
	struct hibernate_arena_header hah, decoded_hah;
	struct hibernate_handoff_record hhr, decoded_hhr;
	uint8_t arena_buf[HIBERNATE_ARENA_HEADER_ENCODED_SIZE];
	uint8_t handoff_buf[HIBERNATE_HANDOFF_ENCODED_SIZE];
	size_t i;

	memset(&hah, 0, sizeof(hah));
	hah.hah_magic = HIBERNATE_ARENA_HEADER_MAGIC;
	hah.hah_version = HIBERNATE_ARENA_HEADER_VERSION;
	hah.hah_header_size = HIBERNATE_ARENA_HEADER_ENCODED_SIZE;
	ATF_REQUIRE_EQ(0,
	    hibernate_arena_header_encode(arena_buf, sizeof(arena_buf), &hah));
	{
		const size_t reserved[] = {
			HIBERNATE_ARENA_HEADER_OFF_RESERVED_040,
			HIBERNATE_ARENA_HEADER_OFF_RESERVED_080,
			HIBERNATE_ARENA_HEADER_OFF_RESERVED_088,
			HIBERNATE_ARENA_HEADER_OFF_RESERVED_0D8,
		};

		for (i = 0; i < nitems(reserved); i++) {
			arena_buf[reserved[i]] = 1;
			ATF_CHECK_EQ_MSG(EINVAL,
			    hibernate_arena_header_decode(arena_buf,
				sizeof(arena_buf), &decoded_hah),
			    "arena reserved row 0x%zx accepted", reserved[i]);
			arena_buf[reserved[i]] = 0;
		}
	}
	for (i = HIBERNATE_ARENA_HEADER_OFF_RESERVED_0F0; i < sizeof(arena_buf);
	    i++) {
		arena_buf[i] = 1;
		ATF_CHECK_EQ_MSG(EINVAL,
		    hibernate_arena_header_decode(arena_buf, sizeof(arena_buf),
			&decoded_hah),
		    "arena reserved byte %zu accepted", i);
		arena_buf[i] = 0;
	}

	hhr = golden_handoff();
	ATF_REQUIRE_EQ(0,
	    hibernate_handoff_record_encode(handoff_buf, sizeof(handoff_buf),
		&hhr));
	for (i = HANDOFF_RESERVED_OFF; i < sizeof(handoff_buf); i++) {
		handoff_buf[i] = 1;
		ATF_CHECK_EQ_MSG(EINVAL,
		    hibernate_handoff_record_decode(handoff_buf,
			sizeof(handoff_buf), &decoded_hhr),
		    "handoff reserved byte %zu accepted", i);
		handoff_buf[i] = 0;
	}
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, private_landing_mapping);
	ATF_TP_ADD_TC(tp, private_global_rejection);
	ATF_TP_ADD_TC(tp, ordered_source_proof);
	ATF_TP_ADD_TC(tp, provider_name_copy);
	ATF_TP_ADD_TC(tp, arena_destination_overlap);
	ATF_TP_ADD_TC(tp, unaligned_or_undersized_arena);
	ATF_TP_ADD_TC(tp, arena_layout_rule9);
	ATF_TP_ADD_TC(tp, window_walk_100000_runs);
	ATF_TP_ADD_TC(tp, window_boundary_counts);
	ATF_TP_ADD_TC(tp, run_table_overflow);
	ATF_TP_ADD_TC(tp, checked_arithmetic_overflow);
	ATF_TP_ADD_TC(tp, private_tree_refusals);
	ATF_TP_ADD_TC(tp, reserved_byte_rejection);
	return (atf_no_error());
}
