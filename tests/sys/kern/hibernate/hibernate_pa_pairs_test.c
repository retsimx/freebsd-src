/*
 * Copyright (c) 2026 Lewis Lakerink <lewis@retsim.com>
 * Copyright (c) 2026 Swinburne University of Technology
 *
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * ATF tests for the normalized physical-address pair-array predicates
 * in sys/kern/subr_hibernate.c: the dump_avail-shaped [start, end)
 * pair lists with a zero terminator that the save and restore paths
 * validate and measure.
 */

#include <sys/param.h>
#include <sys/errno.h>
#include <sys/hibernate.h>

#include <atf-c.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

ATF_TC_WITHOUT_HEAD(pa_pairs_valid_and_bytes);
ATF_TC_BODY(pa_pairs_valid_and_bytes, tc)
{
	static const vm_paddr_t pairs[] = { UINT64_C(0x400000),
		UINT64_C(0x404000), UINT64_C(0x408000), UINT64_C(0x40e000), 0,
		0 };
	static const vm_paddr_t adjacent[] = { UINT64_C(0x400000),
		UINT64_C(0x404000), UINT64_C(0x404000), UINT64_C(0x408000), 0,
		0 };
	static const vm_paddr_t empty[] = { 0, 0 };
	static const vm_paddr_t reversed[] = { UINT64_C(0x402000),
		UINT64_C(0x400000), 0, 0 };
	static const vm_paddr_t overlap[] = { UINT64_C(0x400000),
		UINT64_C(0x408000), UINT64_C(0x404000), UINT64_C(0x40c000), 0,
		0 };
	static const vm_paddr_t unaligned[] = { UINT64_C(0x400001),
		UINT64_C(0x404000), 0, 0 };
	static const vm_paddr_t unterminated[] = { UINT64_C(0x400000),
		UINT64_C(0x404000) };
	uint64_t bytes;

	ATF_CHECK(hibernate_pa_pairs_valid(pairs, nitems(pairs)));
	ATF_REQUIRE_EQ(0,
	    hibernate_pa_pairs_bytes(pairs, nitems(pairs), &bytes));
	ATF_CHECK_EQ(UINT64_C(0xa000), bytes);

	/* Adjacent pairs are valid and measure as one span. */
	ATF_CHECK(hibernate_pa_pairs_valid(adjacent, nitems(adjacent)));
	ATF_REQUIRE_EQ(0,
	    hibernate_pa_pairs_bytes(adjacent, nitems(adjacent), &bytes));
	ATF_CHECK_EQ(UINT64_C(0x8000), bytes);

	/* The empty map is a single terminated zero pair. */
	ATF_CHECK(hibernate_pa_pairs_valid(empty, nitems(empty)));
	ATF_REQUIRE_EQ(0,
	    hibernate_pa_pairs_bytes(empty, nitems(empty), &bytes));
	ATF_CHECK_EQ(0, bytes);

	ATF_CHECK(!hibernate_pa_pairs_valid(reversed, nitems(reversed)));
	ATF_CHECK(!hibernate_pa_pairs_valid(overlap, nitems(overlap)));
	ATF_CHECK(!hibernate_pa_pairs_valid(unaligned, nitems(unaligned)));
	ATF_CHECK(
	    !hibernate_pa_pairs_valid(unterminated, nitems(unterminated)));
	ATF_CHECK(!hibernate_pa_pairs_valid(NULL, 2));
	ATF_CHECK(!hibernate_pa_pairs_valid(pairs, 3));
	ATF_CHECK_EQ(EINVAL,
	    hibernate_pa_pairs_bytes(reversed, nitems(reversed), &bytes));
	ATF_CHECK_EQ(EINVAL,
	    hibernate_pa_pairs_bytes(pairs, nitems(pairs), NULL));
}

ATF_TC_WITHOUT_HEAD(pa_pairs_contains);
ATF_TC_BODY(pa_pairs_contains, tc)
{
	static const vm_paddr_t adjacent[] = { UINT64_C(0x400000),
		UINT64_C(0x404000), UINT64_C(0x404000), UINT64_C(0x408000), 0,
		0 };
	static const vm_paddr_t gapped[] = { UINT64_C(0x400000),
		UINT64_C(0x404000), UINT64_C(0x406000), UINT64_C(0x40a000), 0,
		0 };
	static const vm_paddr_t overflow_shape[] = {
		UINT64_MAX - HIB_PAGE_SIZE + 1, 0
	};

	/* Containment may span adjacent pairs. */
	ATF_CHECK(hibernate_pa_pairs_contains(adjacent, nitems(adjacent),
	    UINT64_C(0x402000), UINT64_C(0x406000)));
	ATF_CHECK(hibernate_pa_pairs_contains(adjacent, nitems(adjacent),
	    UINT64_C(0x400000), UINT64_C(0x408000)));

	/* A range crossing a gap, or outside the map, is not contained. */
	ATF_CHECK(!hibernate_pa_pairs_contains(gapped, nitems(gapped),
	    UINT64_C(0x402000), UINT64_C(0x408000)));
	ATF_CHECK(!hibernate_pa_pairs_contains(gapped, nitems(gapped),
	    UINT64_C(0x500000), UINT64_C(0x502000)));
	ATF_CHECK(!hibernate_pa_pairs_contains(overflow_shape,
	    nitems(overflow_shape), UINT64_MAX - HIB_PAGE_SIZE + 1, 0));

	/* An odd entry count cannot name whole pairs. */
	ATF_CHECK(!hibernate_pa_pairs_contains(gapped, 3,
	    UINT64_C(0x400000), UINT64_C(0x404000)));
	ATF_CHECK(!hibernate_pa_pairs_contains(adjacent,
	    nitems(adjacent) - 1, UINT64_C(0x400000), UINT64_C(0x408000)));

	ATF_CHECK(!hibernate_pa_pairs_contains(NULL, 2, 0x1000, 0x2000));
	ATF_CHECK(!hibernate_pa_pairs_contains(gapped, nitems(gapped),
	    UINT64_C(0x402000), UINT64_C(0x402000)));
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, pa_pairs_valid_and_bytes);
	ATF_TP_ADD_TC(tp, pa_pairs_contains);
	return (atf_no_error());
}
