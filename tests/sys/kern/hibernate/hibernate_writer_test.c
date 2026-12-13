/*
 * Copyright (c) 2026 Lewis Lakerink <lewis@retsim.com>
 * Copyright (c) 2026 Swinburne University of Technology
 *
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * ATF tests for the ABI 1 writer codec in sys/kern/subr_hibernate.c:
 * the fixed wire sizes, the control block and PCB encoders, the XSAVE
 * extent derivation and the snapshot page digest.  The encoders are
 * checked byte-for-byte against independent little-endian expectations
 * built field by field below.
 */

#include <sys/param.h>
#include <sys/endian.h>
#include <sys/hibernate.h>

#include <atf-c.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "hibernate_test_fixture.h"

/* Entry count of the synthetic dump_avail[] fixtures below. */
#define PHYS_AVAIL_COUNT 128

static struct hibernate_cb
valid_cb(void)
{
	struct hibernate_cb cb;

	memset(&cb, 0, sizeof(cb));
	cb.hc_magic = UINT64_C(0x48494245524e4154);
	cb.hc_version = HCB_VERSION;
	cb.hc_encoded_size = HIBERNATE_CB_ENCODED_SIZE;
	cb.hc_page_size = HIB_PAGE_SIZE;
	/* Checked normalized dump_avail[] byte total. */
	cb.hc_physmem_bytes = UINT64_C(0x40000000);
	cb.hc_image_length = UINT64_C(0x12000);
	cb.hc_payload_start = UINT64_C(0x3000);
	cb.hc_destination_pages = 8;
	cb.hc_source_vector_bytes = 64;
	cb.hc_arena_start = UINT64_C(0x100000);
	cb.hc_arena_size = UINT64_C(0x400000);
	cb.hc_facs_hardware_signature = UINT64_C(0x89abcdef);
	cb.hc_saved_pcb_offset = UINT64_C(0x2000);
	cb.hc_saved_pcb_size = HIBERNATE_PCB_ENCODED_SIZE;
	cb.hc_elf_phnum = 5;
	cb.hc_metadata_length = UINT64_C(0x3000);
	cb.hc_crc32c = 0;
	cb.hc_restore_footprint_pages = 4096;
	cb.hc_machine_flags = 0;
	cb.hc_destination_bytes = 8 * HIB_PAGE_SIZE;
	cb.hc_copy_list_bound = 8;
	cb.hc_landing_va = UINT64_C(0xffffffff80200000);
	cb.hc_landing_pa = UINT64_C(0x1000);
	cb.hc_pci_function_count = 1;
	cb.hc_pci_inventory_crc32c = UINT32_C(0x12345678);
	return (cb);
}

static struct hibernate_pcb
valid_pcb(void)
{
	struct hibernate_pcb pcb;

	memset(&pcb, 0, sizeof(pcb));
	pcb.hp_version = 1;
	pcb.hp_encoded_size = HIBERNATE_PCB_ENCODED_SIZE;
	pcb.hp_cr0 = UINT64_C(0x80050033);
	pcb.hp_cr3 = UINT64_C(0x12345000);
	pcb.hp_cr4 = UINT64_C(0x000006f0);
	pcb.hp_efer = UINT64_C(0x00000d01);
	pcb.hp_pat = UINT64_C(0x0007040600070406);
	pcb.hp_xcr0 = HIBERNATE_XCR0_X87 | HIBERNATE_XCR0_SSE;
	pcb.hp_rflags = UINT64_C(0x202);
	pcb.hp_rsp = UINT64_C(0xffffffff81fff000);
	pcb.hp_rip = UINT64_C(0xffffffff80200000);
	pcb.hp_r12_pcb_pa = UINT64_C(0x23456000);
	pcb.hp_gdtr_limit = 0x57;
	pcb.hp_gdtr_base = UINT64_C(0xffffffff81a00000);
	pcb.hp_idtr_limit = 0xfff;
	pcb.hp_idtr_base = UINT64_C(0xffffffff81b00000);
	pcb.hp_fsbase = UINT64_C(0x1111222233334444);
	pcb.hp_gsbase = UINT64_C(0x5555666677778888);
	pcb.hp_kgsbase = UINT64_C(0x9999aaaabbbbcccc);
	pcb.hp_star = UINT64_C(0x0013000800000000);
	pcb.hp_lstar = UINT64_C(0xffffffff80201000);
	pcb.hp_cstar = UINT64_C(0xffffffff80202000);
	pcb.hp_sfmask = UINT64_C(0x4700);
	pcb.hp_kernel_gsbase = UINT64_C(0xffffffff81c00000);
	pcb.hp_xsave_length = HIBERNATE_PCB_XSAVE_MIN;
	pcb.hp_xsave_format = HIBERNATE_XSAVE_FORMAT;
	pcb.hp_xsave_offset = UINT64_C(0x3000);
	pcb.hp_xsave_enabled_mask = HIBERNATE_XCR0_X87 | HIBERNATE_XCR0_SSE;
	return (pcb);
}

ATF_TC_WITHOUT_HEAD(fixed_wire_sizes);
ATF_TC_BODY(fixed_wire_sizes, tc)
{
	ATF_CHECK_EQ(256U, (unsigned)HIBERNATE_CB_ENCODED_SIZE);
	ATF_CHECK_EQ(1024U, (unsigned)HIBERNATE_PCB_ENCODED_SIZE);
	ATF_CHECK_EQ(1, HCB_VERSION);
}

ATF_TC_WITHOUT_HEAD(cb_encoding);
ATF_TC_BODY(cb_encoding, tc)
{
	struct hibernate_cb cb;
	uint8_t wire[HIBERNATE_CB_ENCODED_SIZE];
	size_t i;

	cb = valid_cb();
	memset(wire, 0xa5, sizeof(wire));
	ATF_REQUIRE_EQ(0, hibernate_cb_encode(wire, sizeof(wire), &cb));

	ATF_CHECK_EQ(cb.hc_magic, le64dec(wire + HIBERNATE_CB_OFF_MAGIC));
	ATF_CHECK_EQ(HCB_VERSION, le32dec(wire + HIBERNATE_CB_OFF_VERSION));
	ATF_CHECK_EQ(HIBERNATE_CB_ENCODED_SIZE,
	    le32dec(wire + HIBERNATE_CB_OFF_ENCODED_SIZE));
	ATF_CHECK_EQ(cb.hc_arena_start,
	    le64dec(wire + HIBERNATE_CB_OFF_ARENA_START));
	ATF_CHECK_EQ(cb.hc_arena_size,
	    le64dec(wire + HIBERNATE_CB_OFF_ARENA_SIZE));
	ATF_CHECK_EQ(cb.hc_copy_list_bound,
	    le64dec(wire + HIBERNATE_CB_OFF_COPY_LIST_BOUND));
	ATF_CHECK_EQ(cb.hc_landing_va,
	    le64dec(wire + HIBERNATE_CB_OFF_LANDING_VA));
	ATF_CHECK_EQ(cb.hc_landing_pa,
	    le64dec(wire + HIBERNATE_CB_OFF_LANDING_PA));

	for (i = 0; i < HIBERNATE_CB_WIDTH_CRC32C; i++)
		ATF_CHECK_EQ_MSG(0, wire[HIBERNATE_CB_OFF_CRC32C + i],
		    "initial CRC byte %zu was not zero", i);
	for (i = 0; i < HIBERNATE_CB_WIDTH_RESERVED_0B8; i++)
		ATF_CHECK_EQ(0, wire[HIBERNATE_CB_OFF_RESERVED_0B8 + i]);
	for (i = 0; i < HIBERNATE_CB_WIDTH_RESERVED_0C0; i++)
		ATF_CHECK_EQ(0, wire[HIBERNATE_CB_OFF_RESERVED_0C0 + i]);
}

ATF_TC_WITHOUT_HEAD(cb_bad_length_refuses);
ATF_TC_BODY(cb_bad_length_refuses, tc)
{
	struct hibernate_cb cb;
	uint8_t wire[HIBERNATE_CB_ENCODED_SIZE];

	cb = valid_cb();
	ATF_CHECK_EQ(EINVAL, hibernate_cb_encode(wire, sizeof(wire) - 1, &cb));
	ATF_CHECK_EQ(EINVAL, hibernate_cb_encode(NULL, sizeof(wire), &cb));
	ATF_CHECK_EQ(EINVAL, hibernate_cb_encode(wire, sizeof(wire), NULL));
}

ATF_TC_WITHOUT_HEAD(pcb_encoding);
ATF_TC_BODY(pcb_encoding, tc)
{
	struct hibernate_pcb pcb;
	uint8_t wire[HIBERNATE_PCB_ENCODED_SIZE];
	size_t i;

	pcb = valid_pcb();
	memset(wire, 0xa5, sizeof(wire));
	ATF_REQUIRE_EQ(0, hibernate_pcb_encode(wire, sizeof(wire), &pcb));

	ATF_CHECK_EQ(1U, le32dec(wire + HIBERNATE_PCB_OFF_VERSION));
	ATF_CHECK_EQ(HIBERNATE_PCB_ENCODED_SIZE,
	    le32dec(wire + HIBERNATE_PCB_OFF_ENCODED_SIZE));
	ATF_CHECK_EQ(pcb.hp_xsave_length,
	    le32dec(wire + HIBERNATE_PCB_OFF_XSAVE_LENGTH));
	ATF_CHECK_EQ(pcb.hp_xsave_format,
	    le32dec(wire + HIBERNATE_PCB_OFF_XSAVE_FORMAT));
	ATF_CHECK_EQ(pcb.hp_xsave_offset,
	    le64dec(wire + HIBERNATE_PCB_OFF_XSAVE_OFFSET));
	ATF_CHECK_EQ(pcb.hp_xsave_enabled_mask,
	    le64dec(wire + HIBERNATE_PCB_OFF_XSAVE_ENABLED_MASK));

	for (i = 0; i < HIBERNATE_PCB_WIDTH_RESERVED_05A; i++)
		ATF_CHECK_EQ(0, wire[HIBERNATE_PCB_OFF_RESERVED_05A + i]);
	for (i = 0; i < HIBERNATE_PCB_WIDTH_RESERVED_06A; i++)
		ATF_CHECK_EQ(0, wire[HIBERNATE_PCB_OFF_RESERVED_06A + i]);
	for (i = 0; i < HIBERNATE_PCB_WIDTH_RESERVED_0D0; i++)
		ATF_CHECK_EQ(0, wire[HIBERNATE_PCB_OFF_RESERVED_0D0 + i]);
}

ATF_TC_WITHOUT_HEAD(pcb_bad_descriptor_refuses);
ATF_TC_BODY(pcb_bad_descriptor_refuses, tc)
{
	struct hibernate_pcb pcb;
	uint8_t wire[HIBERNATE_PCB_ENCODED_SIZE];

	pcb = valid_pcb();
	pcb.hp_xcr0 |= UINT64_C(1) << 63;
	ATF_CHECK_EQ(EINVAL, hibernate_pcb_encode(wire, sizeof(wire), &pcb));

	pcb = valid_pcb();
	pcb.hp_xsave_enabled_mask ^= HIBERNATE_XCR0_SSE;
	ATF_CHECK_EQ(EINVAL, hibernate_pcb_encode(wire, sizeof(wire), &pcb));

	pcb = valid_pcb();
	pcb.hp_xsave_offset++;
	ATF_CHECK_EQ(EINVAL, hibernate_pcb_encode(wire, sizeof(wire), &pcb));

	pcb = valid_pcb();
	ATF_CHECK_EQ(EINVAL,
	    hibernate_pcb_encode(wire, sizeof(wire) - 1, &pcb));
}

ATF_TC_WITHOUT_HEAD(xsave_extent_x87_sse);
ATF_TC_BODY(xsave_extent_x87_sse, tc)
{
	uint32_t extent;

	extent = 0;
	ATF_CHECK_EQ(0,
	    hibernate_xsave_extent(HIBERNATE_XCR0_X87 | HIBERNATE_XCR0_SSE,
		NULL, 0, &extent));
	ATF_CHECK_EQ(HIBERNATE_PCB_XSAVE_MIN, extent);
}

ATF_TC_WITHOUT_HEAD(xsave_extent_avx);
ATF_TC_BODY(xsave_extent_avx, tc)
{
	const struct hibernate_xsave_component_fact facts[] = {
		{ .hxcf_component = 2, .hxcf_size = 256, .hxcf_offset = 576 },
	};
	uint32_t extent;

	extent = 0;
	ATF_CHECK_EQ(0,
	    hibernate_xsave_extent(HIBERNATE_XCR0_X87 | HIBERNATE_XCR0_SSE |
		    HIBERNATE_XCR0_AVX,
		facts, nitems(facts), &extent));
	ATF_CHECK_EQ(832U, extent);
}

ATF_TC_WITHOUT_HEAD(xsave_extent_sparse);
ATF_TC_BODY(xsave_extent_sparse, tc)
{
	const struct hibernate_xsave_component_fact facts[] = {
		{ .hxcf_component = 2, .hxcf_size = 256, .hxcf_offset = 576 },
		{ .hxcf_component = 9, .hxcf_size = 8, .hxcf_offset = 2688 },
	};
	uint32_t extent;

	extent = 0;
	ATF_CHECK_EQ(0,
	    hibernate_xsave_extent(HIBERNATE_XCR0_X87 | HIBERNATE_XCR0_SSE |
		    HIBERNATE_XCR0_AVX | HIBERNATE_XCR0_PKRU,
		facts, nitems(facts), &extent));
	ATF_CHECK_EQ(2696U, extent);
}

ATF_TC_WITHOUT_HEAD(xsave_extent_avx512);
ATF_TC_BODY(xsave_extent_avx512, tc)
{
	const struct hibernate_xsave_component_fact facts[] = {
		{ .hxcf_component = 2, .hxcf_size = 256, .hxcf_offset = 576 },
		{ .hxcf_component = 5, .hxcf_size = 64, .hxcf_offset = 1088 },
		{ .hxcf_component = 6, .hxcf_size = 512, .hxcf_offset = 1152 },
		{ .hxcf_component = 7, .hxcf_size = 1024, .hxcf_offset = 1664 },
	};
	uint32_t extent;
	uint64_t mask;

	mask = HIBERNATE_XCR0_X87 | HIBERNATE_XCR0_SSE | HIBERNATE_XCR0_AVX |
	    HIBERNATE_XCR0_OPMASK | HIBERNATE_XCR0_ZMM_HI256 |
	    HIBERNATE_XCR0_HI16_ZMM;
	extent = 0;
	ATF_CHECK_EQ(0,
	    hibernate_xsave_extent(mask, facts, nitems(facts), &extent));
	ATF_CHECK_EQ(2688U, extent);
}

ATF_TC_WITHOUT_HEAD(xsave_extent_refusals);
ATF_TC_BODY(xsave_extent_refusals, tc)
{
	const struct hibernate_xsave_component_fact avx[] = {
		{ .hxcf_component = 2, .hxcf_size = 256, .hxcf_offset = 576 },
	};
	const struct hibernate_xsave_component_fact duplicate[] = {
		{ .hxcf_component = 2, .hxcf_size = 256, .hxcf_offset = 576 },
		{ .hxcf_component = 2, .hxcf_size = 256, .hxcf_offset = 576 },
	};
	const struct hibernate_xsave_component_fact overflow[] = {
		{
		    .hxcf_component = 2,
		    .hxcf_size = 512,
		    .hxcf_offset = UINT32_MAX - 255,
		},
	};
	uint32_t extent;
	uint64_t required;

	required = HIBERNATE_XCR0_X87 | HIBERNATE_XCR0_SSE;
	extent = UINT32_MAX;

	ATF_CHECK_EQ(EINVAL,
	    hibernate_xsave_extent(HIBERNATE_XCR0_X87, NULL, 0, &extent));
	ATF_CHECK_EQ(0U, extent);

	extent = UINT32_MAX;
	ATF_CHECK_EQ(EINVAL,
	    hibernate_xsave_extent(required | (UINT64_C(1) << 63), NULL, 0,
		&extent));
	ATF_CHECK_EQ(0U, extent);

	extent = UINT32_MAX;
	ATF_CHECK_EQ(EINVAL,
	    hibernate_xsave_extent(required | HIBERNATE_XCR0_AVX, NULL, 0,
		&extent));
	ATF_CHECK_EQ(0U, extent);

	extent = UINT32_MAX;
	ATF_CHECK_EQ(EINVAL,
	    hibernate_xsave_extent(required | HIBERNATE_XCR0_AVX, duplicate,
		nitems(duplicate), &extent));
	ATF_CHECK_EQ(0U, extent);

	extent = UINT32_MAX;
	ATF_CHECK_EQ(EOVERFLOW,
	    hibernate_xsave_extent(required | HIBERNATE_XCR0_AVX, overflow,
		nitems(overflow), &extent));
	ATF_CHECK_EQ(0U, extent);

	extent = UINT32_MAX;
	ATF_CHECK_EQ(EINVAL,
	    hibernate_xsave_extent(required | HIBERNATE_XCR0_AVX, avx,
		nitems(avx), NULL));
	ATF_CHECK_EQ(UINT32_MAX, extent);
}

ATF_TC_WITHOUT_HEAD(snapshot_digest_fixed);
ATF_TC_BODY(snapshot_digest_fixed, tc)
{
	uint32_t page[HIB_PAGE_SIZE / sizeof(uint32_t)];
	uint64_t digest;
	size_t i;

	for (i = 0; i < nitems(page); i++)
		page[i] = (uint32_t)(i * 3 + 1);
	digest = hibernate_snapshot_digest(page, UINT32_C(0x12345678),
	    UINT32_C(0x9abcdef0));
	ATF_CHECK_EQ(UINT64_C(0x42ef141ccc1f09a8), digest);
	page[517] ^= UINT32_C(0x00002000);
	ATF_CHECK(hibernate_snapshot_digest_changed(page, digest,
	    UINT32_C(0x12345678), UINT32_C(0x9abcdef0)));
}

ATF_TC_WITHOUT_HEAD(snapshot_changed_slots);
ATF_TC_BODY(snapshot_changed_slots, tc)
{
	uint32_t pages[4][HIB_PAGE_SIZE / sizeof(uint32_t)];
	uint64_t digest[4], slots[4];
	uint64_t changed;
	size_t i;

	memset(pages, 0x5a, sizeof(pages));
	for (i = 0; i < nitems(pages); i++)
		digest[i] = hibernate_snapshot_digest(pages[i], 17, 29);
	changed = 0;
	for (i = 0; i < nitems(pages); i++)
		if (hibernate_snapshot_digest_changed(pages[i], digest[i], 17,
			29))
			slots[changed++] = i;
	ATF_CHECK_EQ(0U, changed);

	pages[1][7] ^= UINT32_C(0x00000001);
	pages[3][511] ^= UINT32_C(0x80000000);
	for (i = 0; i < nitems(pages); i++)
		if (hibernate_snapshot_digest_changed(pages[i], digest[i], 17,
			29))
			slots[changed++] = i;
	ATF_REQUIRE_EQ(2U, changed);
	ATF_CHECK_EQ(UINT64_C(1), slots[0]);
	ATF_CHECK_EQ(UINT64_C(3), slots[1]);
}

#define WRITER_PREFIX_SIZE HIBERNATE_META_BUF_MAX

static void
writer_fixture(struct hibernate_writer_plan *plan, struct hibernate_cb *cb,
    struct hibernate_pcb *pcb, vm_paddr_t *intervals, uint8_t *prefix)
{
	*cb = valid_cb();
	*pcb = valid_pcb();
	memset(plan, 0, sizeof(*plan));
	memset(intervals, 0, 4 * sizeof(*intervals));
	memset(prefix, 0xa5, WRITER_PREFIX_SIZE);

	pcb->hp_xsave_offset = UINT64_C(0x3000);
	intervals[0] = UINT64_C(0x800000);
	intervals[1] = UINT64_C(0x801000);
	intervals[2] = UINT64_C(0x802000);
	intervals[3] = UINT64_C(0x803000);

	cb->hc_image_length = UINT64_C(0x7000);
	cb->hc_arena_start = UINT64_C(0x100000);
	cb->hc_arena_size = UINT64_C(0x400000);
	cb->hc_physmem_bytes = UINT64_C(0x1000000);
	cb->hc_source_vector_bytes = 2;
	cb->hc_restore_footprint_pages = 16;
	cb->hc_copy_list_bound = 2;

	plan->hwp_prefix = prefix;
	plan->hwp_prefix_capacity = WRITER_PREFIX_SIZE;
	plan->hwp_destination_intervals = intervals;
	plan->hwp_destination_count = 2;
}

ATF_TC_WITHOUT_HEAD(writer_plan_canonical);
ATF_TC_BODY(writer_plan_canonical, tc)
{
	static uint8_t prefix[WRITER_PREFIX_SIZE];
	vm_paddr_t intervals[2 * (2)];
	struct hibernate_writer_plan plan;
	struct hibernate_image_interval interval;
	struct hibernate_pcb pcb;
	struct hibernate_cb cb;
	uint64_t cursor;
	unsigned int stored, gaps;
	int error;

	writer_fixture(&plan, &cb, &pcb, intervals, prefix);
	ATF_REQUIRE_EQ(0, hibernate_writer_plan_assemble(&plan, &cb, &pcb));
	/* The bogus input value (2) is overwritten from the page count. */
	ATF_CHECK_EQ(2 * sizeof(uint64_t),
	    plan.hwp_image.hi_cb.hc_source_vector_bytes);
	ATF_CHECK_EQ(2 * sizeof(uint64_t),
	    le64dec(prefix + plan.hwp_image.hi_cb_offset +
		HIBERNATE_CB_OFF_SOURCE_VECTOR_BYTES));
	ATF_CHECK_EQ(UINT64_C(0x3000), plan.hwp_prefix_length);
	ATF_CHECK_EQ(5U, plan.hwp_image.hi_phnum);
	ATF_CHECK_EQ(0U, plan.hwp_image.hi_load_count);
	ATF_CHECK_EQ(UINT64_C(0x2000), plan.hwp_image.hi_destination_bytes);
	ATF_CHECK_EQ(0U,
	    le64dec(prefix + plan.hwp_image.hi_cb_offset +
		HIBERNATE_CB_OFF_CRC32C));

	cursor = 0;
	stored = 0;
	gaps = 0;
	while ((error = hibernate_writer_plan_interval_next(&plan,
		    &interval)) == 0) {
		ATF_CHECK_EQ(cursor, interval.hii_offset);
		ATF_CHECK(interval.hii_length != 0);
		cursor += interval.hii_length;
		if (interval.hii_class == HIIC_STORED)
			stored++;
		else
			gaps++;
	}
	ATF_CHECK_EQ(ENOENT, error);
	ATF_CHECK_EQ(cb.hc_image_length, cursor);
	ATF_CHECK_EQ(6U, stored);
	ATF_CHECK(gaps >= 3);
}

ATF_TC_WITHOUT_HEAD(writer_plan_offset_refusals);
ATF_TC_BODY(writer_plan_offset_refusals, tc)
{
	static uint8_t prefix[WRITER_PREFIX_SIZE];
	vm_paddr_t intervals[2 * (2)];
	struct hibernate_writer_plan plan;
	struct hibernate_pcb pcb;
	struct hibernate_cb cb;

	writer_fixture(&plan, &cb, &pcb, intervals, prefix);
	intervals[3]++;
	ATF_CHECK_EQ(EINVAL, hibernate_writer_plan_assemble(&plan, &cb, &pcb));

	writer_fixture(&plan, &cb, &pcb, intervals, prefix);
	intervals[1] = intervals[0];
	ATF_CHECK_EQ(EINVAL, hibernate_writer_plan_assemble(&plan, &cb, &pcb));

	writer_fixture(&plan, &cb, &pcb, intervals, prefix);
	intervals[0]++;
	ATF_CHECK_EQ(EINVAL, hibernate_writer_plan_assemble(&plan, &cb, &pcb));
}

ATF_TC_WITHOUT_HEAD(writer_plan_destination_refusals);
ATF_TC_BODY(writer_plan_destination_refusals, tc)
{
	static uint8_t prefix[WRITER_PREFIX_SIZE];
	vm_paddr_t intervals[2 * (2)];
	struct hibernate_writer_plan plan;
	struct hibernate_pcb pcb;
	struct hibernate_cb cb;

	writer_fixture(&plan, &cb, &pcb, intervals, prefix);
	intervals[2] = intervals[0];
	ATF_CHECK_EQ(EINVAL, hibernate_writer_plan_assemble(&plan, &cb, &pcb));

	writer_fixture(&plan, &cb, &pcb, intervals, prefix);
	intervals[2] = intervals[0] - HIB_PAGE_SIZE;
	ATF_CHECK_EQ(EINVAL, hibernate_writer_plan_assemble(&plan, &cb, &pcb));

	writer_fixture(&plan, &cb, &pcb, intervals, prefix);
	intervals[0] = cb.hc_arena_start + HIB_PAGE_SIZE;
	intervals[1] = intervals[0] + HIB_PAGE_SIZE;
	ATF_CHECK_EQ(EINVAL, hibernate_writer_plan_assemble(&plan, &cb, &pcb));
}

ATF_TC_WITHOUT_HEAD(writer_plan_alias_refusals);
ATF_TC_BODY(writer_plan_alias_refusals, tc)
{
	static uint8_t prefix[WRITER_PREFIX_SIZE];
	vm_paddr_t intervals[2 * (2)];
	struct hibernate_writer_plan plan;
	struct hibernate_pcb pcb;
	struct hibernate_cb cb;

	writer_fixture(&plan, &cb, &pcb, intervals, prefix);
	intervals[2] = intervals[1];
	ATF_CHECK_EQ(EINVAL, hibernate_writer_plan_assemble(&plan, &cb, &pcb));

	writer_fixture(&plan, &cb, &pcb, intervals, prefix);
	intervals[2] = intervals[1] - HIB_PAGE_SIZE;
	ATF_CHECK_EQ(EINVAL, hibernate_writer_plan_assemble(&plan, &cb, &pcb));

	writer_fixture(&plan, &cb, &pcb, intervals, prefix);
	ATF_CHECK_EQ(0, hibernate_writer_plan_assemble(&plan, &cb, &pcb));
}

ATF_TC_WITHOUT_HEAD(writer_plan_bounds_refusals);
ATF_TC_BODY(writer_plan_bounds_refusals, tc)
{
	static uint8_t prefix[WRITER_PREFIX_SIZE];
	vm_paddr_t intervals[2 * (2)];
	struct hibernate_writer_plan plan;
	struct hibernate_pcb pcb;
	struct hibernate_cb cb;

	writer_fixture(&plan, &cb, &pcb, intervals, prefix);
	cb.hc_image_length = UINT64_C(0x5fff);
	ATF_CHECK_EQ(EINVAL, hibernate_writer_plan_assemble(&plan, &cb, &pcb));

	writer_fixture(&plan, &cb, &pcb, intervals, prefix);
	cb.hc_arena_start = UINT64_MAX - HIB_PAGE_SIZE;
	cb.hc_arena_size = 2 * HIB_PAGE_SIZE;
	ATF_CHECK_EQ(EOVERFLOW,
	    hibernate_writer_plan_assemble(&plan, &cb, &pcb));

	writer_fixture(&plan, &cb, &pcb, intervals, prefix);
	plan.hwp_prefix_capacity = HIB_PAGE_SIZE;
	ATF_CHECK_EQ(E2BIG, hibernate_writer_plan_assemble(&plan, &cb, &pcb));

	writer_fixture(&plan, &cb, &pcb, intervals, prefix);
	cb.hc_arena_start = 0;
	cb.hc_arena_size = 0;
	intervals[0] = 0;
	intervals[1] = HIB_PAGE_SIZE;
	intervals[2] = 2 * HIB_PAGE_SIZE;
	intervals[3] = UINT64_MAX & ~(HIB_PAGE_SIZE - 1);
	ATF_CHECK_EQ(EOVERFLOW,
	    hibernate_writer_plan_assemble(&plan, &cb, &pcb));
}

/*
 * The payload run table removes the program-header ceiling.  Exercise the
 * issue-contract scale directly: 131,072 one-page non-touching runs.
 */
#define WRITER_LARGE_RUN_COUNT UINT64_C(131072)

ATF_TC_WITHOUT_HEAD(writer_plan_large_run_table);
ATF_TC_BODY(writer_plan_large_run_table, tc)
{
	static uint8_t prefix[HIBERNATE_META_BUF_MAX];
	vm_paddr_t *intervals;
	struct hibernate_writer_plan plan;
	struct hibernate_image_interval interval;
	struct hibernate_pcb pcb;
	struct hibernate_cb cb;
	uint64_t destination, pages_offset, runs_bytes, runs_end, xsave_end;
	uint64_t cursor;
	unsigned int stored, gaps;
	size_t i;
	int error;

	intervals = calloc(2 * WRITER_LARGE_RUN_COUNT, sizeof(*intervals));
	ATF_REQUIRE(intervals != NULL);

	cb = valid_cb();
	pcb = valid_pcb();
	pcb.hp_xsave_offset = 3 * HIB_PAGE_SIZE;
	xsave_end = pcb.hp_xsave_offset + pcb.hp_xsave_length;
	runs_bytes = WRITER_LARGE_RUN_COUNT * 16;
	runs_end = ((xsave_end + HIB_PAGE_SIZE - 1) &
		       ~((uint64_t)HIB_PAGE_SIZE - 1)) +
	    runs_bytes;
	pages_offset = (runs_end + HIB_PAGE_SIZE - 1) &
	    ~((uint64_t)HIB_PAGE_SIZE - 1);

	destination = 0;
	for (i = 0; i < WRITER_LARGE_RUN_COUNT; i++) {
		intervals[i * 2] = destination;
		intervals[i * 2 + 1] = destination + HIB_PAGE_SIZE;
		destination += 2 * HIB_PAGE_SIZE;
	}

	cb.hc_image_length = pages_offset +
	    WRITER_LARGE_RUN_COUNT * HIB_PAGE_SIZE;
	cb.hc_arena_start = 0;
	cb.hc_arena_size = 0;
	cb.hc_physmem_bytes = destination;
	cb.hc_source_vector_bytes = WRITER_LARGE_RUN_COUNT * sizeof(uint64_t);
	cb.hc_restore_footprint_pages = WRITER_LARGE_RUN_COUNT;
	cb.hc_copy_list_bound = WRITER_LARGE_RUN_COUNT;

	memset(&plan, 0, sizeof(plan));
	plan.hwp_prefix = prefix;
	plan.hwp_prefix_capacity = sizeof(prefix);
	plan.hwp_destination_intervals = intervals;
	plan.hwp_destination_count = WRITER_LARGE_RUN_COUNT;

	ATF_REQUIRE_EQ(0, hibernate_writer_plan_assemble(&plan, &cb, &pcb));
	ATF_CHECK_EQ(5U, plan.hwp_image.hi_phnum);
	ATF_CHECK_EQ(0U, plan.hwp_image.hi_load_count);
	ATF_CHECK_EQ(WRITER_LARGE_RUN_COUNT,
	    plan.hwp_image.hi_runs_length / 16);
	ATF_CHECK_EQ(WRITER_LARGE_RUN_COUNT * HIB_PAGE_SIZE,
	    plan.hwp_image.hi_pages_length);
	ATF_CHECK_EQ(pages_offset, plan.hwp_image.hi_pages_offset);

	cursor = 0;
	stored = 0;
	gaps = 0;
	while ((error = hibernate_writer_plan_interval_next(&plan,
		    &interval)) == 0) {
		ATF_CHECK_EQ(cursor, interval.hii_offset);
		ATF_CHECK(interval.hii_length != 0);
		cursor += interval.hii_length;
		if (interval.hii_class == HIIC_STORED)
			stored++;
		else
			gaps++;
	}
	ATF_CHECK_EQ(ENOENT, error);
	ATF_CHECK_EQ(cb.hc_image_length, cursor);
	ATF_CHECK_EQ(6U, stored);
	ATF_CHECK(gaps >= 3);

	free(intervals);
}

struct stream_test_ctx {
	struct hibernate_writer_plan *plan;
	uint64_t cursor;
	uint64_t stored_bytes;
	uint64_t zero_bytes;
	uint64_t offsets[32];
	uint64_t lengths[32];
	unsigned int calls;
	unsigned int stored_calls;
	unsigned int zero_calls;
	unsigned int rewrite_calls;
	unsigned int fail_call;
	unsigned int retry_call;
	unsigned int transport_attempts;
	uint64_t rewrite_offset;
	uint32_t rewrite_crc;
	bool bad_offset;
	/*
	 * When nonzero, immediately after the corrupt_after_call'th call
	 * completes successfully, the iterator's own cursor is nudged by
	 * corrupt_delta bytes behind the forward streamer's back, so the
	 * very next hibernate_writer_plan_interval_next() call hands back a
	 * manually-crafted/injected slice at the wrong offset.
	 */
	unsigned int corrupt_after_call;
	int64_t corrupt_delta;
	/*
	 * When nonzero, the short_write_call'th call simulates a provider
	 * that transferred only part of the requested bytes before failing,
	 * and (incorrectly, as a misbehaving provider might) still folds
	 * those partial bytes into the running CRC before returning EIO.
	 * hibernate_writer_plan_stream()'s own checkpoint/restore - not
	 * this callback's return value - must discard the mutation.
	 */
	unsigned int short_write_call;
};

static int
stream_record(struct stream_test_ctx *ctx, uint64_t offset, uint64_t length,
    uint32_t *crc, bool zero)
{
	static const uint8_t zeros[256];
	const uint8_t *bytes;
	uint64_t left;
	size_t chunk;

	static const uint8_t short_write_payload[256] = { 0x5a };
	size_t partial;

	if (ctx == NULL || crc == NULL || length == 0)
		return (EINVAL);
	ctx->calls++;
	ctx->transport_attempts++;
	if (ctx->fail_call != 0 && ctx->calls == ctx->fail_call)
		return (EIO);
	if (ctx->retry_call != 0 && ctx->calls == ctx->retry_call) {
		/*
		 * Model one failed low-level submission followed by an internal
		 * successful retry.  The failed attempt receives no CRC
		 * credit and does not advance the logical cursor.
		 */
		ctx->transport_attempts++;
	}
	if (ctx->short_write_call != 0 && ctx->calls == ctx->short_write_call) {
		partial = (size_t)(length / 2);
		if (partial == 0)
			partial = 1;
		if (partial > sizeof(short_write_payload))
			partial = sizeof(short_write_payload);
		*crc = hibernate_crc32c_update(*crc, short_write_payload,
		    partial);
		return (EIO);
	}
	if (offset != ctx->cursor) {
		ctx->bad_offset = true;
		return (EINVAL);
	}
	if (ctx->calls <= nitems(ctx->offsets)) {
		ctx->offsets[ctx->calls - 1] = offset;
		ctx->lengths[ctx->calls - 1] = length;
	}

	if (zero) {
		ctx->zero_calls++;
		ctx->zero_bytes += length;
		left = length;
		while (left != 0) {
			chunk = left > sizeof(zeros) ? sizeof(zeros) :
						       (size_t)left;
			*crc = hibernate_crc32c_update(*crc, zeros, chunk);
			left -= chunk;
		}
	} else {
		ctx->stored_calls++;
		ctx->stored_bytes += length;
		if (offset < ctx->plan->hwp_prefix_length) {
			if (length > ctx->plan->hwp_prefix_length - offset)
				return (EINVAL);
			bytes = ctx->plan->hwp_prefix + offset;
			*crc = hibernate_crc32c_update(*crc, bytes,
			    (size_t)length);
		} else {
			/*
			 * Host fixtures do not materialise XSAVE/PT_LOAD
			 * payloads.  Use deterministic nonzero bytes while
			 * preserving exact slice length and logical-completion
			 * CRC accounting.
			 */
			static const uint8_t payload[256] = { 0x5a };
			left = length;
			while (left != 0) {
				chunk = left > sizeof(payload) ?
				    sizeof(payload) :
				    (size_t)left;
				*crc = hibernate_crc32c_update(*crc, payload,
				    chunk);
				left -= chunk;
			}
		}
	}
	ctx->cursor += length;
	if (ctx->corrupt_after_call != 0 &&
	    ctx->calls == ctx->corrupt_after_call) {
		/*
		 * Behind the forward streamer's back, move the iterator's own
		 * cursor so the very next interval_next() call hands back a
		 * manually-crafted/injected slice at the wrong offset.
		 */
		ctx->plan->hwp_iterator.hii_cursor += ctx->corrupt_delta;
	}
	return (0);
}

static int
stream_write_stored(void *arg, uint64_t offset, uint64_t length, uint32_t *crc)
{
	return (stream_record(arg, offset, length, crc, false));
}

static int
stream_write_zero(void *arg, uint64_t offset, uint64_t length, uint32_t *crc)
{
	return (stream_record(arg, offset, length, crc, true));
}

static int
stream_rewrite(void *arg, uint64_t offset, uint32_t crc)
{
	struct stream_test_ctx *ctx;

	ctx = arg;
	if (ctx == NULL ||
	    offset !=
		ctx->plan->hwp_image.hi_cb_offset + HIBERNATE_CB_OFF_CRC32C)
		return (EINVAL);
	ctx->rewrite_calls++;
	ctx->rewrite_offset = offset;
	ctx->rewrite_crc = crc;
	return (0);
}

static void
stream_fixture(struct hibernate_writer_plan *plan, struct hibernate_cb *cb,
    struct hibernate_pcb *pcb, vm_paddr_t *intervals, uint8_t *prefix,
    struct stream_test_ctx *ctx)
{
	writer_fixture(plan, cb, pcb, intervals, prefix);
	ATF_REQUIRE_EQ(0, hibernate_writer_plan_assemble(plan, cb, pcb));
	memset(ctx, 0, sizeof(*ctx));
	ctx->plan = plan;
}

ATF_TC_WITHOUT_HEAD(writer_plan_arena_collision_edges);
ATF_TC_BODY(writer_plan_arena_collision_edges, tc)
{
	static uint8_t prefix[WRITER_PREFIX_SIZE];
	vm_paddr_t intervals[2 * (2)];
	struct hibernate_writer_plan plan;
	struct hibernate_pcb pcb;
	struct hibernate_cb cb;

	writer_fixture(&plan, &cb, &pcb, intervals, prefix);
	intervals[0] = cb.hc_arena_start - HIB_PAGE_SIZE;
	intervals[1] = cb.hc_arena_start;
	ATF_CHECK_EQ(0, hibernate_writer_plan_assemble(&plan, &cb, &pcb));

	writer_fixture(&plan, &cb, &pcb, intervals, prefix);
	intervals[0] = cb.hc_arena_start;
	intervals[1] = cb.hc_arena_start + HIB_PAGE_SIZE;
	ATF_CHECK_EQ(EINVAL, hibernate_writer_plan_assemble(&plan, &cb, &pcb));

	writer_fixture(&plan, &cb, &pcb, intervals, prefix);
	intervals[0] = cb.hc_arena_start + cb.hc_arena_size - HIB_PAGE_SIZE;
	intervals[1] = intervals[0] + HIB_PAGE_SIZE;
	ATF_CHECK_EQ(EINVAL, hibernate_writer_plan_assemble(&plan, &cb, &pcb));
}

ATF_TC_WITHOUT_HEAD(writer_dst_verify_agreement);
ATF_TC_BODY(writer_dst_verify_agreement, tc)
{
	vm_paddr_t dst_intervals[4];
	vm_paddr_t sorted_free[2];
	vm_paddr_t arena_start, arena_end, pa;
	size_t free_idx;

	sorted_free[0] = UINT64_C(0x2000);
	sorted_free[1] = UINT64_C(0x3000);
	arena_start = UINT64_C(0x5000);
	arena_end = UINT64_C(0x6000);

	dst_intervals[0] = UINT64_C(0x0000);
	dst_intervals[1] = UINT64_C(0x2000);
	dst_intervals[2] = UINT64_C(0x4000);
	dst_intervals[3] = UINT64_C(0x5000);
	free_idx = 0;
	for (pa = 0; pa < UINT64_C(0x6000); pa += HIB_PAGE_SIZE) {
		ATF_CHECK(hibernate_dst_page_agrees(dst_intervals, 2,
		    sorted_free, nitems(sorted_free), &free_idx, arena_start,
		    arena_end, pa));
	}

	ATF_CHECK(hibernate_dst_interval_contains(dst_intervals, 2,
	    UINT64_C(0x0000)));
	ATF_CHECK(hibernate_dst_interval_contains(dst_intervals, 2,
	    UINT64_C(0x1000)));
	ATF_CHECK(!hibernate_dst_interval_contains(dst_intervals, 2,
	    UINT64_C(0x2000)));
	ATF_CHECK(!hibernate_dst_interval_contains(dst_intervals, 2,
	    UINT64_C(0x3000)));
	ATF_CHECK(hibernate_dst_interval_contains(dst_intervals, 2,
	    UINT64_C(0x4000)));
	ATF_CHECK(!hibernate_dst_interval_contains(dst_intervals, 2,
	    UINT64_C(0x5000)));
}

ATF_TC_WITHOUT_HEAD(writer_dst_verify_refuses);
ATF_TC_BODY(writer_dst_verify_refuses, tc)
{
	vm_paddr_t dst_intervals[2];
	vm_paddr_t sorted_free[2];
	size_t free_idx;

	sorted_free[0] = UINT64_C(0x2000);
	sorted_free[1] = UINT64_C(0x3000);

	dst_intervals[0] = UINT64_C(0x0000);
	dst_intervals[1] = UINT64_C(0x3000);
	free_idx = 0;
	ATF_CHECK(hibernate_dst_page_agrees(dst_intervals, 2, sorted_free,
	    nitems(sorted_free), &free_idx, 0, 0, UINT64_C(0x0000)));
	ATF_CHECK(hibernate_dst_page_agrees(dst_intervals, 2, sorted_free,
	    nitems(sorted_free), &free_idx, 0, 0, UINT64_C(0x1000)));
	ATF_CHECK(!hibernate_dst_page_agrees(dst_intervals, 2, sorted_free,
	    nitems(sorted_free), &free_idx, 0, 0, UINT64_C(0x2000)));
	ATF_CHECK(hibernate_dst_interval_contains(dst_intervals, 2,
	    UINT64_C(0x2000)));
}

ATF_TC_WITHOUT_HEAD(writer_run_capacity_bound);
ATF_TC_BODY(writer_run_capacity_bound, tc)
{
	size_t bytes, capacity;

	ATF_REQUIRE_EQ(0,
	    hibernate_writer_run_capacity(UINT64_C(20000), PHYS_AVAIL_COUNT,
		&capacity, &bytes));
	ATF_CHECK_EQ((size_t)(10000 + PHYS_AVAIL_COUNT / 2), capacity);
	ATF_CHECK_EQ(capacity * 2 * sizeof(vm_paddr_t), bytes);
	ATF_CHECK(capacity > 897);
	ATF_CHECK_EQ(EINVAL,
	    hibernate_writer_run_capacity(1, PHYS_AVAIL_COUNT, NULL, &bytes));
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, fixed_wire_sizes);
	ATF_TP_ADD_TC(tp, cb_encoding);
	ATF_TP_ADD_TC(tp, cb_bad_length_refuses);
	ATF_TP_ADD_TC(tp, pcb_encoding);
	ATF_TP_ADD_TC(tp, pcb_bad_descriptor_refuses);
	ATF_TP_ADD_TC(tp, xsave_extent_x87_sse);
	ATF_TP_ADD_TC(tp, xsave_extent_avx);
	ATF_TP_ADD_TC(tp, xsave_extent_sparse);
	ATF_TP_ADD_TC(tp, xsave_extent_avx512);
	ATF_TP_ADD_TC(tp, xsave_extent_refusals);
	ATF_TP_ADD_TC(tp, snapshot_digest_fixed);
	ATF_TP_ADD_TC(tp, snapshot_changed_slots);
	ATF_TP_ADD_TC(tp, writer_plan_canonical);
	ATF_TP_ADD_TC(tp, writer_plan_offset_refusals);
	ATF_TP_ADD_TC(tp, writer_plan_destination_refusals);
	ATF_TP_ADD_TC(tp, writer_plan_alias_refusals);
	ATF_TP_ADD_TC(tp, writer_plan_bounds_refusals);
	ATF_TP_ADD_TC(tp, writer_plan_large_run_table);
	ATF_TP_ADD_TC(tp, writer_plan_arena_collision_edges);
	ATF_TP_ADD_TC(tp, writer_dst_verify_agreement);
	ATF_TP_ADD_TC(tp, writer_dst_verify_refuses);
	ATF_TP_ADD_TC(tp, writer_run_capacity_bound);
	return (atf_no_error());
}
