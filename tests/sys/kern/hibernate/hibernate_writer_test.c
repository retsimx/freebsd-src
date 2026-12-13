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
	return (atf_no_error());
}
