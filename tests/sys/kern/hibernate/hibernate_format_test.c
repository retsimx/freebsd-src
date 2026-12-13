/*
 * Copyright (c) 2026 Lewis Lakerink <lewis@retsim.com>
 * Copyright (c) 2026 Swinburne University of Technology
 *
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * ATF test program for the ABI 1 hibernate image codec.
 *
 * Compiles sys/kern/subr_hibernate.c into the test binary (one
 * authoritative decoder).  Fixtures come from hibernate_test_fixture.h,
 * whose CRC oracle and field writers are independent of the production
 * codec.
 *
 * Test inventory:
 *   golden_marker_encoding       - 40-byte marker size and field offsets
 *   golden_cb_encoding           - CB size, alignment and field offsets
 *   golden_pcb_encoding          - PCB size, alignment and field offsets
 *   golden_le_fields             - known LE CB values decode back
 *   golden_zero_reserved         - zero reserved ranges pass
 *   golden_xsave_valid           - canonical XSAVE descriptor matches phdr
 *   golden_padding_payload_start - payload_start aligned, matches prefix
 *   golden_pt_load_intervals     - two runs decode with hi_load_count 0
 *   golden_phnum_1               - e_phnum 1 rejected
 *   golden_phnum_2               - e_phnum 2 rejected
 *   golden_phnum_4               - e_phnum 4 rejected
 *   golden_phnum_6               - e_phnum 6 rejected
 *   malformed_phnum_0            - e_phnum 0 rejected
 *   malformed_phnum_901          - e_phnum 901 rejected
 *   malformed_truncation         - buffer shorter than prefix rejected
 *   malformed_elf_magic          - bad ELF magic rejected
 *   malformed_elf_class          - ELFCLASS32 rejected
 *   malformed_elf_data           - big-endian ELF rejected
 *   malformed_elf_type           - wrong e_type rejected
 *   malformed_elf_machine        - wrong e_machine rejected
 *   malformed_entry_size         - wrong e_phentsize rejected
 *   malformed_unknown_seg_type   - PT_NULL phdr type rejected
 *   malformed_missing_cb         - CB header replaced by PT_LOAD rejected
 *   malformed_missing_pcb        - PCB header replaced by PT_LOAD rejected
 *   malformed_duplicate_cb       - CB type in PCB slot rejected
 *   malformed_duplicate_pcb      - PCB type in CB slot rejected
 *   malformed_backward_offset    - swapped CB and PCB offsets rejected
 *   malformed_overlapping_load   - overlapping RUNS and PAGES offsets rejected
 *   malformed_pt_load_misalign   - nonzero XSAVE p_paddr rejected
 *   malformed_pt_load_filesz_memsz - XSAVE p_filesz != p_memsz rejected
 *   malformed_nonzero_padding    - nonzero byte in phdr padding rejected
 *   malformed_landing_zero_va    - zero landing VA rejected
 *   malformed_landing_zero_pa    - zero landing PA rejected
 *   malformed_landing_unaligned_va - page-unaligned landing VA rejected
 *   malformed_landing_unaligned_pa - page-unaligned landing PA rejected
 *   malformed_landing_noncanonical_va - noncanonical landing VA rejected
 *   malformed_landing_bit63_clear_va - landing VA with bit 63 clear rejected
 *   malformed_cb_wrong_version   - CB version != 1 rejected
 *   malformed_cb_wrong_size      - CB encoded_size != 256 rejected
 *   pci_identity_round_trip      - PCI count and CRC decode back
 *   malformed_pci_zero_count     - zero PCI function count rejected
 *   malformed_pci_reserved_0b8   - nonzero CB reserved byte 0x0b8 rejected
 *   malformed_crc_high_nonzero   - nonzero high 32 bits of CB CRC rejected
 *   malformed_bad_machine_flags  - undefined machine_flags bit rejected
 *   malformed_bad_xcr0           - XCR0 support bits and enabled-mask equality
 *   malformed_bad_xsave_format   - wrong XSAVE format rejected
 *   malformed_bad_xsave_len      - XSAVE length below 576 or mismatch rejected
 *   malformed_pcb_reserved_nonzero - nonzero PCB reserved byte rejected
 *   malformed_missing_xsave      - missing XSAVE header rejected
 *   malformed_duplicate_xsave    - duplicate XSAVE header rejected
 *   malformed_xsave_paddr        - nonzero XSAVE p_paddr rejected
 *   malformed_xsave_misalign     - misaligned XSAVE p_offset rejected
 *   malformed_xsave_filesz_memsz - XSAVE p_filesz != p_memsz rejected
 *   malformed_xsave_desc_mismatch - PCB XSAVE length mismatch rejected
 *   malformed_metadata_too_large - metadata_length 64030 rejected
 *   malformed_payload_start_too_large - payload_start 65537 rejected
 *   malformed_payload_after_image - payload_start past image_length rejected
 *   malformed_checked_overflow   - RUNS offset near UINT64_MAX rejected
 *   malformed_payload_gap        - nonzero padding byte before payload rejected
 *   malformed_destination_totals - CB destination totals mismatch rejected
 *   malformed_source_vector_bytes - source vector size mismatch rejected
 *   align_up_checked_invalid     - bad alignment or NULL out; valid rounds up
 *   arithmetic_boundaries        - RUNS and PAGES bound violations rejected
 *   crc_vector_empty             - CRC32C("") == 0x00000000
 *   crc_vector_123456789         - CRC32C("123456789") == 0xe3069283
 *   crc_whole_image_recompute    - full-image CRC coverage and zeroed CRC field
 *   iterator_ordering            - intervals are strictly increasing
 *   iterator_adjacency           - intervals are adjacent (no gaps or overlaps)
 *   iterator_coverage            - exact [0, image_length) coverage
 *   iterator_enoent              - ENOENT after completion
 *   iterator_sticky_error        - sticky error propagation
 *   iterator_fixed_five_headers  - five headers, adjacent intervals cover image
 *   meta_check_phdr_end_predicate - phdr end bound is 50464 bytes
 *   meta_check_total_predicate   - metadata total bound and buffer check
 */

#include <sys/param.h>
#include <sys/elf_common.h>
#include <sys/endian.h>
#include <sys/errno.h>
#include <sys/hibernate.h>

#include <atf-c.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "hibernate_test_fixture.h"

/* ------------------------------------------------------------------ */
/* Golden tests                                                         */
/* ------------------------------------------------------------------ */

ATF_TC_WITHOUT_HEAD(golden_marker_encoding);
ATF_TC_BODY(golden_marker_encoding, tc)
{
	/* Marker is 40 bytes per the ABI. */
	ATF_CHECK_EQ(40U, (size_t)HIBERNATE_MARKER_ENCODED_SIZE);
	/* Fields at exact offsets. */
	ATF_CHECK_EQ(0x000U, (unsigned)HIBERNATE_MARKER_OFF_MAGIC);
	ATF_CHECK_EQ(0x008U, (unsigned)HIBERNATE_MARKER_OFF_VERSION);
	ATF_CHECK_EQ(0x00cU, (unsigned)HIBERNATE_MARKER_OFF_STATE);
	ATF_CHECK_EQ(0x010U, (unsigned)HIBERNATE_MARKER_OFF_IMAGE_OFFSET);
	ATF_CHECK_EQ(0x018U, (unsigned)HIBERNATE_MARKER_OFF_IMAGE_LENGTH);
	ATF_CHECK_EQ(0x020U, (unsigned)HIBERNATE_MARKER_OFF_CRC32C);
	ATF_CHECK_EQ(0x024U, (unsigned)HIBERNATE_MARKER_OFF_RESERVED_024);
}

ATF_TC_WITHOUT_HEAD(golden_cb_encoding);
ATF_TC_BODY(golden_cb_encoding, tc)
{
	ATF_CHECK_EQ(256U, (size_t)HIBERNATE_CB_ENCODED_SIZE);
	ATF_CHECK_EQ(16U, (size_t)HIBERNATE_CB_ALIGNMENT);
	ATF_CHECK_EQ(0x000U, (unsigned)HIBERNATE_CB_OFF_MAGIC);
	ATF_CHECK_EQ(0x078U, (unsigned)HIBERNATE_CB_OFF_CRC32C);
	ATF_CHECK_EQ(0x0a0U, (unsigned)HIBERNATE_CB_OFF_LANDING_VA);
	ATF_CHECK_EQ(0x0a8U, (unsigned)HIBERNATE_CB_OFF_LANDING_PA);
	ATF_CHECK_EQ(0x0b0U, (unsigned)HIBERNATE_CB_OFF_PCI_FUNCTION_COUNT);
	ATF_CHECK_EQ(0x0b4U, (unsigned)HIBERNATE_CB_OFF_PCI_INVENTORY_CRC32C);
	ATF_CHECK_EQ(0x0b8U, (unsigned)HIBERNATE_CB_OFF_RESERVED_0B8);
	ATF_CHECK_EQ(0x0c0U, (unsigned)HIBERNATE_CB_OFF_RESERVED_0C0);
}

ATF_TC_WITHOUT_HEAD(golden_pcb_encoding);
ATF_TC_BODY(golden_pcb_encoding, tc)
{
	ATF_CHECK_EQ(1024U, (size_t)HIBERNATE_PCB_ENCODED_SIZE);
	ATF_CHECK_EQ(64U, (size_t)HIBERNATE_PCB_ALIGNMENT);
	ATF_CHECK_EQ(0x000U, (unsigned)HIBERNATE_PCB_OFF_VERSION);
	ATF_CHECK_EQ(0x0b8U, (unsigned)HIBERNATE_PCB_OFF_XSAVE_LENGTH);
	ATF_CHECK_EQ(0x0bcU, (unsigned)HIBERNATE_PCB_OFF_XSAVE_FORMAT);
	ATF_CHECK_EQ(0x0c0U, (unsigned)HIBERNATE_PCB_OFF_XSAVE_OFFSET);
	ATF_CHECK_EQ(0x0c8U, (unsigned)HIBERNATE_PCB_OFF_XSAVE_ENABLED_MASK);
	ATF_CHECK_EQ(0x0d0U, (unsigned)HIBERNATE_PCB_OFF_RESERVED_0D0);
}

ATF_TC_WITHOUT_HEAD(golden_le_fields);
ATF_TC_BODY(golden_le_fields, tc)
{
	/*
	 * Encode a known value into a CB field, then decode via
	 * hibernate_image_decode and verify the decoded struct matches.
	 */
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	uint64_t ps;
	struct hibernate_image img;
	int err;
	uint64_t known_dump_avail_bytes = UINT64_C(0x0102030405060708);
	uint64_t known_landing_va = UINT64_C(0xffffffff80456000);
	uint64_t known_landing_pa = UINT64_C(0x12345000);

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);

	/* Overwrite the dump_avail[] byte total with a known LE value. */
	uint64_t cb_off = align_up(EHDR_SIZE + 5 * PHDR_SIZE, HIB_PAGE_SIZE);
	le64enc_p(buf + cb_off + HIBERNATE_CB_OFF_PHYSMEM_BYTES,
	    known_dump_avail_bytes);
	le64enc_p(buf + cb_off + HIBERNATE_CB_OFF_LANDING_VA, known_landing_va);
	le64enc_p(buf + cb_off + HIBERNATE_CB_OFF_LANDING_PA, known_landing_pa);

	err = hibernate_image_decode(buf, ps, &img);
	ATF_REQUIRE_EQ(0, err);
	ATF_CHECK_EQ(known_dump_avail_bytes, img.hi_cb.hc_physmem_bytes);
	ATF_CHECK_EQ(known_landing_va, img.hi_cb.hc_landing_va);
	ATF_CHECK_EQ(known_landing_pa, img.hi_cb.hc_landing_pa);
}

ATF_TC_WITHOUT_HEAD(golden_zero_reserved);
ATF_TC_BODY(golden_zero_reserved, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	uint64_t ps;
	struct hibernate_image img;
	int err;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	err = hibernate_image_decode(buf, ps, &img);
	ATF_CHECK_EQ(0, err);
}

ATF_TC_WITHOUT_HEAD(golden_xsave_valid);
ATF_TC_BODY(golden_xsave_valid, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	uint64_t ps;
	struct hibernate_image img;
	int err;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	err = hibernate_image_decode(buf, ps, &img);
	ATF_REQUIRE_EQ(0, err);
	/*
	 * xsave_length = 576 (ABI 1 canonical min), format = 1,
	 * XCR0 = x87|SSE.
	 */
	ATF_CHECK_EQ(576U, img.hi_pcb.hp_xsave_length);
	ATF_CHECK_EQ((uint32_t)HIBERNATE_XSAVE_FORMAT,
	    img.hi_pcb.hp_xsave_format);
	ATF_CHECK_EQ(HIBERNATE_XCR0_X87 | HIBERNATE_XCR0_SSE,
	    img.hi_pcb.hp_xcr0);
	/* The enabled mask must equal XCR0 (x87|SSE). */
	ATF_CHECK_EQ(HIBERNATE_XCR0_X87 | HIBERNATE_XCR0_SSE,
	    img.hi_pcb.hp_xsave_enabled_mask);
	/* The descriptor must match the sole XSAVE program header. */
	ATF_CHECK_EQ(img.hi_xsave_offset, img.hi_pcb.hp_xsave_offset);
	ATF_CHECK_EQ(img.hi_xsave_length, img.hi_pcb.hp_xsave_length);
}

ATF_TC_WITHOUT_HEAD(golden_padding_payload_start);
ATF_TC_BODY(golden_padding_payload_start, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	uint64_t ps;
	struct hibernate_image img;
	int err;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	err = hibernate_image_decode(buf, ps, &img);
	ATF_REQUIRE_EQ(0, err);
	/* payload_start must be page-aligned. */
	ATF_CHECK_EQ(0U, img.hi_payload_start % HIB_PAGE_SIZE);
	/* prefix length == payload_start. */
	ATF_CHECK_EQ(ps, img.hi_payload_start);
}

ATF_TC_WITHOUT_HEAD(golden_pt_load_intervals);
ATF_TC_BODY(golden_pt_load_intervals, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 6];
	uint64_t ps;
	struct hibernate_image img;
	int err;

	/* Two destination runs. */
	ps = build_image(buf, sizeof(buf), 2, HIB_PAGE_SIZE * 6);
	err = hibernate_image_decode(buf, ps, &img);
	ATF_REQUIRE_EQ(0, err);
	ATF_CHECK_EQ(0U, img.hi_load_count);
}

ATF_TC_WITHOUT_HEAD(golden_phnum_1);
ATF_TC_BODY(golden_phnum_1, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	le16enc_p(buf + EHDR_OFF_E_PHNUM, 1);
	ATF_CHECK_EQ(EINVAL, hibernate_image_decode(buf, ps, &img));
}

ATF_TC_WITHOUT_HEAD(golden_phnum_2);
ATF_TC_BODY(golden_phnum_2, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	le16enc_p(buf + EHDR_OFF_E_PHNUM, 2);
	ATF_CHECK_EQ(EINVAL, hibernate_image_decode(buf, ps, &img));
}

ATF_TC_WITHOUT_HEAD(golden_phnum_4);
ATF_TC_BODY(golden_phnum_4, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	le16enc_p(buf + EHDR_OFF_E_PHNUM, 4);
	ATF_CHECK_EQ(EINVAL, hibernate_image_decode(buf, ps, &img));
}

ATF_TC_WITHOUT_HEAD(golden_phnum_6);
ATF_TC_BODY(golden_phnum_6, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 6];
	struct hibernate_image img;
	uint64_t ps;

	ps = build_image(buf, sizeof(buf), 1, sizeof(buf));
	le16enc_p(buf + EHDR_OFF_E_PHNUM, 6);
	ATF_CHECK_EQ(EINVAL, hibernate_image_decode(buf, ps, &img));
}

/* ------------------------------------------------------------------ */
/* Malformed tests                                                      */
/* ------------------------------------------------------------------ */

ATF_TC_WITHOUT_HEAD(malformed_phnum_0);
ATF_TC_BODY(malformed_phnum_0, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	/* Zero out phnum. */
	le16enc_p(buf + EHDR_OFF_E_PHNUM, 0);
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(malformed_phnum_901);
ATF_TC_BODY(malformed_phnum_901, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	le16enc_p(buf + EHDR_OFF_E_PHNUM, 901);
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(malformed_truncation);
ATF_TC_BODY(malformed_truncation, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	/* Supply one byte less than the full prefix. */
	ATF_CHECK(hibernate_image_decode(buf, ps - 1, &img) != 0);
	/* Supply only the ELF header. */
	ATF_CHECK(hibernate_image_decode(buf, EHDR_SIZE - 1, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(malformed_elf_magic);
ATF_TC_BODY(malformed_elf_magic, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	buf[0] = 0x00; /* corrupt ELF magic */
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(malformed_elf_class);
ATF_TC_BODY(malformed_elf_class, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	buf[EHDR_OFF_EI_CLASS] = ELFCLASS32;
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(malformed_elf_data);
ATF_TC_BODY(malformed_elf_data, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	buf[EHDR_OFF_EI_DATA] = ELFDATA2MSB;
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(malformed_elf_type);
ATF_TC_BODY(malformed_elf_type, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	le16enc_p(buf + EHDR_OFF_E_TYPE, ET_EXEC);
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(malformed_elf_machine);
ATF_TC_BODY(malformed_elf_machine, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	le16enc_p(buf + EHDR_OFF_E_MACHINE, EM_386);
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(malformed_entry_size);
ATF_TC_BODY(malformed_entry_size, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	le16enc_p(buf + EHDR_OFF_E_PHENTSIZE, 48); /* wrong phentsize */
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(malformed_unknown_seg_type);
ATF_TC_BODY(malformed_unknown_seg_type, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	/* Replace XSAVE (phdr index 2) type with PT_NULL. */
	le32enc_p(buf + EHDR_SIZE + 2 * PHDR_SIZE + PHDR_OFF_P_TYPE, PT_NULL);
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(malformed_missing_cb);
ATF_TC_BODY(malformed_missing_cb, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	/* Replace CB phdr type with PT_LOAD; no CB header. */
	le32enc_p(buf + EHDR_SIZE + 0 * PHDR_SIZE + PHDR_OFF_P_TYPE, PT_LOAD);
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(malformed_missing_pcb);
ATF_TC_BODY(malformed_missing_pcb, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	/* Replace PCB phdr type with PT_LOAD; no PCB header. */
	le32enc_p(buf + EHDR_SIZE + 1 * PHDR_SIZE + PHDR_OFF_P_TYPE, PT_LOAD);
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(malformed_duplicate_cb);
ATF_TC_BODY(malformed_duplicate_cb, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	/* Replace PCB phdr type with CB - now 2 CBs, no PCB. */
	le32enc_p(buf + EHDR_SIZE + 1 * PHDR_SIZE + PHDR_OFF_P_TYPE,
	    PT_FREEBSD_HIBERNATE_CB);
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(malformed_duplicate_pcb);
ATF_TC_BODY(malformed_duplicate_pcb, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	/* Replace CB phdr type with PCB - now 2 PCBs, no CB. */
	le32enc_p(buf + EHDR_SIZE + 0 * PHDR_SIZE + PHDR_OFF_P_TYPE,
	    PT_FREEBSD_HIBERNATE_PCB);
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(malformed_backward_offset);
ATF_TC_BODY(malformed_backward_offset, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps;
	uint64_t cb_off, pcb_off;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	cb_off = align_up(EHDR_SIZE + 5 * PHDR_SIZE, HIB_PAGE_SIZE);
	pcb_off = align_up(cb_off + HIBERNATE_CB_ENCODED_SIZE, HIB_PAGE_SIZE);

	/*
	 * Swap CB and PCB offsets so PCB comes before CB in the phdr
	 * table - violates strictly increasing file offsets.
	 */
	le64enc_p(buf + EHDR_SIZE + 0 * PHDR_SIZE + PHDR_OFF_P_OFFSET, pcb_off);
	le64enc_p(buf + EHDR_SIZE + 1 * PHDR_SIZE + PHDR_OFF_P_OFFSET, cb_off);
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(malformed_overlapping_load);
ATF_TC_BODY(malformed_overlapping_load, tc)
{
	/*
	 * Build a 2-run image, then make PAGES overlap RUNS (PAGES file
	 * offset equals RUNS offset).  phdrs: 0=CB, 1=PCB, 2=XSAVE,
	 * 3=RUNS, 4=PAGES.
	 */
	static uint8_t buf[HIB_PAGE_SIZE * 6];
	struct hibernate_image img;
	uint64_t ps;

	ps = build_image(buf, sizeof(buf), 2, HIB_PAGE_SIZE * 6);

	/* Point PAGES at the RUNS offset (XSAVE is under one page). */
	le64enc_p(buf + EHDR_SIZE + 4 * PHDR_SIZE + PHDR_OFF_P_OFFSET,
	    ps + HIB_PAGE_SIZE);
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(malformed_pt_load_misalign);
ATF_TC_BODY(malformed_pt_load_misalign, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	/* Set XSAVE p_paddr nonzero (must be zero). */
	le64enc_p(buf + EHDR_SIZE + 2 * PHDR_SIZE + PHDR_OFF_P_PADDR, 1);
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(malformed_pt_load_filesz_memsz);
ATF_TC_BODY(malformed_pt_load_filesz_memsz, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	/* Set p_memsz != p_filesz. */
	le64enc_p(buf + EHDR_SIZE + 2 * PHDR_SIZE + PHDR_OFF_P_MEMSZ,
	    HIB_PAGE_SIZE * 2);
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(malformed_nonzero_padding);
ATF_TC_BODY(malformed_nonzero_padding, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps, phdr_table_end;
	uint16_t phnum, phentsize;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	phnum = le16dec(buf + EHDR_OFF_E_PHNUM);
	phentsize = le16dec(buf + EHDR_OFF_E_PHENTSIZE);
	phdr_table_end = EHDR_SIZE + (uint64_t)phnum * phentsize;
	ATF_REQUIRE(phdr_table_end < ps);
	ATF_REQUIRE_EQ(0, buf[phdr_table_end]);
	/* Write a nonzero byte in the padding after the phdr table. */
	buf[phdr_table_end] = 0xaa;
	ATF_CHECK_EQ(EINVAL, hibernate_image_decode(buf, ps, &img));
}

static void
check_bad_landing(uint64_t va, uint64_t pa)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t cb_off, ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	cb_off = align_up(EHDR_SIZE + 5 * PHDR_SIZE, HIB_PAGE_SIZE);
	le64enc_p(buf + cb_off + HIBERNATE_CB_OFF_LANDING_VA, va);
	le64enc_p(buf + cb_off + HIBERNATE_CB_OFF_LANDING_PA, pa);
	ATF_CHECK_EQ(EINVAL, hibernate_image_decode(buf, ps, &img));
}

ATF_TC_WITHOUT_HEAD(malformed_landing_zero_va);
ATF_TC_BODY(malformed_landing_zero_va, tc)
{
	check_bad_landing(0, TEST_LANDING_PA);
}

ATF_TC_WITHOUT_HEAD(malformed_landing_zero_pa);
ATF_TC_BODY(malformed_landing_zero_pa, tc)
{
	check_bad_landing(TEST_LANDING_VA, 0);
}

ATF_TC_WITHOUT_HEAD(malformed_landing_unaligned_va);
ATF_TC_BODY(malformed_landing_unaligned_va, tc)
{
	check_bad_landing(TEST_LANDING_VA + 1, TEST_LANDING_PA);
}

ATF_TC_WITHOUT_HEAD(malformed_landing_unaligned_pa);
ATF_TC_BODY(malformed_landing_unaligned_pa, tc)
{
	check_bad_landing(TEST_LANDING_VA, TEST_LANDING_PA + 1);
}

ATF_TC_WITHOUT_HEAD(malformed_landing_noncanonical_va);
ATF_TC_BODY(malformed_landing_noncanonical_va, tc)
{
	check_bad_landing(UINT64_C(0x0000800000000000), TEST_LANDING_PA);
}

ATF_TC_WITHOUT_HEAD(malformed_landing_bit63_clear_va);
ATF_TC_BODY(malformed_landing_bit63_clear_va, tc)
{
	check_bad_landing(UINT64_C(0x0000000080200000), TEST_LANDING_PA);
}

ATF_TC_WITHOUT_HEAD(malformed_cb_wrong_version);
ATF_TC_BODY(malformed_cb_wrong_version, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps, cb_off;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	cb_off = align_up(EHDR_SIZE + 5 * PHDR_SIZE, HIB_PAGE_SIZE);
	le32enc_p(buf + cb_off + HIBERNATE_CB_OFF_VERSION, 2);
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(malformed_cb_wrong_size);
ATF_TC_BODY(malformed_cb_wrong_size, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps, cb_off;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	cb_off = align_up(EHDR_SIZE + 5 * PHDR_SIZE, HIB_PAGE_SIZE);
	le32enc_p(buf + cb_off + HIBERNATE_CB_OFF_ENCODED_SIZE, 128);
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(pci_identity_round_trip);
ATF_TC_BODY(pci_identity_round_trip, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps, cb_off, crc_off;
	uint32_t crc;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	cb_off = align_up(EHDR_SIZE + 5 * PHDR_SIZE, HIB_PAGE_SIZE);
	crc_off = cb_off + HIBERNATE_CB_OFF_CRC32C;
	le32enc_p(buf + cb_off + HIBERNATE_CB_OFF_PCI_FUNCTION_COUNT, 4);
	le32enc_p(buf + cb_off + HIBERNATE_CB_OFF_PCI_INVENTORY_CRC32C,
	    UINT32_C(0xabcdef01));
	crc = test_image_crc32c(buf, sizeof(buf), (size_t)crc_off);
	le64enc_p(buf + crc_off, crc);

	ATF_REQUIRE_EQ(0, hibernate_image_decode(buf, ps, &img));
	ATF_CHECK_EQ(4U, img.hi_cb.hc_pci_function_count);
	ATF_CHECK_EQ(UINT32_C(0xabcdef01), img.hi_cb.hc_pci_inventory_crc32c);
}

ATF_TC_WITHOUT_HEAD(malformed_pci_zero_count);
ATF_TC_BODY(malformed_pci_zero_count, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps, cb_off, crc_off;
	uint32_t crc;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	cb_off = align_up(EHDR_SIZE + 5 * PHDR_SIZE, HIB_PAGE_SIZE);
	crc_off = cb_off + HIBERNATE_CB_OFF_CRC32C;
	le32enc_p(buf + cb_off + HIBERNATE_CB_OFF_PCI_FUNCTION_COUNT, 0);
	crc = test_image_crc32c(buf, sizeof(buf), (size_t)crc_off);
	le64enc_p(buf + crc_off, crc);

	ATF_CHECK_EQ(EINVAL, hibernate_image_decode(buf, ps, &img));
}

ATF_TC_WITHOUT_HEAD(malformed_pci_reserved_0b8);
ATF_TC_BODY(malformed_pci_reserved_0b8, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps, cb_off, crc_off;
	uint32_t crc;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	cb_off = align_up(EHDR_SIZE + 5 * PHDR_SIZE, HIB_PAGE_SIZE);
	crc_off = cb_off + HIBERNATE_CB_OFF_CRC32C;
	buf[cb_off + HIBERNATE_CB_OFF_RESERVED_0B8] = 1;
	crc = test_image_crc32c(buf, sizeof(buf), (size_t)crc_off);
	le64enc_p(buf + crc_off, crc);

	ATF_CHECK_EQ(EINVAL, hibernate_image_decode(buf, ps, &img));
}

ATF_TC_WITHOUT_HEAD(malformed_crc_high_nonzero);
ATF_TC_BODY(malformed_crc_high_nonzero, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps, cb_off;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	cb_off = align_up(EHDR_SIZE + 5 * PHDR_SIZE, HIB_PAGE_SIZE);
	/* Set high 32 bits of the 8-byte CRC field to nonzero. */
	le32enc_p(buf + cb_off + HIBERNATE_CB_OFF_CRC32C + 4, 0x00000001);
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(malformed_bad_machine_flags);
ATF_TC_BODY(malformed_bad_machine_flags, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps, cb_off;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	cb_off = align_up(EHDR_SIZE + 5 * PHDR_SIZE, HIB_PAGE_SIZE);
	/* ABI 1 defines no machine_flags bits; any nonzero is invalid. */
	le64enc_p(buf + cb_off + HIBERNATE_CB_OFF_MACHINE_FLAGS, 1);
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(malformed_bad_xcr0);
ATF_TC_BODY(malformed_bad_xcr0, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps;
	uint64_t pcb_off, cb_off;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	cb_off = align_up(EHDR_SIZE + 5 * PHDR_SIZE, HIB_PAGE_SIZE);
	pcb_off = align_up(cb_off + HIBERNATE_CB_ENCODED_SIZE, HIB_PAGE_SIZE);
	/*
	 * ABI 1 accepts any enabled component within
	 * HIBERNATE_XCR0_SUPPORTED_MASK (0x603ff), which includes AVX
	 * (bit 2).  hp_xsave_enabled_mask must equal hp_xcr0.
	 */
	/* AVX (bit 2) is supported: accepted when the mask mirrors XCR0. */
	le64enc_p(buf + pcb_off + HIBERNATE_PCB_OFF_XCR0,
	    HIBERNATE_XCR0_X87 | HIBERNATE_XCR0_SSE | HIBERNATE_XCR0_AVX);
	le64enc_p(buf + pcb_off + HIBERNATE_PCB_OFF_XSAVE_ENABLED_MASK,
	    HIBERNATE_XCR0_X87 | HIBERNATE_XCR0_SSE | HIBERNATE_XCR0_AVX);
	ATF_CHECK_EQ(0, hibernate_image_decode(buf, ps, &img));
	/* A component outside the closed supported mask is rejected. */
	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	le64enc_p(buf + pcb_off + HIBERNATE_PCB_OFF_XCR0,
	    HIBERNATE_XCR0_X87 | HIBERNATE_XCR0_SSE | (UINT64_C(1) << 63));
	le64enc_p(buf + pcb_off + HIBERNATE_PCB_OFF_XSAVE_ENABLED_MASK,
	    HIBERNATE_XCR0_X87 | HIBERNATE_XCR0_SSE | (UINT64_C(1) << 63));
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
	/* hp_xsave_enabled_mask != hp_xcr0 is rejected. */
	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	le64enc_p(buf + pcb_off + HIBERNATE_PCB_OFF_XSAVE_ENABLED_MASK,
	    HIBERNATE_XCR0_X87);
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(malformed_bad_xsave_format);
ATF_TC_BODY(malformed_bad_xsave_format, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps, cb_off, pcb_off;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	cb_off = align_up(EHDR_SIZE + 5 * PHDR_SIZE, HIB_PAGE_SIZE);
	pcb_off = align_up(cb_off + HIBERNATE_CB_ENCODED_SIZE, HIB_PAGE_SIZE);
	le32enc_p(buf + pcb_off + HIBERNATE_PCB_OFF_XSAVE_FORMAT, 0);
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(malformed_bad_xsave_len);
ATF_TC_BODY(malformed_bad_xsave_len, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps, cb_off, pcb_off;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	cb_off = align_up(EHDR_SIZE + 5 * PHDR_SIZE, HIB_PAGE_SIZE);
	pcb_off = align_up(cb_off + HIBERNATE_CB_ENCODED_SIZE, HIB_PAGE_SIZE);
	/*
	 * ABI 1: xsave_length has no fixed maximum but must be at least
	 * the 576-byte canonical minimum and must equal the sole XSAVE
	 * program header's p_filesz.
	 */
	/* xsave_length < 576: rejected. */
	le32enc_p(buf + pcb_off + HIBERNATE_PCB_OFF_XSAVE_LENGTH, 575);
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
	/* xsave_length != the sole XSAVE phdr p_filesz: rejected. */
	le32enc_p(buf + pcb_off + HIBERNATE_PCB_OFF_XSAVE_LENGTH, 640);
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(malformed_pcb_reserved_nonzero);
ATF_TC_BODY(malformed_pcb_reserved_nonzero, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps, cb_off, pcb_off;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	cb_off = align_up(EHDR_SIZE + 5 * PHDR_SIZE, HIB_PAGE_SIZE);
	pcb_off = align_up(cb_off + HIBERNATE_CB_ENCODED_SIZE, HIB_PAGE_SIZE);
	/* A nonzero byte in the reserved [0x0d0,0x400) region rejects. */
	buf[pcb_off + HIBERNATE_PCB_OFF_RESERVED_0D0] = 0x01;
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(malformed_missing_xsave);
ATF_TC_BODY(malformed_missing_xsave, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps;

	/* CB, PCB and one run, but no XSAVE program header. */
	ps = build_image_ex(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5, 0, 0);
	ATF_CHECK_EQ(EINVAL, hibernate_image_decode(buf, ps, &img));
}

ATF_TC_WITHOUT_HEAD(malformed_duplicate_xsave);
ATF_TC_BODY(malformed_duplicate_xsave, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps;

	/* Two XSAVE program headers. */
	ps = build_image_ex(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5, 1, 1);
	ATF_CHECK_EQ(EINVAL, hibernate_image_decode(buf, ps, &img));
}

ATF_TC_WITHOUT_HEAD(malformed_xsave_paddr);
ATF_TC_BODY(malformed_xsave_paddr, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	/* phdr[2] is the sole XSAVE object; p_paddr must be 0. */
	le64enc_p(buf + EHDR_SIZE + 2 * PHDR_SIZE + PHDR_OFF_P_PADDR,
	    UINT64_C(0x40));
	ATF_CHECK_EQ(EINVAL, hibernate_image_decode(buf, ps, &img));
}

ATF_TC_WITHOUT_HEAD(malformed_xsave_misalign);
ATF_TC_BODY(malformed_xsave_misalign, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	/* XSAVE p_offset must be 64-byte aligned. */
	le64enc_p(buf + EHDR_SIZE + 2 * PHDR_SIZE + PHDR_OFF_P_OFFSET, ps + 8);
	ATF_CHECK_EQ(EINVAL, hibernate_image_decode(buf, ps, &img));
}

ATF_TC_WITHOUT_HEAD(malformed_xsave_filesz_memsz);
ATF_TC_BODY(malformed_xsave_filesz_memsz, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	/* XSAVE p_filesz must equal p_memsz. */
	le64enc_p(buf + EHDR_SIZE + 2 * PHDR_SIZE + PHDR_OFF_P_MEMSZ,
	    UINT64_C(576) + 64);
	ATF_CHECK_EQ(EINVAL, hibernate_image_decode(buf, ps, &img));
}

ATF_TC_WITHOUT_HEAD(malformed_xsave_desc_mismatch);
ATF_TC_BODY(malformed_xsave_desc_mismatch, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t cb_off, pcb_off, ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	cb_off = align_up(EHDR_SIZE + 5 * PHDR_SIZE, HIB_PAGE_SIZE);
	pcb_off = align_up(cb_off + HIBERNATE_CB_ENCODED_SIZE, HIB_PAGE_SIZE);
	/* Descriptor hp_xsave_length must equal the XSAVE p_filesz. */
	le32enc_p(buf + pcb_off + HIBERNATE_PCB_OFF_XSAVE_LENGTH, 640);
	ATF_CHECK_EQ(EINVAL, hibernate_image_decode(buf, ps, &img));
}

ATF_TC_WITHOUT_HEAD(malformed_metadata_too_large);
ATF_TC_BODY(malformed_metadata_too_large, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps, cb_off;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	cb_off = align_up(EHDR_SIZE + 5 * PHDR_SIZE, HIB_PAGE_SIZE);
	/* Set metadata_length > 64029. */
	le64enc_p(buf + cb_off + HIBERNATE_CB_OFF_METADATA_LENGTH, 64030);
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(malformed_payload_start_too_large);
ATF_TC_BODY(malformed_payload_start_too_large, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps, cb_off;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	cb_off = align_up(EHDR_SIZE + 5 * PHDR_SIZE, HIB_PAGE_SIZE);
	/*
	 * Set payload_start in the CB to a value > HIBERNATE_META_BUF_MAX
	 * (65536) - the CB cross-validation will catch this.
	 */
	le64enc_p(buf + cb_off + HIBERNATE_CB_OFF_PAYLOAD_START, 65537);
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(malformed_payload_after_image);
ATF_TC_BODY(malformed_payload_after_image, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t ps, cb_off;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	cb_off = align_up(EHDR_SIZE + 5 * PHDR_SIZE, HIB_PAGE_SIZE);
	/*
	 * Set image_length to ps - 1 so payload_start > image_length.
	 * Also update metadata_length to match ps (the actual prefix).
	 */
	le64enc_p(buf + cb_off + HIBERNATE_CB_OFF_IMAGE_LENGTH, ps - 1);
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(malformed_checked_overflow);
ATF_TC_BODY(malformed_checked_overflow, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint8_t *ph;
	uint64_t ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	/* RUNS at a near-UINT64_MAX offset must refuse. */
	ph = buf + EHDR_SIZE + 3 * PHDR_SIZE;
	le64enc_p(ph + PHDR_OFF_P_OFFSET, UINT64_MAX - HIB_PAGE_SIZE + 1);
	ATF_CHECK_EQ(EINVAL, hibernate_image_decode(buf, ps, &img));
}

ATF_TC_WITHOUT_HEAD(malformed_payload_gap);
ATF_TC_BODY(malformed_payload_gap, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t cb_off, pcb_off, pcb_end, ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	cb_off = align_up(EHDR_SIZE + 5 * PHDR_SIZE, HIB_PAGE_SIZE);
	pcb_off = align_up(cb_off + HIBERNATE_CB_ENCODED_SIZE, HIB_PAGE_SIZE);
	pcb_end = pcb_off + HIBERNATE_PCB_ENCODED_SIZE;
	ATF_REQUIRE(pcb_end < ps);
	buf[pcb_end] = 0xa5;
	ATF_CHECK_EQ(EINVAL, hibernate_image_decode(buf, ps, &img));
}

ATF_TC_WITHOUT_HEAD(malformed_destination_totals);
ATF_TC_BODY(malformed_destination_totals, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t cb_off, ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	cb_off = align_up(EHDR_SIZE + 5 * PHDR_SIZE, HIB_PAGE_SIZE);
	le64enc_p(buf + cb_off + HIBERNATE_CB_OFF_DESTINATION_PAGES, 2);
	le64enc_p(buf + cb_off + HIBERNATE_CB_OFF_DESTINATION_BYTES,
	    2 * HIB_PAGE_SIZE);
	ATF_CHECK_EQ(EINVAL, hibernate_image_decode(buf, ps, &img));
}

ATF_TC_WITHOUT_HEAD(malformed_source_vector_bytes);
ATF_TC_BODY(malformed_source_vector_bytes, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t cb_off, ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	cb_off = align_up(EHDR_SIZE + 5 * PHDR_SIZE, HIB_PAGE_SIZE);
	/* One destination page needs 8 source-vector bytes, not 16. */
	le64enc_p(buf + cb_off + HIBERNATE_CB_OFF_SOURCE_VECTOR_BYTES, 16);
	ATF_CHECK_EQ(EINVAL, hibernate_image_decode(buf, ps, &img));
}

ATF_TC_WITHOUT_HEAD(align_up_checked_invalid);
ATF_TC_BODY(align_up_checked_invalid, tc)
{
	uint64_t out;

	ATF_CHECK_EQ(EINVAL,
	    hibernate_align_up_checked(UINT64_C(0x1000), 0, &out));
	ATF_CHECK_EQ(EINVAL,
	    hibernate_align_up_checked(UINT64_C(0x1000), 3, &out));
	ATF_CHECK_EQ(EINVAL, hibernate_align_up_checked(UINT64_C(0x1000),
	    HIB_PAGE_SIZE, NULL));
	ATF_REQUIRE_EQ(0, hibernate_align_up_checked(UINT64_C(0x1001),
	    HIB_PAGE_SIZE, &out));
	ATF_CHECK_EQ(UINT64_C(0x2000), out);
}

ATF_TC_WITHOUT_HEAD(arithmetic_boundaries);
ATF_TC_BODY(arithmetic_boundaries, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 6];
	struct hibernate_image img;
	uint8_t *runs, *pages;
	uint64_t ps;

	/* RUNS p_filesz must be a nonzero multiple of one 16-byte record. */
	ps = build_image(buf, sizeof(buf), 1, sizeof(buf));
	runs = buf + EHDR_SIZE + 3 * PHDR_SIZE;
	le64enc_p(runs + PHDR_OFF_P_FILESZ, 15);
	le64enc_p(runs + PHDR_OFF_P_MEMSZ, 15);
	ATF_CHECK_EQ(EINVAL, hibernate_image_decode(buf, ps, &img));

	/* R may not exceed hc_destination_pages. */
	ps = build_image(buf, sizeof(buf), 1, sizeof(buf));
	runs = buf + EHDR_SIZE + 3 * PHDR_SIZE;
	le64enc_p(runs + PHDR_OFF_P_FILESZ, 32);
	le64enc_p(runs + PHDR_OFF_P_MEMSZ, 32);
	ATF_CHECK_EQ(EINVAL, hibernate_image_decode(buf, ps, &img));

	/* PAGES must end exactly at hc_image_length, with no trailing gap. */
	ps = build_image(buf, sizeof(buf), 1, sizeof(buf));
	pages = buf + EHDR_SIZE + 4 * PHDR_SIZE;
	le64enc_p(pages + PHDR_OFF_P_FILESZ, 2 * HIB_PAGE_SIZE);
	le64enc_p(pages + PHDR_OFF_P_MEMSZ, 2 * HIB_PAGE_SIZE);
	ATF_CHECK_EQ(EINVAL, hibernate_image_decode(buf, ps, &img));
}

/* ------------------------------------------------------------------ */
/* CRC tests                                                            */
/* ------------------------------------------------------------------ */

ATF_TC_WITHOUT_HEAD(crc_vector_empty);
ATF_TC_BODY(crc_vector_empty, tc)
{
	/* Both the production and oracle functions must agree on empty. */
	uint32_t oracle = test_crc32c(NULL, 0);
	uint32_t prod = hibernate_crc32c_update(UINT32_C(0xffffffff), NULL, 0) ^
	    UINT32_C(0xffffffff);
	ATF_CHECK_EQ(UINT32_C(0x00000000), oracle);
	ATF_CHECK_EQ(UINT32_C(0x00000000), prod);
}

ATF_TC_WITHOUT_HEAD(crc_vector_123456789);
ATF_TC_BODY(crc_vector_123456789, tc)
{
	static const uint8_t input[] = "123456789";
	uint32_t oracle = test_crc32c(input, 9);
	uint32_t prod = hibernate_crc32c_update(UINT32_C(0xffffffff), input,
			    9) ^
	    UINT32_C(0xffffffff);
	ATF_CHECK_EQ(UINT32_C(0xe3069283), oracle);
	ATF_CHECK_EQ(UINT32_C(0xe3069283), prod);
}

ATF_TC_WITHOUT_HEAD(crc_whole_image_recompute);
ATF_TC_BODY(crc_whole_image_recompute, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t cb_off, crc_off, image_len, ps;
	uint32_t crc, stored;
	size_t i;

	image_len = sizeof(buf);
	ps = build_image(buf, sizeof(buf), 1, image_len);
	cb_off = align_up(EHDR_SIZE + 5 * PHDR_SIZE, HIB_PAGE_SIZE);
	crc_off = cb_off + HIBERNATE_CB_OFF_CRC32C;

	/* Supply nonzero bytes in the first payload page. */
	for (i = (size_t)ps; i < (size_t)ps + HIB_PAGE_SIZE; i++)
		buf[i] = (uint8_t)(i * 37U + 11U);

	crc = test_image_crc32c(buf, sizeof(buf), (size_t)crc_off);
	le64enc_p(buf + crc_off, crc);
	ATF_REQUIRE_EQ(0, hibernate_image_decode(buf, ps, &img));
	stored = img.hi_cb.hc_crc32c;
	ATF_CHECK_EQ(stored,
	    test_image_crc32c(buf, sizeof(buf), (size_t)crc_off));

	/*
	 * The stored field is virtually zero and cannot affect recomputation.
	 */
	le32enc_p(buf + crc_off, stored ^ UINT32_C(0x5a5a5a5a));
	ATF_CHECK_EQ(crc, test_image_crc32c(buf, sizeof(buf), (size_t)crc_off));

	/* Every other covered mutation must affect recomputation. */
	le32enc_p(buf + crc_off, stored);
	buf[cb_off + HIBERNATE_CB_OFF_COPY_LIST_BOUND] ^= 1;
	ATF_CHECK(crc != test_image_crc32c(buf, sizeof(buf), (size_t)crc_off));
	buf[cb_off + HIBERNATE_CB_OFF_COPY_LIST_BOUND] ^= 1;

	/* First, middle, and final XSAVE bytes are all CRC-covered. */
	{
		uint64_t xo = img.hi_xsave_offset;
		uint64_t xl = img.hi_xsave_length;
		uint64_t xb[3];

		xb[0] = xo;
		xb[1] = xo + xl / 2;
		xb[2] = xo + xl - 1;
		for (i = 0; i < 3; i++) {
			buf[xb[i]] ^= 1;
			ATF_CHECK_MSG(crc !=
				test_image_crc32c(buf, sizeof(buf),
				    (size_t)crc_off),
			    "XSAVE byte %zu not covered", i);
			buf[xb[i]] ^= 1;
		}
	}
}

/* ------------------------------------------------------------------ */
/* Iterator tests                                                       */
/* ------------------------------------------------------------------ */

/*
 * Collect all intervals from the iterator into a flat array.
 * Returns the count, or -1 on iterator error.
 */
#define MAX_INTERVALS 4096
static int
collect_intervals(const struct hibernate_image *img,
    struct hibernate_image_interval *out, int maxn)
{
	struct hibernate_image_iterator it;
	struct hibernate_image_interval iv;
	int n = 0;
	int err;

	memset(&it, 0, sizeof(it));
	it.hii_image = img;
	it.hii_phase = HIIP_METADATA;
	it.hii_cursor = 0;
	it.hii_next_index = 0;
	it.hii_error = 0;

	for (;;) {
		err = hibernate_image_interval_next(&it, &iv);
		if (err == ENOENT)
			break;
		if (err != 0)
			return (-1);
		if (n >= maxn)
			return (-1);
		out[n++] = iv;
	}
	return (n);
}

ATF_TC_WITHOUT_HEAD(iterator_ordering);
ATF_TC_BODY(iterator_ordering, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	static struct hibernate_image_interval ivs[MAX_INTERVALS];
	struct hibernate_image img;
	uint64_t ps;
	int n, i;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	ATF_REQUIRE_EQ(0, hibernate_image_decode(buf, ps, &img));
	n = collect_intervals(&img, ivs, MAX_INTERVALS);
	ATF_REQUIRE(n > 0);

	for (i = 1; i < n; i++) {
		ATF_CHECK_MSG(ivs[i].hii_offset > ivs[i - 1].hii_offset,
		    "interval %d offset %llu <= interval %d offset %llu", i,
		    (unsigned long long)ivs[i].hii_offset, i - 1,
		    (unsigned long long)ivs[i - 1].hii_offset);
	}
}

ATF_TC_WITHOUT_HEAD(iterator_adjacency);
ATF_TC_BODY(iterator_adjacency, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	static struct hibernate_image_interval ivs[MAX_INTERVALS];
	struct hibernate_image img;
	uint64_t ps;
	int n, i;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	ATF_REQUIRE_EQ(0, hibernate_image_decode(buf, ps, &img));
	n = collect_intervals(&img, ivs, MAX_INTERVALS);
	ATF_REQUIRE(n > 0);

	for (i = 1; i < n; i++) {
		uint64_t prev_end = ivs[i - 1].hii_offset +
		    ivs[i - 1].hii_length;
		ATF_CHECK_MSG(ivs[i].hii_offset == prev_end,
		    "gap between interval %d end %llu and interval %d "
		    "start %llu",
		    i - 1, (unsigned long long)prev_end, i,
		    (unsigned long long)ivs[i].hii_offset);
	}
}

ATF_TC_WITHOUT_HEAD(iterator_coverage);
ATF_TC_BODY(iterator_coverage, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	static struct hibernate_image_interval ivs[MAX_INTERVALS];
	struct hibernate_image img;
	uint64_t ps;
	int n, i;
	uint64_t total = 0;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	ATF_REQUIRE_EQ(0, hibernate_image_decode(buf, ps, &img));
	n = collect_intervals(&img, ivs, MAX_INTERVALS);
	ATF_REQUIRE(n > 0);

	/* First interval must start at 0. */
	ATF_CHECK_EQ(0ULL, (unsigned long long)ivs[0].hii_offset);
	/* Last interval must end at image_length. */
	{
		uint64_t last_end = ivs[n - 1].hii_offset +
		    ivs[n - 1].hii_length;
		ATF_CHECK_EQ(img.hi_image_length, (unsigned long long)last_end);
	}
	/* Total length must equal image_length. */
	for (i = 0; i < n; i++)
		total += ivs[i].hii_length;
	ATF_CHECK_EQ(img.hi_image_length, total);
}

ATF_TC_WITHOUT_HEAD(iterator_enoent);
ATF_TC_BODY(iterator_enoent, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	static struct hibernate_image_interval ivs[MAX_INTERVALS];
	struct hibernate_image img;
	struct hibernate_image_interval iv;
	struct hibernate_image_iterator it;
	uint64_t ps;
	int n, err;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	ATF_REQUIRE_EQ(0, hibernate_image_decode(buf, ps, &img));
	n = collect_intervals(&img, ivs, MAX_INTERVALS);
	ATF_REQUIRE(n > 0);

	/* Initialize a fresh iterator and drain it. */
	memset(&it, 0, sizeof(it));
	it.hii_image = &img;
	it.hii_phase = HIIP_METADATA;
	it.hii_cursor = 0;
	it.hii_next_index = 0;
	it.hii_error = 0;

	/* Drain the iterator. */
	{
		struct hibernate_image_interval tmp;
		for (;;) {
			err = hibernate_image_interval_next(&it, &tmp);
			if (err != 0)
				break;
		}
		ATF_CHECK_EQ(ENOENT, err);
	}

	/* Subsequent calls must also return ENOENT. */
	err = hibernate_image_interval_next(&it, &iv);
	ATF_CHECK_EQ(ENOENT, err);
	err = hibernate_image_interval_next(&it, &iv);
	ATF_CHECK_EQ(ENOENT, err);
}

ATF_TC_WITHOUT_HEAD(iterator_sticky_error);
ATF_TC_BODY(iterator_sticky_error, tc)
{
	struct hibernate_image img;
	struct hibernate_image_iterator it;
	struct hibernate_image_interval iv;
	int err1, err2;

	/* Force a sticky error by setting hii_error directly. */
	memset(&img, 0, sizeof(img));
	memset(&it, 0, sizeof(it));
	it.hii_image = &img;
	it.hii_phase = HIIP_METADATA;
	it.hii_error = EINVAL;

	err1 = hibernate_image_interval_next(&it, &iv);
	err2 = hibernate_image_interval_next(&it, &iv);
	ATF_CHECK_EQ(EINVAL, err1);
	ATF_CHECK_EQ(EINVAL, err2);
}

ATF_TC_WITHOUT_HEAD(iterator_fixed_five_headers);
ATF_TC_BODY(iterator_fixed_five_headers, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 8];
	static struct hibernate_image_interval ivs[MAX_INTERVALS];
	struct hibernate_image img;
	uint64_t ps, total;
	int n, i;

	ps = build_image(buf, sizeof(buf), 3, sizeof(buf));
	ATF_REQUIRE_EQ(0, hibernate_image_decode(buf, ps, &img));
	ATF_CHECK_EQ(5U, img.hi_phnum);

	n = collect_intervals(&img, ivs, MAX_INTERVALS);
	ATF_REQUIRE(n > 0);
	total = 0;
	for (i = 0; i < n; i++)
		total += ivs[i].hii_length;
	ATF_CHECK_EQ(img.hi_image_length, total);
	for (i = 1; i < n; i++) {
		uint64_t previous_end;

		previous_end = ivs[i - 1].hii_offset + ivs[i - 1].hii_length;
		ATF_CHECK_EQ(previous_end, ivs[i].hii_offset);
	}
}

ATF_TC_WITHOUT_HEAD(meta_check_phdr_end_predicate);
ATF_TC_BODY(meta_check_phdr_end_predicate, tc)
{
	/* The fixed five-header ELF+program-header table length. */
	ATF_CHECK_EQ(0, hibernate_meta_check_phdr_end(50464));
	ATF_CHECK_EQ(E2BIG, hibernate_meta_check_phdr_end(50465));
}

ATF_TC_WITHOUT_HEAD(meta_check_total_predicate);
ATF_TC_BODY(meta_check_total_predicate, tc)
{
	ATF_CHECK_EQ(0, hibernate_meta_check_total(64029, 65536, 1000000));
	ATF_CHECK_EQ(EINVAL, hibernate_meta_check_total(65536, 65536, 1000000));
	ATF_CHECK_EQ(EINVAL, hibernate_meta_check_total(65537, 65536, 1000000));
	ATF_CHECK_EQ(EINVAL, hibernate_meta_check_total(0, 65536, 1000000));
	/* buf_max smaller than total: E2BIG. */
	ATF_CHECK_EQ(E2BIG, hibernate_meta_check_total(12288, 12000, 1000000));
	/* total above the image length: EINVAL. */
	ATF_CHECK_EQ(EINVAL, hibernate_meta_check_total(12288, 65536, 100));
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, golden_marker_encoding);
	ATF_TP_ADD_TC(tp, golden_cb_encoding);
	ATF_TP_ADD_TC(tp, golden_pcb_encoding);
	ATF_TP_ADD_TC(tp, golden_le_fields);
	ATF_TP_ADD_TC(tp, golden_zero_reserved);
	ATF_TP_ADD_TC(tp, golden_xsave_valid);
	ATF_TP_ADD_TC(tp, golden_padding_payload_start);
	ATF_TP_ADD_TC(tp, golden_pt_load_intervals);
	ATF_TP_ADD_TC(tp, golden_phnum_1);
	ATF_TP_ADD_TC(tp, golden_phnum_2);
	ATF_TP_ADD_TC(tp, golden_phnum_4);
	ATF_TP_ADD_TC(tp, golden_phnum_6);
	ATF_TP_ADD_TC(tp, malformed_phnum_0);
	ATF_TP_ADD_TC(tp, malformed_phnum_901);
	ATF_TP_ADD_TC(tp, malformed_truncation);
	ATF_TP_ADD_TC(tp, malformed_elf_magic);
	ATF_TP_ADD_TC(tp, malformed_elf_class);
	ATF_TP_ADD_TC(tp, malformed_elf_data);
	ATF_TP_ADD_TC(tp, malformed_elf_type);
	ATF_TP_ADD_TC(tp, malformed_elf_machine);
	ATF_TP_ADD_TC(tp, malformed_entry_size);
	ATF_TP_ADD_TC(tp, malformed_unknown_seg_type);
	ATF_TP_ADD_TC(tp, malformed_missing_cb);
	ATF_TP_ADD_TC(tp, malformed_missing_pcb);
	ATF_TP_ADD_TC(tp, malformed_duplicate_cb);
	ATF_TP_ADD_TC(tp, malformed_duplicate_pcb);
	ATF_TP_ADD_TC(tp, malformed_backward_offset);
	ATF_TP_ADD_TC(tp, malformed_overlapping_load);
	ATF_TP_ADD_TC(tp, malformed_pt_load_misalign);
	ATF_TP_ADD_TC(tp, malformed_pt_load_filesz_memsz);
	ATF_TP_ADD_TC(tp, malformed_nonzero_padding);
	ATF_TP_ADD_TC(tp, malformed_landing_zero_va);
	ATF_TP_ADD_TC(tp, malformed_landing_zero_pa);
	ATF_TP_ADD_TC(tp, malformed_landing_unaligned_va);
	ATF_TP_ADD_TC(tp, malformed_landing_unaligned_pa);
	ATF_TP_ADD_TC(tp, malformed_landing_noncanonical_va);
	ATF_TP_ADD_TC(tp, malformed_landing_bit63_clear_va);
	ATF_TP_ADD_TC(tp, malformed_cb_wrong_version);
	ATF_TP_ADD_TC(tp, malformed_cb_wrong_size);
	ATF_TP_ADD_TC(tp, pci_identity_round_trip);
	ATF_TP_ADD_TC(tp, malformed_pci_zero_count);
	ATF_TP_ADD_TC(tp, malformed_pci_reserved_0b8);
	ATF_TP_ADD_TC(tp, malformed_crc_high_nonzero);
	ATF_TP_ADD_TC(tp, malformed_bad_machine_flags);
	ATF_TP_ADD_TC(tp, malformed_bad_xcr0);
	ATF_TP_ADD_TC(tp, malformed_bad_xsave_format);
	ATF_TP_ADD_TC(tp, malformed_bad_xsave_len);
	ATF_TP_ADD_TC(tp, malformed_pcb_reserved_nonzero);
	ATF_TP_ADD_TC(tp, malformed_missing_xsave);
	ATF_TP_ADD_TC(tp, malformed_duplicate_xsave);
	ATF_TP_ADD_TC(tp, malformed_xsave_paddr);
	ATF_TP_ADD_TC(tp, malformed_xsave_misalign);
	ATF_TP_ADD_TC(tp, malformed_xsave_filesz_memsz);
	ATF_TP_ADD_TC(tp, malformed_xsave_desc_mismatch);
	ATF_TP_ADD_TC(tp, malformed_metadata_too_large);
	ATF_TP_ADD_TC(tp, malformed_payload_start_too_large);
	ATF_TP_ADD_TC(tp, malformed_payload_after_image);
	ATF_TP_ADD_TC(tp, malformed_checked_overflow);
	ATF_TP_ADD_TC(tp, malformed_payload_gap);
	ATF_TP_ADD_TC(tp, malformed_destination_totals);
	ATF_TP_ADD_TC(tp, malformed_source_vector_bytes);
	ATF_TP_ADD_TC(tp, align_up_checked_invalid);
	ATF_TP_ADD_TC(tp, arithmetic_boundaries);
	ATF_TP_ADD_TC(tp, crc_vector_empty);
	ATF_TP_ADD_TC(tp, crc_vector_123456789);
	ATF_TP_ADD_TC(tp, crc_whole_image_recompute);
	ATF_TP_ADD_TC(tp, iterator_ordering);
	ATF_TP_ADD_TC(tp, iterator_adjacency);
	ATF_TP_ADD_TC(tp, iterator_coverage);
	ATF_TP_ADD_TC(tp, iterator_enoent);
	ATF_TP_ADD_TC(tp, iterator_sticky_error);
	ATF_TP_ADD_TC(tp, iterator_fixed_five_headers);
	ATF_TP_ADD_TC(tp, meta_check_phdr_end_predicate);
	ATF_TP_ADD_TC(tp, meta_check_total_predicate);
	return (atf_no_error());
}
