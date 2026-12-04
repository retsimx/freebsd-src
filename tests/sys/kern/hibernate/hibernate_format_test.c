/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Lewis Lakerink
 *
 * ATF test program for the ABI 1 hibernate image codec.
 *
 * Compiles kern/kern_hibernate.c directly (one authoritative decoder).
 * The independent CRC oracle is written inline; no production encoder
 * API is used.  Fixtures are built by small deterministic helpers.
 *
 * Test inventory:
 *   golden_marker_encoding      — exact 40-byte marker layout
 *   golden_cb_encoding          — exact 256-byte, 16-aligned CB
 *   golden_pcb_encoding         — exact 1024-byte, 64-aligned PCB
 *   golden_le_fields            — LE field decode correctness
 *   golden_zero_reserved        — zero reserved ranges pass
 *   golden_xsave_valid          — valid XSAVE + zero tail
 *   golden_padding_payload_start— valid padding/payload_start
 *   golden_pt_load_intervals    — valid PT_LOAD intervals
 *   golden_phnum_1              — literal phnum 1 rejected
 *   golden_phnum_2              — literal phnum 2 rejected
 *   golden_phnum_3              — minimum valid: CB + PCB + one PT_LOAD
 *   golden_phnum_900            — exact 900-phdr success
 *   malformed_phnum_0           — phdr count 0 rejected
 *   malformed_phnum_901         — phdr count 901 rejected
 *   malformed_truncation        — truncated buffer rejected
 *   malformed_elf_magic         — wrong ELF magic rejected
 *   malformed_elf_class         — wrong ELF class rejected
 *   malformed_elf_data          — wrong endianness rejected
 *   malformed_elf_type          — wrong e_type rejected
 *   malformed_elf_machine       — wrong e_machine rejected
 *   malformed_entry_size        — wrong phentsize rejected
 *   malformed_unknown_seg_type  — unknown segment type rejected
 *   malformed_missing_cb        — no CB segment rejected
 *   malformed_missing_pcb       — no PCB segment rejected
 *   malformed_duplicate_cb      — two CB segments rejected
 *   malformed_duplicate_pcb     — two PCB segments rejected
 *   malformed_backward_offset   — backward file offsets rejected
 *   malformed_overlapping_load  — overlapping PT_LOAD file ranges rejected
 *   malformed_pt_load_misalign  — misaligned PT_LOAD paddr rejected
 *   malformed_pt_load_filesz_memsz — p_filesz != p_memsz rejected
 *   malformed_nonzero_padding   — nonzero padding bytes rejected
 *   malformed_nonzero_reserved  — nonzero reserved ranges in CB/PCB rejected
 *   malformed_cb_wrong_version  — CB version != 1 rejected
 *   malformed_cb_wrong_size     — CB encoded_size != 256 rejected
 *   pci_identity_round_trip     — PCI count and CRC survive encode/decode
 *   malformed_pci_zero_count    — zero PCI function count rejected
 *   malformed_pci_reserved_0b8  — nonzero CB reserved byte 0x0b8 rejected
 *   malformed_crc_high_nonzero  — CRC high 32 bits nonzero rejected
 *   malformed_bad_machine_flags — undefined machine_flags bits rejected
 *   malformed_bad_xcr0          — undefined XCR0 bits rejected
 *   malformed_bad_xsave_format  — wrong XSAVE format rejected
 *   malformed_bad_xsave_len     — XSAVE length > 768 rejected
 *   malformed_pcb_reserved_nonzero— PCB reserved byte nonzero rejected
 *   malformed_metadata_too_large— metadata_length > 64029 rejected
 *   malformed_payload_start_too_large — payload_start > 65536 rejected
 *   malformed_payload_after_image — payload_start > image_length rejected
 *   malformed_checked_overflow  — checked PT_LOAD end overflow rejected
 *   malformed_payload_gap       — nonzero encoded zero gap rejected
 *   malformed_destination_totals — CB/PT_LOAD totals mismatch rejected
 *   arithmetic_boundaries       — 4 GiB through 2 TiB boundary vectors
 *   attempt_initializer         — explicit absent-marker initialization
 *   crc_vector_empty            — CRC32C("") == 0x00000000
 *   crc_vector_123456789        — CRC32C("123456789") == 0xe3069283
 *   crc_whole_image_recompute   — independent full-image CRC and mutations
 *   iterator_ordering           — intervals are strictly increasing
 *   iterator_adjacency          — intervals are adjacent (no gaps or overlaps)
 *   iterator_coverage           — exact [0, image_length) coverage
 *   iterator_enoent             — ENOENT after completion
 *   iterator_sticky_error       — sticky error propagation
 *   iterator_900_phdr           — 900-phdr iterator coverage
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

/* ------------------------------------------------------------------ */
/* Constants matching the ABI 1 wire format                            */
/* ------------------------------------------------------------------ */

#define HIB_PAGE_SIZE 4096U
#define TEST_LANDING_VA UINT64_C(0xffffffff80200000)
#define TEST_LANDING_PA UINT64_C(0x1000)
#define EHDR_SIZE     64U
#define PHDR_SIZE     56U

/* Offsets within each 56-byte phdr entry. */
#define PHDR_OFF_P_TYPE	  0
#define PHDR_OFF_P_FLAGS  4
#define PHDR_OFF_P_OFFSET 8
#define PHDR_OFF_P_VADDR  16
#define PHDR_OFF_P_PADDR  24
#define PHDR_OFF_P_FILESZ 32
#define PHDR_OFF_P_MEMSZ  40
#define PHDR_OFF_P_ALIGN  48

/* ELF header offsets. */
#define EHDR_OFF_EI_MAG0     0
#define EHDR_OFF_EI_CLASS    4
#define EHDR_OFF_EI_DATA     5
#define EHDR_OFF_EI_VERSION  6
#define EHDR_OFF_E_TYPE	     16
#define EHDR_OFF_E_MACHINE   18
#define EHDR_OFF_E_VERSION   20
#define EHDR_OFF_E_PHOFF     32
#define EHDR_OFF_E_EHSIZE    52
#define EHDR_OFF_E_PHENTSIZE 54
#define EHDR_OFF_E_PHNUM     56

/* ------------------------------------------------------------------ */
/* Independent CRC32C oracle                                           */
/* ------------------------------------------------------------------ */
/*
 * Independently implemented here.  Uses the same reflected Castagnoli
 * polynomial 0x82f63b78 but is written separately from the production
 * hibernate_crc32c_update() to act as an independent oracle.
 */
#define TEST_CRC32C_POLY UINT32_C(0x82f63b78)

static uint32_t
test_crc32c_update(uint32_t crc, const void *buf, size_t len)
{
	const uint8_t *p = (const uint8_t *)buf;
	size_t i;
	int b;

	for (i = 0; i < len; i++) {
		crc ^= p[i];
		for (b = 0; b < 8; b++)
			crc = (crc >> 1) ^ (TEST_CRC32C_POLY & -(crc & 1));
	}
	return (crc);
}

static uint32_t
test_crc32c(const void *buf, size_t len)
{
	return (test_crc32c_update(UINT32_C(0xffffffff), buf, len) ^
	    UINT32_C(0xffffffff));
}

static uint32_t
test_image_crc32c(const uint8_t *buf, size_t len, size_t zero_offset)
{
	static const uint8_t zero[HIBERNATE_CB_WIDTH_CRC32C] = { 0 };
	uint32_t crc;

	ATF_REQUIRE(zero_offset <= len);
	ATF_REQUIRE(HIBERNATE_CB_WIDTH_CRC32C <= len - zero_offset);
	crc = UINT32_C(0xffffffff);
	crc = test_crc32c_update(crc, buf, zero_offset);
	crc = test_crc32c_update(crc, zero, sizeof(zero));
	crc = test_crc32c_update(crc,
	    buf + zero_offset + HIBERNATE_CB_WIDTH_CRC32C,
	    len - zero_offset - HIBERNATE_CB_WIDTH_CRC32C);
	return (crc ^ UINT32_C(0xffffffff));
}

/* ------------------------------------------------------------------ */
/* Fixture builder                                                      */
/* ------------------------------------------------------------------ */
/*
 * build_image: build a minimal valid ABI 1 metadata prefix into buf[].
 *
 * Parameters:
 *   buf       - output buffer (must be >= HIB_PAGE_SIZE * 4)
 *   bufsize   - size of buf
 *   n_loads   - number of PT_LOAD segments to append (>= 1)
 *   image_len - total image length (must be >= payload_start +
 *               n_loads * HIB_PAGE_SIZE)
 *   out_ps    - receives the derived payload_start
 *
 * The CB and PCB are filled with minimal valid values.
 * Returns the payload_start (== prefix length).
 *
 * Segment layout:
 *   phdr[0] = PT_FREEBSD_HIBERNATE_CB  at cb_offset
 *   phdr[1] = PT_FREEBSD_HIBERNATE_PCB at pcb_offset
 *   phdr[2..2+n_loads-1] = PT_LOAD entries, each 1 page at
 *             payload_start + i*HIB_PAGE_SIZE (file), page i (paddr)
 */
static uint64_t
align_up(uint64_t v, uint64_t align)
{
	return ((v + align - 1) & ~(align - 1));
}

static void
le16enc_p(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v);
	p[1] = (uint8_t)(v >> 8);
}

static void
le32enc_p(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v);
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16);
	p[3] = (uint8_t)(v >> 24);
}

static void
le64enc_p(uint8_t *p, uint64_t v)
{
	le32enc_p(p, (uint32_t)(v));
	le32enc_p(p + 4, (uint32_t)(v >> 32));
}

/*
 * write_phdr: encode one 56-byte phdr at buf+off.
 */
static void
write_phdr(uint8_t *buf, uint64_t off, uint32_t p_type, uint64_t p_offset,
    uint64_t p_filesz, uint64_t p_memsz, uint64_t p_paddr)
{
	uint8_t *ph = buf + off;
	memset(ph, 0, PHDR_SIZE);
	le32enc_p(ph + PHDR_OFF_P_TYPE, p_type);
	le64enc_p(ph + PHDR_OFF_P_OFFSET, p_offset);
	le64enc_p(ph + PHDR_OFF_P_FILESZ, p_filesz);
	le64enc_p(ph + PHDR_OFF_P_MEMSZ, p_memsz);
	le64enc_p(ph + PHDR_OFF_P_PADDR, p_paddr);
}

/*
 * write_ehdr: encode a 64-byte ELF header at buf+0.
 */
static void
write_ehdr(uint8_t *buf, uint16_t phnum, uint64_t phoff)
{
	memset(buf, 0, EHDR_SIZE);
	buf[EHDR_OFF_EI_MAG0 + 0] = 0x7f;
	buf[EHDR_OFF_EI_MAG0 + 1] = 'E';
	buf[EHDR_OFF_EI_MAG0 + 2] = 'L';
	buf[EHDR_OFF_EI_MAG0 + 3] = 'F';
	buf[EHDR_OFF_EI_CLASS] = ELFCLASS64;
	buf[EHDR_OFF_EI_DATA] = ELFDATA2LSB;
	buf[EHDR_OFF_EI_VERSION] = EV_CURRENT;
	le16enc_p(buf + EHDR_OFF_E_TYPE, (uint16_t)ET_FREEBSD_HIBERNATE_IMAGE);
	le16enc_p(buf + EHDR_OFF_E_MACHINE, EM_X86_64);
	le32enc_p(buf + EHDR_OFF_E_VERSION, EV_CURRENT);
	le64enc_p(buf + EHDR_OFF_E_PHOFF, phoff);
	le16enc_p(buf + EHDR_OFF_E_EHSIZE, (uint16_t)EHDR_SIZE);
	le16enc_p(buf + EHDR_OFF_E_PHENTSIZE, (uint16_t)PHDR_SIZE);
	le16enc_p(buf + EHDR_OFF_E_PHNUM, phnum);
}

/*
 * write_cb: encode a valid 256-byte CB at buf+cb_offset.
 * Caller fills in image_length, payload_start, elf_phnum, n_loads,
 * destination_pages after calling this helper.
 */
static void
write_cb(uint8_t *buf, uint64_t cb_offset, uint64_t image_length,
    uint64_t payload_start, uint16_t phnum, uint64_t dest_pages,
    uint64_t pcb_offset)
{
	uint8_t *p = buf + cb_offset;
	memset(p, 0, HIBERNATE_CB_ENCODED_SIZE);

	/* magic */
	le64enc_p(p + HIBERNATE_CB_OFF_MAGIC, UINT64_C(0xdeadbeefcafe0001));
	/* version = 1 */
	le32enc_p(p + HIBERNATE_CB_OFF_VERSION, HCB_VERSION);
	/* encoded_size = 256 */
	le32enc_p(p + HIBERNATE_CB_OFF_ENCODED_SIZE, HIBERNATE_CB_ENCODED_SIZE);
	/* page_size = 4096 */
	le64enc_p(p + HIBERNATE_CB_OFF_PAGE_SIZE, HIB_PAGE_SIZE);
	/* normalized dump_avail[] byte total */
	le64enc_p(p + HIBERNATE_CB_OFF_PHYSMEM_BYTES, UINT64_C(0x100000000));
	/* image_length */
	le64enc_p(p + HIBERNATE_CB_OFF_IMAGE_LENGTH, image_length);
	/* payload_start */
	le64enc_p(p + HIBERNATE_CB_OFF_PAYLOAD_START, payload_start);
	/* destination_pages */
	le64enc_p(p + HIBERNATE_CB_OFF_DESTINATION_PAGES, dest_pages);
	/* source_vector_bytes */
	le64enc_p(p + HIBERNATE_CB_OFF_SOURCE_VECTOR_BYTES,
	    (dest_pages + 7) / 8);
	/* arena_start / arena_size */
	le64enc_p(p + HIBERNATE_CB_OFF_ARENA_START, UINT64_C(0x200000));
	le64enc_p(p + HIBERNATE_CB_OFF_ARENA_SIZE, UINT64_C(0x400000));
	/* facs_hardware_signature */
	le64enc_p(p + HIBERNATE_CB_OFF_FACS_HARDWARE_SIGNATURE, 0);
	/* saved_pcb_offset */
	le64enc_p(p + HIBERNATE_CB_OFF_SAVED_PCB_OFFSET, pcb_offset);
	/* saved_pcb_size = 1024 */
	le64enc_p(p + HIBERNATE_CB_OFF_SAVED_PCB_SIZE,
	    HIBERNATE_PCB_ENCODED_SIZE);
	/* elf_phnum */
	le64enc_p(p + HIBERNATE_CB_OFF_ELF_PHNUM, phnum);
	/* metadata_length == payload_start */
	le64enc_p(p + HIBERNATE_CB_OFF_METADATA_LENGTH, payload_start);
	/* crc32c = 0 (to be filled later) */
	le64enc_p(p + HIBERNATE_CB_OFF_CRC32C, 0);
	/* restore_footprint_pages */
	le64enc_p(p + HIBERNATE_CB_OFF_RESTORE_FOOTPRINT_PAGES, 4);
	/* machine_flags = 0 (ABI 1 has no defined bits) */
	le64enc_p(p + HIBERNATE_CB_OFF_MACHINE_FLAGS, 0);
	/* destination_bytes = dest_pages * PAGE_SIZE */
	le64enc_p(p + HIBERNATE_CB_OFF_DESTINATION_BYTES,
	    dest_pages * HIB_PAGE_SIZE);
	/* copy_list_bound */
	le64enc_p(p + HIBERNATE_CB_OFF_COPY_LIST_BOUND, 0x42);
	/* Saved-kernel landing: high-half VA and first PT_LOAD destination. */
	le64enc_p(p + HIBERNATE_CB_OFF_LANDING_VA, TEST_LANDING_VA);
	le64enc_p(p + HIBERNATE_CB_OFF_LANDING_PA, TEST_LANDING_PA);
	/* PCI identity fixture defaults. */
	le32enc_p(p + HIBERNATE_CB_OFF_PCI_FUNCTION_COUNT, 1);
	le32enc_p(p + HIBERNATE_CB_OFF_PCI_INVENTORY_CRC32C,
	    UINT32_C(0x12345678));
	/* reserved: already zero from memset */
}

/*
 * write_pcb: encode a valid 1024-byte PCB at buf+pcb_offset.
 * Uses x87+SSE only (XCR0 = 0x3, xsave_length = 576).
 */
static void
write_pcb(uint8_t *buf, uint64_t pcb_offset, uint64_t xsave_offset)
{
	uint8_t *p = buf + pcb_offset;
	memset(p, 0, HIBERNATE_PCB_ENCODED_SIZE);

	le32enc_p(p + HIBERNATE_PCB_OFF_VERSION, 1);
	le32enc_p(p + HIBERNATE_PCB_OFF_ENCODED_SIZE,
	    HIBERNATE_PCB_ENCODED_SIZE);
	le64enc_p(p + HIBERNATE_PCB_OFF_CR0, UINT64_C(0x80050033));
	le64enc_p(p + HIBERNATE_PCB_OFF_CR3, UINT64_C(0x1000));
	le64enc_p(p + HIBERNATE_PCB_OFF_CR4, UINT64_C(0x6f0));
	le64enc_p(p + HIBERNATE_PCB_OFF_EFER, UINT64_C(0xd01));
	le64enc_p(p + HIBERNATE_PCB_OFF_PAT, UINT64_C(0x0007040600070406));
	/* XCR0: x87 | SSE = 0x3 */
	le64enc_p(p + HIBERNATE_PCB_OFF_XCR0,
	    HIBERNATE_XCR0_X87 | HIBERNATE_XCR0_SSE);
	le64enc_p(p + HIBERNATE_PCB_OFF_RFLAGS, UINT64_C(0x202));
	le64enc_p(p + HIBERNATE_PCB_OFF_RSP, UINT64_C(0xffff800000100000));
	le64enc_p(p + HIBERNATE_PCB_OFF_RIP, UINT64_C(0xffffffff80100000));
	le64enc_p(p + HIBERNATE_PCB_OFF_R12_PCB_PA, UINT64_C(0x5000));
	le16enc_p(p + HIBERNATE_PCB_OFF_GDTR_LIMIT, 0x3f);
	le64enc_p(p + HIBERNATE_PCB_OFF_GDTR_BASE,
	    UINT64_C(0xffffffff81000000));
	le16enc_p(p + HIBERNATE_PCB_OFF_IDTR_LIMIT, 0xfff);
	le64enc_p(p + HIBERNATE_PCB_OFF_IDTR_BASE,
	    UINT64_C(0xffffffff81100000));
	le64enc_p(p + HIBERNATE_PCB_OFF_FSBASE, 0);
	le64enc_p(p + HIBERNATE_PCB_OFF_GSBASE, UINT64_C(0xffffffff81200000));
	le64enc_p(p + HIBERNATE_PCB_OFF_KGSBASE, 0);
	le64enc_p(p + HIBERNATE_PCB_OFF_STAR, UINT64_C(0x0030002800000000));
	le64enc_p(p + HIBERNATE_PCB_OFF_LSTAR, UINT64_C(0xffffffff81300000));
	le64enc_p(p + HIBERNATE_PCB_OFF_CSTAR, 0);
	le64enc_p(p + HIBERNATE_PCB_OFF_SFMASK, UINT64_C(0x4700));
	le64enc_p(p + HIBERNATE_PCB_OFF_KERNEL_GSBASE,
	    UINT64_C(0xffffffff81200000));
	/*
	 * XSAVE descriptor (ABI 1): 576-byte canonical minimum
	 * (512-byte legacy region + 64-byte XSAVE header), standard
	 * non-compacted format, and a 64-byte-aligned payload offset.
	 * The enabled mask must equal XCR0.
	 */
	le32enc_p(p + HIBERNATE_PCB_OFF_XSAVE_LENGTH, 576);
	le32enc_p(p + HIBERNATE_PCB_OFF_XSAVE_FORMAT, HIBERNATE_XSAVE_FORMAT);
	le64enc_p(p + HIBERNATE_PCB_OFF_XSAVE_OFFSET, xsave_offset);
	le64enc_p(p + HIBERNATE_PCB_OFF_XSAVE_ENABLED_MASK,
	    HIBERNATE_XCR0_X87 | HIBERNATE_XCR0_SSE);
}

/*
 * build_image: builds a complete valid ABI 1 metadata prefix.
 * Returns payload_start.
 */
/*
 * build_image_ex: build a valid ABI 1 metadata prefix with configurable
 * XSAVE-object composition.  Returns payload_start.
 *
 * File-backed objects are laid out in strictly increasing file order:
 *   [0]=CB, [1]=PCB, [2]=XSAVE (if include_xsave),
 *   [3]=duplicate XSAVE (if dup_xsave), then n_loads PT_LOAD entries.
 */
static uint64_t
build_image_ex(uint8_t *buf, size_t bufsize, uint16_t n_loads,
    uint64_t image_length, int include_xsave, int dup_xsave)
{
	uint64_t phdr_table_end, cb_offset, pcb_offset, payload_start;
	uint64_t xsave_offset, xsave_len, load_base, file_off;
	uint16_t phnum, idx;
	uint64_t dest_pages = n_loads;
	uint16_t i;

	phnum = 2 + n_loads; /* CB + PCB + n_loads */
	if (include_xsave)
		phnum += 1;
	if (dup_xsave)
		phnum += 1;

	memset(buf, 0, bufsize);

	phdr_table_end = EHDR_SIZE + (uint64_t)phnum * PHDR_SIZE;
	cb_offset = align_up(phdr_table_end, HIB_PAGE_SIZE);
	pcb_offset = align_up(cb_offset + HIBERNATE_CB_ENCODED_SIZE,
	    HIB_PAGE_SIZE);
	payload_start = align_up(pcb_offset + HIBERNATE_PCB_ENCODED_SIZE,
	    HIB_PAGE_SIZE);

	/*
	 * The sole XSAVE object (and an optional duplicate) precede the
	 * page-aligned PT_LOAD objects; file offsets stay strictly
	 * increasing and non-overlapping.  The XSAVE object is 64-byte
	 * aligned because payload_start is page aligned.
	 */
	xsave_len = 576;
	xsave_offset = payload_start;
	file_off = payload_start;
	if (include_xsave)
		file_off += xsave_len;
	if (dup_xsave)
		file_off += xsave_len;
	load_base = align_up(file_off, HIB_PAGE_SIZE);

	ATF_REQUIRE(payload_start <= bufsize);
	ATF_REQUIRE(
	    image_length >= load_base + (uint64_t)n_loads * HIB_PAGE_SIZE);

	/* ELF header */
	write_ehdr(buf, phnum, EHDR_SIZE);

	write_phdr(buf, EHDR_SIZE + 0 * PHDR_SIZE, PT_FREEBSD_HIBERNATE_CB,
	    cb_offset, HIBERNATE_CB_ENCODED_SIZE, HIBERNATE_CB_ENCODED_SIZE, 0);
	write_phdr(buf, EHDR_SIZE + 1 * PHDR_SIZE, PT_FREEBSD_HIBERNATE_PCB,
	    pcb_offset, HIBERNATE_PCB_ENCODED_SIZE, HIBERNATE_PCB_ENCODED_SIZE,
	    0);
	idx = 2;
	if (include_xsave) {
		write_phdr(buf, EHDR_SIZE + (uint64_t)idx * PHDR_SIZE,
		    PT_FREEBSD_HIBERNATE_XSAVE, xsave_offset, xsave_len,
		    xsave_len, 0);
		idx++;
	}
	if (dup_xsave) {
		write_phdr(buf, EHDR_SIZE + (uint64_t)idx * PHDR_SIZE,
		    PT_FREEBSD_HIBERNATE_XSAVE, xsave_offset + xsave_len,
		    xsave_len, xsave_len, 0);
		idx++;
	}
	for (i = 0; i < n_loads; i++) {
		uint64_t off = load_base + (uint64_t)i * HIB_PAGE_SIZE;
		uint64_t paddr = ((uint64_t)i + 1) * HIB_PAGE_SIZE;
		write_phdr(buf, EHDR_SIZE + (uint64_t)idx * PHDR_SIZE, PT_LOAD,
		    off, HIB_PAGE_SIZE, HIB_PAGE_SIZE, paddr);
		idx++;
	}

	write_cb(buf, cb_offset, image_length, payload_start, phnum, dest_pages,
	    pcb_offset);
	write_pcb(buf, pcb_offset, xsave_offset);

	return (payload_start);
}

/*
 * build_image: build a valid ABI 1 metadata prefix with exactly one
 * XSAVE program header.  Returns payload_start.
 */
static uint64_t
build_image(uint8_t *buf, size_t bufsize, uint16_t n_loads,
    uint64_t image_length)
{
	return (build_image_ex(buf, bufsize, n_loads, image_length, 1, 0));
}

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
	ATF_CHECK_EQ(8U, (unsigned)HIBERNATE_MARKER_WIDTH_MAGIC);
	ATF_CHECK_EQ(0x008U, (unsigned)HIBERNATE_MARKER_OFF_VERSION);
	ATF_CHECK_EQ(4U, (unsigned)HIBERNATE_MARKER_WIDTH_VERSION);
	ATF_CHECK_EQ(0x00cU, (unsigned)HIBERNATE_MARKER_OFF_STATE);
	ATF_CHECK_EQ(4U, (unsigned)HIBERNATE_MARKER_WIDTH_STATE);
	ATF_CHECK_EQ(0x010U, (unsigned)HIBERNATE_MARKER_OFF_IMAGE_OFFSET);
	ATF_CHECK_EQ(8U, (unsigned)HIBERNATE_MARKER_WIDTH_IMAGE_OFFSET);
	ATF_CHECK_EQ(0x018U, (unsigned)HIBERNATE_MARKER_OFF_IMAGE_LENGTH);
	ATF_CHECK_EQ(8U, (unsigned)HIBERNATE_MARKER_WIDTH_IMAGE_LENGTH);
	ATF_CHECK_EQ(0x020U, (unsigned)HIBERNATE_MARKER_OFF_CRC32C);
	ATF_CHECK_EQ(4U, (unsigned)HIBERNATE_MARKER_WIDTH_CRC32C);
	ATF_CHECK_EQ(0x024U, (unsigned)HIBERNATE_MARKER_OFF_RESERVED_024);
	ATF_CHECK_EQ(4U, (unsigned)HIBERNATE_MARKER_WIDTH_RESERVED_024);
}

ATF_TC_WITHOUT_HEAD(golden_cb_encoding);
ATF_TC_BODY(golden_cb_encoding, tc)
{
	ATF_CHECK_EQ(256U, (size_t)HIBERNATE_CB_ENCODED_SIZE);
	ATF_CHECK_EQ(16U, (size_t)HIBERNATE_CB_ALIGNMENT);
	ATF_CHECK_EQ(0x000U, (unsigned)HIBERNATE_CB_OFF_MAGIC);
	ATF_CHECK_EQ(0x078U, (unsigned)HIBERNATE_CB_OFF_CRC32C);
	ATF_CHECK_EQ(8U, (unsigned)HIBERNATE_CB_WIDTH_CRC32C);
	ATF_CHECK_EQ(0x0a0U, (unsigned)HIBERNATE_CB_OFF_LANDING_VA);
	ATF_CHECK_EQ(8U, (unsigned)HIBERNATE_CB_WIDTH_LANDING_VA);
	ATF_CHECK_EQ(0x0a8U, (unsigned)HIBERNATE_CB_OFF_LANDING_PA);
	ATF_CHECK_EQ(8U, (unsigned)HIBERNATE_CB_WIDTH_LANDING_PA);
	ATF_CHECK_EQ(0x0b0U, (unsigned)HIBERNATE_CB_OFF_PCI_FUNCTION_COUNT);
	ATF_CHECK_EQ(0x0b4U, (unsigned)HIBERNATE_CB_OFF_PCI_INVENTORY_CRC32C);
	ATF_CHECK_EQ(0x0b8U, (unsigned)HIBERNATE_CB_OFF_RESERVED_0B8);
	ATF_CHECK_EQ(8U, (unsigned)HIBERNATE_CB_WIDTH_RESERVED_0B8);
	ATF_CHECK_EQ(0x0c0U, (unsigned)HIBERNATE_CB_OFF_RESERVED_0C0);
	ATF_CHECK_EQ(64U, (unsigned)HIBERNATE_CB_WIDTH_RESERVED_0C0);
	/* Coverage: 0x0c0 + 0x40 = 0x100 = 256. */
	ATF_CHECK_EQ(256U,
	    (unsigned)(HIBERNATE_CB_OFF_RESERVED_0C0 +
		HIBERNATE_CB_WIDTH_RESERVED_0C0));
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
	ATF_CHECK_EQ(8U, (unsigned)HIBERNATE_PCB_WIDTH_XSAVE_OFFSET);
	ATF_CHECK_EQ(0x0c8U, (unsigned)HIBERNATE_PCB_OFF_XSAVE_ENABLED_MASK);
	ATF_CHECK_EQ(8U, (unsigned)HIBERNATE_PCB_WIDTH_XSAVE_ENABLED_MASK);
	ATF_CHECK_EQ(0x0d0U, (unsigned)HIBERNATE_PCB_OFF_RESERVED_0D0);
	ATF_CHECK_EQ(816U, (unsigned)HIBERNATE_PCB_WIDTH_RESERVED_0D0);
	/* Coverage: 0x0d0 + 816 = 0x400 = 1024. */
	ATF_CHECK_EQ(1024U,
	    (unsigned)(HIBERNATE_PCB_OFF_RESERVED_0D0 +
		HIBERNATE_PCB_WIDTH_RESERVED_0D0));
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
	uint64_t cb_off = align_up(EHDR_SIZE + 3 * PHDR_SIZE, HIB_PAGE_SIZE);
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
	/* xsave_length = 576 (ABI 1 canonical min), format = 1, XCR0 = x87|SSE.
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

	/* Two PT_LOAD segments. */
	ps = build_image(buf, sizeof(buf), 2, HIB_PAGE_SIZE * 6);
	err = hibernate_image_decode(buf, ps, &img);
	ATF_REQUIRE_EQ(0, err);
	ATF_CHECK_EQ(2U, img.hi_load_count);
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
	ATF_CHECK_EQ(0, hibernate_image_decode(buf, ps, &img));
	ATF_CHECK_EQ(1U, img.hi_load_count);
	/* A minimal valid image has CB + PCB + XSAVE + 1 load. */
	ATF_CHECK_EQ(4U, img.hi_phnum);
}

ATF_TC_WITHOUT_HEAD(golden_phnum_900);
ATF_TC_BODY(golden_phnum_900, tc)
{
	/*
	 * 900 phdrs: 3 fixed (CB + PCB + XSAVE) + 897 PT_LOAD.
	 * phdr_table_end = 64 + 900*56 = 50464
	 * cb_offset     = align_up(50464, 4096) = 53248
	 * pcb_offset    = align_up(53248+256, 4096) = 57344
	 * payload_start = align_up(57344+1024, 4096) = 61440
	 * load_base     = align_up(61440+576, 4096) = 65536
	 */
	static uint8_t buf[65536 + 897UL * HIB_PAGE_SIZE];
	uint64_t ps;
	struct hibernate_image img;
	int err;
	uint64_t image_len = sizeof(buf);

	/* build_image uses n_loads PT_LOADs; 3 + 897 = 900 headers. */
	ps = build_image(buf, sizeof(buf), 897, image_len);
	err = hibernate_image_decode(buf, ps, &img);
	ATF_REQUIRE_EQ_MSG(0, err, "900-phdr decode failed: %d", err);
	ATF_CHECK_EQ(897U, img.hi_load_count);
	ATF_CHECK_EQ(900U, img.hi_phnum);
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
	/* Replace PT_LOAD (phdr index 2) type with PT_NULL. */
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
	/* Replace CB phdr type with PT_LOAD; now 2 LOADs, no CB. */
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
	/* Replace PCB phdr type with PT_LOAD; now 2 LOADs, no PCB. */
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
	/* Replace PCB phdr type with CB — now 2 CBs, no PCB. */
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
	/* Replace CB phdr type with PCB — now 2 PCBs, no CB. */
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
	cb_off = align_up(EHDR_SIZE + 3 * PHDR_SIZE, HIB_PAGE_SIZE);
	pcb_off = align_up(cb_off + HIBERNATE_CB_ENCODED_SIZE, HIB_PAGE_SIZE);

	/*
	 * Swap CB and PCB offsets so PCB comes before CB in the phdr
	 * table — violates strictly increasing file offsets.
	 */
	le64enc_p(buf + EHDR_SIZE + 0 * PHDR_SIZE + PHDR_OFF_P_OFFSET, pcb_off);
	le64enc_p(buf + EHDR_SIZE + 1 * PHDR_SIZE + PHDR_OFF_P_OFFSET, cb_off);
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

ATF_TC_WITHOUT_HEAD(malformed_overlapping_load);
ATF_TC_BODY(malformed_overlapping_load, tc)
{
	/*
	 * Build a 2-load image, then make the second PT_LOAD overlap the
	 * first (its file offset equals the first load's).  phdrs:
	 * 0=CB, 1=PCB, 2=XSAVE, 3=PT_LOAD#0, 4=PT_LOAD#1.
	 */
	static uint8_t buf[HIB_PAGE_SIZE * 6];
	struct hibernate_image img;
	uint64_t ps;

	ps = build_image(buf, sizeof(buf), 2, HIB_PAGE_SIZE * 6);

	/* PT_LOAD#0 file offset is ps + HIB_PAGE_SIZE (XSAVE < 1 page). */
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
	/* Set p_paddr to a non-page-aligned value. */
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
	uint64_t ps;
	uint64_t phdr_table_end;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	phdr_table_end = EHDR_SIZE + 3 * PHDR_SIZE;
	/* Write a nonzero byte in the padding region before CB. */
	buf[phdr_table_end] = 0xaa;
	ATF_CHECK(hibernate_image_decode(buf, ps, &img) != 0);
}

static void
check_bad_landing(uint64_t va, uint64_t pa)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t cb_off, ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	cb_off = align_up(EHDR_SIZE + 3 * PHDR_SIZE, HIB_PAGE_SIZE);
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
	cb_off = align_up(EHDR_SIZE + 3 * PHDR_SIZE, HIB_PAGE_SIZE);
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
	cb_off = align_up(EHDR_SIZE + 3 * PHDR_SIZE, HIB_PAGE_SIZE);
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
	cb_off = align_up(EHDR_SIZE + 3 * PHDR_SIZE, HIB_PAGE_SIZE);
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
	cb_off = align_up(EHDR_SIZE + 3 * PHDR_SIZE, HIB_PAGE_SIZE);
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
	cb_off = align_up(EHDR_SIZE + 3 * PHDR_SIZE, HIB_PAGE_SIZE);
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
	cb_off = align_up(EHDR_SIZE + 3 * PHDR_SIZE, HIB_PAGE_SIZE);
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
	cb_off = align_up(EHDR_SIZE + 3 * PHDR_SIZE, HIB_PAGE_SIZE);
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
	cb_off = align_up(EHDR_SIZE + 3 * PHDR_SIZE, HIB_PAGE_SIZE);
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
	cb_off = align_up(EHDR_SIZE + 3 * PHDR_SIZE, HIB_PAGE_SIZE);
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
	cb_off = align_up(EHDR_SIZE + 3 * PHDR_SIZE, HIB_PAGE_SIZE);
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
	cb_off = align_up(EHDR_SIZE + 3 * PHDR_SIZE, HIB_PAGE_SIZE);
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

	/* CB + PCB + 1 load, but no XSAVE program header. */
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
	cb_off = align_up(EHDR_SIZE + 4 * PHDR_SIZE, HIB_PAGE_SIZE);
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
	cb_off = align_up(EHDR_SIZE + 3 * PHDR_SIZE, HIB_PAGE_SIZE);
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
	cb_off = align_up(EHDR_SIZE + 3 * PHDR_SIZE, HIB_PAGE_SIZE);
	/*
	 * Set payload_start in the CB to a value > HIBERNATE_META_BUF_MAX
	 * (65536) — the CB cross-validation will catch this.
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
	cb_off = align_up(EHDR_SIZE + 3 * PHDR_SIZE, HIB_PAGE_SIZE);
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
	/* phdr[3] is the sole PT_LOAD (0=CB, 1=PCB, 2=XSAVE). */
	ph = buf + EHDR_SIZE + 3 * PHDR_SIZE;
	le64enc_p(ph + PHDR_OFF_P_OFFSET, UINT64_MAX - HIB_PAGE_SIZE + 1);
	ATF_CHECK_EQ(EOVERFLOW, hibernate_image_decode(buf, ps, &img));
}

ATF_TC_WITHOUT_HEAD(malformed_payload_gap);
ATF_TC_BODY(malformed_payload_gap, tc)
{
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint64_t cb_off, pcb_off, pcb_end, ps;

	ps = build_image(buf, sizeof(buf), 1, HIB_PAGE_SIZE * 5);
	cb_off = align_up(EHDR_SIZE + 3 * PHDR_SIZE, HIB_PAGE_SIZE);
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
	cb_off = align_up(EHDR_SIZE + 3 * PHDR_SIZE, HIB_PAGE_SIZE);
	le64enc_p(buf + cb_off + HIBERNATE_CB_OFF_DESTINATION_PAGES, 2);
	le64enc_p(buf + cb_off + HIBERNATE_CB_OFF_DESTINATION_BYTES,
	    2 * HIB_PAGE_SIZE);
	ATF_CHECK_EQ(EINVAL, hibernate_image_decode(buf, ps, &img));
}

ATF_TC_WITHOUT_HEAD(arithmetic_boundaries);
ATF_TC_BODY(arithmetic_boundaries, tc)
{
	static const uint64_t bounds[] = { UINT64_C(4) * 1024 * 1024 * 1024,
		UINT64_C(16) * 1024 * 1024 * 1024,
		UINT64_C(1) * 1024 * 1024 * 1024 * 1024,
		UINT64_C(2) * 1024 * 1024 * 1024 * 1024 };
	static uint8_t buf[HIB_PAGE_SIZE * 5];
	struct hibernate_image img;
	uint8_t *ph;
	uint64_t cb_off, ps;
	size_t i;

	for (i = 0; i < nitems(bounds); i++) {
		ps = build_image(buf, sizeof(buf), 1, bounds[i]);
		cb_off = align_up(EHDR_SIZE + 3 * PHDR_SIZE, HIB_PAGE_SIZE);
		/* phdr[3] is the sole PT_LOAD (0=CB, 1=PCB, 2=XSAVE). */
		ph = buf + EHDR_SIZE + 3 * PHDR_SIZE;

		le64enc_p(ph + PHDR_OFF_P_OFFSET, bounds[i] - HIB_PAGE_SIZE);
		ATF_CHECK_EQ_MSG(0, hibernate_image_decode(buf, ps, &img),
		    "exact boundary %#jx", (uintmax_t)bounds[i]);

		le64enc_p(ph + PHDR_OFF_P_OFFSET, bounds[i]);
		ATF_CHECK_EQ_MSG(EINVAL, hibernate_image_decode(buf, ps, &img),
		    "first page over boundary %#jx", (uintmax_t)bounds[i]);
	}
}

ATF_TC_WITHOUT_HEAD(attempt_initializer);
ATF_TC_BODY(attempt_initializer, tc)
{
	struct hibernate_attempt attempt = HIBERNATE_ATTEMPT_INIT;

	ATF_CHECK_EQ(HMC_ABSENT, attempt.ha_marker_result.class);
	ATF_CHECK_EQ(0, attempt.ha_marker_result.error);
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
	cb_off = align_up(EHDR_SIZE + 3 * PHDR_SIZE, HIB_PAGE_SIZE);
	crc_off = cb_off + HIBERNATE_CB_OFF_CRC32C;

	/* Supply nonzero bytes in the real PT_LOAD payload. */
	for (i = (size_t)ps; i < (size_t)ps + HIB_PAGE_SIZE; i++)
		buf[i] = (uint8_t)(i * 37U + 11U);

	crc = test_image_crc32c(buf, sizeof(buf), (size_t)crc_off);
	le64enc_p(buf + crc_off, crc);
	ATF_REQUIRE_EQ(0, hibernate_image_decode(buf, ps, &img));
	stored = img.hi_cb.hc_crc32c;
	ATF_CHECK_EQ(stored,
	    test_image_crc32c(buf, sizeof(buf), (size_t)crc_off));

	/* The stored field is virtually zero and cannot affect recomputation.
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
	it.hii_next_index = img->hi_first_load_index;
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

	/* Reconstruct iterator state to just after last interval. */
	memset(&it, 0, sizeof(it));
	it.hii_image = &img;
	it.hii_phase = HIIP_METADATA;
	it.hii_cursor = 0;
	it.hii_next_index = img.hi_first_load_index;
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

ATF_TC_WITHOUT_HEAD(iterator_900_phdr);
ATF_TC_BODY(iterator_900_phdr, tc)
{
	static uint8_t buf[65536 + 897UL * HIB_PAGE_SIZE];
	static struct hibernate_image_interval ivs[MAX_INTERVALS];
	struct hibernate_image img;
	uint64_t ps, total;
	int n, i, err;

	ps = build_image(buf, sizeof(buf), 897, sizeof(buf));
	err = hibernate_image_decode(buf, ps, &img);
	ATF_REQUIRE_EQ(0, err);

	n = collect_intervals(&img, ivs, MAX_INTERVALS);
	ATF_REQUIRE(n > 0);

	/* First interval starts at 0. */
	ATF_CHECK_EQ(0ULL, (unsigned long long)ivs[0].hii_offset);
	/* Total coverage == image_length. */
	total = 0;
	for (i = 0; i < n; i++)
		total += ivs[i].hii_length;
	ATF_CHECK_EQ(img.hi_image_length, total);

	/* Adjacent. */
	for (i = 1; i < n; i++) {
		uint64_t prev_end = ivs[i - 1].hii_offset +
		    ivs[i - 1].hii_length;
		ATF_CHECK_MSG(ivs[i].hii_offset == prev_end,
		    "900-phdr: gap at interval %d", i);
	}
}

/* ------------------------------------------------------------------ */
/* ATF test program entry point                                         */
/* ------------------------------------------------------------------ */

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
	ATF_TP_ADD_TC(tp, golden_phnum_900);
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
	ATF_TP_ADD_TC(tp, arithmetic_boundaries);
	ATF_TP_ADD_TC(tp, attempt_initializer);
	ATF_TP_ADD_TC(tp, crc_vector_empty);
	ATF_TP_ADD_TC(tp, crc_vector_123456789);
	ATF_TP_ADD_TC(tp, crc_whole_image_recompute);
	ATF_TP_ADD_TC(tp, iterator_ordering);
	ATF_TP_ADD_TC(tp, iterator_adjacency);
	ATF_TP_ADD_TC(tp, iterator_coverage);
	ATF_TP_ADD_TC(tp, iterator_enoent);
	ATF_TP_ADD_TC(tp, iterator_sticky_error);
	ATF_TP_ADD_TC(tp, iterator_900_phdr);
	return (atf_no_error());
}
