/*
 * Copyright (c) 2026 Lewis Lakerink <lewis@retsim.com>
 * Copyright (c) 2026 Swinburne University of Technology
 *
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Shared fixtures for the host-runnable subr_hibernate.c tests: an
 * independent CRC32C oracle, explicit little-endian field writers, and
 * a builder for a minimal valid ABI 1 metadata prefix.  The builders
 * deliberately encode field-by-field instead of calling production
 * encoders, so a production encoding mistake cannot be mirrored here.
 */

#ifndef _HIBERNATE_TEST_FIXTURE_H_
#define _HIBERNATE_TEST_FIXTURE_H_

#include <sys/param.h>
#include <sys/elf_common.h>
#include <sys/endian.h>
#include <sys/hibernate.h>

#include <atf-c.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* XSAVE component bits mirrored from XFEATURE_ENABLED_*; the codec
 * under test only consumes the REQUIRED/SUPPORTED masks. */
#ifndef HIBERNATE_XCR0_X87
#define HIBERNATE_XCR0_X87	  UINT64_C(0x000001)
#define HIBERNATE_XCR0_SSE	  UINT64_C(0x000002)
#define HIBERNATE_XCR0_YMM_HI128  UINT64_C(0x000004)
#define HIBERNATE_XCR0_AVX	  HIBERNATE_XCR0_YMM_HI128
#define HIBERNATE_XCR0_BNDREGS	  UINT64_C(0x000008)
#define HIBERNATE_XCR0_BNDCSR	  UINT64_C(0x000010)
#define HIBERNATE_XCR0_OPMASK	  UINT64_C(0x000020)
#define HIBERNATE_XCR0_ZMM_HI256  UINT64_C(0x000040)
#define HIBERNATE_XCR0_HI16_ZMM	  UINT64_C(0x000080)
#define HIBERNATE_XCR0_PT	  UINT64_C(0x000100)
#define HIBERNATE_XCR0_PKRU	  UINT64_C(0x000200)
#define HIBERNATE_XCR0_TILECONFIG UINT64_C(0x020000)
#define HIBERNATE_XCR0_TILEDATA	  UINT64_C(0x040000)
#endif

/*
 * Widths of the encoded fields the validators below check.  The
 * public codec header carries only the offsets; these widths are
 * the test fixture's local mirror for the reserved-range checks.
 */
#define HIBERNATE_CB_WIDTH_CRC32C	 8
#define HIBERNATE_CB_WIDTH_RESERVED_0B8	 8
#define HIBERNATE_CB_WIDTH_RESERVED_0C0	 64
#define HIBERNATE_PCB_WIDTH_RESERVED_05A 6
#define HIBERNATE_PCB_WIDTH_RESERVED_06A 6
#define HIBERNATE_PCB_WIDTH_RESERVED_0D0 816

#define TEST_LANDING_VA			 UINT64_C(0xffffffff80200000)
#define TEST_LANDING_PA			 UINT64_C(0x1000)
#define EHDR_SIZE			 64U
#define PHDR_SIZE			 56U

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
 *   phdr[2..4] = XSAVE, RUNS, PAGES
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
	/* source_vector_bytes = dest_pages * sizeof(uint64_t) */
	le64enc_p(p + HIBERNATE_CB_OFF_SOURCE_VECTOR_BYTES,
	    dest_pages * sizeof(uint64_t));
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
 * build_image_ex: build the fixed five-header ABI 1 metadata prefix.
 *
 * n_loads is retained as the historical fixture parameter but now denotes
 * the number of one-page, non-touching destination runs.  The RUNS bytes
 * themselves are payload-resident, so this helper need only describe their
 * range in the prefix.  include_xsave/dup_xsave deliberately corrupt the
 * closed type set for the corresponding refusal tests.
 */
static uint64_t
build_image_ex(uint8_t *buf, size_t bufsize, uint16_t n_loads,
    uint64_t requested_image_length, int include_xsave, int dup_xsave)
{
	uint64_t phdr_table_end, cb_offset, pcb_offset, payload_start;
	uint64_t xsave_offset, xsave_len, xsave_end;
	uint64_t runs_offset, runs_bytes, runs_end, pages_offset, image_length;
	uint16_t i;

	(void)requested_image_length;
	ATF_REQUIRE(n_loads != 0);
	memset(buf, 0, bufsize);

	phdr_table_end = EHDR_SIZE + UINT64_C(5) * PHDR_SIZE;
	cb_offset = align_up(phdr_table_end, HIB_PAGE_SIZE);
	pcb_offset = align_up(cb_offset + HIBERNATE_CB_ENCODED_SIZE,
	    HIB_PAGE_SIZE);
	payload_start = align_up(pcb_offset + HIBERNATE_PCB_ENCODED_SIZE,
	    HIB_PAGE_SIZE);
	xsave_offset = payload_start;
	xsave_len = 576;
	xsave_end = xsave_offset + xsave_len;
	runs_offset = align_up(xsave_end, HIB_PAGE_SIZE);
	runs_bytes = (uint64_t)n_loads * 16;
	runs_end = runs_offset + runs_bytes;
	pages_offset = align_up(runs_end, HIB_PAGE_SIZE);
	image_length = pages_offset + (uint64_t)n_loads * HIB_PAGE_SIZE;

	ATF_REQUIRE(payload_start <= bufsize);

	write_ehdr(buf, 5, EHDR_SIZE);
	write_phdr(buf, EHDR_SIZE + 0 * PHDR_SIZE, PT_FREEBSD_HIBERNATE_CB,
	    cb_offset, HIBERNATE_CB_ENCODED_SIZE, HIBERNATE_CB_ENCODED_SIZE, 0);
	write_phdr(buf, EHDR_SIZE + 1 * PHDR_SIZE, PT_FREEBSD_HIBERNATE_PCB,
	    pcb_offset, HIBERNATE_PCB_ENCODED_SIZE, HIBERNATE_PCB_ENCODED_SIZE,
	    0);
	write_phdr(buf, EHDR_SIZE + 2 * PHDR_SIZE,
	    include_xsave ? PT_FREEBSD_HIBERNATE_XSAVE :
			    PT_FREEBSD_HIBERNATE_PAGES,
	    xsave_offset, xsave_len, xsave_len, 0);
	write_phdr(buf, EHDR_SIZE + 3 * PHDR_SIZE,
	    dup_xsave ? PT_FREEBSD_HIBERNATE_XSAVE : PT_FREEBSD_HIBERNATE_RUNS,
	    runs_offset, runs_bytes, runs_bytes, 0);
	write_phdr(buf, EHDR_SIZE + 4 * PHDR_SIZE, PT_FREEBSD_HIBERNATE_PAGES,
	    pages_offset, (uint64_t)n_loads * HIB_PAGE_SIZE,
	    (uint64_t)n_loads * HIB_PAGE_SIZE, 0);

	write_cb(buf, cb_offset, image_length, payload_start, 5, n_loads,
	    pcb_offset);
	write_pcb(buf, pcb_offset, xsave_offset);

	/*
	 * Populate RUNS when the caller supplied enough backing storage.
	 * Decode consumes only the prefix; payload-oriented tests use larger
	 * buffers and receive canonical encoded records here.
	 */
	if (runs_end <= bufsize) {
		for (i = 0; i < n_loads; i++) {
			le64enc_p(buf + runs_offset + (uint64_t)i * 16,
			    ((uint64_t)i * 2 + 1) * HIB_PAGE_SIZE);
			le64enc_p(buf + runs_offset + (uint64_t)i * 16 + 8,
			    ((uint64_t)i * 2 + 2) * HIB_PAGE_SIZE);
		}
	}
	return (payload_start);
}

static uint64_t
build_image(uint8_t *buf, size_t bufsize, uint16_t run_count,
    uint64_t image_length)
{
	return (build_image_ex(buf, bufsize, run_count, image_length, 1, 0));
}

#endif /* _HIBERNATE_TEST_FIXTURE_H_ */
