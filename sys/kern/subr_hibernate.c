/*
 * Copyright (c) 2026 Lewis Lakerink <lewis@retsim.com>
 * Copyright (c) 2026 Swinburne University of Technology
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/cdefs.h>
#ifdef _KERNEL
#include <sys/param.h>
#include <sys/endian.h>
#include <sys/errno.h>
#include <sys/gsb_crc32.h>
#include <sys/hash.h>
#include <sys/hibernate.h>
#include <sys/libkern.h>
#else
#include <sys/endian.h>
#include <sys/gsb_crc32.h>
#include <sys/hash.h>
#include <sys/hibernate.h>

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#endif
#include <sys/elf_common.h>

/*
 * Pure codec and arithmetic for the ABI 1 hibernate image: the
 * lifecycle marker, the control block and PCB encodings, whole-image
 * decoding and interval iteration, and the CRC32C primitive.  Nothing
 * here touches kernel state, so this file is compiled both into the
 * kernel (with options HIBERNATE) and into the host-runnable tests in
 * tests/sys/kern/hibernate/, following the subr_physmem precedent.
 * Every field is accessed explicitly little-endian through the wire
 * offsets in <sys/hibernate.h>; no on-disk layout is ever cast to a
 * native struct.
 */

/*
 * ELF header field byte offsets.  We load all fields explicitly with
 * le16dec/le32dec/le64dec rather than casting the buffer to a struct.
 */
#define EHDR_OFF_EI_MAG0     0
#define EHDR_OFF_EI_MAG1     1
#define EHDR_OFF_EI_MAG2     2
#define EHDR_OFF_EI_MAG3     3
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

/* ELF program header field byte offsets within each 56-byte entry. */
#define PHDR_OFF_P_TYPE	  0
#define PHDR_OFF_P_OFFSET 8
#define PHDR_OFF_P_FILESZ 32
#define PHDR_OFF_P_MEMSZ  40
#define PHDR_OFF_P_PADDR  24

#define EHDR_SIZE	  64
#define PHDR_SIZE	  56

/*
 * Widths of the encoded fields the validators below check.  The
 * public header carries the wire offsets; these widths are internal
 * to the codec.
 */
#define HIBERNATE_CB_WIDTH_CRC32C		   8
#define HIBERNATE_CB_WIDTH_RESERVED_0B8		   8
#define HIBERNATE_CB_WIDTH_RESERVED_0C0		   64
#define HIBERNATE_PCB_WIDTH_RESERVED_05A  6
#define HIBERNATE_PCB_WIDTH_RESERVED_06A  6
#define HIBERNATE_PCB_WIDTH_RESERVED_0D0	816
/*
 * hibernate_align_up_checked: compute align_up(v, align) into *out.
 * align must be a nonzero power of two and out must be non-NULL;
 * otherwise EINVAL is returned.  Returns EOVERFLOW on overflow.
 */
int
hibernate_align_up_checked(uint64_t v, uint64_t align, uint64_t *out)
{
	uint64_t mask, result;

	if (out == NULL || align == 0 || (align & (align - 1)) != 0)
		return (EINVAL);
	mask = align - 1;
	if (__builtin_add_overflow(v, mask, &result))
		return (EOVERFLOW);
	result &= ~mask;
	*out = result;
	return (0);
}

bool
hibernate_is_all_zero(const uint8_t *buf, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++) {
		if (buf[i] != 0)
			return (false);
	}
	return (true);
}

int
hibernate_marker_image_valid(uint64_t media_base, uint64_t media_size,
    const struct hibernate_marker *m)
{
	uint64_t image_end, media_end;

	if (media_size == 0 ||
	    __builtin_add_overflow(media_base, media_size, &media_end))
		return (EOVERFLOW);
	if (m->hm_image_length == 0 ||
	    __builtin_add_overflow(m->hm_image_offset, m->hm_image_length,
		&image_end))
		return (EINVAL);
	if (m->hm_image_offset < media_base || image_end > media_end)
		return (EINVAL);
	return (0);
}

int
hibernate_marker_decode(uint64_t media_base, uint64_t media_size,
    const uint8_t *buf, struct hibernate_marker *out)
{
	struct hibernate_marker m;
	uint32_t reserved;
	int error;

	m.hm_magic = le64dec(buf + HIBERNATE_MARKER_OFF_MAGIC);
	m.hm_version = le32dec(buf + HIBERNATE_MARKER_OFF_VERSION);
	m.hm_state = le32dec(buf + HIBERNATE_MARKER_OFF_STATE);
	m.hm_image_offset = le64dec(buf + HIBERNATE_MARKER_OFF_IMAGE_OFFSET);
	m.hm_image_length = le64dec(buf + HIBERNATE_MARKER_OFF_IMAGE_LENGTH);
	m.hm_crc32c = le32dec(buf + HIBERNATE_MARKER_OFF_CRC32C);
	reserved = le32dec(buf + HIBERNATE_MARKER_OFF_RESERVED_024);

	if (m.hm_magic == 0) {
		if (m.hm_version != 0 || m.hm_state != 0 ||
		    m.hm_image_offset != 0 || m.hm_image_length != 0 ||
		    m.hm_crc32c != 0 || reserved != 0)
			return (EINVAL);
		*out = m;
		return (0);
	}
	if (m.hm_version != HIBERNATE_MARKER_VERSION || reserved != 0)
		return (EINVAL);
	switch (m.hm_state) {
	case HIBERNATE_MARKER_STATE_PENDING:
	case HIBERNATE_MARKER_STATE_CONSUMING:
	case HIBERNATE_MARKER_STATE_CONSUMED:
		break;
	default:
		return (EINVAL);
	}
	error = hibernate_marker_image_valid(media_base, media_size, &m);
	if (error != 0)
		return (error);
	*out = m;
	return (0);
}

void
hibernate_marker_encode(uint8_t *buf, const struct hibernate_marker *m)
{
	le64enc(buf + HIBERNATE_MARKER_OFF_MAGIC, m->hm_magic);
	le32enc(buf + HIBERNATE_MARKER_OFF_VERSION, m->hm_version);
	le32enc(buf + HIBERNATE_MARKER_OFF_STATE, m->hm_state);
	le64enc(buf + HIBERNATE_MARKER_OFF_IMAGE_OFFSET, m->hm_image_offset);
	le64enc(buf + HIBERNATE_MARKER_OFF_IMAGE_LENGTH, m->hm_image_length);
	le32enc(buf + HIBERNATE_MARKER_OFF_CRC32C, m->hm_crc32c);
	le32enc(buf + HIBERNATE_MARKER_OFF_RESERVED_024, 0);
}

bool
hibernate_marker_immutable_equal(const struct hibernate_marker *a,
    const struct hibernate_marker *b)
{
	return (a->hm_magic == b->hm_magic && a->hm_version == b->hm_version &&
	    a->hm_image_offset == b->hm_image_offset &&
	    a->hm_image_length == b->hm_image_length &&
	    a->hm_crc32c == b->hm_crc32c);
}

void
hibernate_marker_decode_complete(const uint8_t *buf,
    struct hibernate_marker *marker, uint32_t *reserved)
{
	memset(marker, 0, sizeof(*marker));
	marker->hm_magic = le64dec(buf + HIBERNATE_MARKER_OFF_MAGIC);
	marker->hm_version = le32dec(buf + HIBERNATE_MARKER_OFF_VERSION);
	marker->hm_state = le32dec(buf + HIBERNATE_MARKER_OFF_STATE);
	marker->hm_image_offset = le64dec(
	    buf + HIBERNATE_MARKER_OFF_IMAGE_OFFSET);
	marker->hm_image_length = le64dec(
	    buf + HIBERNATE_MARKER_OFF_IMAGE_LENGTH);
	marker->hm_crc32c = le32dec(buf + HIBERNATE_MARKER_OFF_CRC32C);
	*reserved = le32dec(buf + HIBERNATE_MARKER_OFF_RESERVED_024);
}

enum hibernate_marker_class
hibernate_marker_classify(uint64_t marker_offset, uint64_t media_size,
    const struct hibernate_marker *marker, uint32_t reserved)
{
	uint64_t expected, image_end, media_end;

	if (marker->hm_magic == 0)
		return (HMC_ABSENT);
	if (marker->hm_magic != HIBERNATE_MARKER_MAGIC ||
	    marker->hm_version != HIBERNATE_MARKER_VERSION || reserved != 0)
		return (HMC_MALFORMED);
	if (media_size == 0 ||
	    __builtin_add_overflow(marker_offset, media_size, &media_end) ||
	    __builtin_add_overflow(marker_offset, HIBERNATE_METADATA_SIZE,
		&expected) ||
	    marker->hm_image_offset != expected ||
	    marker->hm_image_length == 0 ||
	    __builtin_add_overflow(marker->hm_image_offset,
		marker->hm_image_length, &image_end) ||
	    image_end > media_end)
		return (HMC_MALFORMED);

	switch (marker->hm_state) {
	case HIBERNATE_MARKER_STATE_PENDING:
		return (HMC_PENDING);
	case HIBERNATE_MARKER_STATE_CONSUMING:
		return (HMC_STALE_CONSUMING);
	case HIBERNATE_MARKER_STATE_CONSUMED:
		return (HMC_CONSUMED);
	default:
		return (HMC_MALFORMED);
	}
}

/*
 * Map a raw transfer outcome to a complete typed result.  This is shared so
 * the probe and userland tests use one authoritative path.
 */
int
hibernate_marker_result_from_transfer(int error, size_t transferred,
    const uint8_t *sector, uint64_t marker_offset, uint64_t provider_size,
    struct hibernate_marker_result *out)
{
	uint32_t reserved;

	memset(out, 0, sizeof(*out));
	if (error != 0 || transferred != DEV_BSIZE) {
		out->class = HMC_IO_ERROR;
		out->error = error != 0 ? error : EIO;
		return (out->error);
	}

	hibernate_marker_decode_complete(sector, &out->marker, &reserved);
	out->class = hibernate_marker_classify(marker_offset, provider_size,
	    &out->marker, reserved);
	return (0);
}


/*
 * hibernate_meta_check_phdr_end: pure bound on the ELF header plus
 * program-header table length.  The 50,464-byte limit applies only to
 * this length, never to total metadata.
 */
int
hibernate_meta_check_phdr_end(uint64_t phdr_end)
{
	if (phdr_end > 50464)
		return (E2BIG);
	return (0);
}

/*
 * hibernate_meta_check_total: pure bound on the derived total
 * metadata prefix length (payload_start).  Checks are ordered:
 * reject zero/above the 64029-byte prototype ceiling first, then the
 * buffer-capacity bound, then the image-length bound.
 */
int
hibernate_meta_check_total(uint64_t total, size_t buf_max,
    uint64_t image_length)
{
	if (total == 0 || total > 64029)
		return (EINVAL);
	if (total > HIBERNATE_META_BUF_MAX || total > buf_max)
		return (E2BIG);
	if (total > image_length)
		return (EINVAL);
	return (0);
}

int
hibernate_pci_inventory_validate(uint32_t image_count, uint32_t image_crc,
    uint32_t live_count, uint32_t live_crc, char *reason, size_t reason_size)
{
	if (image_count == live_count && image_crc == live_crc)
		return (0);
	if (reason != NULL && reason_size != 0)
		snprintf(reason, reason_size,
		    "PCI inventory changed (image %u functions crc32c 0x%08x, "
		    "this boot %u functions crc32c 0x%08x)",
		    image_count, image_crc, live_count, live_crc);
	return (EINVAL);
}

int
hibernate_cb_encode(uint8_t *buf, size_t len, const struct hibernate_cb *cb)
{
	if (buf == NULL || cb == NULL || len != HIBERNATE_CB_ENCODED_SIZE)
		return (EINVAL);
	if (cb->hc_version != HCB_VERSION ||
	    cb->hc_encoded_size != HIBERNATE_CB_ENCODED_SIZE ||
	    cb->hc_page_size != HIB_PAGE_SIZE || cb->hc_machine_flags != 0 ||
	    cb->hc_saved_pcb_size != HIBERNATE_PCB_ENCODED_SIZE ||
	    cb->hc_payload_start == 0 || cb->hc_payload_start > 64029 ||
	    cb->hc_payload_start > HIBERNATE_META_BUF_MAX ||
	    cb->hc_metadata_length != cb->hc_payload_start ||
	    cb->hc_payload_start > cb->hc_image_length)
		return (EINVAL);

	__builtin_memset(buf, 0, HIBERNATE_CB_ENCODED_SIZE);
	le64enc(buf + HIBERNATE_CB_OFF_MAGIC, cb->hc_magic);
	le32enc(buf + HIBERNATE_CB_OFF_VERSION, cb->hc_version);
	le32enc(buf + HIBERNATE_CB_OFF_ENCODED_SIZE, cb->hc_encoded_size);
	le64enc(buf + HIBERNATE_CB_OFF_PAGE_SIZE, cb->hc_page_size);
	le64enc(buf + HIBERNATE_CB_OFF_PHYSMEM_BYTES, cb->hc_physmem_bytes);
	le64enc(buf + HIBERNATE_CB_OFF_IMAGE_LENGTH, cb->hc_image_length);
	le64enc(buf + HIBERNATE_CB_OFF_PAYLOAD_START, cb->hc_payload_start);
	le64enc(buf + HIBERNATE_CB_OFF_DESTINATION_PAGES,
	    cb->hc_destination_pages);
	le64enc(buf + HIBERNATE_CB_OFF_SOURCE_VECTOR_BYTES,
	    cb->hc_source_vector_bytes);
	le64enc(buf + HIBERNATE_CB_OFF_ARENA_START, cb->hc_arena_start);
	le64enc(buf + HIBERNATE_CB_OFF_ARENA_SIZE, cb->hc_arena_size);
	le64enc(buf + HIBERNATE_CB_OFF_FACS_HARDWARE_SIGNATURE,
	    cb->hc_facs_hardware_signature);
	le64enc(buf + HIBERNATE_CB_OFF_SAVED_PCB_OFFSET,
	    cb->hc_saved_pcb_offset);
	le64enc(buf + HIBERNATE_CB_OFF_SAVED_PCB_SIZE, cb->hc_saved_pcb_size);
	le64enc(buf + HIBERNATE_CB_OFF_ELF_PHNUM, cb->hc_elf_phnum);
	le64enc(buf + HIBERNATE_CB_OFF_METADATA_LENGTH, cb->hc_metadata_length);
	/*
	 * HIBERNATE_CB_WIDTH_CRC32C is eight bytes.  Both halves stay zero
	 * during the forward stream, irrespective of the host-order field.
	 */
	le64enc(buf + HIBERNATE_CB_OFF_RESTORE_FOOTPRINT_PAGES,
	    cb->hc_restore_footprint_pages);
	le64enc(buf + HIBERNATE_CB_OFF_MACHINE_FLAGS, cb->hc_machine_flags);
	le64enc(buf + HIBERNATE_CB_OFF_DESTINATION_BYTES,
	    cb->hc_destination_bytes);
	le64enc(buf + HIBERNATE_CB_OFF_COPY_LIST_BOUND, cb->hc_copy_list_bound);
	le64enc(buf + HIBERNATE_CB_OFF_LANDING_VA, cb->hc_landing_va);
	le64enc(buf + HIBERNATE_CB_OFF_LANDING_PA, cb->hc_landing_pa);
	le32enc(buf + HIBERNATE_CB_OFF_PCI_FUNCTION_COUNT,
	    cb->hc_pci_function_count);
	le32enc(buf + HIBERNATE_CB_OFF_PCI_INVENTORY_CRC32C,
	    cb->hc_pci_inventory_crc32c);
	return (0);
}
int
hibernate_xsave_extent(uint64_t enabled_mask,
    const struct hibernate_xsave_component_fact *facts, size_t fact_count,
    uint32_t *extentp)
{
	const struct hibernate_xsave_component_fact *fact;
	uint64_t bit, seen;
	uint32_t end, extent;
	size_t i;

	if (extentp == NULL)
		return (EINVAL);
	*extentp = 0;

	if ((enabled_mask & HIBERNATE_XCR0_REQUIRED_MASK) !=
	    HIBERNATE_XCR0_REQUIRED_MASK ||
	    (enabled_mask & ~HIBERNATE_XCR0_SUPPORTED_MASK) != 0)
		return (EINVAL);
	if (fact_count != 0 && facts == NULL)
		return (EINVAL);

	extent = HIBERNATE_PCB_XSAVE_MIN;
	seen = 0;
	for (i = 0; i < fact_count; i++) {
		fact = &facts[i];
		if (fact->hxcf_component < 2 || fact->hxcf_component >= 64 ||
		    fact->hxcf_size == 0)
			return (EINVAL);

		bit = UINT64_C(1) << fact->hxcf_component;
		if ((enabled_mask & bit) == 0 || (seen & bit) != 0)
			return (EINVAL);
		if (fact->hxcf_offset < HIBERNATE_PCB_XSAVE_MIN)
			return (EINVAL);
		if (__builtin_add_overflow(fact->hxcf_offset, fact->hxcf_size,
			&end))
			return (EOVERFLOW);

		seen |= bit;
		if (end > extent)
			extent = end;
	}

	/*
	 * Components 0 and 1 are represented by the fixed legacy region.
	 * Every other enabled component must have exactly one supplied fact.
	 */
	if (seen != (enabled_mask & ~HIBERNATE_XCR0_REQUIRED_MASK))
		return (EINVAL);

	*extentp = extent;
	return (0);
}

/*
 * Encode the fixed ABI 1 amd64 PCB descriptor.  XSAVE bytes are not inline:
 * one standard-format, 64-byte-aligned payload object is described here and
 * emitted separately by the portable writer.
 */
int
hibernate_pcb_encode(uint8_t *buf, size_t len, const struct hibernate_pcb *pcb)
{
	uint64_t required;

	if (buf == NULL || pcb == NULL || len != HIBERNATE_PCB_ENCODED_SIZE)
		return (EINVAL);
	if (pcb->hp_version != 1 ||
	    pcb->hp_encoded_size != HIBERNATE_PCB_ENCODED_SIZE)
		return (EINVAL);
	if ((pcb->hp_xcr0 & ~HIBERNATE_XCR0_SUPPORTED_MASK) != 0)
		return (EINVAL);
	required = HIBERNATE_XCR0_REQUIRED_MASK;
	if ((pcb->hp_xcr0 & required) != required ||
	    pcb->hp_xsave_enabled_mask != pcb->hp_xcr0)
		return (EINVAL);
	if (pcb->hp_xsave_format != HIBERNATE_XSAVE_FORMAT ||
	    pcb->hp_xsave_length < HIBERNATE_PCB_XSAVE_MIN ||
	    pcb->hp_xsave_offset == 0 ||
	    (pcb->hp_xsave_offset & (HIBERNATE_PCB_ALIGNMENT - 1)) != 0)
		return (EINVAL);

	__builtin_memset(buf, 0, HIBERNATE_PCB_ENCODED_SIZE);
	le32enc(buf + HIBERNATE_PCB_OFF_VERSION, pcb->hp_version);
	le32enc(buf + HIBERNATE_PCB_OFF_ENCODED_SIZE, pcb->hp_encoded_size);
	le64enc(buf + HIBERNATE_PCB_OFF_CR0, pcb->hp_cr0);
	le64enc(buf + HIBERNATE_PCB_OFF_CR3, pcb->hp_cr3);
	le64enc(buf + HIBERNATE_PCB_OFF_CR4, pcb->hp_cr4);
	le64enc(buf + HIBERNATE_PCB_OFF_EFER, pcb->hp_efer);
	le64enc(buf + HIBERNATE_PCB_OFF_PAT, pcb->hp_pat);
	le64enc(buf + HIBERNATE_PCB_OFF_XCR0, pcb->hp_xcr0);
	le64enc(buf + HIBERNATE_PCB_OFF_RFLAGS, pcb->hp_rflags);
	le64enc(buf + HIBERNATE_PCB_OFF_RSP, pcb->hp_rsp);
	le64enc(buf + HIBERNATE_PCB_OFF_RIP, pcb->hp_rip);
	le64enc(buf + HIBERNATE_PCB_OFF_R12_PCB_PA, pcb->hp_r12_pcb_pa);
	le16enc(buf + HIBERNATE_PCB_OFF_GDTR_LIMIT, pcb->hp_gdtr_limit);
	le64enc(buf + HIBERNATE_PCB_OFF_GDTR_BASE, pcb->hp_gdtr_base);
	le16enc(buf + HIBERNATE_PCB_OFF_IDTR_LIMIT, pcb->hp_idtr_limit);
	le64enc(buf + HIBERNATE_PCB_OFF_IDTR_BASE, pcb->hp_idtr_base);
	le64enc(buf + HIBERNATE_PCB_OFF_FSBASE, pcb->hp_fsbase);
	le64enc(buf + HIBERNATE_PCB_OFF_GSBASE, pcb->hp_gsbase);
	le64enc(buf + HIBERNATE_PCB_OFF_KGSBASE, pcb->hp_kgsbase);
	le64enc(buf + HIBERNATE_PCB_OFF_STAR, pcb->hp_star);
	le64enc(buf + HIBERNATE_PCB_OFF_LSTAR, pcb->hp_lstar);
	le64enc(buf + HIBERNATE_PCB_OFF_CSTAR, pcb->hp_cstar);
	le64enc(buf + HIBERNATE_PCB_OFF_SFMASK, pcb->hp_sfmask);
	le64enc(buf + HIBERNATE_PCB_OFF_KERNEL_GSBASE, pcb->hp_kernel_gsbase);
	le32enc(buf + HIBERNATE_PCB_OFF_XSAVE_LENGTH, pcb->hp_xsave_length);
	le32enc(buf + HIBERNATE_PCB_OFF_XSAVE_FORMAT, pcb->hp_xsave_format);
	le64enc(buf + HIBERNATE_PCB_OFF_XSAVE_OFFSET, pcb->hp_xsave_offset);
	le64enc(buf + HIBERNATE_PCB_OFF_XSAVE_ENABLED_MASK,
	    pcb->hp_xsave_enabled_mask);
	return (0);
}

/*
 * decode_cb: decode and validate the CB from buf at cb_offset.
 * All integer fields are loaded with explicit little-endian helpers.
 */
static int
decode_cb(const uint8_t *buf, uint64_t cb_offset, struct hibernate_cb *cb)
{
	const uint8_t *p;
	uint64_t crc64;

	p = buf + cb_offset;

	cb->hc_magic = le64dec(p + HIBERNATE_CB_OFF_MAGIC);
	cb->hc_version = le32dec(p + HIBERNATE_CB_OFF_VERSION);
	cb->hc_encoded_size = le32dec(p + HIBERNATE_CB_OFF_ENCODED_SIZE);
	cb->hc_page_size = le64dec(p + HIBERNATE_CB_OFF_PAGE_SIZE);
	cb->hc_physmem_bytes = le64dec(p + HIBERNATE_CB_OFF_PHYSMEM_BYTES);
	cb->hc_image_length = le64dec(p + HIBERNATE_CB_OFF_IMAGE_LENGTH);
	cb->hc_payload_start = le64dec(p + HIBERNATE_CB_OFF_PAYLOAD_START);
	cb->hc_destination_pages = le64dec(
	    p + HIBERNATE_CB_OFF_DESTINATION_PAGES);
	cb->hc_source_vector_bytes = le64dec(
	    p + HIBERNATE_CB_OFF_SOURCE_VECTOR_BYTES);
	cb->hc_arena_start = le64dec(p + HIBERNATE_CB_OFF_ARENA_START);
	cb->hc_arena_size = le64dec(p + HIBERNATE_CB_OFF_ARENA_SIZE);
	cb->hc_facs_hardware_signature = le64dec(
	    p + HIBERNATE_CB_OFF_FACS_HARDWARE_SIGNATURE);
	cb->hc_saved_pcb_offset = le64dec(
	    p + HIBERNATE_CB_OFF_SAVED_PCB_OFFSET);
	cb->hc_saved_pcb_size = le64dec(p + HIBERNATE_CB_OFF_SAVED_PCB_SIZE);
	cb->hc_elf_phnum = le64dec(p + HIBERNATE_CB_OFF_ELF_PHNUM);
	cb->hc_metadata_length = le64dec(p + HIBERNATE_CB_OFF_METADATA_LENGTH);

	/* CRC field: low 32 bits = stored CRC; high 32 bits must be zero. */
	crc64 = le64dec(p + HIBERNATE_CB_OFF_CRC32C);
	if ((crc64 >> 32) != 0)
		return (EINVAL);
	cb->hc_crc32c = (uint32_t)crc64;

	cb->hc_restore_footprint_pages = le64dec(
	    p + HIBERNATE_CB_OFF_RESTORE_FOOTPRINT_PAGES);
	cb->hc_machine_flags = le64dec(p + HIBERNATE_CB_OFF_MACHINE_FLAGS);
	cb->hc_destination_bytes = le64dec(
	    p + HIBERNATE_CB_OFF_DESTINATION_BYTES);
	cb->hc_copy_list_bound = le64dec(p + HIBERNATE_CB_OFF_COPY_LIST_BOUND);
	cb->hc_landing_va = le64dec(p + HIBERNATE_CB_OFF_LANDING_VA);
	cb->hc_landing_pa = le64dec(p + HIBERNATE_CB_OFF_LANDING_PA);
	cb->hc_pci_function_count = le32dec(
	    p + HIBERNATE_CB_OFF_PCI_FUNCTION_COUNT);
	cb->hc_pci_inventory_crc32c = le32dec(
	    p + HIBERNATE_CB_OFF_PCI_INVENTORY_CRC32C);

	/* Structural field validation. */
	if (cb->hc_version != HCB_VERSION)
		return (EINVAL);
	if (cb->hc_encoded_size != HIBERNATE_CB_ENCODED_SIZE)
		return (EINVAL);
	if (cb->hc_page_size != HIB_PAGE_SIZE)
		return (EINVAL);
	if (cb->hc_pci_function_count == 0)
		return (EINVAL);
	if (cb->hc_landing_va == 0 || cb->hc_landing_pa == 0 ||
	    (cb->hc_landing_va & (HIB_PAGE_SIZE - 1)) != 0 ||
	    (cb->hc_landing_pa & (HIB_PAGE_SIZE - 1)) != 0 ||
	    (cb->hc_landing_va & (UINT64_C(1) << 63)) == 0 ||
	    (cb->hc_landing_va >> 48) != UINT64_C(0xffff))
		return (EINVAL);

	/* ABI 1 machine_flags mask is 0: no defined bits. */
	if ((cb->hc_machine_flags & ~HIBERNATE_MACHINE_FLAGS_MASK) != 0)
		return (EINVAL);

	/* Reserved ranges must be zero. */
	if (!hibernate_is_all_zero(p + HIBERNATE_CB_OFF_RESERVED_0B8,
		HIBERNATE_CB_WIDTH_RESERVED_0B8))
		return (EINVAL);
	if (!hibernate_is_all_zero(p + HIBERNATE_CB_OFF_RESERVED_0C0,
		HIBERNATE_CB_WIDTH_RESERVED_0C0))
		return (EINVAL);

	return (0);
}

/*
 * decode_pcb: decode and validate the PCB from buf at pcb_offset.
 * All integer fields are loaded with explicit little-endian helpers.
 * No CPUID or XGETBV is executed; validation is structural only.
 */
static int
decode_pcb(const uint8_t *buf, uint64_t pcb_offset, struct hibernate_pcb *pcb)
{
	const uint8_t *p;
	uint64_t xcr0;
	uint32_t xsave_len, xsave_fmt;
	uint64_t xsave_off, xsave_mask;

	p = buf + pcb_offset;

	pcb->hp_version = le32dec(p + HIBERNATE_PCB_OFF_VERSION);
	pcb->hp_encoded_size = le32dec(p + HIBERNATE_PCB_OFF_ENCODED_SIZE);

	if (pcb->hp_version != 1)
		return (EINVAL);
	if (pcb->hp_encoded_size != HIBERNATE_PCB_ENCODED_SIZE)
		return (EINVAL);

	pcb->hp_cr0 = le64dec(p + HIBERNATE_PCB_OFF_CR0);
	pcb->hp_cr3 = le64dec(p + HIBERNATE_PCB_OFF_CR3);
	pcb->hp_cr4 = le64dec(p + HIBERNATE_PCB_OFF_CR4);
	pcb->hp_efer = le64dec(p + HIBERNATE_PCB_OFF_EFER);
	pcb->hp_pat = le64dec(p + HIBERNATE_PCB_OFF_PAT);
	xcr0 = le64dec(p + HIBERNATE_PCB_OFF_XCR0);
	pcb->hp_xcr0 = xcr0;
	pcb->hp_rflags = le64dec(p + HIBERNATE_PCB_OFF_RFLAGS);
	pcb->hp_rsp = le64dec(p + HIBERNATE_PCB_OFF_RSP);
	pcb->hp_rip = le64dec(p + HIBERNATE_PCB_OFF_RIP);
	pcb->hp_r12_pcb_pa = le64dec(p + HIBERNATE_PCB_OFF_R12_PCB_PA);
	pcb->hp_gdtr_limit = le16dec(p + HIBERNATE_PCB_OFF_GDTR_LIMIT);
	pcb->hp_gdtr_base = le64dec(p + HIBERNATE_PCB_OFF_GDTR_BASE);
	pcb->hp_idtr_limit = le16dec(p + HIBERNATE_PCB_OFF_IDTR_LIMIT);
	pcb->hp_idtr_base = le64dec(p + HIBERNATE_PCB_OFF_IDTR_BASE);
	pcb->hp_fsbase = le64dec(p + HIBERNATE_PCB_OFF_FSBASE);
	pcb->hp_gsbase = le64dec(p + HIBERNATE_PCB_OFF_GSBASE);
	pcb->hp_kgsbase = le64dec(p + HIBERNATE_PCB_OFF_KGSBASE);
	pcb->hp_star = le64dec(p + HIBERNATE_PCB_OFF_STAR);
	pcb->hp_lstar = le64dec(p + HIBERNATE_PCB_OFF_LSTAR);
	pcb->hp_cstar = le64dec(p + HIBERNATE_PCB_OFF_CSTAR);
	pcb->hp_sfmask = le64dec(p + HIBERNATE_PCB_OFF_SFMASK);
	pcb->hp_kernel_gsbase = le64dec(p + HIBERNATE_PCB_OFF_KERNEL_GSBASE);

	xsave_len = le32dec(p + HIBERNATE_PCB_OFF_XSAVE_LENGTH);
	xsave_fmt = le32dec(p + HIBERNATE_PCB_OFF_XSAVE_FORMAT);
	xsave_off = le64dec(p + HIBERNATE_PCB_OFF_XSAVE_OFFSET);
	xsave_mask = le64dec(p + HIBERNATE_PCB_OFF_XSAVE_ENABLED_MASK);
	pcb->hp_xsave_length = xsave_len;
	pcb->hp_xsave_format = xsave_fmt;
	pcb->hp_xsave_offset = xsave_off;
	pcb->hp_xsave_enabled_mask = xsave_mask;

	/* xcr0 must contain only ABI-supported bits. */
	if ((xcr0 & ~HIBERNATE_XCR0_SUPPORTED_MASK) != 0)
		return (EINVAL);
	/* x87 and SSE are mandatory. */
	if ((xcr0 & HIBERNATE_XCR0_REQUIRED_MASK) !=
	    HIBERNATE_XCR0_REQUIRED_MASK)
		return (EINVAL);
	/* The enabled-component mask must equal xcr0. */
	if (xsave_mask != xcr0)
		return (EINVAL);

	/* XSAVE format must be HIBERNATE_XSAVE_FORMAT. */
	if (xsave_fmt != HIBERNATE_XSAVE_FORMAT)
		return (EINVAL);

	/*
	 * ABI 1 XSAVE length is a variable payload extent with no fixed
	 * maximum.  Only the canonical minimum is structural here; the
	 * exact extent and its file placement are enforced against the
	 * sole PT_FREEBSD_HIBERNATE_XSAVE program header below.
	 */
	if (xsave_len < HIBERNATE_PCB_XSAVE_MIN)
		return (EINVAL);

	/* Reserved ranges must be zero. */
	if (!hibernate_is_all_zero(p + HIBERNATE_PCB_OFF_RESERVED_05A,
		HIBERNATE_PCB_WIDTH_RESERVED_05A))
		return (EINVAL);
	if (!hibernate_is_all_zero(p + HIBERNATE_PCB_OFF_RESERVED_06A,
		HIBERNATE_PCB_WIDTH_RESERVED_06A))
		return (EINVAL);
	if (!hibernate_is_all_zero(p + HIBERNATE_PCB_OFF_RESERVED_0D0,
		HIBERNATE_PCB_WIDTH_RESERVED_0D0))
		return (EINVAL);

	return (0);
}

/*
 * hibernate_image_decode: decode and validate an ABI 1 hibernate image prefix.
 *
 * buf  - image-relative [0, payload_start), exactly len bytes
 * len  - exact byte count supplied (must equal derived payload_start)
 * out  - written only after all checks pass
 *
 * Returns 0 on success, or an errno on any validation failure.
 * On failure *out is not modified.
 */
int
hibernate_image_decode(const void *buf, size_t len, struct hibernate_image *out)
{
	const uint8_t *b, *ph;
	struct hibernate_image img;
	uint64_t phoff, phdr_end, cb_offset, cb_end, pcb_offset, pcb_end;
	uint64_t payload_start, prev_end, seg_end, xsave_end, runs_end;
	uint64_t expected, tmp;
	uint64_t offsets[5], lengths[5], paddrs[5], memszs[5];
	uint32_t types[5];
	uint16_t phnum, i;
	int error;

	if (buf == NULL || out == NULL || len < EHDR_SIZE)
		return (EINVAL);
	b = buf;

	if (b[EHDR_OFF_EI_MAG0] != ELFMAG0 ||
	    b[EHDR_OFF_EI_MAG1] != ELFMAG1 ||
	    b[EHDR_OFF_EI_MAG2] != ELFMAG2 ||
	    b[EHDR_OFF_EI_MAG3] != ELFMAG3 ||
	    b[EHDR_OFF_EI_CLASS] != ELFCLASS64 ||
	    b[EHDR_OFF_EI_DATA] != ELFDATA2LSB ||
	    b[EHDR_OFF_EI_VERSION] != EV_CURRENT)
		return (EINVAL);
	if (le16dec(b + EHDR_OFF_E_TYPE) != ET_FREEBSD_HIBERNATE_IMAGE ||
	    le16dec(b + EHDR_OFF_E_MACHINE) != EM_X86_64 ||
	    le32dec(b + EHDR_OFF_E_VERSION) != EV_CURRENT ||
	    le16dec(b + EHDR_OFF_E_EHSIZE) != EHDR_SIZE ||
	    le16dec(b + EHDR_OFF_E_PHENTSIZE) != PHDR_SIZE)
		return (EINVAL);

	phnum = le16dec(b + EHDR_OFF_E_PHNUM);
	phoff = le64dec(b + EHDR_OFF_E_PHOFF);
	if (phnum != 5 || phoff != EHDR_SIZE)
		return (EINVAL);
	if (__builtin_mul_overflow((uint64_t)phnum, (uint64_t)PHDR_SIZE,
		&tmp) ||
	    __builtin_add_overflow((uint64_t)EHDR_SIZE, tmp, &phdr_end))
		return (EOVERFLOW);
	if (phdr_end > len)
		return (EINVAL);

	prev_end = phdr_end;
	for (i = 0; i < phnum; i++) {
		ph = b + phoff + (uint64_t)i * PHDR_SIZE;
		types[i] = le32dec(ph + PHDR_OFF_P_TYPE);
		offsets[i] = le64dec(ph + PHDR_OFF_P_OFFSET);
		paddrs[i] = le64dec(ph + PHDR_OFF_P_PADDR);
		lengths[i] = le64dec(ph + PHDR_OFF_P_FILESZ);
		memszs[i] = le64dec(ph + PHDR_OFF_P_MEMSZ);
		if (offsets[i] < prev_end ||
		    __builtin_add_overflow(offsets[i], lengths[i], &seg_end))
			return (EINVAL);
		prev_end = seg_end;
	}
	if (types[0] != PT_FREEBSD_HIBERNATE_CB ||
	    types[1] != PT_FREEBSD_HIBERNATE_PCB ||
	    types[2] != PT_FREEBSD_HIBERNATE_XSAVE ||
	    types[3] != PT_FREEBSD_HIBERNATE_RUNS ||
	    types[4] != PT_FREEBSD_HIBERNATE_PAGES)
		return (EINVAL);
	for (i = 0; i < phnum; i++) {
		if (lengths[i] != memszs[i] || paddrs[i] != 0)
			return (EINVAL);
	}

	error = hibernate_align_up_checked(phdr_end, HIB_PAGE_SIZE, &cb_offset);
	if (error != 0)
		return (error);
	if (offsets[0] != cb_offset ||
	    lengths[0] != HIBERNATE_CB_ENCODED_SIZE)
		return (EINVAL);
	if (__builtin_add_overflow(cb_offset,
		(uint64_t)HIBERNATE_CB_ENCODED_SIZE, &cb_end))
		return (EOVERFLOW);
	error = hibernate_align_up_checked(cb_end, HIB_PAGE_SIZE, &pcb_offset);
	if (error != 0)
		return (error);
	if (offsets[1] != pcb_offset ||
	    lengths[1] != HIBERNATE_PCB_ENCODED_SIZE)
		return (EINVAL);
	if (__builtin_add_overflow(pcb_offset,
		(uint64_t)HIBERNATE_PCB_ENCODED_SIZE, &pcb_end))
		return (EOVERFLOW);
	error = hibernate_align_up_checked(pcb_end, HIB_PAGE_SIZE, &payload_start);
	if (error != 0)
		return (error);
	if (len != payload_start || offsets[2] != payload_start ||
	    (offsets[2] & (HIBERNATE_PCB_ALIGNMENT - 1)) != 0 ||
	    lengths[2] < HIBERNATE_PCB_XSAVE_MIN)
		return (EINVAL);

	if (!hibernate_is_all_zero(b + phdr_end, (size_t)(cb_offset - phdr_end)) ||
	    !hibernate_is_all_zero(b + cb_end, (size_t)(pcb_offset - cb_end)) ||
	    !hibernate_is_all_zero(b + pcb_end, (size_t)(payload_start - pcb_end)))
		return (EINVAL);

	__builtin_memset(&img, 0, sizeof(img));
	error = decode_cb(b, cb_offset, &img.hi_cb);
	if (error != 0)
		return (error);
	error = decode_pcb(b, pcb_offset, &img.hi_pcb);
	if (error != 0)
		return (error);

	if (img.hi_cb.hc_payload_start != payload_start ||
	    img.hi_cb.hc_metadata_length != payload_start ||
	    img.hi_cb.hc_elf_phnum != 5 ||
	    img.hi_cb.hc_saved_pcb_offset != pcb_offset ||
	    img.hi_cb.hc_saved_pcb_size != HIBERNATE_PCB_ENCODED_SIZE ||
	    img.hi_cb.hc_image_length < payload_start ||
	    img.hi_pcb.hp_xsave_offset != offsets[2] ||
	    img.hi_pcb.hp_xsave_length != lengths[2] ||
	    img.hi_pcb.hp_xsave_enabled_mask != img.hi_pcb.hp_xcr0)
		return (EINVAL);

	if (__builtin_add_overflow(offsets[2], lengths[2], &xsave_end))
		return (EOVERFLOW);
	error = hibernate_align_up_checked(xsave_end, HIB_PAGE_SIZE, &expected);
	if (error != 0)
		return (error);
	if (offsets[3] != expected || lengths[3] == 0 ||
	    (lengths[3] % 16) != 0 ||
	    lengths[3] / 16 > img.hi_cb.hc_destination_pages)
		return (EINVAL);
	if (__builtin_add_overflow(offsets[3], lengths[3], &runs_end))
		return (EOVERFLOW);
	error = hibernate_align_up_checked(runs_end, HIB_PAGE_SIZE, &expected);
	if (error != 0)
		return (error);
	if (offsets[4] != expected ||
	    lengths[4] != img.hi_cb.hc_destination_bytes ||
	    __builtin_add_overflow(offsets[4], lengths[4], &seg_end) ||
	    seg_end != img.hi_cb.hc_image_length)
		return (EINVAL);
	if (__builtin_mul_overflow(img.hi_cb.hc_destination_pages,
		(uint64_t)HIB_PAGE_SIZE, &tmp))
		return (EOVERFLOW);
	if (tmp != img.hi_cb.hc_destination_bytes)
		return (EINVAL);
	if (__builtin_mul_overflow(img.hi_cb.hc_destination_pages,
		(uint64_t)sizeof(uint64_t), &tmp))
		return (EOVERFLOW);
	if (tmp != img.hi_cb.hc_source_vector_bytes)
		return (EINVAL);

	img.hi_prefix = b;
	img.hi_prefix_length = len;
	img.hi_phnum = 5;
	img.hi_load_count = 0;
	img.hi_cb_count = 1;
	img.hi_pcb_count = 1;
	img.hi_cb_offset = cb_offset;
	img.hi_pcb_offset = pcb_offset;
	img.hi_payload_start = payload_start;
	img.hi_image_length = img.hi_cb.hc_image_length;
	img.hi_destination_pages = img.hi_cb.hc_destination_pages;
	img.hi_destination_bytes = img.hi_cb.hc_destination_bytes;
	img.hi_source_vector_bytes = img.hi_cb.hc_source_vector_bytes;
	img.hi_crc_zero_offset = cb_offset + HIBERNATE_CB_OFF_CRC32C;
	img.hi_crc_zero_length = HIBERNATE_CB_WIDTH_CRC32C;
	img.hi_xsave_index = 2;
	img.hi_runs_index = 3;
	img.hi_pages_index = 4;
	img.hi_xsave_offset = offsets[2];
	img.hi_xsave_length = lengths[2];
	img.hi_runs_offset = offsets[3];
	img.hi_runs_length = lengths[3];
	img.hi_pages_offset = offsets[4];
	img.hi_pages_length = lengths[4];
	img.hi_xsave_enabled_mask = img.hi_pcb.hp_xsave_enabled_mask;
	img.hi_xsave_format = img.hi_pcb.hp_xsave_format;

	*out = img;
	return (0);
}

/*
 * hibernate_image_interval_next: advance the iterator by one interval.
 *
 * Returns:
 *   0       - *out contains a valid nonempty interval
 *   ENOENT  - complete coverage of [0, image_length) reached
 *   errno   - invariant failure (sticky; all subsequent calls return same)
 */
int
hibernate_image_interval_next(struct hibernate_image_iterator *it,
    struct hibernate_image_interval *out)
{
	const struct hibernate_image *img;
	uint64_t cursor, image_length, payload_start;
	uint64_t phdr_table_end, cb_offset, cb_end, pcb_offset, pcb_end;
	uint32_t idx, phnum;
	uint64_t tmp;

	if (it == NULL || out == NULL)
		return (EINVAL);

	/* Sticky error propagation. */
	if (it->hii_error != 0)
		return (it->hii_error);

	if (it->hii_phase == HIIP_DONE)
		return (ENOENT);

	img = it->hii_image;
	if (img == NULL) {
		it->hii_error = EINVAL;
		return (EINVAL);
	}

	image_length = img->hi_image_length;
	payload_start = img->hi_payload_start;
	cursor = it->hii_cursor;

	if (it->hii_phase == HIIP_METADATA) {
		/*
		 * Metadata phase: emit intervals covering [0, payload_start).
		 * Emit one region per call in this order:
		 *   [0, phdr_table_end)         STORED  (ELF header + phdrs)
		 *   [phdr_table_end, cb_offset) ZERO_GAP (padding)
		 *   [cb_offset, cb_end)         STORED  (encoded CB)
		 *   [cb_end, pcb_offset)        ZERO_GAP (padding)
		 *   [pcb_offset, pcb_end)       STORED  (encoded PCB)
		 *   [pcb_end, payload_start)    ZERO_GAP (padding)
		 *
		 * Zero-length gaps are skipped automatically because cursor
		 * will equal the next region start.
		 */

		/* Compute metadata boundaries from the decoded image. */
		if (__builtin_mul_overflow((uint64_t)img->hi_phnum,
			(uint64_t)PHDR_SIZE, &tmp)) {
			it->hii_error = EOVERFLOW;
			return (EOVERFLOW);
		}
		if (__builtin_add_overflow((uint64_t)EHDR_SIZE, tmp,
			&phdr_table_end)) {
			it->hii_error = EOVERFLOW;
			return (EOVERFLOW);
		}
		cb_offset = img->hi_cb_offset;
		if (__builtin_add_overflow(cb_offset,
			(uint64_t)HIBERNATE_CB_ENCODED_SIZE, &cb_end)) {
			it->hii_error = EOVERFLOW;
			return (EOVERFLOW);
		}
		pcb_offset = img->hi_pcb_offset;
		if (__builtin_add_overflow(pcb_offset,
			(uint64_t)HIBERNATE_PCB_ENCODED_SIZE, &pcb_end)) {
			it->hii_error = EOVERFLOW;
			return (EOVERFLOW);
		}

		/* ELF header + phdr table. */
		if (cursor < phdr_table_end) {
			out->hii_offset = cursor;
			out->hii_length = phdr_table_end - cursor;
			out->hii_class = HIIC_STORED;
			it->hii_cursor = phdr_table_end;
			return (0);
		}
		/* Padding before CB. */
		if (cursor < cb_offset) {
			out->hii_offset = cursor;
			out->hii_length = cb_offset - cursor;
			out->hii_class = HIIC_ZERO_GAP;
			it->hii_cursor = cb_offset;
			return (0);
		}
		/* Encoded CB. */
		if (cursor < cb_end) {
			out->hii_offset = cursor;
			out->hii_length = cb_end - cursor;
			out->hii_class = HIIC_STORED;
			it->hii_cursor = cb_end;
			return (0);
		}
		/* Padding before PCB. */
		if (cursor < pcb_offset) {
			out->hii_offset = cursor;
			out->hii_length = pcb_offset - cursor;
			out->hii_class = HIIC_ZERO_GAP;
			it->hii_cursor = pcb_offset;
			return (0);
		}
		/* Encoded PCB. */
		if (cursor < pcb_end) {
			out->hii_offset = cursor;
			out->hii_length = pcb_end - cursor;
			out->hii_class = HIIC_STORED;
			it->hii_cursor = pcb_end;
			return (0);
		}
		/* Padding before payload. */
		if (cursor < payload_start) {
			out->hii_offset = cursor;
			out->hii_length = payload_start - cursor;
			out->hii_class = HIIC_ZERO_GAP;
			it->hii_cursor = payload_start;
			return (0);
		}

		/* Transition to payload phase. */
		it->hii_phase = HIIP_PAYLOAD;
		it->hii_next_index = 0;
		cursor = it->hii_cursor;
	}

	/* Payload phase: walk stored payload objects in file order. */
	if (it->hii_phase == HIIP_PAYLOAD) {
		const uint8_t *b;
		const uint8_t *ph;
		uint32_t p_type;
		uint64_t p_offset, p_filesz, seg_end;

		b = img->hi_prefix;
		phnum = img->hi_phnum;
		idx = it->hii_next_index;
		cursor = it->hii_cursor;

		/*
		 * Find the next file-backed payload object.  XSAVE, RUNS and
		 * PAGES are emitted as HIIC_STORED in file-offset order; the
		 * metadata CB/PCB objects are covered by the metadata phase.
		 */
		while (idx < phnum) {
			ph = b + EHDR_SIZE + (uint64_t)idx * PHDR_SIZE;
			p_type = le32dec(ph + PHDR_OFF_P_TYPE);
			if ((p_type == PT_FREEBSD_HIBERNATE_XSAVE ||
			    p_type == PT_FREEBSD_HIBERNATE_RUNS ||
			    p_type == PT_FREEBSD_HIBERNATE_PAGES) &&
			    le64dec(ph + PHDR_OFF_P_OFFSET) >= payload_start)
				break;
			idx++;
		}

		if (idx >= phnum) {
			/* No more stored objects; emit trailing gap if any. */
			if (cursor < image_length) {
				out->hii_offset = cursor;
				out->hii_length = image_length - cursor;
				out->hii_class = HIIC_ZERO_GAP;
				it->hii_cursor = image_length;
				it->hii_next_index = idx;
				return (0);
			}
			it->hii_phase = HIIP_DONE;
			return (ENOENT);
		}

		ph = b + EHDR_SIZE + (uint64_t)idx * PHDR_SIZE;
		p_offset = le64dec(ph + PHDR_OFF_P_OFFSET);
		p_filesz = le64dec(ph + PHDR_OFF_P_FILESZ);
		if (__builtin_add_overflow(p_offset, p_filesz, &seg_end)) {
			it->hii_error = EOVERFLOW;
			return (EOVERFLOW);
		}

		/* Gap before this stored object (encoded zero gap). */
		if (cursor < p_offset) {
			out->hii_offset = cursor;
			out->hii_length = p_offset - cursor;
			out->hii_class = HIIC_ZERO_GAP;
			it->hii_cursor = p_offset;
			return (0);
		}

		/* cursor must equal p_offset now. */
		if (cursor != p_offset) {
			it->hii_error = EINVAL;
			return (EINVAL);
		}

		/* Emit the stored payload interval. */
		out->hii_offset = p_offset;
		out->hii_length = p_filesz;
		out->hii_class = HIIC_STORED;
		it->hii_cursor = seg_end;
		it->hii_next_index = idx + 1;
		return (0);
	}

	/* Unreachable; treat as invariant failure. */
	it->hii_error = EINVAL;
	return (EINVAL);
}

/*
 * hibernate_crc32c_update: thin wrapper over the kernel's one CRC32C
 * implementation, calculate_crc32c() (sys/libkern/gsb_crc32.c).  This
 * used to be a second, duplicate CRC32C (a bitwise reflected-Castagnoli
 * loop) kept solely to avoid a dependency; that duplication is removed
 * - same polynomial (0x82f63b78), same streaming convention (crc =
 * 0xffffffff on first call, caller XORs 0xffffffff on the last
 * returned value), so this is a direct substitution, not a behavior
 * change.  calculate_crc32c()'s amd64/i386 ifunc resolver selects
 * sse42_crc32c() (the hardware `crc32` instruction) when cpu_feature2
 * & CPUID2_SSE42 is set, else table_crc32c().  The chunking loop only
 * matters if len ever exceeds UINT_MAX, which no hib_crc_feed() call
 * in this file does today; it costs nothing to keep the contract safe
 * regardless.
 */
uint32_t
hibernate_crc32c_update(uint32_t crc, const void *buf, size_t len)
{
	const uint8_t *p = buf;
	size_t chunk;

	while (len != 0) {
		chunk = (len > UINT_MAX) ? UINT_MAX : len;
		crc = calculate_crc32c(crc, p, (unsigned int)chunk);
		p += chunk;
		len -= chunk;
	}
	return (crc);
}


uint64_t
hibernate_snapshot_digest(const void *page, uint32_t seed0, uint32_t seed1)
{
	const uint32_t *p;

	_Static_assert(HIB_PAGE_SIZE == 4096,
	    "hibernate_snapshot_digest hashes one 4096-byte page");
	p = page;
	return (((uint64_t)murmur3_32_hash32(p, 1024, seed0) << 32) |
	    jenkins_hash32(p, 1024, seed1));
}

bool
hibernate_snapshot_digest_changed(const void *page, uint64_t digest,
    uint32_t seed0, uint32_t seed1)
{

	return (hibernate_snapshot_digest(page, seed0, seed1) != digest);
}
