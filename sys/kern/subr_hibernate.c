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
 * matters if len ever exceeds UINT_MAX, which no caller does today;
 * it costs nothing to keep the contract safe regardless.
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

/*
 * Return codes:
 *   0         Sufficient, including equality.
 *   EINVAL    Null pointer, zero required cardinality, or impossible sizes.
 *   EOVERFLOW Checked arithmetic failure.
 *   ENOMEM    Valid cardinalities but insufficient restore staging.
 */
int
hibernate_capacity_check(const struct hibernate_capacity_budget *b,
    struct hibernate_capacity_result *r)
{
	uint64_t eligible, total;

	if (r != NULL)
		memset(r, 0, sizeof(*r));
	if (b == NULL || r == NULL)
		return (EINVAL);
	if (b->physmem_pages == 0 || b->destination_union_pages == 0)
		return (EINVAL);
	if (b->arena_pages > b->physmem_pages ||
	    b->destination_union_pages > b->physmem_pages)
		return (EINVAL);

	r->required_source_pages = b->transition_table_pages;
	total = b->destination_union_pages;
	if (__builtin_add_overflow(total, b->arena_pages, &total) ||
	    __builtin_add_overflow(total, b->restore_kernel_footprint_budget,
		&total) ||
	    __builtin_add_overflow(total, b->transition_table_pages, &total)) {
		memset(r, 0, sizeof(*r));
		return (EOVERFLOW);
	}

	eligible = b->physmem_pages - b->destination_union_pages;
	if (b->arena_pages >= eligible)
		eligible = 0;
	else
		eligible -= b->arena_pages;
	if (b->restore_kernel_footprint_budget >= eligible)
		eligible = 0;
	else
		eligible -= b->restore_kernel_footprint_budget;
	r->eligible_source_pages = eligible;

	if (total > b->physmem_pages) {
		r->shortfall_pages = total - b->physmem_pages;
		return (ENOMEM);
	}
	return (0);
}

/*
 * Derive the reservation reclaim target from the projected restore-staging
 * budget.  The shortfall is the summed budget less physmem; unlike
 * hibernate_capacity_check() it does not refuse a projected D above physmem,
 * because that is the state reclaim can repair.  A projection with no
 * shortfall requests nothing; otherwise the target adds margin and gap, the
 * pages exposed before capture starts counting them.  Projection never grants
 * admission.
 */
int
hibernate_reclaim_target(const struct hibernate_capacity_budget *b,
    uint64_t margin, uint64_t gap, uint64_t *shortfall, uint64_t *target)
{
	uint64_t total, t;

	if (shortfall != NULL)
		*shortfall = 0;
	if (target != NULL)
		*target = 0;
	if (b == NULL || shortfall == NULL || target == NULL ||
	    b->physmem_pages == 0)
		return (EINVAL);
	if (__builtin_add_overflow(b->destination_union_pages, b->arena_pages,
		&total) ||
	    __builtin_add_overflow(total, b->restore_kernel_footprint_budget,
		&total) ||
	    __builtin_add_overflow(total, b->transition_table_pages, &total))
		return (EOVERFLOW);
	if (total <= b->physmem_pages)
		return (0);
	if (__builtin_add_overflow(total - b->physmem_pages, margin, &t) ||
	    __builtin_add_overflow(t, gap, &t))
		return (EOVERFLOW);
	*shortfall = total - b->physmem_pages;
	*target = t;
	return (0);
}

/*
 * Conservative bound on the transition-table pages for the given
 * sizes.  Every step is overflow-checked and overestimates: source
 * vectors step per 1 GiB of dumpable memory, one PDPT page covers
 * 1<<39 bytes of physical address space, run storage budgets 64
 * bytes per run against the 16-byte run record (and the 32-byte
 * staging copy), one PD covers 262144 pages and one PT covers 512
 * pages.  Overestimation is the safe direction for admission.
 */
int
hibernate_table_page_bound(uint64_t dumpable_bytes, vm_paddr_t maxpa,
    uint64_t destination_pages, uint64_t run_count, uint64_t *pages_out)
{
	uint64_t leaf, pd, pdpt, pages, steps;
	uint64_t run_bytes, run_pages, vector_pages, window_pages;
	uint64_t window_pd, window_leaf;

	if (pages_out == NULL)
		return (EINVAL);
	*pages_out = 0;
	if (dumpable_bytes == 0 || maxpa == 0 || destination_pages == 0 ||
	    run_count == 0)
		return (EINVAL);
	steps = dumpable_bytes /
	    HIBERNATE_ARENA_SOURCE_VECTOR_MEMORY_STEP;
	if (dumpable_bytes % HIBERNATE_ARENA_SOURCE_VECTOR_MEMORY_STEP != 0)
		steps++;
	if (__builtin_mul_overflow(steps,
		HIBERNATE_ARENA_PT_LEAF_STEP_PAGES, &leaf) ||
	    __builtin_add_overflow(leaf,
		HIBERNATE_ARENA_PT_LEAF_BASE_PAGES, &leaf) ||
	    __builtin_mul_overflow(steps,
		HIBERNATE_ARENA_PT_PD_STEP_PAGES, &pd) ||
	    __builtin_add_overflow(pd,
		HIBERNATE_ARENA_PT_PD_BASE_PAGES, &pd))
		return (EOVERFLOW);
	pdpt = (uint64_t)maxpa / (UINT64_C(1) << 39);
	if ((uint64_t)maxpa % (UINT64_C(1) << 39) != 0)
		pdpt++;
	if (__builtin_mul_overflow(run_count, (uint64_t)64, &run_bytes))
		return (EOVERFLOW);
	run_pages = run_bytes / HIB_PAGE_SIZE;
	if (run_bytes % HIB_PAGE_SIZE != 0)
		run_pages++;
	if (__builtin_mul_overflow(destination_pages,
		(uint64_t)sizeof(vm_paddr_t), &vector_pages))
		return (EOVERFLOW);
	if (vector_pages % HIB_PAGE_SIZE != 0)
		vector_pages = vector_pages / HIB_PAGE_SIZE + 1;
	else
		vector_pages /= HIB_PAGE_SIZE;
	if (__builtin_mul_overflow(run_count,
		HIBERNATE_ARENA_COPY_RUN_BYTES, &window_pages))
		return (EOVERFLOW);
	if (window_pages % HIB_PAGE_SIZE != 0)
		window_pages = window_pages / HIB_PAGE_SIZE + 1;
	else
		window_pages /= HIB_PAGE_SIZE;
	if (__builtin_add_overflow(vector_pages, window_pages, &window_pages))
		return (EOVERFLOW);
	window_pd = window_pages / UINT64_C(262144);
	if (window_pages % UINT64_C(262144) != 0)
		window_pd++;
	window_leaf = window_pages / UINT64_C(512);
	if (window_pages % UINT64_C(512) != 0)
		window_leaf++;
	if (__builtin_add_overflow(leaf, pd, &pages) ||
	    __builtin_add_overflow(pages, pdpt, &pages) ||
	    __builtin_add_overflow(pages, (uint64_t)1, &pages) ||
	    __builtin_add_overflow(pages, window_pd, &pages) ||
	    __builtin_add_overflow(pages, window_leaf, &pages) ||
	    __builtin_add_overflow(pages, run_pages, &pages))
		return (EOVERFLOW);
	*pages_out = pages;
	return (0);
}
static void
hibernate_writer_phdr_encode(uint8_t *ph, uint32_t type, uint64_t offset,
    uint64_t filesz, uint64_t paddr, uint64_t alignment)
{
	__builtin_memset(ph, 0, PHDR_SIZE);
	le32enc(ph + PHDR_OFF_P_TYPE, type);
	le64enc(ph + PHDR_OFF_P_OFFSET, offset);
	le64enc(ph + PHDR_OFF_P_PADDR, paddr);
	le64enc(ph + PHDR_OFF_P_FILESZ, filesz);
	le64enc(ph + PHDR_OFF_P_MEMSZ, filesz);
	le64enc(ph + 48, alignment);
}

int
hibernate_writer_plan_assemble(struct hibernate_writer_plan *plan,
    const struct hibernate_cb *input_cb, const struct hibernate_pcb *input_pcb)
{
	struct hibernate_cb cb;
	struct hibernate_pcb pcb;
	struct hibernate_image image;
	const vm_paddr_t *intervals;
	uint8_t *prefix, *ph;
	uint64_t phdr_end, cb_offset, cb_end, pcb_offset, pcb_end;
	uint64_t payload_start, runs_offset, runs_bytes, runs_end;
	uint64_t pages_offset, image_length, destination_bytes;
	uint64_t destination_pages, destination_end, arena_end, xsave_end;
	size_t i;
	int error;

	if (plan == NULL || input_cb == NULL || input_pcb == NULL)
		return (EINVAL);
	plan->hwp_prefix_length = 0;
	__builtin_memset(&plan->hwp_image, 0, sizeof(plan->hwp_image));
	__builtin_memset(&plan->hwp_iterator, 0, sizeof(plan->hwp_iterator));
	if (plan->hwp_prefix == NULL ||
	    plan->hwp_destination_intervals == NULL ||
	    plan->hwp_destination_count == 0)
		return (EINVAL);

	phdr_end = EHDR_SIZE + UINT64_C(5) * PHDR_SIZE;
	error = hibernate_align_up_checked(phdr_end, HIB_PAGE_SIZE, &cb_offset);
	if (error != 0)
		return (error);
	if (__builtin_add_overflow(cb_offset,
		(uint64_t)HIBERNATE_CB_ENCODED_SIZE, &cb_end))
		return (EOVERFLOW);
	error = hibernate_align_up_checked(cb_end, HIB_PAGE_SIZE, &pcb_offset);
	if (error != 0)
		return (error);
	if (__builtin_add_overflow(pcb_offset,
		(uint64_t)HIBERNATE_PCB_ENCODED_SIZE, &pcb_end))
		return (EOVERFLOW);
	error = hibernate_align_up_checked(pcb_end, HIB_PAGE_SIZE, &payload_start);
	if (error != 0)
		return (error);
	if (payload_start > plan->hwp_prefix_capacity)
		return (E2BIG);

	cb = *input_cb;
	pcb = *input_pcb;
	if (pcb.hp_xsave_length < HIBERNATE_PCB_XSAVE_MIN ||
	    pcb.hp_xsave_offset != payload_start ||
	    (pcb.hp_xsave_offset & (HIBERNATE_PCB_ALIGNMENT - 1)) != 0)
		return (EINVAL);
	if (__builtin_add_overflow(payload_start, pcb.hp_xsave_length,
		&xsave_end))
		return (EOVERFLOW);
	error = hibernate_align_up_checked(xsave_end, HIB_PAGE_SIZE, &runs_offset);
	if (error != 0)
		return (error);
	if (__builtin_mul_overflow((uint64_t)plan->hwp_destination_count,
		UINT64_C(16), &runs_bytes) ||
	    __builtin_add_overflow(runs_offset, runs_bytes, &runs_end))
		return (EOVERFLOW);
	error = hibernate_align_up_checked(runs_end, HIB_PAGE_SIZE, &pages_offset);
	if (error != 0)
		return (error);

	if (__builtin_add_overflow(cb.hc_arena_start, cb.hc_arena_size,
		&arena_end))
		return (EOVERFLOW);
	intervals = plan->hwp_destination_intervals;
	destination_bytes = 0;
	destination_pages = 0;
	destination_end = 0;
	for (i = 0; i < plan->hwp_destination_count; i++) {
		if (intervals[i * 2] >= intervals[i * 2 + 1] ||
		    (intervals[i * 2] & (HIB_PAGE_SIZE - 1)) != 0 ||
		    (intervals[i * 2 + 1] & (HIB_PAGE_SIZE - 1)) != 0 ||
		    (i != 0 && intervals[i * 2] <= destination_end))
			return (EINVAL);
		destination_end = intervals[i * 2 + 1];
		if (cb.hc_arena_size != 0 && intervals[i * 2] < arena_end &&
		    destination_end > cb.hc_arena_start)
			return (EINVAL);
		if (__builtin_add_overflow(destination_bytes,
			destination_end - intervals[i * 2],
			&destination_bytes) ||
		    __builtin_add_overflow(destination_pages,
			(destination_end - intervals[i * 2]) / HIB_PAGE_SIZE,
			&destination_pages))
			return (EOVERFLOW);
	}
	if (__builtin_add_overflow(pages_offset, destination_bytes,
		&image_length))
		return (EOVERFLOW);
	if (input_cb->hc_image_length != image_length)
		return (EINVAL);

	cb.hc_payload_start = payload_start;
	cb.hc_metadata_length = payload_start;
	cb.hc_saved_pcb_offset = pcb_offset;
	cb.hc_saved_pcb_size = HIBERNATE_PCB_ENCODED_SIZE;
	cb.hc_elf_phnum = 5;
	cb.hc_destination_pages = destination_pages;
	if (__builtin_mul_overflow(destination_pages,
		(uint64_t)sizeof(uint64_t), &cb.hc_source_vector_bytes))
		return (EOVERFLOW);
	cb.hc_destination_bytes = destination_bytes;
	cb.hc_crc32c = 0;

	prefix = plan->hwp_prefix;
	__builtin_memset(prefix, 0, payload_start);
	prefix[EHDR_OFF_EI_MAG0] = ELFMAG0;
	prefix[EHDR_OFF_EI_MAG1] = ELFMAG1;
	prefix[EHDR_OFF_EI_MAG2] = ELFMAG2;
	prefix[EHDR_OFF_EI_MAG3] = ELFMAG3;
	prefix[EHDR_OFF_EI_CLASS] = ELFCLASS64;
	prefix[EHDR_OFF_EI_DATA] = ELFDATA2LSB;
	prefix[EHDR_OFF_EI_VERSION] = EV_CURRENT;
	le16enc(prefix + EHDR_OFF_E_TYPE, ET_FREEBSD_HIBERNATE_IMAGE);
	le16enc(prefix + EHDR_OFF_E_MACHINE, EM_X86_64);
	le32enc(prefix + EHDR_OFF_E_VERSION, EV_CURRENT);
	le64enc(prefix + EHDR_OFF_E_PHOFF, EHDR_SIZE);
	le16enc(prefix + EHDR_OFF_E_EHSIZE, EHDR_SIZE);
	le16enc(prefix + EHDR_OFF_E_PHENTSIZE, PHDR_SIZE);
	le16enc(prefix + EHDR_OFF_E_PHNUM, 5);

	ph = prefix + EHDR_SIZE;
	hibernate_writer_phdr_encode(ph, PT_FREEBSD_HIBERNATE_CB, cb_offset,
	    HIBERNATE_CB_ENCODED_SIZE, 0, HIBERNATE_CB_ALIGNMENT);
	ph += PHDR_SIZE;
	hibernate_writer_phdr_encode(ph, PT_FREEBSD_HIBERNATE_PCB, pcb_offset,
	    HIBERNATE_PCB_ENCODED_SIZE, 0, HIBERNATE_PCB_ALIGNMENT);
	ph += PHDR_SIZE;
	hibernate_writer_phdr_encode(ph, PT_FREEBSD_HIBERNATE_XSAVE,
	    payload_start, pcb.hp_xsave_length, 0, HIBERNATE_PCB_ALIGNMENT);
	ph += PHDR_SIZE;
	hibernate_writer_phdr_encode(ph, PT_FREEBSD_HIBERNATE_RUNS,
	    runs_offset, runs_bytes, 0, sizeof(uint64_t));
	ph += PHDR_SIZE;
	hibernate_writer_phdr_encode(ph, PT_FREEBSD_HIBERNATE_PAGES,
	    pages_offset, destination_bytes, 0, HIB_PAGE_SIZE);

	error = hibernate_cb_encode(prefix + cb_offset,
	    HIBERNATE_CB_ENCODED_SIZE, &cb);
	if (error != 0)
		return (error);
	error = hibernate_pcb_encode(prefix + pcb_offset,
	    HIBERNATE_PCB_ENCODED_SIZE, &pcb);
	if (error != 0)
		return (error);
	error = hibernate_image_decode(prefix, (size_t)payload_start, &image);
	if (error != 0)
		return (error);
	if (image.hi_phnum != 5 ||
	    image.hi_payload_start != payload_start ||
	    image.hi_image_length != image_length ||
	    image.hi_destination_bytes != destination_bytes ||
	    image.hi_destination_pages != destination_pages ||
	    image.hi_xsave_offset != payload_start ||
	    image.hi_runs_offset != runs_offset ||
	    image.hi_runs_length != runs_bytes ||
	    image.hi_pages_offset != pages_offset ||
	    image.hi_pages_length != destination_bytes)
		return (EINVAL);

	plan->hwp_prefix_length = (size_t)payload_start;
	plan->hwp_image = image;
	plan->hwp_iterator.hii_image = &plan->hwp_image;
	plan->hwp_iterator.hii_phase = HIIP_METADATA;
	return (0);
}

/*
 * Advance the interval iterator embedded in an assembled writer plan.
 * Rejects an unassembled plan or an iterator bound to another image,
 * then delegates the advance to hibernate_image_interval_next().
 */
int
hibernate_writer_plan_interval_next(struct hibernate_writer_plan *plan,
    struct hibernate_image_interval *interval)
{
	if (plan == NULL || interval == NULL || plan->hwp_prefix_length == 0 ||
	    plan->hwp_iterator.hii_image != &plan->hwp_image)
		return (EINVAL);
	return (hibernate_image_interval_next(&plan->hwp_iterator, interval));
}

/*
 * Size the two transient physmem-cardinality uint64_t save tables.
 * Returns EOVERFLOW rather than allowing either the per-table or combined
 * 16-bytes-per-page workspace size to wrap.
 */
int
hibernate_save_workspace_size(size_t pages, size_t *table_bytes,
    size_t *total_bytes)
{
	size_t bytes;

	if (table_bytes == NULL || total_bytes == NULL)
		return (EINVAL);
	*table_bytes = 0;
	*total_bytes = 0;
	if (__builtin_mul_overflow(pages, sizeof(uint64_t), &bytes) ||
	    __builtin_add_overflow(bytes, bytes, total_bytes))
		return (EOVERFLOW);
	*table_bytes = bytes;
	return (0);
}

int
hibernate_writer_run_capacity(uint64_t dumpable_pages, size_t avail_count,
    size_t *capacity, size_t *bytes)
{
	uint64_t runs;
	size_t run_count;

	if (capacity == NULL || bytes == NULL)
		return (EINVAL);
	if (__builtin_add_overflow(dumpable_pages / 2,
		(uint64_t)(avail_count / 2), &runs) ||
	    runs > SIZE_MAX)
		return (EOVERFLOW);
	run_count = (size_t)runs;
	if (__builtin_mul_overflow(run_count, 2 * sizeof(vm_paddr_t), bytes))
		return (EOVERFLOW);
	*capacity = run_count;
	return (0);
}

/*
 * Destination-interval membership over a validated, sorted array of
 * [start, end) physical-address pairs.  The intervals come from the
 * RUNS payload of a decoded image or from the save-side run builder.
 */
bool
hibernate_dst_interval_contains(const vm_paddr_t *intervals, size_t count,
    vm_paddr_t pa)
{
	vm_paddr_t start, end;
	uint64_t hi, lo, mid;

	if (intervals == NULL || count == 0)
		return (false);

	/*
	 * Intervals are sorted and non-overlapping; locate the last interval
	 * whose start is not greater than pa in logarithmic time.
	 */
	lo = 0;
	hi = count;
	while (lo < hi) {
		mid = lo + (hi - lo) / 2;
		start = intervals[mid * 2];
		if (start <= pa)
			lo = mid + 1;
		else
			hi = mid;
	}
	if (lo == 0)
		return (false);
	start = intervals[(lo - 1) * 2];
	end = intervals[(lo - 1) * 2 + 1];
	return (pa >= start && pa < end);
}

/*
 * Compare two independently derived classifications for the single
 * physical page at pa and report whether they agree: the expected
 * classification recomputed from sorted_free and the arena range,
 * against hibernate_dst_interval_contains() over the published
 * intervals.  *free_idx is a monotonic merge-scan cursor.
 */
bool
hibernate_dst_page_agrees(const vm_paddr_t *intervals, size_t count,
    const vm_paddr_t *sorted_free, size_t free_count, size_t *free_idx,
    vm_paddr_t arena_start, vm_paddr_t arena_end, vm_paddr_t pa)
{
	bool excluded, expected_dst, predicate_dst;

	while (*free_idx < free_count && sorted_free[*free_idx] < pa)
		(*free_idx)++;
	excluded = (*free_idx < free_count && sorted_free[*free_idx] == pa);
	if (excluded)
		(*free_idx)++;
	if (!excluded && arena_end != 0 && pa >= arena_start && pa < arena_end)
		excluded = true;

	expected_dst = !excluded;
	predicate_dst = hibernate_dst_interval_contains(intervals, count, pa);
	return (expected_dst == predicate_dst);
}

static int
hibernate_arena_add(uint64_t a, uint64_t b, uint64_t *result)
{
	if (__builtin_add_overflow(a, b, result))
		return (EOVERFLOW);
	return (0);
}

static int
hibernate_arena_mul(uint64_t a, uint64_t b, uint64_t *result)
{
	if (__builtin_mul_overflow(a, b, result))
		return (EOVERFLOW);
	return (0);
}

int
hibernate_arena_required(uint64_t memory_bytes,
    struct hibernate_arena_sizing *sizing)
{
	struct hibernate_arena_sizing local;
	uint64_t descriptor_unaligned, raw;
	int error;

	if (sizing == NULL)
		return (EINVAL);
	__builtin_memset(&local, 0, sizeof(local));
	if (memory_bytes == 0) {
		error = EINVAL;
		goto out;
	}

	local.has_private_page_tables =
	    HIBERNATE_ARENA_PT_PML4_PAGES * HIBERNATE_ARENA_ALIGNMENT;
	local.has_identity_map_pages =
	    HIBERNATE_ARENA_IDENTITY_MAP_PAGES * HIBERNATE_ARENA_ALIGNMENT;
	local.has_aux_descriptor_storage =
	    HIBERNATE_ARENA_AUX_DESCRIPTOR_MAX *
	    HIBERNATE_ARENA_AUX_DESCRIPTOR_BYTES;
	error = hibernate_align_up_checked(local.has_aux_descriptor_storage,
	    HIBERNATE_ARENA_ALIGNMENT, &local.has_descriptor_storage);
	if (error != 0)
		goto out;
	error = hibernate_arena_mul(HIBERNATE_ARENA_OBJECT_ALIGNMENTS,
	    HIBERNATE_ARENA_ALIGNMENT - 1, &local.has_alignment_allowance);
	if (error != 0)
		goto out;

	descriptor_unaligned = local.has_aux_descriptor_storage;
	(void)descriptor_unaligned;
	raw = 0;
#define HIBERNATE_ARENA_ADD_COMPONENT(component)                     \
	do {                                                         \
		error = hibernate_arena_add(raw, (component), &raw); \
		if (error != 0)                                      \
			goto out;                                    \
	} while (0)
	HIBERNATE_ARENA_ADD_COMPONENT(HIBERNATE_ARENA_HEADER_BYTES);
	HIBERNATE_ARENA_ADD_COMPONENT(HIBERNATE_ARENA_TRAMPOLINE_BYTES);
	HIBERNATE_ARENA_ADD_COMPONENT(HIBERNATE_ARENA_STACK_BYTES);
	HIBERNATE_ARENA_ADD_COMPONENT(local.has_private_page_tables);
	HIBERNATE_ARENA_ADD_COMPONENT(local.has_identity_map_pages);
	HIBERNATE_ARENA_ADD_COMPONENT(HIBERNATE_ARENA_HANDOFF_BYTES);
	HIBERNATE_ARENA_ADD_COMPONENT(local.has_descriptor_storage);
	HIBERNATE_ARENA_ADD_COMPONENT(local.has_alignment_allowance);
	HIBERNATE_ARENA_ADD_COMPONENT(HIBERNATE_ARENA_BOUNDED_SLACK_BYTES);
#undef HIBERNATE_ARENA_ADD_COMPONENT

	local.has_raw_required = raw;
	error = hibernate_align_up_checked(raw, HIBERNATE_ARENA_ALIGNMENT,
	    &local.has_required);
	if (error == 0 &&
	    local.has_required != HIBERNATE_ARENA_REQUIRED_BYTES)
		error = EINVAL;
out:
	if (error != 0)
		__builtin_memset(&local, 0, sizeof(local));
	*sizing = local;
	return (error);
}

int
hibernate_arena_layout_sizing(uint64_t arena_size,
    struct hibernate_arena_sizing *sizing)
{
	struct hibernate_arena_sizing local;
	int error;

	if (sizing == NULL)
		return (EINVAL);
	__builtin_memset(sizing, 0, sizeof(*sizing));
	if (arena_size != HIBERNATE_ARENA_REQUIRED_BYTES)
		return (EINVAL);
	error = hibernate_arena_required(1, &local);
	if (error != 0)
		return (error);
	*sizing = local;
	return (0);
}

int
hibernate_arena_split_pairs(const vm_paddr_t *input, size_t input_count,
    vm_paddr_t arena_start, vm_paddr_t arena_end, vm_paddr_t *output,
    size_t output_capacity, size_t *output_count)
{
	vm_paddr_t start, end;
	size_t i, n;

	if (output_count == NULL)
		return (EINVAL);
	*output_count = 0;
	if (input == NULL || output == NULL || input_count % 2 != 0 ||
	    arena_start >= arena_end)
		return (EINVAL);
	n = 0;
	for (i = 0; i < input_count; i += 2) {
		start = input[i];
		end = input[i + 1];
		if (start >= end || (i != 0 && input[i - 1] > start))
			return (EINVAL);
#define HIBERNATE_ARENA_EMIT(pair_start, pair_end)                  \
	do {                                                        \
		if (n > output_capacity || output_capacity - n < 2) \
			return (EOVERFLOW);                         \
		output[n++] = (pair_start);                         \
		output[n++] = (pair_end);                           \
	} while (0)
		if (end <= arena_start || start >= arena_end) {
			HIBERNATE_ARENA_EMIT(start, end);
		} else {
			if (start < arena_start)
				HIBERNATE_ARENA_EMIT(start, arena_start);
			if (end > arena_end)
				HIBERNATE_ARENA_EMIT(arena_end, end);
		}
#undef HIBERNATE_ARENA_EMIT
	}
	*output_count = n;
	return (0);
}

int
hibernate_arena_header_encode(uint8_t *buf, size_t len,
    const struct hibernate_arena_header *hah)
{
	uint8_t *gdtr, *idtr;

	if (buf == NULL || hah == NULL ||
	    len != HIBERNATE_ARENA_HEADER_ENCODED_SIZE)
		return (EINVAL);
	if (hah->hah_magic != HIBERNATE_ARENA_HEADER_MAGIC ||
	    hah->hah_version != HIBERNATE_ARENA_HEADER_VERSION ||
	    hah->hah_header_size != HIBERNATE_ARENA_HEADER_ENCODED_SIZE)
		return (EINVAL);
	if ((hah->hah_terminal_flags &
		~HIBERNATE_ARENA_HEADER_TERMINAL_FLAGS_DEFINED) != 0)
		return (EINVAL);

	__builtin_memset(buf, 0, HIBERNATE_ARENA_HEADER_ENCODED_SIZE);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_MAGIC, hah->hah_magic);
	le32enc(buf + HIBERNATE_ARENA_HEADER_OFF_VERSION, hah->hah_version);
	le32enc(buf + HIBERNATE_ARENA_HEADER_OFF_HEADER_SIZE,
	    hah->hah_header_size);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_ARENA_PA, hah->hah_arena_pa);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_ARENA_SIZE,
	    hah->hah_arena_size);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_PRIVATE_CR3_PA,
	    hah->hah_private_cr3_pa);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_SAVED_CR3_PA,
	    hah->hah_saved_cr3_pa);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_TRAMPOLINE_PA,
	    hah->hah_trampoline_pa);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_TRAMPOLINE_IDENTITY_VA,
	    hah->hah_trampoline_identity_va);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_ARENA_STACK_PA,
	    hah->hah_arena_stack_pa);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_ARENA_STACK_SIZE,
	    hah->hah_arena_stack_size);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_SOURCE_VECTOR_PA,
	    hah->hah_source_vector_pa);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_FIRST_DESTINATION_PA,
	    hah->hah_first_destination_pa);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_DESTINATION_PAGE_COUNT,
	    hah->hah_destination_page_count);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_ITERATOR_PA,
	    hah->hah_iterator_pa);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_HANDOFF_RECORD_PA,
	    hah->hah_handoff_record_pa);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_RESTORE_KERNEL_VA,
	    hah->hah_restore_kernel_va);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_SAVED_CR0, hah->hah_saved_cr0);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_SAVED_CR4, hah->hah_saved_cr4);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_SAVED_EFER,
	    hah->hah_saved_efer);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_SAVED_PAT, hah->hah_saved_pat);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_SAVED_XCR0,
	    hah->hah_saved_xcr0);
	gdtr = buf + HIBERNATE_ARENA_HEADER_OFF_GDTR;
	le16enc(gdtr, hah->hah_gdtr.hap_limit);
	le64enc(gdtr + 2, hah->hah_gdtr.hap_base);
	idtr = buf + HIBERNATE_ARENA_HEADER_OFF_IDTR;
	le16enc(idtr, hah->hah_idtr.hap_limit);
	le64enc(idtr + 2, hah->hah_idtr.hap_base);
	le32enc(buf + HIBERNATE_ARENA_HEADER_OFF_HANDOFF_LENGTH,
	    hah->hah_handoff_length);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_TERMINAL_FLAGS,
	    hah->hah_terminal_flags);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_SAVED_ENTRY_RSP,
	    hah->hah_saved_entry_rsp);
	return (0);
}

/*
 * The handoff wire form is packed field-by-field.  Keep these offsets local
 * because the record is an internal cross-kernel transition object, not an
 * image ABI object.
 */
#define HANDOFF_OFF_MAGIC	  0
#define HANDOFF_OFF_VERSION	  8
#define HANDOFF_OFF_ENCODED_SIZE  12
#define HANDOFF_OFF_PROVIDER_NAME 16
#define HANDOFF_OFF_PROVIDER_MEDIA_SIZE \
	(HANDOFF_OFF_PROVIDER_NAME + SPECNAMELEN)
#define HANDOFF_OFF_PROVIDER_WRITABLE (HANDOFF_OFF_PROVIDER_MEDIA_SIZE + 8)
#define HANDOFF_OFF_MARKER_OFFSET     (HANDOFF_OFF_PROVIDER_WRITABLE + 1)
#define HANDOFF_OFF_IMAGE_OFFSET      (HANDOFF_OFF_MARKER_OFFSET + 8)
#define HANDOFF_OFF_IMAGE_LENGTH      (HANDOFF_OFF_IMAGE_OFFSET + 8)
#define HANDOFF_OFF_MARKER_SEQUENCE   (HANDOFF_OFF_IMAGE_LENGTH + 8)
#define HANDOFF_OFF_MARKER_STATE      (HANDOFF_OFF_MARKER_SEQUENCE + 4)
#define HANDOFF_OFF_PROVIDER_ACQUIRED (HANDOFF_OFF_MARKER_STATE + 4)
#define HANDOFF_OFF_CONSUMER_ATTACHED (HANDOFF_OFF_PROVIDER_ACQUIRED + 1)
#define HANDOFF_OFF_RESERVED	      (HANDOFF_OFF_CONSUMER_ATTACHED + 1)
#define HANDOFF_RESERVED_SIZE	      6
#define HANDOFF_ENCODED_SIZE (HANDOFF_OFF_RESERVED + HANDOFF_RESERVED_SIZE)
_Static_assert(HANDOFF_ENCODED_SIZE == HIBERNATE_HANDOFF_ENCODED_SIZE,
    "HANDOFF_ENCODED_SIZE must match the public HIBERNATE_HANDOFF_ENCODED_SIZE "
    "(sys/sys/hibernate.h), which hibernate_machdep_prepare() uses to size "
    "its encode buffer without re-deriving this private wire layout");

int
hibernate_handoff_record_encode(uint8_t *buf, size_t len,
    const struct hibernate_handoff_record *hhr)
{
	if (buf == NULL || hhr == NULL || len != HANDOFF_ENCODED_SIZE)
		return (EINVAL);
	if (hhr->hhr_magic != HIBERNATE_HANDOFF_MAGIC ||
	    hhr->hhr_version != HIBERNATE_HANDOFF_VERSION ||
	    hhr->hhr_encoded_size != HANDOFF_ENCODED_SIZE)
		return (EINVAL);

	__builtin_memset(buf, 0, HANDOFF_ENCODED_SIZE);
	le64enc(buf + HANDOFF_OFF_MAGIC, hhr->hhr_magic);
	le32enc(buf + HANDOFF_OFF_VERSION, hhr->hhr_version);
	le32enc(buf + HANDOFF_OFF_ENCODED_SIZE, hhr->hhr_encoded_size);
	__builtin_memcpy(buf + HANDOFF_OFF_PROVIDER_NAME,
	    hhr->hhr_provider_name, SPECNAMELEN);
	le64enc(buf + HANDOFF_OFF_PROVIDER_MEDIA_SIZE,
	    hhr->hhr_provider_media_size);
	buf[HANDOFF_OFF_PROVIDER_WRITABLE] = hhr->hhr_provider_writable;
	le64enc(buf + HANDOFF_OFF_MARKER_OFFSET, hhr->hhr_marker_offset);
	le64enc(buf + HANDOFF_OFF_IMAGE_OFFSET, hhr->hhr_image_offset);
	le64enc(buf + HANDOFF_OFF_IMAGE_LENGTH, hhr->hhr_image_length);
	le32enc(buf + HANDOFF_OFF_MARKER_SEQUENCE, hhr->hhr_marker_sequence);
	le32enc(buf + HANDOFF_OFF_MARKER_STATE, hhr->hhr_marker_state);
	buf[HANDOFF_OFF_PROVIDER_ACQUIRED] =
	    hhr->hhr_completion_provider_acquired;
	buf[HANDOFF_OFF_CONSUMER_ATTACHED] =
	    hhr->hhr_completion_consumer_attached;
	return (0);
}

static inline int
hib_compute_pages_roundup(uint64_t bytes, uint64_t *pages_out)
{
	uint64_t rounded;

	if (bytes == 0) {
		*pages_out = 0;
		return (0);
	}
	if (__builtin_add_overflow(bytes, HIB_PAGE_SIZE - 1, &rounded))
		return (EOVERFLOW);
	*pages_out = rounded / HIB_PAGE_SIZE;
	return (0);
}

/*
 * int hibernate_boot_occupancy_compute: pure arithmetic core of boot-occupancy
 * sampling.  Subtract the arena and free queues from dumpable memory in that
 * order, refusing an underflow rather than accepting a wrapped occupancy.
 */
int
hibernate_boot_occupancy_compute(uint64_t dumpable_pages, uint64_t arena_pages,
    uint64_t free_queue_pages, uint64_t *occupancy_pages_out)
{
	uint64_t occupancy_pages;

	if (occupancy_pages_out == NULL)
		return (EINVAL);
	if (__builtin_sub_overflow(dumpable_pages, arena_pages,
		&occupancy_pages))
		return (EOVERFLOW);
	if (__builtin_sub_overflow(occupancy_pages, free_queue_pages,
		&occupancy_pages))
		return (EOVERFLOW);
	*occupancy_pages_out = occupancy_pages;
	return (0);
}

int
hibernate_restore_footprint_compute(uint64_t destination_union_pages,
    uint64_t occupancy_pages, uint64_t free_target_pages,
    uint64_t *derived_pages_out)
{
	uint64_t total, pg, bytes, margin, margin_ceil;

	if (derived_pages_out == NULL)
		return (EINVAL);

	total = 0;

	/* 1. Measured fresh-kernel boot occupancy. */
	if (__builtin_add_overflow(total, occupancy_pages, &total))
		return (EOVERFLOW);

	/* 2. Metadata prefix (at most HIB_METADATA_MAX_BYTES). */
	if (hib_compute_pages_roundup(HIB_METADATA_MAX_BYTES, &pg) != 0)
		return (EOVERFLOW);
	if (__builtin_add_overflow(total, pg, &total))
		return (EOVERFLOW);

	/* 3. Per-page workspace: destination_union_pages * 72 bytes. */
	if (__builtin_mul_overflow(destination_union_pages, (uint64_t)72,
		&bytes))
		return (EOVERFLOW);
	if (hib_compute_pages_roundup(bytes, &pg) != 0)
		return (EOVERFLOW);
	if (__builtin_add_overflow(total, pg, &total))
		return (EOVERFLOW);

	/*
	 * 4. One maximum BIO/backend transfer buffer.
	 * Use HIB_MAXPHYS_BYTES (defined in hibernate.h) to avoid
	 * depending on MAXPHYS (kernel-only via sys/_maxphys.h).
	 */
	if (hib_compute_pages_roundup(HIB_MAXPHYS_BYTES, &pg) != 0)
		return (EOVERFLOW);
	if (__builtin_add_overflow(total, pg, &total))
		return (EOVERFLOW);

	/*
	 * 5. Arena-external MD workspace.  HIB_SCRATCH_STACK_BYTES is
	 * defined in hibernate.h.
	 */
	if (hib_compute_pages_roundup(HIB_SCRATCH_STACK_BYTES, &pg) != 0)
		return (EOVERFLOW);
	if (__builtin_add_overflow(total, pg, &total))
		return (EOVERFLOW);

	/* 6. Fixed record allocation/alignment overhead. */
	if (__builtin_add_overflow(total, (uint64_t)1, &total))
		return (EOVERFLOW);

	/*
	 * 7. 25% fragmentation margin: ceil(total * 25 / 100).
	 * Computed as checked ceiling division: (total * 25 + 99) / 100.
	 */
	if (__builtin_mul_overflow(total, HIB_FRAG_PCT, &margin))
		return (EOVERFLOW);
	if (__builtin_add_overflow(margin, HIB_FRAG_DIV - 1, &margin_ceil))
		return (EOVERFLOW);
	margin_ceil /= HIB_FRAG_DIV;
	if (__builtin_add_overflow(total, margin_ceil, &total))
		return (EOVERFLOW);

	/* 8. Preserve the allocator's free-page target after the margin. */
	if (__builtin_add_overflow(total, free_target_pages, &total))
		return (EOVERFLOW);

	if (total > HIB_FOOTPRINT_MAX)
		return (ENOMEM);

	*derived_pages_out = total;
	return (0);
}

/*
 * Validate a fixed-size dump_avail[]-shaped array of half-open pairs.
 * Adjacent pairs are valid, but overlaps and a missing terminator are not.
 */
bool
hibernate_pa_pairs_valid(const vm_paddr_t *pairs, size_t pair_entries)
{
	vm_paddr_t end, last_end, start;
	size_t i;

	if (pairs == NULL || pair_entries < 2 || (pair_entries & 1) != 0)
		return (false);
	last_end = 0;
	for (i = 0; i < pair_entries; i += 2) {
		start = pairs[i];
		end = pairs[i + 1];
		if (end == 0)
			return (start == 0);
		if (start >= end || (start & (HIB_PAGE_SIZE - 1)) != 0 ||
		    (end & (HIB_PAGE_SIZE - 1)) != 0)
			return (false);
		if (i != 0 && start < last_end)
			return (false);
		last_end = end;
	}
	return (false);
}

/*
 * Return the checked byte total of a normalized dump_avail[] pair array.
 */
int
hibernate_pa_pairs_bytes(const vm_paddr_t *pairs, size_t pair_entries,
    uint64_t *bytes)
{
	uint64_t total;
	size_t i;

	if (bytes == NULL || !hibernate_pa_pairs_valid(pairs, pair_entries))
		return (EINVAL);
	total = 0;
	for (i = 0; i < pair_entries && pairs[i + 1] != 0; i += 2) {
		if (__builtin_add_overflow(total,
			(uint64_t)(pairs[i + 1] - pairs[i]), &total))
			return (EOVERFLOW);
	}
	*bytes = total;
	return (0);
}

/*
 * Return true when checked [start, end) is contained in the pair union.
 * Validation guarantees that continuation across pairs can only be adjacency.
 */
bool
hibernate_pa_pairs_contains(const vm_paddr_t *pairs, size_t pair_entries,
    vm_paddr_t start, vm_paddr_t end)
{
	vm_paddr_t covered_end;
	size_t i;

	if (pairs == NULL || (pair_entries & 1) != 0 || end <= start)
		return (false);
	for (i = 0; i < pair_entries; i += 2) {
		if (pairs[i + 1] == 0)
			return (false);
		if (pairs[i + 1] <= start)
			continue;
		if (pairs[i] > start)
			return (false);
		covered_end = pairs[i + 1];
		while (covered_end < end) {
			i += 2;
			if (i >= pair_entries || pairs[i + 1] == 0 ||
			    pairs[i] > covered_end)
				return (false);
			covered_end = pairs[i + 1];
		}
		return (true);
	}
	return (false);
}

/*
 * Transition-page layout over the staging aux vector: the vector,
 * XSAVE, bounce, run and table page ranges partition the aux pages in
 * that order.  Pure index arithmetic over the counts the allocator
 * recorded; the caller supplies the page arrays themselves.
 */
int
hibernate_staging_transition_pages(const vm_paddr_t *src_pa,
    uint64_t src_count, const vm_paddr_t *aux_pa, uint64_t aux_count,
    uint64_t vector_pages, uint64_t xsave_pages, uint64_t run_pages,
    uint64_t table_pages, const vm_paddr_t **src_pages,
    uint64_t *src_count_out, const vm_paddr_t **vector_pages_out,
    uint64_t *vector_count, const vm_paddr_t **run_pages_out,
    uint64_t *run_count, const vm_paddr_t **table_pages_out,
    uint64_t *table_count)
{
	uint64_t run_first, table_first, end;

	if (src_pa == NULL || aux_pa == NULL || src_pages == NULL ||
	    src_count_out == NULL || vector_pages_out == NULL ||
	    vector_count == NULL || run_pages_out == NULL ||
	    run_count == NULL || table_pages_out == NULL ||
	    table_count == NULL)
		return (EINVAL);
	*src_pages = NULL;
	*src_count_out = 0;
	*vector_pages_out = NULL;
	*vector_count = 0;
	*run_pages_out = NULL;
	*run_count = 0;
	*table_pages_out = NULL;
	*table_count = 0;
	if (vector_pages == 0 || xsave_pages != 1 || run_pages == 0 ||
	    table_pages == 0)
		return (EINVAL);
	if (__builtin_add_overflow(vector_pages, xsave_pages, &run_first) ||
	    __builtin_add_overflow(run_first, (uint64_t)1, &run_first) ||
	    __builtin_add_overflow(run_first, run_pages, &table_first) ||
	    __builtin_add_overflow(table_first, table_pages, &end) ||
	    end != aux_count)
		return (EINVAL);
	*src_pages = src_pa;
	*src_count_out = src_count;
	*vector_pages_out = aux_pa;
	*vector_count = vector_pages;
	*run_pages_out = &aux_pa[run_first];
	*run_count = run_pages;
	*table_pages_out = &aux_pa[table_first];
	*table_count = table_pages;
	return (0);
}
