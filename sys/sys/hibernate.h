/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Lewis Lakerink
 */

#ifndef _SYS_HIBERNATE_H_
#define _SYS_HIBERNATE_H_

#include <sys/cdefs.h>
#include <sys/types.h>
#include <sys/param.h>
#include <sys/_stdint.h>
#include <sys/_cpuset.h>

struct dumperinfo;
struct g_consumer;
struct hibernate_attempt;
struct hibernate_xsave_terminal;
struct hibernate_staging;

enum hibernate_arena_interval_class {
	HAIC_ELIGIBLE,
	HAIC_INELIGIBLE_FIRMWARE,
	HAIC_INELIGIBLE_LIVE
};

struct hibernate_arena_interval {
	vm_paddr_t hai_start;
	vm_paddr_t hai_end;
	enum hibernate_arena_interval_class hai_class;
};

struct hibernate_early_arena {
	vm_paddr_t hea_start;
	vm_size_t hea_size;
	uint32_t hea_rule_version;
	bool hea_valid;
	bool hea_claimed;
};

struct hibernate_arena_sizing {
	uint64_t has_memory_steps;
	uint64_t has_private_pd_pages;
	uint64_t has_private_leaf_pages;
	uint64_t has_private_page_tables;
	uint64_t has_identity_map_pages;
	uint64_t has_source_vector_storage;
	uint64_t has_copy_run_storage;
	uint64_t has_aux_descriptor_storage;
	uint64_t has_descriptor_storage;
	uint64_t has_alignment_allowance;
	uint64_t has_raw_required;
	uint64_t has_required;
};

struct hibernate_arena_packed_dtr {
	uint16_t hap_limit;
	uint64_t hap_base;
} __packed;

_Static_assert(sizeof(struct hibernate_arena_packed_dtr) == 10,
    "packed DTR must be 10 bytes");

struct hibernate_arena_header {
	uint64_t hah_magic;
	uint32_t hah_version;
	uint32_t hah_header_size;
	uint64_t hah_arena_pa;
	uint64_t hah_arena_size;
	uint64_t hah_private_cr3_pa;
	uint64_t hah_saved_cr3_pa;
	uint64_t hah_trampoline_pa;
	uint64_t hah_trampoline_identity_va;
	uint64_t hah_reserved_040;
	uint64_t hah_arena_stack_pa;
	uint64_t hah_arena_stack_size;
	uint64_t hah_source_vector_pa;
	uint64_t hah_first_destination_pa;
	uint64_t hah_destination_page_count;
	uint64_t hah_iterator_pa;
	uint64_t hah_handoff_record_pa;
	uint64_t hah_reserved_080;
	uint64_t hah_reserved_088;
	uint64_t hah_restore_kernel_va;
	uint64_t hah_saved_cr0;
	uint64_t hah_saved_cr4;
	uint64_t hah_saved_efer;
	uint64_t hah_saved_pat;
	uint64_t hah_saved_xcr0;
	struct hibernate_arena_packed_dtr hah_gdtr;
	struct hibernate_arena_packed_dtr hah_idtr;
	uint32_t hah_handoff_length;
	uint64_t hah_reserved_0d8;
	uint64_t hah_terminal_flags;
	uint64_t hah_saved_entry_rsp;
	/* All 16 bytes are reserved and must be zero. */
	uint8_t hah_reserved_0f0[16];
} __aligned(64);

/*
 * This record is a packed wire image copied verbatim by the assembly terminal
 * step, so its layout must match the packed wire format byte for byte.
 */
struct hibernate_handoff_record {
	uint64_t hhr_magic;
	uint32_t hhr_version;
	uint32_t hhr_encoded_size;
	char hhr_provider_name[SPECNAMELEN];
	uint64_t hhr_provider_media_size;
	uint8_t hhr_provider_writable;
	uint64_t hhr_marker_offset;
	uint64_t hhr_image_offset;
	uint64_t hhr_image_length;
	uint32_t hhr_marker_sequence;
	uint32_t hhr_marker_state;
	uint8_t hhr_completion_provider_acquired;
	uint8_t hhr_completion_consumer_attached;
	uint8_t hhr_reserved[6];
} __packed;

extern struct hibernate_handoff_record hibernate_saved_handoff;

/*
 * Validate the saved-kernel handoff after the destructive restore.
 */
void hibernate_handoff_consume(void);
int hibernate_handoff_pull(struct hibernate_attempt *ha);
#ifdef _HIBERNATE_USERLAND_BUILD
extern void (*hibernate_test_handoff_failure_fn)(const char *, uintmax_t);
#endif

/*
 * save-side write staging buffer size.  This is a pure write-
 * batching granularity for dump_write() calls against the ABI 1 image
 * provider; it is never encoded on disk and carries no ABI/HCB_VERSION
 * implication.  The surviving save path stages writes in chunks bounded by
 * the provider block size, maximum I/O size, and allocated buffer capacity.
 */
#define HIBERNATE_WRITE_CHUNK_MAX     65536

#define HCB_VERSION		      1
#define HIBERNATE_META_BUF_MAX	      65536
#define HIBERNATE_METADATA_SIZE	      UINT64_C(65536)
#define HIBERNATE_MAX_PHDRS	      900

/*
 * Rule version 4 adds the arena-resident identity-map backing pages used by
 * hibernate_setup_identity_map() on the RESUME path.  Previously
 * those PML4/PDPT/PD pages were drawn from the ordinary below-4GiB pool and
 * proven disjoint from the destination set by retrying a bounded search
 * (hibernate_md_identity_backing_alloc(), now removed); a full-memory
 * hibernate's destination set covers essentially all of RAM, so that search
 * could not succeed and deterministically returned ENOMEM at stage 6
 * (HIB_RESUME_MD_PREPARE).  Rule version 4 instead carves these pages from
 * the transition arena, which is excluded from the destination union by
 * construction -- the same rule every other copy-surviving structure already
 * follows (trampoline, handoff, private CR3 tree, run table).  Save and
 * restore boots must agree on this version so they derive the same arena
 * size and layout.
 *
 * Rule version 6 adds arena-resident storage for the source-PA vector.
 * The staging allocator reserves the vector's backing pages by count, so
 * they are not physically contiguous, while the arena header names the
 * vector by one physical address that the trampoline reads linearly.
 * hibernate_machdep_prepare() therefore copies the vector into this
 * contiguous component, placed after the handoff record and before the
 * descriptor storage.  The component holds one 64-bit entry per page of
 * the boot's dumpable physical memory, the superset of every image's
 * destination pages.  It is sized in whole steps, one
 * HIBERNATE_ARENA_SOURCE_VECTOR_STEP_BYTES step per
 * HIBERNATE_ARENA_SOURCE_VECTOR_MEMORY_STEP of memory rounded up, so that
 * small boot-to-boot differences in the memory map do not move the arena
 * size.  The arena size therefore depends on the amount of memory, and the
 * layout recovers the component size from the claimed arena size.
 *
 * Rule version 7 sizes the private page tables from the same memory steps:
 * the PD and leaf page budgets grow by one PD page and 512 leaf pages per
 * step, enough to map every 2 MiB region of the step with 4 KiB pages.
 * Each step therefore adds HIBERNATE_ARENA_MEMORY_STEP_BYTES to the arena.
 * A four-step (4 GiB) boot keeps the 4096 leaf pages of rule version 6 and
 * gains four PD pages.
 */
#define HIBERNATE_ARENA_RULE_VERSION	     7U
#define HIBERNATE_ARENA_ALIGNMENT	     UINT64_C(4096)
/*
 * Reserved arena span for the encoded transition-arena header (rule
 * version 2).  The encoded header itself is exactly
 * HIBERNATE_ARENA_HEADER_ENCODED_SIZE (256) bytes, but every later
 * sub-object in hibernate_md_arena_layout_compute()'s offset chain
 * (sys/amd64/amd64/hibernate_machdep.c) -- trampoline_pa, stack_pa,
 * private_pt_pa, handoff_pa, run_table_pa -- is a literal physical
 * address that callers treat as page-aligned (the private CR3 PML4 is
 * loaded directly into CR3; the trampoline and its saved-domain stub
 * are identity-mapped at page granularity).  Reserving only the
 * header's literal 256-byte encoded size left every later offset
 * misaligned by that same 256 bytes, since every other component ahead
 * of it in the sum is already a page multiple; this was latent (rule
 * version 1 never exercised a real saved-kernel continuation to
 * surface it) and is fixed here by rounding the header's reserved span
 * up to one full page.  This is a layout-affecting constant, correctly
 * covered by rule version 2's bump alongside the leaf-page-budget
 * change.
 */
#define HIBERNATE_ARENA_HEADER_BYTES HIBERNATE_ARENA_ALIGNMENT
/*
 * Reserved arena span for the copied, position-independent trampoline.
 * hibernate_tramp_entry contains two page-aligned pages (the both-domain
 * CR3-load/jump page and the saved-domain stub), so the object spans three
 * pages: the entry page, the both-domain page, and the stub page.
 * hibernate_machdep_prepare() sizes its copy from the exported
 * [hibernate_tramp_entry, hibernate_tramp_end) extent and refuses with E2BIG
 * if that extent ever exceeds this reservation; the ATF suite asserts the
 * same relationship against the built object.
 */
#define HIBERNATE_ARENA_TRAMPOLINE_PAGES     UINT64_C(3)
#define HIBERNATE_ARENA_TRAMPOLINE_BYTES \
	(HIBERNATE_ARENA_TRAMPOLINE_PAGES * HIBERNATE_ARENA_ALIGNMENT)
#define HIBERNATE_ARENA_STACK_BYTES	     UINT64_C(65536)
#define HIBERNATE_ARENA_HANDOFF_BYTES	     UINT64_C(4096)
#define HIBERNATE_ARENA_COPY_RUN_MAX	     UINT64_C(900)
#define HIBERNATE_ARENA_COPY_RUN_BYTES	     UINT64_C(32)
#define HIBERNATE_ARENA_AUX_DESCRIPTOR_MAX   UINT64_C(64)
#define HIBERNATE_ARENA_AUX_DESCRIPTOR_BYTES UINT64_C(16)
#define HIBERNATE_ARENA_PT_PML4_PAGES	     UINT64_C(1)
#define HIBERNATE_ARENA_PT_PDPT_PAGES	     UINT64_C(4)
/*
 * PD- and leaf-page-table budgets (rule version 7).
 *
 * These bound struct hibernate_md_private_builder's hmb_pd[]/hmb_leaf[]
 * (sys/amd64/amd64/hibernate_machdep.c), each one entry per distinct 1 GiB
 * / 2 MiB region the private CR3 tree must identity-map with 4 KiB pages:
 * every destination run and every source page, plus the landing page.  The
 * arena itself is mapped by 2 MiB superpages and consumes no leaf page.
 *
 * The leaf requirement is the number of 2 MiB regions that hold a saved or
 * a staged page.  It follows the size and placement of the image, and one
 * region per 2 MiB of dumpable memory is its worst case: an image whose
 * pages touch every region of memory.  Measured requirements are 781
 * regions for a 4 GiB, 2-CPU system restoring a 194771-page image and 1306
 * regions for a 16 GiB, 24-CPU system restoring a 325968-page image.
 *
 * Both budgets are therefore sized for the worst case of the boot's
 * dumpable memory, counted in the memory steps that size the source-vector
 * storage (whole GiB, rounded up):
 *
 *	leaf pages = HIBERNATE_ARENA_PT_LEAF_BASE_PAGES +
 *	    steps * HIBERNATE_ARENA_PT_LEAF_STEP_PAGES
 *	PD pages   = HIBERNATE_ARENA_PT_PD_BASE_PAGES +
 *	    steps * HIBERNATE_ARENA_PT_PD_STEP_PAGES
 *
 * The step terms are one leaf page per 2 MiB and one PD page per GiB of
 * memory.  The base terms are a bounded margin for what the byte total
 * does not describe: a memory range that begins or ends inside a region
 * adds a partly filled region at each end, and the landing page needs a
 * leaf and a PD of its own.  2048 leaf pages cover 1023 such ranges and
 * 128 PD pages cover 63, the most (VM_PHYSSEG_MAX) the kernel publishes.
 * A four-step boot gets 4096 leaf pages, the fixed budget of rule version
 * 6, and 132 PD pages.
 *
 * HIBERNATE_ARENA_PT_PDPT_PAGES stays 4: three 512 GiB regions of physical
 * address space and the one that holds the landing page.
 *
 * hibernate_machdep_prepare() measures the requirement of each level from
 * the validated ha_dst_intervals view and the source vector before
 * attempting to build the tree (hibernate_md_private_requirement()),
 * counting each region once whatever the order of the source addresses,
 * and fails closed with a named refusal citing the measured count vs. the
 * budget, rather than a bare ENOMEM surfacing only once the budget is
 * actually exhausted deep inside page-table construction.
 *
 * Ceiling.  The arena is one physically contiguous run below
 * HIBERNATE_ARENA_PHYS_LIMIT (4 GiB), and every memory step adds
 * HIBERNATE_ARENA_MEMORY_STEP_BYTES (4198400 bytes: 2 MiB of source-vector
 * storage, 512 leaf pages and one PD page) to it, about 1/256 of the
 * memory.  A one-step arena is 13369344 bytes, so a boot with N GiB of
 * dumpable memory needs
 *
 *	13369344 + (N - 1) * 4198400 bytes
 *
 * which is 25964544 bytes (24.8 MiB) at 4 GiB and 76345344 bytes (72.8 MiB)
 * at 16 GiB.  No amount of memory is refused by a constant.  What bounds a
 * boot is the largest eligible run of memory below 4 GiB, beside the
 * kernel, the loader's allocations and the firmware's reservations: a run
 * of R bytes holds the arena of
 *
 *	(R - 13369344) / 4198400 + 1 GiB
 *
 * of memory, rounded down.  A 2 GiB run holds 509 GiB and a 3 GiB run 765
 * GiB, so about 512 GiB is the realistic target; the whole 4 GiB would
 * hold 1020 GiB, the theoretical edge, which no boot reaches because the
 * kernel itself lives below 4 GiB.  A QEMU q35 guest under OVMF offers a
 * run of 1920331776 bytes, which holds 455 GiB.  The run of a boot is
 * reported by kern.hibernate.arena_largest_run.
 *
 * hibernate_arena_select() attempts the arena and, when no run holds it,
 * early boot derives none; save and resume then refuse by name, before any
 * image is written or restored, with the required bytes, the largest
 * eligible run and the memory.  Hibernating more memory than a run below
 * 4 GiB can serve needs a different architecture: a transition that runs
 * above 4 GiB, a source vector that need not be contiguous, or several
 * arenas.
 *
 * Policy.  debug.hibernate.arena_size is an upper bound on the arena the
 * rule derives, never a reservation: the arena is always the size the
 * boot's memory requires, 24.8 MiB at 4 GiB whatever the bound.  Its
 * default, HIBERNATE_ARENA_POLICY_DEFAULT_BYTES (2 GiB), admits the arena
 * of 509 GiB, so by default it is the run and not the policy that limits a
 * machine: one with 128 GiB, whose arena is 546566144 bytes, fits.  An
 * operator may lower the bound to cap the arena, and it then refuses by
 * name in the same way when it is the smaller limit.
 */
#define HIBERNATE_ARENA_PT_PD_BASE_PAGES     UINT64_C(128)
#define HIBERNATE_ARENA_PT_PD_STEP_PAGES     UINT64_C(1)
#define HIBERNATE_ARENA_PT_LEAF_BASE_PAGES   UINT64_C(2048)
#define HIBERNATE_ARENA_PT_LEAF_STEP_PAGES   UINT64_C(512)
#define HIBERNATE_ARENA_OBJECT_ALIGNMENTS    UINT64_C(7)
#define HIBERNATE_ARENA_BOUNDED_SLACK_BYTES  UINT64_C(65536)
#define HIBERNATE_ARENA_POLICY_DEFAULT_BYTES (UINT64_C(2) * 1024 * 1024 * 1024)
#define HIBERNATE_ARENA_PHYS_LIMIT	     UINT64_C(0x100000000)

/*
 * Source-vector storage (rule version 6): one entry per page, reserved in
 * steps of one memory step's worth of entries (2 MiB per GiB).
 */
#define HIBERNATE_ARENA_SOURCE_VECTOR_ENTRY_BYTES UINT64_C(8)
#define HIBERNATE_ARENA_SOURCE_VECTOR_MEMORY_STEP (UINT64_C(1) << 30)
#define HIBERNATE_ARENA_SOURCE_VECTOR_STEP_BYTES     \
	(HIBERNATE_ARENA_SOURCE_VECTOR_MEMORY_STEP / \
	    HIBERNATE_ARENA_ALIGNMENT *              \
	    HIBERNATE_ARENA_SOURCE_VECTOR_ENTRY_BYTES)

/*
 * Arena growth per memory step (rule version 7): the source-vector storage
 * and the private page tables of the step.
 */
#define HIBERNATE_ARENA_MEMORY_STEP_BYTES             \
	(HIBERNATE_ARENA_SOURCE_VECTOR_STEP_BYTES +   \
	    (HIBERNATE_ARENA_PT_PD_STEP_PAGES +       \
		HIBERNATE_ARENA_PT_LEAF_STEP_PAGES) * \
		HIBERNATE_ARENA_ALIGNMENT)

/*
 * OVMF can supply more than 128 EFI memory descriptors; the QEMU q35 map
 * currently contains 130.  Keep an honest power-of-two bound with headroom
 * for firmware fragmentation while retaining fixed, off-stack boot storage.
 */
#define HIBERNATE_ARENA_INTERVAL_MAX	    256

#define HIBERNATE_ARENA_HEADER_MAGIC UINT64_C(0x4852454e41454241)
#define HIBERNATE_ARENA_HEADER_VERSION 1
#define HIBERNATE_ARENA_HEADER_ENCODED_SIZE 256
#define HIBERNATE_ARENA_HEADER_ALIGNMENT 64
/*
 * Defined bits of the terminal-flags word.  No flag is defined yet, so any
 * nonzero value is an encoding error and the decoder rejects it.
 */
#define HIBERNATE_ARENA_HEADER_TERMINAL_FLAGS_DEFINED UINT64_C(0)

#define HIBERNATE_ARENA_HEADER_OFF_MAGIC		   0x00
#define HIBERNATE_ARENA_HEADER_WIDTH_MAGIC		   8
#define HIBERNATE_ARENA_HEADER_OFF_VERSION		   0x08
#define HIBERNATE_ARENA_HEADER_WIDTH_VERSION		   4
#define HIBERNATE_ARENA_HEADER_OFF_HEADER_SIZE		   0x0c
#define HIBERNATE_ARENA_HEADER_WIDTH_HEADER_SIZE	   4
#define HIBERNATE_ARENA_HEADER_OFF_ARENA_PA		   0x10
#define HIBERNATE_ARENA_HEADER_WIDTH_ARENA_PA		   8
#define HIBERNATE_ARENA_HEADER_OFF_ARENA_SIZE		   0x18
#define HIBERNATE_ARENA_HEADER_WIDTH_ARENA_SIZE		   8
#define HIBERNATE_ARENA_HEADER_OFF_PRIVATE_CR3_PA	   0x20
#define HIBERNATE_ARENA_HEADER_WIDTH_PRIVATE_CR3_PA	   8
#define HIBERNATE_ARENA_HEADER_OFF_SAVED_CR3_PA		   0x28
#define HIBERNATE_ARENA_HEADER_WIDTH_SAVED_CR3_PA	   8
#define HIBERNATE_ARENA_HEADER_OFF_TRAMPOLINE_PA	   0x30
#define HIBERNATE_ARENA_HEADER_WIDTH_TRAMPOLINE_PA	   8
#define HIBERNATE_ARENA_HEADER_OFF_TRAMPOLINE_IDENTITY_VA 0x38
#define HIBERNATE_ARENA_HEADER_WIDTH_TRAMPOLINE_IDENTITY_VA 8
#define HIBERNATE_ARENA_HEADER_OFF_RESERVED_040		    0x40
#define HIBERNATE_ARENA_HEADER_WIDTH_RESERVED_040	    8
#define HIBERNATE_ARENA_HEADER_OFF_ARENA_STACK_PA	   0x48
#define HIBERNATE_ARENA_HEADER_WIDTH_ARENA_STACK_PA	   8
#define HIBERNATE_ARENA_HEADER_OFF_ARENA_STACK_SIZE	   0x50
#define HIBERNATE_ARENA_HEADER_WIDTH_ARENA_STACK_SIZE	   8
#define HIBERNATE_ARENA_HEADER_OFF_SOURCE_VECTOR_PA	   0x58
#define HIBERNATE_ARENA_HEADER_WIDTH_SOURCE_VECTOR_PA	   8
#define HIBERNATE_ARENA_HEADER_OFF_FIRST_DESTINATION_PA  0x60
#define HIBERNATE_ARENA_HEADER_WIDTH_FIRST_DESTINATION_PA 8
#define HIBERNATE_ARENA_HEADER_OFF_DESTINATION_PAGE_COUNT 0x68
#define HIBERNATE_ARENA_HEADER_WIDTH_DESTINATION_PAGE_COUNT 8
#define HIBERNATE_ARENA_HEADER_OFF_ITERATOR_PA		   0x70
#define HIBERNATE_ARENA_HEADER_WIDTH_ITERATOR_PA	   8
#define HIBERNATE_ARENA_HEADER_OFF_HANDOFF_RECORD_PA	   0x78
#define HIBERNATE_ARENA_HEADER_WIDTH_HANDOFF_RECORD_PA   8
#define HIBERNATE_ARENA_HEADER_OFF_RESERVED_080		    0x80
#define HIBERNATE_ARENA_HEADER_WIDTH_RESERVED_080	    8
#define HIBERNATE_ARENA_HEADER_OFF_RESERVED_088		    0x88
#define HIBERNATE_ARENA_HEADER_WIDTH_RESERVED_088	    8
#define HIBERNATE_ARENA_HEADER_OFF_RESTORE_KERNEL_VA	   0x90
#define HIBERNATE_ARENA_HEADER_WIDTH_RESTORE_KERNEL_VA   8
#define HIBERNATE_ARENA_HEADER_OFF_SAVED_CR0		   0x98
#define HIBERNATE_ARENA_HEADER_WIDTH_SAVED_CR0		   8
#define HIBERNATE_ARENA_HEADER_OFF_SAVED_CR4		   0xa0
#define HIBERNATE_ARENA_HEADER_WIDTH_SAVED_CR4		   8
#define HIBERNATE_ARENA_HEADER_OFF_SAVED_EFER		   0xa8
#define HIBERNATE_ARENA_HEADER_WIDTH_SAVED_EFER		   8
#define HIBERNATE_ARENA_HEADER_OFF_SAVED_PAT		   0xb0
#define HIBERNATE_ARENA_HEADER_WIDTH_SAVED_PAT		   8
#define HIBERNATE_ARENA_HEADER_OFF_SAVED_XCR0		   0xb8
#define HIBERNATE_ARENA_HEADER_WIDTH_SAVED_XCR0		   8
#define HIBERNATE_ARENA_HEADER_OFF_GDTR			   0xc0
#define HIBERNATE_ARENA_HEADER_WIDTH_GDTR		   10
#define HIBERNATE_ARENA_HEADER_OFF_IDTR			   0xca
#define HIBERNATE_ARENA_HEADER_WIDTH_IDTR		   10
#define HIBERNATE_ARENA_HEADER_OFF_HANDOFF_LENGTH	   0xd4
#define HIBERNATE_ARENA_HEADER_WIDTH_HANDOFF_LENGTH	   4
#define HIBERNATE_ARENA_HEADER_OFF_RESERVED_0D8		    0xd8
#define HIBERNATE_ARENA_HEADER_WIDTH_RESERVED_0D8	    8
#define HIBERNATE_ARENA_HEADER_OFF_TERMINAL_FLAGS	   0xe0
#define HIBERNATE_ARENA_HEADER_WIDTH_TERMINAL_FLAGS	   8
#define HIBERNATE_ARENA_HEADER_OFF_SAVED_ENTRY_RSP	   0xe8
#define HIBERNATE_ARENA_HEADER_WIDTH_SAVED_ENTRY_RSP	   8
#define HIBERNATE_ARENA_HEADER_OFF_RESERVED_0F0		   0xf0
#define HIBERNATE_ARENA_HEADER_WIDTH_RESERVED_0F0	   16

#define HIBERNATE_HANDOFF_MAGIC UINT64_C(0x484f444e4148424e)
#define HIBERNATE_HANDOFF_VERSION 1
#define HIBERNATE_HANDOFF_ENCODED_SIZE (SPECNAMELEN + 65)
_Static_assert(sizeof(struct hibernate_handoff_record) ==
	HIBERNATE_HANDOFF_ENCODED_SIZE,
    "struct hibernate_handoff_record must match the packed handoff wire size");

/*
 * Arena-resident backing pages for hibernate_setup_identity_map()'s
 * low-4GiB 1:1 mapping, used on the RESUME path only (rule version 4).
 * One PML4 page (la57 only, but always reserved so the layout
 * is identical regardless of la57), one PDPT page, and four PD pages (one
 * per 1 GiB of the mapped low 4 GiB) -- the exact page count
 * hibernate_setup_identity_map() allocates for the general case.  Drawing
 * these from the transition arena instead of the ordinary below-4GiB pool
 * makes them disjoint from the destination set by construction,
 * closing the ENOMEM this task fixes; see hibernate_setup_identity_map()'s
 * own comment (sys/amd64/amd64/hibernate_machdep.c) for the full root
 * cause.
 */
#define HIBERNATE_ARENA_IDENTITY_PML4_PAGES UINT64_C(1)
#define HIBERNATE_ARENA_IDENTITY_PDPT_PAGES UINT64_C(1)
#define HIBERNATE_ARENA_IDENTITY_PD_PAGES   UINT64_C(4)
#define HIBERNATE_ARENA_IDENTITY_MAP_PAGES                                 \
	(HIBERNATE_ARENA_IDENTITY_PML4_PAGES +                             \
	    HIBERNATE_ARENA_IDENTITY_PDPT_PAGES +                          \
	    HIBERNATE_ARENA_IDENTITY_PD_PAGES)
#define HIBERNATE_ARENA_IDENTITY_MAP_BYTES \
	(HIBERNATE_ARENA_IDENTITY_MAP_PAGES * HIBERNATE_ARENA_ALIGNMENT)
#define HIBERNATE_ARENA_ALIGNMENT_ALLOWANCE_BYTES \
	(HIBERNATE_ARENA_OBJECT_ALIGNMENTS *      \
	    (HIBERNATE_ARENA_ALIGNMENT - UINT64_C(1)))


#define HIBERNATE_MARKER_ENCODED_SIZE 40
#define HIBERNATE_CB_ENCODED_SIZE     256
#define HIBERNATE_CB_ALIGNMENT	      16
#define HIBERNATE_PCB_ENCODED_SIZE    1024
#define HIBERNATE_PCB_ALIGNMENT	      64

/* Marker encoding. */
#define HIBERNATE_MARKER_OFF_MAGIC	    0x000
#define HIBERNATE_MARKER_WIDTH_MAGIC	    8
#define HIBERNATE_MARKER_OFF_VERSION	    0x008
#define HIBERNATE_MARKER_WIDTH_VERSION	    4
#define HIBERNATE_MARKER_OFF_STATE	    0x00c
#define HIBERNATE_MARKER_WIDTH_STATE	    4
#define HIBERNATE_MARKER_OFF_IMAGE_OFFSET   0x010
#define HIBERNATE_MARKER_WIDTH_IMAGE_OFFSET 8
#define HIBERNATE_MARKER_OFF_IMAGE_LENGTH   0x018
#define HIBERNATE_MARKER_WIDTH_IMAGE_LENGTH 8
#define HIBERNATE_MARKER_OFF_CRC32C	    0x020
#define HIBERNATE_MARKER_WIDTH_CRC32C	    4
#define HIBERNATE_MARKER_OFF_RESERVED_024   0x024
#define HIBERNATE_MARKER_WIDTH_RESERVED_024 4

/*
 * ABI 1 marker values.  Zero magic means clear/absent; the magic value is
 * opaque to marker I/O and owned by classification.
 */
#define HIBERNATE_MARKER_MAGIC		 UINT64_C(0x48494245524e4154)
#define HIBERNATE_MARKER_VERSION	 1
#define HIBERNATE_MARKER_STATE_PENDING	 1
#define HIBERNATE_MARKER_STATE_CONSUMING 2
#define HIBERNATE_MARKER_STATE_CONSUMED	 3

/* Control-block encoding. */
#define HIBERNATE_CB_OFF_MAGIC			   0x000
#define HIBERNATE_CB_WIDTH_MAGIC		   8
#define HIBERNATE_CB_OFF_VERSION		   0x008
#define HIBERNATE_CB_WIDTH_VERSION		   4
#define HIBERNATE_CB_OFF_ENCODED_SIZE		   0x00c
#define HIBERNATE_CB_WIDTH_ENCODED_SIZE		   4
#define HIBERNATE_CB_OFF_PAGE_SIZE		   0x010
#define HIBERNATE_CB_WIDTH_PAGE_SIZE		   8
#define HIBERNATE_CB_OFF_PHYSMEM_BYTES		   0x018
#define HIBERNATE_CB_WIDTH_PHYSMEM_BYTES	   8
#define HIBERNATE_CB_OFF_IMAGE_LENGTH		   0x020
#define HIBERNATE_CB_WIDTH_IMAGE_LENGTH		   8
#define HIBERNATE_CB_OFF_PAYLOAD_START		   0x028
#define HIBERNATE_CB_WIDTH_PAYLOAD_START	   8
#define HIBERNATE_CB_OFF_DESTINATION_PAGES	   0x030
#define HIBERNATE_CB_WIDTH_DESTINATION_PAGES	   8
#define HIBERNATE_CB_OFF_SOURCE_VECTOR_BYTES	   0x038
#define HIBERNATE_CB_WIDTH_SOURCE_VECTOR_BYTES	   8
#define HIBERNATE_CB_OFF_ARENA_START		   0x040
#define HIBERNATE_CB_WIDTH_ARENA_START		   8
#define HIBERNATE_CB_OFF_ARENA_SIZE		   0x048
#define HIBERNATE_CB_WIDTH_ARENA_SIZE		   8
#define HIBERNATE_CB_OFF_FACS_HARDWARE_SIGNATURE   0x050
#define HIBERNATE_CB_WIDTH_FACS_HARDWARE_SIGNATURE 8
#define HIBERNATE_CB_OFF_SAVED_PCB_OFFSET	   0x058
#define HIBERNATE_CB_WIDTH_SAVED_PCB_OFFSET	   8
#define HIBERNATE_CB_OFF_SAVED_PCB_SIZE		   0x060
#define HIBERNATE_CB_WIDTH_SAVED_PCB_SIZE	   8
#define HIBERNATE_CB_OFF_ELF_PHNUM		   0x068
#define HIBERNATE_CB_WIDTH_ELF_PHNUM		   8
#define HIBERNATE_CB_OFF_METADATA_LENGTH	   0x070
#define HIBERNATE_CB_WIDTH_METADATA_LENGTH	   8
#define HIBERNATE_CB_OFF_CRC32C			   0x078
#define HIBERNATE_CB_WIDTH_CRC32C		   8
#define HIBERNATE_CB_OFF_RESTORE_FOOTPRINT_PAGES   0x080
#define HIBERNATE_CB_WIDTH_RESTORE_FOOTPRINT_PAGES 8
#define HIBERNATE_CB_OFF_MACHINE_FLAGS		   0x088
#define HIBERNATE_CB_WIDTH_MACHINE_FLAGS	   8
#define HIBERNATE_CB_OFF_DESTINATION_BYTES	   0x090
#define HIBERNATE_CB_WIDTH_DESTINATION_BYTES	   8
#define HIBERNATE_CB_OFF_COPY_LIST_BOUND	   0x098
#define HIBERNATE_CB_WIDTH_COPY_LIST_BOUND	   8
#define HIBERNATE_CB_OFF_LANDING_VA		   0x0a0
#define HIBERNATE_CB_WIDTH_LANDING_VA		   8
#define HIBERNATE_CB_OFF_LANDING_PA		   0x0a8
#define HIBERNATE_CB_WIDTH_LANDING_PA		   8
#define HIBERNATE_CB_OFF_PCI_FUNCTION_COUNT	   0x0b0
#define HIBERNATE_CB_WIDTH_PCI_FUNCTION_COUNT	   4
#define HIBERNATE_CB_OFF_PCI_INVENTORY_CRC32C	   0x0b4
#define HIBERNATE_CB_WIDTH_PCI_INVENTORY_CRC32C	   4
#define HIBERNATE_CB_OFF_RESERVED_0B8		   0x0b8
#define HIBERNATE_CB_WIDTH_RESERVED_0B8		   8
#define HIBERNATE_CB_OFF_RESERVED_0C0		   0x0c0
#define HIBERNATE_CB_WIDTH_RESERVED_0C0		   64

/* Process-control-block encoding. */
#define HIBERNATE_PCB_OFF_VERSION	  0x000
#define HIBERNATE_PCB_WIDTH_VERSION	  4
#define HIBERNATE_PCB_OFF_ENCODED_SIZE	  0x004
#define HIBERNATE_PCB_WIDTH_ENCODED_SIZE  4
#define HIBERNATE_PCB_OFF_CR0		  0x008
#define HIBERNATE_PCB_WIDTH_CR0		  8
#define HIBERNATE_PCB_OFF_CR3		  0x010
#define HIBERNATE_PCB_WIDTH_CR3		  8
#define HIBERNATE_PCB_OFF_CR4		  0x018
#define HIBERNATE_PCB_WIDTH_CR4		  8
#define HIBERNATE_PCB_OFF_EFER		  0x020
#define HIBERNATE_PCB_WIDTH_EFER	  8
#define HIBERNATE_PCB_OFF_PAT		  0x028
#define HIBERNATE_PCB_WIDTH_PAT		  8
#define HIBERNATE_PCB_OFF_XCR0		  0x030
#define HIBERNATE_PCB_WIDTH_XCR0	  8
#define HIBERNATE_PCB_OFF_RFLAGS	  0x038
#define HIBERNATE_PCB_WIDTH_RFLAGS	  8
#define HIBERNATE_PCB_OFF_RSP		  0x040
#define HIBERNATE_PCB_WIDTH_RSP		  8
#define HIBERNATE_PCB_OFF_RIP		  0x048
#define HIBERNATE_PCB_WIDTH_RIP		  8
#define HIBERNATE_PCB_OFF_R12_PCB_PA	  0x050
#define HIBERNATE_PCB_WIDTH_R12_PCB_PA	  8
#define HIBERNATE_PCB_OFF_GDTR_LIMIT	  0x058
#define HIBERNATE_PCB_WIDTH_GDTR_LIMIT	  2
#define HIBERNATE_PCB_OFF_RESERVED_05A	  0x05a
#define HIBERNATE_PCB_WIDTH_RESERVED_05A  6
#define HIBERNATE_PCB_OFF_GDTR_BASE	  0x060
#define HIBERNATE_PCB_WIDTH_GDTR_BASE	  8
#define HIBERNATE_PCB_OFF_IDTR_LIMIT	  0x068
#define HIBERNATE_PCB_WIDTH_IDTR_LIMIT	  2
#define HIBERNATE_PCB_OFF_RESERVED_06A	  0x06a
#define HIBERNATE_PCB_WIDTH_RESERVED_06A  6
#define HIBERNATE_PCB_OFF_IDTR_BASE	  0x070
#define HIBERNATE_PCB_WIDTH_IDTR_BASE	  8
#define HIBERNATE_PCB_OFF_FSBASE	  0x078
#define HIBERNATE_PCB_WIDTH_FSBASE	  8
#define HIBERNATE_PCB_OFF_GSBASE	  0x080
#define HIBERNATE_PCB_WIDTH_GSBASE	  8
#define HIBERNATE_PCB_OFF_KGSBASE	  0x088
#define HIBERNATE_PCB_WIDTH_KGSBASE	  8
#define HIBERNATE_PCB_OFF_STAR		  0x090
#define HIBERNATE_PCB_WIDTH_STAR	  8
#define HIBERNATE_PCB_OFF_LSTAR		  0x098
#define HIBERNATE_PCB_WIDTH_LSTAR	  8
#define HIBERNATE_PCB_OFF_CSTAR		  0x0a0
#define HIBERNATE_PCB_WIDTH_CSTAR	  8
#define HIBERNATE_PCB_OFF_SFMASK	  0x0a8
#define HIBERNATE_PCB_WIDTH_SFMASK	  8
#define HIBERNATE_PCB_OFF_KERNEL_GSBASE	  0x0b0
#define HIBERNATE_PCB_WIDTH_KERNEL_GSBASE 8
#define HIBERNATE_PCB_OFF_XSAVE_LENGTH		0x0b8
#define HIBERNATE_PCB_WIDTH_XSAVE_LENGTH	4
#define HIBERNATE_PCB_OFF_XSAVE_FORMAT		0x0bc
#define HIBERNATE_PCB_WIDTH_XSAVE_FORMAT	4
#define HIBERNATE_PCB_OFF_XSAVE_OFFSET		0x0c0
#define HIBERNATE_PCB_WIDTH_XSAVE_OFFSET	8
#define HIBERNATE_PCB_OFF_XSAVE_ENABLED_MASK	0x0c8
#define HIBERNATE_PCB_WIDTH_XSAVE_ENABLED_MASK	8
#define HIBERNATE_PCB_OFF_RESERVED_0D0		0x0d0
#define HIBERNATE_PCB_WIDTH_RESERVED_0D0	816

/*
 * ABI 1 accepts no machine flags.  XSAVE state is stored in one standard,
 * non-compacted payload object.  These values mirror XFEATURE_ENABLED_*
 * without requiring a kernel-only architecture header in userland builds.
 */
#define HIBERNATE_MACHINE_FLAGS_MASK		UINT64_C(0)
#define HIBERNATE_XSAVE_FORMAT			1
#define HIBERNATE_XSAVE_FORMAT_MASK		(1U << HIBERNATE_XSAVE_FORMAT)
#define HIBERNATE_XCR0_X87			UINT64_C(0x000001)
#define HIBERNATE_XCR0_SSE			UINT64_C(0x000002)
#define HIBERNATE_XCR0_YMM_HI128		UINT64_C(0x000004)
#define HIBERNATE_XCR0_AVX			HIBERNATE_XCR0_YMM_HI128
#define HIBERNATE_XCR0_BNDREGS			UINT64_C(0x000008)
#define HIBERNATE_XCR0_BNDCSR			UINT64_C(0x000010)
#define HIBERNATE_XCR0_OPMASK			UINT64_C(0x000020)
#define HIBERNATE_XCR0_ZMM_HI256		UINT64_C(0x000040)
#define HIBERNATE_XCR0_HI16_ZMM			UINT64_C(0x000080)
#define HIBERNATE_XCR0_PT			UINT64_C(0x000100)
#define HIBERNATE_XCR0_PKRU			UINT64_C(0x000200)
#define HIBERNATE_XCR0_TILECONFIG		UINT64_C(0x020000)
#define HIBERNATE_XCR0_TILEDATA			UINT64_C(0x040000)
#define HIBERNATE_XCR0_REQUIRED_MASK		\
	(HIBERNATE_XCR0_X87 | HIBERNATE_XCR0_SSE)
#define HIBERNATE_XCR0_SUPPORTED_MASK		UINT64_C(0x0603ff)
#define HIBERNATE_XCR0_MASK			HIBERNATE_XCR0_SUPPORTED_MASK
#define HIBERNATE_PCB_XSAVE_MIN			576U

/*
 * These are decoded host-order value objects.  They are never persistent
 * representations; codecs must use the explicit offsets and little-endian
 * byte operations above.
 */
struct hibernate_marker {
	uint64_t hm_magic;
	uint32_t hm_version;
	uint32_t hm_state;
	uint64_t hm_image_offset;
	uint64_t hm_image_length;
	uint32_t hm_crc32c;
};

struct hibernate_cb {
	uint64_t hc_magic;
	uint32_t hc_version;
	uint32_t hc_encoded_size;
	uint64_t hc_page_size;
	uint64_t hc_physmem_bytes;
	uint64_t hc_image_length;
	uint64_t hc_payload_start;
	uint64_t hc_destination_pages;
	uint64_t hc_source_vector_bytes;
	uint64_t hc_arena_start;
	uint64_t hc_arena_size;
	uint64_t hc_facs_hardware_signature;
	uint64_t hc_saved_pcb_offset;
	uint64_t hc_saved_pcb_size;
	uint64_t hc_elf_phnum;
	uint64_t hc_metadata_length;
	uint32_t hc_crc32c;
	uint64_t hc_restore_footprint_pages;
	uint64_t hc_machine_flags;
	uint64_t hc_destination_bytes;
	uint64_t hc_copy_list_bound;
	uint64_t hc_landing_va;
	uint64_t hc_landing_pa;
	uint32_t hc_pci_function_count;
	uint32_t hc_pci_inventory_crc32c;
};

/*
 * Synthetic CPUID leaf 0xD component fact used by the allocation-free
 * standard-format XSAVE extent derivation core.  Components 0 and 1 occupy
 * the architectural legacy region; callers provide facts only for enabled
 * components numbered 2 and above.
 */
struct hibernate_xsave_component_fact {
	uint32_t hxcf_component;
	uint32_t hxcf_size;
	uint32_t hxcf_offset;
};

/*
 * One immutable PT_LOAD input to the portable ABI 1 writer-plan assembler.
 * hwr_file_offset is image-relative.  hwr_source identifies the backing
 * source object; overlapping source intervals are aliases and are refused.
 */
struct hibernate_writer_run {
	uint64_t hwr_destination;
	uint64_t hwr_file_offset;
	uint64_t hwr_length;
	uint64_t hwr_source;
	uint64_t hwr_source_offset;
};


struct hibernate_pcb {
	uint32_t hp_version;
	uint32_t hp_encoded_size;
	uint64_t hp_cr0;
	uint64_t hp_cr3;
	uint64_t hp_cr4;
	uint64_t hp_efer;
	uint64_t hp_pat;
	uint64_t hp_xcr0;
	uint64_t hp_rflags;
	uint64_t hp_rsp;
	uint64_t hp_rip;
	uint64_t hp_r12_pcb_pa;
	uint16_t hp_gdtr_limit;
	uint64_t hp_gdtr_base;
	uint16_t hp_idtr_limit;
	uint64_t hp_idtr_base;
	uint64_t hp_fsbase;
	uint64_t hp_gsbase;
	uint64_t hp_kgsbase;
	uint64_t hp_star;
	uint64_t hp_lstar;
	uint64_t hp_cstar;
	uint64_t hp_sfmask;
	uint64_t hp_kernel_gsbase;
	uint32_t hp_xsave_length;
	uint32_t hp_xsave_format;
	uint64_t hp_xsave_offset;
	uint64_t hp_xsave_enabled_mask;
};

enum hibernate_image_interval_class { HIIC_STORED, HIIC_ZERO_GAP };

struct hibernate_image_interval {
	uint64_t hii_offset;
	uint64_t hii_length;
	enum hibernate_image_interval_class hii_class;
};

/*
 * A decoded image borrows hi_prefix.  The image and every iterator derived
 * from it remain valid only while that buffer is alive, immutable, and at the
 * same address.
 */
struct hibernate_image {
	const uint8_t *hi_prefix;
	size_t hi_prefix_length;
	struct hibernate_cb hi_cb;
	struct hibernate_pcb hi_pcb;
	uint32_t hi_phnum;
	uint32_t hi_load_count;
	uint32_t hi_cb_count;
	uint32_t hi_pcb_count;
	uint64_t hi_cb_offset;
	uint64_t hi_pcb_offset;
	uint64_t hi_payload_start;
	uint64_t hi_image_length;
	uint64_t hi_destination_pages;
	uint64_t hi_destination_bytes;
	uint64_t hi_source_vector_bytes;
	uint64_t hi_crc_zero_offset;
	uint64_t hi_crc_zero_length;
	uint32_t hi_first_load_index;
	uint32_t hi_last_load_index;
	uint32_t hi_xsave_index;
	uint64_t hi_xsave_offset;
	uint64_t hi_xsave_length;
	uint64_t hi_xsave_enabled_mask;
	uint32_t hi_xsave_format;
};

enum hibernate_image_iterator_phase { HIIP_METADATA, HIIP_PAYLOAD, HIIP_DONE };

/*
 * hibernate_image_iterator initialization contract:
 *
 * Before the first call to hibernate_image_interval_next(), the caller
 * must populate all five fields:
 *   hii_image      -- pointer to the decoded hibernate_image (must be non-NULL)
 *   hii_next_index -- set to 0 (or img->hi_first_load_index for payload-only)
 *   hii_cursor     -- set to 0 (image-relative byte offset)
 *   hii_phase      -- set to HIIP_METADATA
 *   hii_error      -- set to 0
 *
 * Zero-initialising the struct (e.g. memset to 0) then assigning hii_image
 * and hii_phase = HIIP_METADATA satisfies the contract because the numeric
 * zero values for hii_next_index, hii_cursor, and hii_error are correct.
 */
struct hibernate_image_iterator {
	const struct hibernate_image *hii_image;
	uint32_t hii_next_index;
	uint64_t hii_cursor;
	enum hibernate_image_iterator_phase hii_phase;
	int hii_error;
};

/*
 * Allocation-free input and output for canonical ABI 1 prefix assembly.
 * hwp_prefix is caller-owned bounded storage and remains immutable while
 * hwp_image or hwp_iterator is used.
 */
struct hibernate_writer_plan {
	uint8_t *hwp_prefix;
	size_t hwp_prefix_capacity;
	size_t hwp_prefix_length;
	const struct hibernate_writer_run *hwp_runs;
	size_t hwp_run_count;
	struct hibernate_image hwp_image;
	struct hibernate_image_iterator hwp_iterator;
};

#ifdef _KERNEL
/*
 * Preallocated save-side workspace.
 *
 * ACPI owns every pointed-to allocation and creates it before entering the
 * no-allocation window.  The dump worker fills the immutable plan after
 * reserve_all() has stabilised the FREE omission set.  Provider code borrows
 * the completed workspace only for the ordered image transaction.
 */
struct hibernate_writer_workspace {
	struct hibernate_writer_plan hww_plan;
	struct hibernate_cb hww_cb;
	struct hibernate_pcb hww_pcb;
	struct hibernate_xsave_terminal *hww_xsave_terminal;
	uint8_t *hww_prefix;
	size_t hww_prefix_capacity;
	void *hww_xsave;
	size_t hww_xsave_capacity;
	struct hibernate_writer_run *hww_runs;
	size_t hww_runs_capacity;
	vm_paddr_t *hww_free_scratch;
	size_t hww_free_scratch_capacity;
	vm_paddr_t *hww_destination_intervals;
	size_t hww_destination_capacity;
	uint8_t *hww_io_buffer;
	size_t hww_io_capacity;
	uint32_t hww_crc32c;
	bool hww_image_committed;
};
#endif

struct hibernate_provider_id {
	char name[SPECNAMELEN];
	uint64_t media_size;
};

enum hibernate_marker_class {
	HMC_ABSENT,
	HMC_PENDING,
	HMC_STALE_CONSUMING,
	HMC_CONSUMED,
	HMC_MALFORMED,
	HMC_IO_ERROR
};

struct hibernate_marker_result {
	enum hibernate_marker_class class;
	struct hibernate_marker marker;
	int error;
};

enum hibernate_marker_owned {
	HM_OWNED_NONE,
	HM_OWNED_PENDING,
	HM_OWNED_CONSUMING
};

#define	HIBERNATE_QS_PERIPH	0x01
#define	HIBERNATE_QS_BSP	0x02
struct hibernate_qstate {
	register_t qs_rflags;
	uint32_t qs_stages;
	void *qs_periph;
	bool qs_bsp_valid;
};


struct hibernate_attempt {
	struct hibernate_marker_result ha_marker_result;
	struct g_consumer *ha_cp;     /* Borrowed GEOM consumer. */
	off_t ha_cp_base;	      /* Absolute base for consumer I/O. */
	off_t ha_marker_offset;	      /* Backend marker I/O offset. */
	uint64_t ha_provider_offset;  /* Provider-relative marker offset P. */
	uint64_t ha_provider_size;    /* Full logical provider size. */

	/*
	 * Validated destination-interval view and arena tuple.
	 *
	 * ha_dst_intervals points to a caller-owned array of
	 * ha_dst_count validated, sorted, strictly increasing
	 * [start, end) physical-address intervals that form the
	 * union of all PT_LOAD destinations.  The view is
	 * source-only attempt state; it does not alter any wire
	 * layout.  ha_dst_valid is set only after the full
	 * validated set has been published; readers must check it
	 * before consulting the intervals or arena fields.
	 *
	 * ha_arena_start and ha_arena_size describe the transition
	 * arena in bytes.  Both are zero when no arena has been
	 * established.
	 */
	vm_paddr_t *ha_dst_intervals;	/* Validated [start,end) pairs. */
	uint64_t ha_dst_count;		/* Number of intervals (pairs/2). */
	vm_paddr_t ha_arena_start;	/* Transition arena base address. */
	uint64_t ha_arena_size;		/* Transition arena size in bytes. */
	bool ha_dst_valid;		/* Destination view is published. */

	struct hibernate_qstate ha_q;

	/*
	 * Marker ownership, RESTORE-attempt resource ownership, and the
	 * exact acknowledged-AP set.  Each flag changes only at its one stated
	 * acquisition point and one stated release point.  ha_marker_owned is
	 * the sole marker-ownership representation.
	 */
	enum hibernate_marker_owned ha_marker_owned;
	bool ha_has_root_hold;		/* Root hold. */
	bool ha_has_provider;		/* Provider access. */
	bool ha_has_extent;		/* hibernate_extent_hold(). */
	bool ha_has_metadata;		/* Metadata/image ownership. */
	bool ha_has_safe_pages;		/* Source-page reservation. */
	bool ha_has_arena;		/* hibernate_arena_claim(). */
	bool ha_has_quiesce;		/* Quiesce acquired. */
	/*
	 * Host-fixture state only.  The kernel tracks acknowledgements in its
	 * private CPU record and does not touch the attempt after
	 * acknowledgement.
	 */
	bool ha_has_stopped_cpus;
	cpuset_t ha_acknowledged_cpus;	/* Exact acknowledged AP subset. */
	struct hibernate_image ha_image;
					/* Decoded image (transient). */
	/*
	 * Metadata buffer and safe-page staging ownership.
	 *
	 * ha_meta_buf is valid iff ha_has_metadata.  ha_staging is
	 * non-NULL iff any safe-page reservation is owned.
	 */
	void *ha_meta_buf;		/* Metadata block (owned). */
	size_t ha_meta_len;		/* Valid metadata prefix length. */
	struct hibernate_staging *ha_staging;
					/* Safe-page staging (owned). */

	/*
	 * Transient SAVE-side subset-refusal detail.  These fields identify
	 * the first vm_phys segment not contained in dump_avail[] and are
	 * neither persistent nor part of the image ABI.
	 */
	bool ha_dump_subset_refused;	 /* Offending segment fields valid. */
	vm_paddr_t ha_dump_subset_start; /* Offending segment start. */
	vm_paddr_t ha_dump_subset_end;	 /* Offending segment end. */
	const char *ha_refusal_reason;	 /* Transient restore refusal detail. */
	char ha_refusal_reason_buf[160]; /* Formatted restore refusal detail. */
};

/* clang-format off */
#define	HIBERNATE_ATTEMPT_INIT                                  \
	{                                                       \
		.ha_marker_result = { .class = HMC_ABSENT,      \
		    .error = 0 },                               \
		.ha_cp = NULL,                                  \
		.ha_cp_base = 0,                                \
		.ha_dst_intervals = NULL,                       \
		.ha_dst_count = 0,                              \
		.ha_arena_start = 0,                            \
		.ha_arena_size = 0,                             \
		.ha_dst_valid = false,                          \
		.ha_dump_subset_refused = false,                \
		.ha_dump_subset_start = 0,                      \
		.ha_dump_subset_end = 0,                        \
		.ha_refusal_reason = NULL,                      \
		.ha_refusal_reason_buf = { 0 },                 \
		.ha_q = { 0 },                              \
		.ha_marker_owned = HM_OWNED_NONE,               \
		.ha_has_root_hold = false,                      \
		.ha_has_provider = false,                       \
		.ha_has_extent = false,                         \
		.ha_has_metadata = false,                       \
		.ha_has_safe_pages = false,                     \
		.ha_has_arena = false,                          \
		.ha_has_quiesce = false,                        \
		.ha_has_stopped_cpus = false,                   \
		.ha_acknowledged_cpus = { { 0 } },              \
		.ha_meta_buf = NULL,                             \
		.ha_meta_len = 0,                               \
		.ha_staging = NULL,                             \
	}
/* clang-format on */

/*
 * Capacity budget and result types.
 *
 * hibernate_capacity_check() accepts pairwise-disjoint cardinalities
 * and computes the eligible source page count via sequential checked
 * subtraction.  All cardinalities are in pages.
 *
 * Return codes:
 *   0        Sufficient capacity, including exact equality.
 *   EINVAL   Null pointer, zero required cardinality, or impossible
 *            set sizes.
 *   EOVERFLOW Checked arithmetic failure.
 *   ENOMEM   Valid cardinalities but insufficient eligible sources.
 */
struct hibernate_capacity_budget {
	uint64_t physmem_pages;
	uint64_t arena_pages;
	uint64_t destination_union_pages;
	uint64_t restore_kernel_footprint_budget;
};

struct hibernate_capacity_result {
	uint64_t eligible_source_pages;
	uint64_t required_source_pages;
	uint64_t shortfall_pages;
};

int hibernate_capacity_check(const struct hibernate_capacity_budget *b,
    struct hibernate_capacity_result *r);

/*
 * Early arena derivation and ownership contract.  The interval helpers
 * are allocation-free and are shared by early amd64 discovery and userland
 * fixtures.  hibernate_image_validate() is the sole
 * site that may compare decoded CB arena fields with the immutable tuple.
 */
int hibernate_arena_source_vector_storage(uint64_t memory_bytes,
    uint64_t *storage);
int hibernate_arena_required(uint64_t source_vector_storage,
    struct hibernate_arena_sizing *sizing);
int hibernate_arena_layout_sizing(uint64_t arena_size,
    struct hibernate_arena_sizing *sizing);
int hibernate_arena_normalize(const struct hibernate_arena_interval *input,
    size_t input_count, struct hibernate_arena_interval *output,
    size_t output_capacity, size_t *output_count);
int hibernate_arena_exclude_live(struct hibernate_arena_interval *intervals,
    size_t *count, size_t capacity, vm_paddr_t start, vm_paddr_t end);
int hibernate_arena_select(const struct hibernate_arena_interval *intervals,
    size_t count, uint64_t policy_bound, uint64_t memory_bytes, vm_paddr_t *pa,
    vm_size_t *size);
int hibernate_arena_split_pairs(const vm_paddr_t *input, size_t input_count,
    vm_paddr_t arena_start, vm_paddr_t arena_end, vm_paddr_t *output,
    size_t output_capacity, size_t *output_count);
void hibernate_arena_reset(void);
void hibernate_arena_unavailable(int error);
const char *hibernate_arena_refusal(void);
int hibernate_arena_reserve(vm_paddr_t pa, vm_size_t size);
int hibernate_arena_claim(struct hibernate_attempt *ha);
void hibernate_arena_release(struct hibernate_attempt *ha);


/*
 * Destination membership predicate.
 *
 * Returns true when the physical address of page m falls within the
 * validated destination-interval view stored in the current hibernate
 * attempt.  Reads only attempt-owned, pre-validated state; does not
 * reparse ELF headers or inspect page queues.
 */
#ifdef _KERNEL
bool hibernate_page_is_destination(vm_page_t m);
#endif

/* Forward declaration; full type in vm/vm_phys.h. */
struct vm_phys_reservation;

/*
 * Footprint arithmetic constants.  Defined here rather than in
 * kern_hibernate.c so they are available in both kernel and
 * _HIBERNATE_USERLAND_BUILD modes for
 * hibernate_restore_footprint_compute() and host-runnable tests (N7).
 *
 * HIB_FOOTPRINT_DEFAULT: default restore footprint floor (262144 pages = 1 GiB).
 * HIB_FOOTPRINT_MAX:     maximum restore footprint (16777216 pages = 64 GiB).
 * HIB_METADATA_MAX_BYTES: maximum metadata-prefix storage (<=64029 B).
 * HIB_FRAG_PCT:          fragmentation margin numerator (25%).
 * HIB_FRAG_DIV:          fragmentation margin denominator.
 * HIB_MAXPHYS_BYTES:     maximum BIO transfer size (MAXPHYS equivalent, 128 KiB).
 * HIB_SCRATCH_STACK_BYTES: arena-external MD workspace size.
 * HIB_RESERVATION_RECORD_BYTES: per-page reservation record size (16 bytes on amd64).
 * HIB_PAGE_SIZE:         page size for footprint arithmetic (4096 bytes).
 */
#define	HIB_FOOTPRINT_DEFAULT		262144UL
#define	HIB_FOOTPRINT_MAX		16777216UL
#define	HIB_METADATA_MAX_BYTES		64029UL
#define	HIB_FRAG_PCT			25UL
#define	HIB_FRAG_DIV			100UL
#define	HIB_MAXPHYS_BYTES		131072UL	/* 128 KiB */
#define	HIB_SCRATCH_STACK_BYTES		65536UL		/* 64 KiB */
#define	HIB_RESERVATION_RECORD_BYTES	16UL		/* amd64 LP64 */
#define	HIB_PAGE_SIZE			4096UL

#ifdef _KERNEL
/*
 * hibernate_attempt_publish: publish the active attempt for
 * hibernate_page_is_destination() while the snapshot reserves free pages.
 */
void hibernate_attempt_publish(struct hibernate_attempt *ha);

/*
 * hibernate_attempt_retract: withdraw the active attempt from
 * hibernate_page_is_destination().  Called from hibernate_snapshot_reset().
 */
void hibernate_attempt_retract(void);

/*
 * hibernate_restore_footprint_compute: pure arithmetic core of footprint
 * derivation, parameterized by wired_pages so it is testable in userland
 * without vm_wire_count() (N7).  Compiled in both kernel and userland modes.
 */

int hibernate_restore_footprint_compute(uint64_t destination_union_pages,
    uint64_t wired_pages, uint64_t *derived_pages_out);

/*
 * hibernate_restore_footprint_derive: compute the minimum restore-kernel
 * footprint in pages from destination_union_pages using checked arithmetic.
 * Non-static so host-runnable tests can call production derivation directly
 * (N7: exercise production footprint derivation rather than duplicating
 * the formula).
 * Returns 0 on success with *derived_pages_out set; EOVERFLOW on overflow;
 * ENOMEM if the result exceeds HIB_FOOTPRINT_MAX.
 */
int hibernate_restore_footprint_derive(uint64_t destination_union_pages,
    uint64_t *derived_pages_out);

/*
 * hibernate_footprint_check: return the footprint derivation/configuration
 * status recorded at boot.  Returns 0 when valid, EINVAL/EOVERFLOW/ENOMEM
 * on error.  Must be called before the freeze to enforce refusal.
 */
int hibernate_footprint_check(void);

/*
 * hibernate_footprint_effective: return the effective restore-kernel
 * footprint budget in pages.  Valid only when hibernate_footprint_check()
 * returns 0.
 */
u_long hibernate_footprint_effective(void);

#endif /* _KERNEL */

/*
 * hibernate_dst_interval_contains / hibernate_dst_page_agrees: H-1 fix --
 * dual-build (kernel + _HIBERNATE_USERLAND_BUILD) predicate core shared by
 * hibernate_page_is_destination() and the production publish-then-verify
 * gate hibernate_writer_runs_verify().  Declared here, outside any
 * #ifdef _KERNEL block, so host-runnable tests can exercise the identical
 * logic the kernel predicate and the construction-verification path
 * both depend on.  See kern/kern_hibernate.c for full documentation.
 */
bool hibernate_dst_interval_contains(const struct hibernate_attempt *ha,
    vm_paddr_t pa);
bool hibernate_dst_page_agrees(const struct hibernate_attempt *ha,
    const vm_paddr_t *sorted_free, size_t free_count, size_t *free_idx,
    vm_paddr_t arena_start, vm_paddr_t arena_end, vm_paddr_t pa);

int hibernate_probe(struct hibernate_attempt *ha);
bool hibernate_provider_conflicts(const struct hibernate_provider_id *id);
int hibernate_extent_hold(const struct hibernate_provider_id *id,
    uint64_t offset, uint64_t length);
void hibernate_extent_release(const struct hibernate_provider_id *id);

int hibernate_resume_attempt(struct hibernate_attempt *ha);
#ifdef _KERNEL
#define HIBERNATE_REFUSAL_STAGE_PROBE 0
void hibernate_refusal_print(int, int, const char *);
#endif
int hibernate_image_validate(struct hibernate_attempt *ha);
int hibernate_pci_inventory_validate(uint32_t image_count, uint32_t image_crc,
    uint32_t live_count, uint32_t live_crc, char *reason, size_t reason_size);
#ifdef _HIBERNATE_USERLAND_BUILD
extern int (*hibernate_test_md_platform_check)(const char **);
#endif
void hibernate_attempt_cleanup(struct hibernate_attempt *ha);

#ifndef __noreturn
#define __noreturn __dead2
#endif

int hibernate_machdep_prepare(struct hibernate_attempt *ha);
void hibernate_machdep_enter(void) __noreturn;
int hibernate_source_vector_size(uint64_t pages, uint64_t capacity,
    uint64_t *bytes, uint64_t *storage);
int hibernate_staging_source_vector_copy(struct hibernate_attempt *ha,
    void *dst, uint64_t capacity, uint64_t *storage);

int hibernate_quiesce(struct hibernate_attempt *ha);
int hibernate_quiesce_rollback(struct hibernate_attempt *ha);
int hibernate_stop_cpus(cpuset_t target, cpuset_t *acknowledged);
int hibernate_restart_cpus(cpuset_t acknowledged);
#ifdef _KERNEL
int hibernate_init_aps(cpuset_t acknowledged);
#endif

/* Stage functions (bodies in kern/kern_hibernate.c). */
int hibernate_meta_read(struct hibernate_attempt *ha, void *meta_buf,
    size_t meta_buf_max, size_t *meta_len_out);
int hibernate_safe_pages_alloc(struct hibernate_attempt *ha);
void hibernate_safe_pages_free(struct hibernate_attempt *ha);
int hibernate_payload_read(struct hibernate_attempt *ha, uint32_t *crc_out);
int hibernate_image_crc32c_verify(struct hibernate_attempt *ha, uint32_t crc);
int hibernate_meta_check_phdr_end(uint64_t phdr_end);
int hibernate_meta_check_total(uint64_t total, size_t buf_max,
    uint64_t image_length);
void hibernate_marker_decode_complete(const uint8_t *buf,
    struct hibernate_marker *marker, uint32_t *reserved);
enum hibernate_marker_class hibernate_marker_classify(uint64_t marker_offset,
    uint64_t media_size, const struct hibernate_marker *marker,
    uint32_t reserved);
int hibernate_marker_result_from_transfer(int error, size_t transferred,
    const uint8_t *sector, uint64_t provider_offset, uint64_t provider_size,
    struct hibernate_marker_result *out);

/*
 * Internal interfaces shared with the single-purpose GEOM owner.
 * These are kernel-only lifecycle operations, not persistent ABI.
 */
#ifdef _KERNEL
struct hibernate_config {
	char hc_name[SPECNAMELEN];
	unsigned int hc_wait_ms;
	bool hc_enabled;
};

int hibernate_config_get(struct hibernate_config *config);
int hibernate_owner_publish(const struct hibernate_provider_id *id);
void hibernate_owner_deactivate(const struct hibernate_provider_id *id);

/* Live FACS HardwareSignature; defined in sys/dev/acpica/acpi.c. */
uint64_t acpi_hibernate_facs_signature(void);
int hibernate_save_consumer_acquire(struct hibernate_attempt *ha);
void hibernate_save_consumer_release(struct hibernate_attempt *ha);
void hibernate_save_consumer_complete(struct hibernate_attempt *ha,
    bool consumed);
void hibernate_provider_release(struct hibernate_attempt *ha);
int hibernate_provider_read(struct hibernate_attempt *ha, uint64_t offset,
    void *buf, size_t length);
void hibernate_probe_begin(void);
void hibernate_probe_complete(void);
bool hibernate_probe_active(void);
void g_hibernate_mountroot_check(void);

/*
 * T-5 atomic snapshot at the S3 sleep point (kern_hibernate.c).
 *
 * hibernate_snapshot_prepare() runs in the preflight, before anything is
 * suspended and with every pointer already preallocated by acpi.c.  It
 * publishes one core-owned context and takes no ownership of ha, res, ws,
 * hcb or hpcb.  It requires ha_cp (exclusive access held), a claimed arena
 * (ha_arena_size != 0) and a reservation array that is empty.  Returns 0,
 * EBUSY when a context is already published, or EINVAL/ENXIO.
 * hibernate_snapshot_reset() frees the context, retracts the published
 * attempt and returns any still-recorded reservation pages to the
 * allocator.  It never touches ha, ws, hcb or hpcb.
 *
 * hibernate_snapshot_copy() runs at the S3 sleep point: CPU 0, interrupts
 * off, every AP in suspended_cpus.  It reserves every free page with
 * HIB_RESERVE_TRYLOCK, builds the run plan over dump_avail[], checks
 * capacity, captures the PCB and XSAVE from susppcbs[0], and copies each
 * page of D into the reservation.  It allocates nothing, prints nothing,
 * does no I/O and takes no lock once the reserve trylocks are dropped.  The
 * result is recorded in the context and also returned.
 *
 * hibernate_snapshot_release() runs immediately after intr_restore().  On
 * sleep_result == 0 with a successful snapshot it releases every record
 * past D.  On any snapshot error, or on a snapshot that never ran, it
 * releases every recorded page.  A nonzero sleep_result is the resumed
 * kernel (#59): every recorded page is released.  Otherwise it returns 0
 * or the recorded snapshot error (ENXIO if the snapshot never
 * ran) and never prints.  hibernate_snapshot_stats_get() lets the ACPI
 * hook print.
 *
 * hibernate_image_write() runs after the thaw and before the final
 * suspend.  It streams the image from the retained copy pages through
 * g_write_data(), rewrites the hc_crc32c field, flushes, and reuses
 * hibernate_commit_pending() for the durability order.  It then releases
 * the copy pages.  The exclusive access stays held for the caller.  On
 * failure no PENDING marker is left durable.
 *
 * hibernate_save_hcb_create() builds the zero-spare control block: no
 * staging pages are allocated.
 */
struct hibernate_save_cb;
struct hibernate_save_pcb;
struct vm_phys_reservation;

struct hibernate_snapshot_stats {
	u_long hss_reserved;	/* Pages reserved at the sleep point. */
	u_long hss_destination; /* Plan D, in pages. */
	u_long hss_copied;	/* Pages copied. */
	int hss_error;		/* Recorded snapshot error. */
};

int hibernate_snapshot_prepare(struct hibernate_attempt *ha,
    struct vm_phys_reservation *res, struct hibernate_writer_workspace *ws,
    struct hibernate_save_cb *hcb, struct hibernate_save_pcb *hpcb);
int hibernate_snapshot_pci_inventory_collect(void);
void hibernate_snapshot_reset(void);
int hibernate_snapshot_copy(void);
void hibernate_snapshot_stats_get(struct hibernate_snapshot_stats *stats);
int hibernate_image_write(struct hibernate_attempt *ha);
int hibernate_save_hcb_create(uint64_t hardware_signature,
    struct hibernate_save_cb **out);
void hibernate_save_hcb_free(struct hibernate_save_cb *hcb);
#endif

typedef int hibernate_image_write_t(void *);

int hibernate_cb_encode(uint8_t *, size_t, const struct hibernate_cb *);
int hibernate_pcb_encode(uint8_t *, size_t, const struct hibernate_pcb *);

int hibernate_arena_header_encode(uint8_t *, size_t,
    const struct hibernate_arena_header *);
int hibernate_arena_header_decode(const uint8_t *, size_t,
    struct hibernate_arena_header *);
int hibernate_handoff_record_encode(uint8_t *, size_t,
    const struct hibernate_handoff_record *);
int hibernate_handoff_record_decode(const uint8_t *, size_t,
    struct hibernate_handoff_record *);
int hibernate_xsave_extent(uint64_t,
    const struct hibernate_xsave_component_fact *, size_t, uint32_t *);
int hibernate_writer_plan_assemble(struct hibernate_writer_plan *,
    const struct hibernate_cb *, const struct hibernate_pcb *);
int hibernate_writer_plan_interval_next(struct hibernate_writer_plan *,
    struct hibernate_image_interval *);

/*
 * Forward-stream callback contracts.
 *
 * hibernate_writer_write_t and hibernate_writer_zero_t are invoked exactly
 * once per iterator interval, in the strictly increasing file-offset order
 * produced by hibernate_writer_plan_interval_next().  Each callback must
 * either (a) complete the full requested logical length and fold exactly
 * those bytes into *crc via hibernate_crc32c_update(), returning 0; or
 * (b) return a nonzero errno without any partial CRC credit.  A transport
 * retry inside the callback is invisible to the caller: no byte is fed to
 * *crc and no cursor advances until the callback itself reports complete
 * logical success.
 *
 * hibernate_writer_rewrite_t is invoked exactly once, after complete
 * iterator coverage of [0, hi_image_length), to perform the sole bounded
 * four-byte provider rewrite of the low half of the encoded hc_crc32c
 * field at image-relative offset cb_crc_offset.  final_crc is the fully
 * finalized value (caller has already applied the closing XOR 0xffffffff).
 * The high four bytes of the encoded field remain zero; no other image
 * byte may change.
 */
typedef int hibernate_writer_write_t(void *arg, uint64_t file_offset,
    uint64_t length, uint32_t *crc);
typedef int hibernate_writer_zero_t(void *arg, uint64_t file_offset,
    uint64_t length, uint32_t *crc);
typedef int hibernate_writer_rewrite_t(void *arg, uint64_t cb_crc_offset,
    uint32_t final_crc);

/*
 * hibernate_writer_plan_stream: drive the sole forward interval iterator
 * over an already-assembled, already-self-decoded plan, dispatching each
 * interval to write_stored or write_zero and folding the running CRC32C
 * strictly in iterator order.  After complete coverage of
 * [0, hi_image_length) (iterator ENOENT) with the iterator cursor exactly
 * equal to hi_image_length, finalizes the CRC with XOR 0xffffffff and
 * calls rewrite() exactly once with the image-relative offset of the low
 * half of hc_crc32c.  Returns 0 only when the full forward stream and the
 * bounded rewrite both succeed; any other return leaves the rewrite
 * uncalled and the image incomplete.  Must be called at most once per
 * plan (the plan's embedded iterator is forward-only).
 */
int hibernate_writer_plan_stream(struct hibernate_writer_plan *plan,
    hibernate_writer_write_t *write_stored, hibernate_writer_zero_t *write_zero,
    hibernate_writer_rewrite_t *rewrite, void *arg);

/*
 * hibernate_writer_payload_start: compute the exact page-aligned
 * payload_start (and, incidentally, the cb/pcb offsets) that
 * hibernate_writer_plan_assemble() will derive for a plan with exactly
 * run_count PT_LOAD runs.  Pure arithmetic, no I/O, no allocation; callers
 * use this to know where PT_LOAD payload begins
 * before constructing the live run array, without duplicating or
 * second-guessing the assembler's own geometry.  Returns 0 with
 * *payload_start_out set, EINVAL for an out-of-range run_count, or
 * EOVERFLOW/E2BIG propagated from the same checked arithmetic
 * hibernate_writer_plan_assemble() performs.
 */
int hibernate_writer_payload_start(size_t run_count,
    uint64_t *payload_start_out);

#if defined(_KERNEL) || defined(_HIBERNATE_USERLAND_BUILD)
/*
 * hibernate_writer_runs_build: construct the maximal SAVEABLE PT_LOAD run
 * set directly from live kernel memory state.
 *
 * Universe: every page in the validated dump_avail[] pair union.  Before
 * construction, every sorted, non-empty vm_phys_segs[] segment must be
 * contained in that union; the first failure is recorded in transient
 * attempt state.  A page is omitted when it is a member of the locked
 * SAVE-side FREE reservation *res, or when it falls inside
 * [ha_arena_start, ha_arena_start + ha_arena_size).  Every other page is a
 * destination.  Adjacent destination pages coalesce into maximal runs.
 *
 * free_scratch is caller-owned, preallocated storage of at least
 * res->vr_count entries; this function sorts a copy of the reservation's
 * physical addresses into it to merge-classify against dump_avail[] in one
 * forward pass.  No allocation occurs.
 *
 * payload_cursor is the image-relative offset immediately after the last
 * fixed object before PT_LOAD payload (i.e. payload_start + xsave_length);
 * it need not be page-aligned on entry.  File offsets are assigned
 * sequentially starting at align_up(payload_cursor, HIB_PAGE_SIZE).  Each
 * run's hwr_source is 0 and hwr_source_offset equals its own destination
 * physical address: because destinations are constructed non-overlapping,
 * this makes source ranges non-overlapping too, satisfying
 * hibernate_writer_plan_assemble()'s alias check without a separate
 * source-object registry.
 *
 * Returns 0 with *run_count_out set on success; EINVAL on a null/malformed
 * argument; EOVERFLOW on checked-arithmetic failure; E2BIG if runs_capacity
 * is insufficient for the live run count.
 */
int hibernate_writer_runs_build(struct hibernate_attempt *ha,
    const struct vm_phys_reservation *res, vm_paddr_t *free_scratch,
    size_t free_scratch_capacity, uint64_t payload_cursor,
    struct hibernate_writer_run *runs, size_t runs_capacity,
    size_t *run_count_out);

/*
 * hibernate_writer_runs_verify: H-1 fix -- publish-then-verify gate.
 *
 * Caller contract: publish ha_dst_intervals/ha_dst_count/ha_dst_valid
 * (from the just-built run set) BEFORE calling this function.  This
 * function then walks every published page in dump_avail[] and confirms
 * hibernate_page_is_destination()'s predicate logic
 * (hibernate_dst_interval_contains(), via hibernate_dst_page_agrees())
 * agrees with the independently recomputed FREE/arena classification for
 * every single page.  res and free_scratch must be the same reservation
 * and scratch buffer passed to the preceding hibernate_writer_runs_build()
 * call.
 *
 * Returns 0 when the predicate agrees with construction for every page.
 * On any disagreement or argument error, forces ha_dst_valid = false and
 * returns EINVAL; the caller must refuse the image.
 */
int hibernate_writer_runs_verify(struct hibernate_attempt *ha,
    const struct vm_phys_reservation *res, vm_paddr_t *free_scratch,
    size_t free_scratch_capacity);
#endif /* _KERNEL || _HIBERNATE_USERLAND_BUILD */

int hibernate_commit_pending(struct hibernate_attempt *,
    hibernate_image_write_t *, void *, const struct hibernate_marker *, bool *);
bool hibernate_s4_commit_gate(bool);
int hibernate_image_decode(const void *, size_t, struct hibernate_image *);
int hibernate_image_interval_next(struct hibernate_image_iterator *,
    struct hibernate_image_interval *);

/*
 * Marker operations use one attempt-bound, ordered dumper.  The caller must
 * keep the dumper admission regime closed against competing image and marker
 * writers for the complete read-modify-write sequence through its flush.
 * Dump execution owns the operation through dumping; no lock is added
 */
int hibernate_marker_read(struct hibernate_attempt *ha,
    struct hibernate_marker *out);
int hibernate_marker_write(struct hibernate_attempt *ha,
    const struct hibernate_marker *m);
int hibernate_marker_clear(struct hibernate_attempt *ha);
int hibernate_marker_flush(struct hibernate_attempt *ha);
int hibernate_resume_complete(struct hibernate_attempt *ha);
int hibernate_snapshot_release(int sleep_result);
#ifdef _HIBERNATE_USERLAND_BUILD
void hibernate_test_snapshot_release_setup(struct vm_phys_reservation *,
    bool, u_long, u_long, int);
extern void (*hibernate_test_snapshot_release_all_fn)(
    struct vm_phys_reservation *);
extern void (*hibernate_test_snapshot_release_tail_fn)(
    struct vm_phys_reservation *, u_long);
#endif

#ifdef _HIBERNATE_USERLAND_BUILD
extern int (*hibernate_test_consumer_read_fn)(struct hibernate_attempt *, off_t,
    void *, size_t);
extern int (*hibernate_test_consumer_write_fn)(struct hibernate_attempt *,
    off_t, void *, size_t);
extern int (*hibernate_test_consumer_flush_fn)(struct hibernate_attempt *);
extern int hibernate_test_consumed_write_error;
extern void (*hibernate_test_save_consumer_complete_fn)(
    struct hibernate_attempt *, bool);
#endif

/*
 * CRC32C primitive: reflected Castagnoli polynomial 0x82f63b78.
 *
 * Convention:
 *   - caller passes initial crc = 0xffffffff on the first call
 *   - caller applies final XOR 0xffffffff to the value returned
 *     by the last call to obtain the canonical CRC32C digest
 *   - intermediate calls chain: crc = hibernate_crc32c_update(crc, ...)
 *
 * The whole-image CRC covers [I, I + image_length) in encoded order.
 * Consumers virtually supply only the eight encoded hc_crc32c bytes at
 * CB+0x078 as zero.  They do not mutate the image.  Save and resume
 * stream metadata, encoded zero gaps, and payload through this primitive.
 *
 * Vectors (initial 0xffffffff, final XOR 0xffffffff applied):
 *   empty input   -> 0x00000000
 *   "123456789"   -> 0xe3069283
 */
uint32_t hibernate_crc32c_update(uint32_t crc, const void *buf, size_t len);

#ifndef _LOCORE
/*
 * Private byte-only declarations prove the wire tables.  They are layout
 * witnesses, not codec or persistent scalar structures.
 */

struct __hibernate_arena_header_layout {
	uint8_t magic[HIBERNATE_ARENA_HEADER_WIDTH_MAGIC];
	uint8_t version[HIBERNATE_ARENA_HEADER_WIDTH_VERSION];
	uint8_t header_size[HIBERNATE_ARENA_HEADER_WIDTH_HEADER_SIZE];
	uint8_t arena_pa[HIBERNATE_ARENA_HEADER_WIDTH_ARENA_PA];
	uint8_t arena_size[HIBERNATE_ARENA_HEADER_WIDTH_ARENA_SIZE];
	uint8_t private_cr3_pa[HIBERNATE_ARENA_HEADER_WIDTH_PRIVATE_CR3_PA];
	uint8_t saved_cr3_pa[HIBERNATE_ARENA_HEADER_WIDTH_SAVED_CR3_PA];
	uint8_t trampoline_pa[HIBERNATE_ARENA_HEADER_WIDTH_TRAMPOLINE_PA];
	uint8_t
	    trampoline_identity_va[
		HIBERNATE_ARENA_HEADER_WIDTH_TRAMPOLINE_IDENTITY_VA];
	uint8_t reserved_040[HIBERNATE_ARENA_HEADER_WIDTH_RESERVED_040];
	uint8_t arena_stack_pa[HIBERNATE_ARENA_HEADER_WIDTH_ARENA_STACK_PA];
	uint8_t arena_stack_size[HIBERNATE_ARENA_HEADER_WIDTH_ARENA_STACK_SIZE];
	uint8_t source_vector_pa[HIBERNATE_ARENA_HEADER_WIDTH_SOURCE_VECTOR_PA];
	uint8_t
	    first_destination_pa[
		HIBERNATE_ARENA_HEADER_WIDTH_FIRST_DESTINATION_PA];
	uint8_t
	    destination_page_count[
		HIBERNATE_ARENA_HEADER_WIDTH_DESTINATION_PAGE_COUNT];
	uint8_t iterator_pa[HIBERNATE_ARENA_HEADER_WIDTH_ITERATOR_PA];
	uint8_t
	    handoff_record_pa[HIBERNATE_ARENA_HEADER_WIDTH_HANDOFF_RECORD_PA];
	uint8_t reserved_080[HIBERNATE_ARENA_HEADER_WIDTH_RESERVED_080];
	uint8_t reserved_088[HIBERNATE_ARENA_HEADER_WIDTH_RESERVED_088];
	uint8_t
	    restore_kernel_va[HIBERNATE_ARENA_HEADER_WIDTH_RESTORE_KERNEL_VA];
	uint8_t saved_cr0[HIBERNATE_ARENA_HEADER_WIDTH_SAVED_CR0];
	uint8_t saved_cr4[HIBERNATE_ARENA_HEADER_WIDTH_SAVED_CR4];
	uint8_t saved_efer[HIBERNATE_ARENA_HEADER_WIDTH_SAVED_EFER];
	uint8_t saved_pat[HIBERNATE_ARENA_HEADER_WIDTH_SAVED_PAT];
	uint8_t saved_xcr0[HIBERNATE_ARENA_HEADER_WIDTH_SAVED_XCR0];
	uint8_t gdtr[HIBERNATE_ARENA_HEADER_WIDTH_GDTR];
	uint8_t idtr[HIBERNATE_ARENA_HEADER_WIDTH_IDTR];
	uint8_t handoff_length[HIBERNATE_ARENA_HEADER_WIDTH_HANDOFF_LENGTH];
	uint8_t reserved_0d8[HIBERNATE_ARENA_HEADER_WIDTH_RESERVED_0D8];
	uint8_t terminal_flags[HIBERNATE_ARENA_HEADER_WIDTH_TERMINAL_FLAGS];
	uint8_t saved_entry_rsp[HIBERNATE_ARENA_HEADER_WIDTH_SAVED_ENTRY_RSP];
	uint8_t reserved_0f0[HIBERNATE_ARENA_HEADER_WIDTH_RESERVED_0F0];
} __aligned(HIBERNATE_ARENA_HEADER_ALIGNMENT);

struct __hibernate_marker_layout {
	uint8_t magic[HIBERNATE_MARKER_WIDTH_MAGIC];
	uint8_t version[HIBERNATE_MARKER_WIDTH_VERSION];
	uint8_t state[HIBERNATE_MARKER_WIDTH_STATE];
	uint8_t image_offset[HIBERNATE_MARKER_WIDTH_IMAGE_OFFSET];
	uint8_t image_length[HIBERNATE_MARKER_WIDTH_IMAGE_LENGTH];
	uint8_t crc32c[HIBERNATE_MARKER_WIDTH_CRC32C];
	uint8_t reserved_024[HIBERNATE_MARKER_WIDTH_RESERVED_024];
};

struct __hibernate_cb_layout {
	uint8_t magic[HIBERNATE_CB_WIDTH_MAGIC];
	uint8_t version[HIBERNATE_CB_WIDTH_VERSION];
	uint8_t encoded_size[HIBERNATE_CB_WIDTH_ENCODED_SIZE];
	uint8_t page_size[HIBERNATE_CB_WIDTH_PAGE_SIZE];
	uint8_t physmem_bytes[HIBERNATE_CB_WIDTH_PHYSMEM_BYTES];
	uint8_t image_length[HIBERNATE_CB_WIDTH_IMAGE_LENGTH];
	uint8_t payload_start[HIBERNATE_CB_WIDTH_PAYLOAD_START];
	uint8_t destination_pages[HIBERNATE_CB_WIDTH_DESTINATION_PAGES];
	uint8_t source_vector_bytes[HIBERNATE_CB_WIDTH_SOURCE_VECTOR_BYTES];
	uint8_t arena_start[HIBERNATE_CB_WIDTH_ARENA_START];
	uint8_t arena_size[HIBERNATE_CB_WIDTH_ARENA_SIZE];
	uint8_t
	    facs_hardware_signature[HIBERNATE_CB_WIDTH_FACS_HARDWARE_SIGNATURE];
	uint8_t saved_pcb_offset[HIBERNATE_CB_WIDTH_SAVED_PCB_OFFSET];
	uint8_t saved_pcb_size[HIBERNATE_CB_WIDTH_SAVED_PCB_SIZE];
	uint8_t elf_phnum[HIBERNATE_CB_WIDTH_ELF_PHNUM];
	uint8_t metadata_length[HIBERNATE_CB_WIDTH_METADATA_LENGTH];
	uint8_t crc32c[HIBERNATE_CB_WIDTH_CRC32C];
	uint8_t
	    restore_footprint_pages[HIBERNATE_CB_WIDTH_RESTORE_FOOTPRINT_PAGES];
	uint8_t machine_flags[HIBERNATE_CB_WIDTH_MACHINE_FLAGS];
	uint8_t destination_bytes[HIBERNATE_CB_WIDTH_DESTINATION_BYTES];
	uint8_t copy_list_bound[HIBERNATE_CB_WIDTH_COPY_LIST_BOUND];
	uint8_t landing_va[HIBERNATE_CB_WIDTH_LANDING_VA];
	uint8_t landing_pa[HIBERNATE_CB_WIDTH_LANDING_PA];
	uint8_t pci_function_count[HIBERNATE_CB_WIDTH_PCI_FUNCTION_COUNT];
	uint8_t pci_inventory_crc32c[HIBERNATE_CB_WIDTH_PCI_INVENTORY_CRC32C];
	uint8_t reserved_0b8[HIBERNATE_CB_WIDTH_RESERVED_0B8];
	uint8_t reserved_0c0[HIBERNATE_CB_WIDTH_RESERVED_0C0];
} __aligned(HIBERNATE_CB_ALIGNMENT);

struct __hibernate_pcb_layout {
	uint8_t version[HIBERNATE_PCB_WIDTH_VERSION];
	uint8_t encoded_size[HIBERNATE_PCB_WIDTH_ENCODED_SIZE];
	uint8_t cr0[HIBERNATE_PCB_WIDTH_CR0];
	uint8_t cr3[HIBERNATE_PCB_WIDTH_CR3];
	uint8_t cr4[HIBERNATE_PCB_WIDTH_CR4];
	uint8_t efer[HIBERNATE_PCB_WIDTH_EFER];
	uint8_t pat[HIBERNATE_PCB_WIDTH_PAT];
	uint8_t xcr0[HIBERNATE_PCB_WIDTH_XCR0];
	uint8_t rflags[HIBERNATE_PCB_WIDTH_RFLAGS];
	uint8_t rsp[HIBERNATE_PCB_WIDTH_RSP];
	uint8_t rip[HIBERNATE_PCB_WIDTH_RIP];
	uint8_t r12_pcb_pa[HIBERNATE_PCB_WIDTH_R12_PCB_PA];
	uint8_t gdtr_limit[HIBERNATE_PCB_WIDTH_GDTR_LIMIT];
	uint8_t reserved_05a[HIBERNATE_PCB_WIDTH_RESERVED_05A];
	uint8_t gdtr_base[HIBERNATE_PCB_WIDTH_GDTR_BASE];
	uint8_t idtr_limit[HIBERNATE_PCB_WIDTH_IDTR_LIMIT];
	uint8_t reserved_06a[HIBERNATE_PCB_WIDTH_RESERVED_06A];
	uint8_t idtr_base[HIBERNATE_PCB_WIDTH_IDTR_BASE];
	uint8_t fsbase[HIBERNATE_PCB_WIDTH_FSBASE];
	uint8_t gsbase[HIBERNATE_PCB_WIDTH_GSBASE];
	uint8_t kgsbase[HIBERNATE_PCB_WIDTH_KGSBASE];
	uint8_t star[HIBERNATE_PCB_WIDTH_STAR];
	uint8_t lstar[HIBERNATE_PCB_WIDTH_LSTAR];
	uint8_t cstar[HIBERNATE_PCB_WIDTH_CSTAR];
	uint8_t sfmask[HIBERNATE_PCB_WIDTH_SFMASK];
	uint8_t kernel_gsbase[HIBERNATE_PCB_WIDTH_KERNEL_GSBASE];
	uint8_t xsave_length[HIBERNATE_PCB_WIDTH_XSAVE_LENGTH];
	uint8_t xsave_format[HIBERNATE_PCB_WIDTH_XSAVE_FORMAT];
	uint8_t xsave_offset[HIBERNATE_PCB_WIDTH_XSAVE_OFFSET];
	uint8_t xsave_enabled_mask[HIBERNATE_PCB_WIDTH_XSAVE_ENABLED_MASK];
	uint8_t reserved_0d0[HIBERNATE_PCB_WIDTH_RESERVED_0D0];
} __aligned(HIBERNATE_PCB_ALIGNMENT);

#define HIBERNATE_LAYOUT_ASSERT(type, member, prefix, field) \
	_Static_assert(__offsetof(struct type, member) ==    \
		prefix##_OFF_##field,                        \
	    #type "." #member " offset");                    \
	_Static_assert(sizeof(((struct type *)0)->member) == \
		prefix##_WIDTH_##field,                      \
	    #type "." #member " width")


HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, magic,
    HIBERNATE_ARENA_HEADER, MAGIC);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, version,
    HIBERNATE_ARENA_HEADER, VERSION);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, header_size,
    HIBERNATE_ARENA_HEADER, HEADER_SIZE);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, arena_pa,
    HIBERNATE_ARENA_HEADER, ARENA_PA);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, arena_size,
    HIBERNATE_ARENA_HEADER, ARENA_SIZE);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, private_cr3_pa,
    HIBERNATE_ARENA_HEADER, PRIVATE_CR3_PA);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, saved_cr3_pa,
    HIBERNATE_ARENA_HEADER, SAVED_CR3_PA);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, trampoline_pa,
    HIBERNATE_ARENA_HEADER, TRAMPOLINE_PA);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout,
    trampoline_identity_va, HIBERNATE_ARENA_HEADER, TRAMPOLINE_IDENTITY_VA);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, reserved_040,
    HIBERNATE_ARENA_HEADER, RESERVED_040);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, arena_stack_pa,
    HIBERNATE_ARENA_HEADER, ARENA_STACK_PA);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, arena_stack_size,
    HIBERNATE_ARENA_HEADER, ARENA_STACK_SIZE);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, source_vector_pa,
    HIBERNATE_ARENA_HEADER, SOURCE_VECTOR_PA);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, first_destination_pa,
    HIBERNATE_ARENA_HEADER, FIRST_DESTINATION_PA);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout,
    destination_page_count, HIBERNATE_ARENA_HEADER, DESTINATION_PAGE_COUNT);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, iterator_pa,
    HIBERNATE_ARENA_HEADER, ITERATOR_PA);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, handoff_record_pa,
    HIBERNATE_ARENA_HEADER, HANDOFF_RECORD_PA);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, reserved_080,
    HIBERNATE_ARENA_HEADER, RESERVED_080);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, reserved_088,
    HIBERNATE_ARENA_HEADER, RESERVED_088);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, restore_kernel_va,
    HIBERNATE_ARENA_HEADER, RESTORE_KERNEL_VA);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, saved_cr0,
    HIBERNATE_ARENA_HEADER, SAVED_CR0);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, saved_cr4,
    HIBERNATE_ARENA_HEADER, SAVED_CR4);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, saved_efer,
    HIBERNATE_ARENA_HEADER, SAVED_EFER);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, saved_pat,
    HIBERNATE_ARENA_HEADER, SAVED_PAT);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, saved_xcr0,
    HIBERNATE_ARENA_HEADER, SAVED_XCR0);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, gdtr,
    HIBERNATE_ARENA_HEADER, GDTR);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, idtr,
    HIBERNATE_ARENA_HEADER, IDTR);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, handoff_length,
    HIBERNATE_ARENA_HEADER, HANDOFF_LENGTH);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, reserved_0d8,
    HIBERNATE_ARENA_HEADER, RESERVED_0D8);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, terminal_flags,
    HIBERNATE_ARENA_HEADER, TERMINAL_FLAGS);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, saved_entry_rsp,
    HIBERNATE_ARENA_HEADER, SAVED_ENTRY_RSP);
HIBERNATE_LAYOUT_ASSERT(__hibernate_arena_header_layout, reserved_0f0,
    HIBERNATE_ARENA_HEADER, RESERVED_0F0);

HIBERNATE_LAYOUT_ASSERT(__hibernate_marker_layout, magic, HIBERNATE_MARKER,
    MAGIC);
HIBERNATE_LAYOUT_ASSERT(__hibernate_marker_layout, version, HIBERNATE_MARKER,
    VERSION);
HIBERNATE_LAYOUT_ASSERT(__hibernate_marker_layout, state, HIBERNATE_MARKER,
    STATE);
HIBERNATE_LAYOUT_ASSERT(__hibernate_marker_layout, image_offset,
    HIBERNATE_MARKER, IMAGE_OFFSET);
HIBERNATE_LAYOUT_ASSERT(__hibernate_marker_layout, image_length,
    HIBERNATE_MARKER, IMAGE_LENGTH);
HIBERNATE_LAYOUT_ASSERT(__hibernate_marker_layout, crc32c, HIBERNATE_MARKER,
    CRC32C);
HIBERNATE_LAYOUT_ASSERT(__hibernate_marker_layout, reserved_024,
    HIBERNATE_MARKER, RESERVED_024);

HIBERNATE_LAYOUT_ASSERT(__hibernate_cb_layout, magic, HIBERNATE_CB, MAGIC);
HIBERNATE_LAYOUT_ASSERT(__hibernate_cb_layout, version, HIBERNATE_CB, VERSION);
HIBERNATE_LAYOUT_ASSERT(__hibernate_cb_layout, encoded_size, HIBERNATE_CB,
    ENCODED_SIZE);
HIBERNATE_LAYOUT_ASSERT(__hibernate_cb_layout, page_size, HIBERNATE_CB,
    PAGE_SIZE);
HIBERNATE_LAYOUT_ASSERT(__hibernate_cb_layout, physmem_bytes, HIBERNATE_CB,
    PHYSMEM_BYTES);
HIBERNATE_LAYOUT_ASSERT(__hibernate_cb_layout, image_length, HIBERNATE_CB,
    IMAGE_LENGTH);
HIBERNATE_LAYOUT_ASSERT(__hibernate_cb_layout, payload_start, HIBERNATE_CB,
    PAYLOAD_START);
HIBERNATE_LAYOUT_ASSERT(__hibernate_cb_layout, destination_pages, HIBERNATE_CB,
    DESTINATION_PAGES);
HIBERNATE_LAYOUT_ASSERT(__hibernate_cb_layout, source_vector_bytes,
    HIBERNATE_CB, SOURCE_VECTOR_BYTES);
HIBERNATE_LAYOUT_ASSERT(__hibernate_cb_layout, arena_start, HIBERNATE_CB,
    ARENA_START);
HIBERNATE_LAYOUT_ASSERT(__hibernate_cb_layout, arena_size, HIBERNATE_CB,
    ARENA_SIZE);
HIBERNATE_LAYOUT_ASSERT(__hibernate_cb_layout, facs_hardware_signature,
    HIBERNATE_CB, FACS_HARDWARE_SIGNATURE);
HIBERNATE_LAYOUT_ASSERT(__hibernate_cb_layout, saved_pcb_offset, HIBERNATE_CB,
    SAVED_PCB_OFFSET);
HIBERNATE_LAYOUT_ASSERT(__hibernate_cb_layout, saved_pcb_size, HIBERNATE_CB,
    SAVED_PCB_SIZE);
HIBERNATE_LAYOUT_ASSERT(__hibernate_cb_layout, elf_phnum, HIBERNATE_CB,
    ELF_PHNUM);
HIBERNATE_LAYOUT_ASSERT(__hibernate_cb_layout, metadata_length, HIBERNATE_CB,
    METADATA_LENGTH);
HIBERNATE_LAYOUT_ASSERT(__hibernate_cb_layout, crc32c, HIBERNATE_CB, CRC32C);
HIBERNATE_LAYOUT_ASSERT(__hibernate_cb_layout, restore_footprint_pages,
    HIBERNATE_CB, RESTORE_FOOTPRINT_PAGES);
HIBERNATE_LAYOUT_ASSERT(__hibernate_cb_layout, machine_flags, HIBERNATE_CB,
    MACHINE_FLAGS);
HIBERNATE_LAYOUT_ASSERT(__hibernate_cb_layout, destination_bytes, HIBERNATE_CB,
    DESTINATION_BYTES);
HIBERNATE_LAYOUT_ASSERT(__hibernate_cb_layout, copy_list_bound, HIBERNATE_CB,
    COPY_LIST_BOUND);
HIBERNATE_LAYOUT_ASSERT(__hibernate_cb_layout, landing_va, HIBERNATE_CB,
    LANDING_VA);
HIBERNATE_LAYOUT_ASSERT(__hibernate_cb_layout, landing_pa, HIBERNATE_CB,
    LANDING_PA);
HIBERNATE_LAYOUT_ASSERT(__hibernate_cb_layout, pci_function_count, HIBERNATE_CB,
    PCI_FUNCTION_COUNT);
HIBERNATE_LAYOUT_ASSERT(__hibernate_cb_layout, pci_inventory_crc32c,
    HIBERNATE_CB, PCI_INVENTORY_CRC32C);
HIBERNATE_LAYOUT_ASSERT(__hibernate_cb_layout, reserved_0b8, HIBERNATE_CB,
    RESERVED_0B8);
HIBERNATE_LAYOUT_ASSERT(__hibernate_cb_layout, reserved_0c0, HIBERNATE_CB,
    RESERVED_0C0);

HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, version, HIBERNATE_PCB,
    VERSION);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, encoded_size, HIBERNATE_PCB,
    ENCODED_SIZE);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, cr0, HIBERNATE_PCB, CR0);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, cr3, HIBERNATE_PCB, CR3);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, cr4, HIBERNATE_PCB, CR4);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, efer, HIBERNATE_PCB, EFER);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, pat, HIBERNATE_PCB, PAT);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, xcr0, HIBERNATE_PCB, XCR0);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, rflags, HIBERNATE_PCB, RFLAGS);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, rsp, HIBERNATE_PCB, RSP);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, rip, HIBERNATE_PCB, RIP);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, r12_pcb_pa, HIBERNATE_PCB,
    R12_PCB_PA);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, gdtr_limit, HIBERNATE_PCB,
    GDTR_LIMIT);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, reserved_05a, HIBERNATE_PCB,
    RESERVED_05A);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, gdtr_base, HIBERNATE_PCB,
    GDTR_BASE);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, idtr_limit, HIBERNATE_PCB,
    IDTR_LIMIT);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, reserved_06a, HIBERNATE_PCB,
    RESERVED_06A);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, idtr_base, HIBERNATE_PCB,
    IDTR_BASE);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, fsbase, HIBERNATE_PCB, FSBASE);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, gsbase, HIBERNATE_PCB, GSBASE);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, kgsbase, HIBERNATE_PCB,
    KGSBASE);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, star, HIBERNATE_PCB, STAR);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, lstar, HIBERNATE_PCB, LSTAR);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, cstar, HIBERNATE_PCB, CSTAR);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, sfmask, HIBERNATE_PCB, SFMASK);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, kernel_gsbase, HIBERNATE_PCB,
    KERNEL_GSBASE);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, xsave_length, HIBERNATE_PCB,
    XSAVE_LENGTH);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, xsave_format, HIBERNATE_PCB,
    XSAVE_FORMAT);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, xsave_offset, HIBERNATE_PCB,
    XSAVE_OFFSET);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, xsave_enabled_mask,
    HIBERNATE_PCB, XSAVE_ENABLED_MASK);
HIBERNATE_LAYOUT_ASSERT(__hibernate_pcb_layout, reserved_0d0, HIBERNATE_PCB,
    RESERVED_0D0);


_Static_assert(sizeof(struct __hibernate_arena_header_layout) ==
	HIBERNATE_ARENA_HEADER_ENCODED_SIZE,
    "arena header complete coverage");
_Static_assert(_Alignof(struct __hibernate_arena_header_layout) ==
	HIBERNATE_ARENA_HEADER_ALIGNMENT,
    "arena header alignment");
_Static_assert(sizeof(struct hibernate_arena_header) ==
	HIBERNATE_ARENA_HEADER_ENCODED_SIZE,
    "arena header size");
_Static_assert(_Alignof(struct hibernate_arena_header) ==
	HIBERNATE_ARENA_HEADER_ALIGNMENT,
    "arena header native alignment");
/* RESERVED_0F0 remains fully covered; all 16 bytes must be zero. */
_Static_assert(HIBERNATE_ARENA_HEADER_OFF_RESERVED_0F0 +
	    HIBERNATE_ARENA_HEADER_WIDTH_RESERVED_0F0 ==
	HIBERNATE_ARENA_HEADER_ENCODED_SIZE,
    "arena header collision-free complete coverage");
_Static_assert(sizeof(struct __hibernate_marker_layout) ==
	HIBERNATE_MARKER_ENCODED_SIZE,
    "marker complete coverage");
_Static_assert(sizeof(struct __hibernate_cb_layout) ==
	HIBERNATE_CB_ENCODED_SIZE,
    "CB complete coverage");
_Static_assert(sizeof(struct __hibernate_pcb_layout) ==
	HIBERNATE_PCB_ENCODED_SIZE,
    "PCB complete coverage");
_Static_assert(_Alignof(struct __hibernate_cb_layout) == HIBERNATE_CB_ALIGNMENT,
    "CB alignment");
_Static_assert(_Alignof(struct __hibernate_pcb_layout) ==
	HIBERNATE_PCB_ALIGNMENT,
    "PCB alignment");
_Static_assert(HIBERNATE_CB_OFF_RESERVED_0C0 +
	    HIBERNATE_CB_WIDTH_RESERVED_0C0 ==
	HIBERNATE_CB_ENCODED_SIZE,
    "CB collision-free complete coverage");
_Static_assert(HIBERNATE_PCB_OFF_RESERVED_0D0 +
	    HIBERNATE_PCB_WIDTH_RESERVED_0D0 ==
	HIBERNATE_PCB_ENCODED_SIZE,
    "PCB collision-free complete coverage");
_Static_assert(HIBERNATE_PCB_ENCODED_SIZE == 1024,
    "PCB encoded size must remain 1024 bytes");
_Static_assert(HIBERNATE_MARKER_OFF_RESERVED_024 +
	    HIBERNATE_MARKER_WIDTH_RESERVED_024 ==
	HIBERNATE_MARKER_ENCODED_SIZE,
    "marker collision-free complete coverage");

#undef HIBERNATE_LAYOUT_ASSERT
#endif /* !_LOCORE */

#endif /* !_SYS_HIBERNATE_H_ */
