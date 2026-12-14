/*
 * Copyright (c) 2026 Lewis Lakerink <lewis@retsim.com>
 * Copyright (c) 2026 Swinburne University of Technology
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef _SYS_HIBERNATE_H_
#define _SYS_HIBERNATE_H_

#include <sys/cdefs.h>
#ifndef _KERNEL
#include <stdbool.h>
#else
#include <sys/cpuset.h>
#endif
#include <sys/types.h>
#include <sys/param.h>
#include <sys/_stdint.h>

/*
 * ABI 1 is the on-disk hibernate image format shared between the kernel
 * that writes it at suspend time and the kernel that resumes from it at
 * boot time: a 40-byte lifecycle marker, then an ELF64 image whose
 * program headers describe the control block (CB), the saved process
 * control block (PCB), the XSAVE state, the destination run table and
 * the saved pages.  Every field is accessed explicitly little-endian
 * through the offsets below; the host structs are decoded value objects
 * and are never a persistent representation.
 */

#define HCB_VERSION		      1
#define HIBERNATE_META_BUF_MAX	      65536
#define HIBERNATE_METADATA_SIZE	      UINT64_C(65536)
#define HIBERNATE_MARKER_ENCODED_SIZE 40
#define HIBERNATE_CB_ENCODED_SIZE     256
#define HIBERNATE_CB_ALIGNMENT	      16
#define HIBERNATE_PCB_ENCODED_SIZE    1024
#define HIBERNATE_PCB_ALIGNMENT	      64

/* Marker encoding. */
#define HIBERNATE_MARKER_OFF_MAGIC	    0x000
#define HIBERNATE_MARKER_OFF_VERSION	    0x008
#define HIBERNATE_MARKER_OFF_STATE	    0x00c
#define HIBERNATE_MARKER_OFF_IMAGE_OFFSET   0x010
#define HIBERNATE_MARKER_OFF_IMAGE_LENGTH   0x018
#define HIBERNATE_MARKER_OFF_CRC32C	    0x020
#define HIBERNATE_MARKER_OFF_RESERVED_024   0x024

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
#define HIBERNATE_CB_OFF_VERSION		   0x008
#define HIBERNATE_CB_OFF_ENCODED_SIZE		   0x00c
#define HIBERNATE_CB_OFF_PAGE_SIZE		   0x010
#define HIBERNATE_CB_OFF_PHYSMEM_BYTES		   0x018
#define HIBERNATE_CB_OFF_IMAGE_LENGTH		   0x020
#define HIBERNATE_CB_OFF_PAYLOAD_START		   0x028
#define HIBERNATE_CB_OFF_DESTINATION_PAGES	   0x030
#define HIBERNATE_CB_OFF_SOURCE_VECTOR_BYTES	   0x038
#define HIBERNATE_CB_OFF_ARENA_START		   0x040
#define HIBERNATE_CB_OFF_ARENA_SIZE		   0x048
#define HIBERNATE_CB_OFF_FACS_HARDWARE_SIGNATURE   0x050
#define HIBERNATE_CB_OFF_SAVED_PCB_OFFSET	   0x058
#define HIBERNATE_CB_OFF_SAVED_PCB_SIZE		   0x060
#define HIBERNATE_CB_OFF_ELF_PHNUM		   0x068
#define HIBERNATE_CB_OFF_METADATA_LENGTH	   0x070
#define HIBERNATE_CB_OFF_CRC32C			   0x078
#define HIBERNATE_CB_OFF_RESTORE_FOOTPRINT_PAGES   0x080
#define HIBERNATE_CB_OFF_MACHINE_FLAGS		   0x088
#define HIBERNATE_CB_OFF_DESTINATION_BYTES	   0x090
#define HIBERNATE_CB_OFF_COPY_LIST_BOUND	   0x098
#define HIBERNATE_CB_OFF_LANDING_VA		   0x0a0
#define HIBERNATE_CB_OFF_LANDING_PA		   0x0a8
#define HIBERNATE_CB_OFF_PCI_FUNCTION_COUNT	   0x0b0
#define HIBERNATE_CB_OFF_PCI_INVENTORY_CRC32C	   0x0b4
#define HIBERNATE_CB_OFF_RESERVED_0B8		   0x0b8
#define HIBERNATE_CB_OFF_RESERVED_0C0		   0x0c0

/* Process-control-block encoding. */
#define HIBERNATE_PCB_OFF_VERSION	  0x000
#define HIBERNATE_PCB_OFF_ENCODED_SIZE	  0x004
#define HIBERNATE_PCB_OFF_CR0		  0x008
#define HIBERNATE_PCB_OFF_CR3		  0x010
#define HIBERNATE_PCB_OFF_CR4		  0x018
#define HIBERNATE_PCB_OFF_EFER		  0x020
#define HIBERNATE_PCB_OFF_PAT		  0x028
#define HIBERNATE_PCB_OFF_XCR0		  0x030
#define HIBERNATE_PCB_OFF_RFLAGS	  0x038
#define HIBERNATE_PCB_OFF_RSP		  0x040
#define HIBERNATE_PCB_OFF_RIP		  0x048
#define HIBERNATE_PCB_OFF_R12_PCB_PA	  0x050
#define HIBERNATE_PCB_OFF_GDTR_LIMIT	  0x058
#define HIBERNATE_PCB_OFF_RESERVED_05A	  0x05a
#define HIBERNATE_PCB_OFF_GDTR_BASE	  0x060
#define HIBERNATE_PCB_OFF_IDTR_LIMIT	  0x068
#define HIBERNATE_PCB_OFF_RESERVED_06A	  0x06a
#define HIBERNATE_PCB_OFF_IDTR_BASE	  0x070
#define HIBERNATE_PCB_OFF_FSBASE	  0x078
#define HIBERNATE_PCB_OFF_GSBASE	  0x080
#define HIBERNATE_PCB_OFF_KGSBASE	  0x088
#define HIBERNATE_PCB_OFF_STAR		  0x090
#define HIBERNATE_PCB_OFF_LSTAR		  0x098
#define HIBERNATE_PCB_OFF_CSTAR		  0x0a0
#define HIBERNATE_PCB_OFF_SFMASK	  0x0a8
#define HIBERNATE_PCB_OFF_KERNEL_GSBASE	  0x0b0
#define HIBERNATE_PCB_OFF_XSAVE_LENGTH		0x0b8
#define HIBERNATE_PCB_OFF_XSAVE_FORMAT		0x0bc
#define HIBERNATE_PCB_OFF_XSAVE_OFFSET		0x0c0
#define HIBERNATE_PCB_OFF_XSAVE_ENABLED_MASK	0x0c8
#define HIBERNATE_PCB_OFF_RESERVED_0D0		0x0d0

/*
 * ABI 1 accepts no machine flags.  XSAVE state is stored in one standard,
 * non-compacted payload object.  The masks mirror XFEATURE_ENABLED_*
 * without requiring a kernel-only architecture header in userland builds.
 */
#define HIBERNATE_MACHINE_FLAGS_MASK		UINT64_C(0)
#define HIBERNATE_XSAVE_FORMAT			1
#define HIBERNATE_XCR0_REQUIRED_MASK  UINT64_C(0x3)
#define HIBERNATE_XCR0_SUPPORTED_MASK		UINT64_C(0x0603ff)
#define HIBERNATE_PCB_XSAVE_MIN			576U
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
	uint32_t hi_xsave_index;
	uint32_t hi_runs_index;
	uint32_t hi_pages_index;
	uint64_t hi_xsave_offset;
	uint64_t hi_xsave_length;
	uint64_t hi_runs_offset;
	uint64_t hi_runs_length;
	uint64_t hi_pages_offset;
	uint64_t hi_pages_length;
	uint64_t hi_xsave_enabled_mask;
	uint32_t hi_xsave_format;
};

enum hibernate_image_iterator_phase { HIIP_METADATA, HIIP_PAYLOAD, HIIP_DONE };

/*
 * hibernate_image_iterator initialization contract:
 *
 * Before the first call to hibernate_image_interval_next(), the caller
 * must populate all five fields:
 *   hii_image      - pointer to the decoded hibernate_image (must be non-NULL)
 *   hii_next_index - set to 0
 *   hii_cursor     - set to 0 (image-relative byte offset)
 *   hii_phase      - set to HIIP_METADATA
 *   hii_error      - set to 0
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
 * Decode an ABI 1 image prefix (ELF header, program headers, control
 * block and process control block) from buf[0, len).  On success *out
 * describes the image sections; out->hi_prefix borrows buf, which must
 * stay alive and immutable while the decoded image is in use.
 * hibernate_image_interval_next() then walks the image in file order:
 * stored metadata and payload objects alternate with encoded zero gaps,
 * and the walk ends with ENOENT once [0, hi_image_length) is covered.
 */
int hibernate_image_decode(const void *, size_t, struct hibernate_image *);
int hibernate_image_interval_next(struct hibernate_image_iterator *,
    struct hibernate_image_interval *);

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
 * CB+0x078 as zero.  They do not mutate the image.
 *
 * Vectors (initial 0xffffffff, final XOR 0xffffffff applied):
 *   empty input   -> 0x00000000
 *   "123456789"   -> 0xe3069283
 */
uint32_t hibernate_crc32c_update(uint32_t crc, const void *buf, size_t len);

/*
 * Page size and metadata ceiling used by the codec arithmetic.  The
 * metadata prefix (ELF header, program headers, CB and PCB with page
 * padding) never exceeds HIB_METADATA_MAX_BYTES.
 */
#define	HIB_PAGE_SIZE			4096UL
#define	HIB_METADATA_MAX_BYTES		64029UL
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
 * Internal codec interfaces implemented in sys/kern/subr_hibernate.c.
 * The file is compiled both into the kernel and into the host tests,
 * so these declarations are shared by both builds; they are not part
 * of the on-disk ABI.
 */
/*
 * Marker encode/decode helpers operate on the first
 * HIBERNATE_MARKER_ENCODED_SIZE bytes of a caller-owned buffer and do
 * not validate pointers; callers supply non-NULL output pointers.
 * hibernate_marker_result_from_transfer() requires transferred ==
 * DEV_BSIZE before decoding a sector.
 * hibernate_snapshot_digest() hashes exactly one HIB_PAGE_SIZE page.
 */
int hibernate_align_up_checked(uint64_t, uint64_t, uint64_t *);
bool hibernate_is_all_zero(const uint8_t *, size_t);
int hibernate_marker_image_valid(uint64_t, uint64_t,
    const struct hibernate_marker *);
int hibernate_marker_decode(uint64_t, uint64_t, const uint8_t *,
    struct hibernate_marker *);
void hibernate_marker_encode(uint8_t *, const struct hibernate_marker *);
bool hibernate_marker_immutable_equal(const struct hibernate_marker *,
    const struct hibernate_marker *);
void hibernate_marker_decode_complete(const uint8_t *buf,
    struct hibernate_marker *marker, uint32_t *reserved);
enum hibernate_marker_class hibernate_marker_classify(uint64_t marker_offset,
    uint64_t media_size, const struct hibernate_marker *marker,
    uint32_t reserved);
int hibernate_marker_result_from_transfer(int error, size_t transferred,
    const uint8_t *sector, uint64_t provider_offset, uint64_t provider_size,
    struct hibernate_marker_result *out);
int hibernate_meta_check_phdr_end(uint64_t phdr_end);
int hibernate_meta_check_total(uint64_t total, size_t buf_max,
    uint64_t image_length);
int hibernate_pci_inventory_validate(uint32_t image_count, uint32_t image_crc,
    uint32_t live_count, uint32_t live_crc, char *reason, size_t reason_size);

int hibernate_cb_encode(uint8_t *, size_t, const struct hibernate_cb *);
int hibernate_pcb_encode(uint8_t *, size_t, const struct hibernate_pcb *);
int hibernate_xsave_extent(uint64_t,
    const struct hibernate_xsave_component_fact *, size_t, uint32_t *);
uint64_t hibernate_snapshot_digest(const void *, uint32_t, uint32_t);
bool hibernate_snapshot_digest_changed(const void *, uint64_t, uint32_t,
    uint32_t);
/*
 * Writer plan and capacity arithmetic, implemented in
 * sys/kern/subr_hibernate.c.  The plan assembles the image prefix
 * (ELF header, program headers, CB and PCB) into caller-owned storage
 * together with the decoded image and the forward interval iterator.
 * hibernate_writer_plan_assemble() derives hc_payload_start,
 * hc_metadata_length, hc_saved_pcb_offset, hc_saved_pcb_size,
 * hc_elf_phnum, hc_destination_pages, hc_source_vector_bytes and
 * hc_destination_bytes from the plan and PCB inputs, clears hc_crc32c,
 * and overwrites any input values for those fields; all other input CB
 * fields are carried through unchanged.
 */
struct hibernate_writer_plan {
	uint8_t *hwp_prefix;
	size_t hwp_prefix_capacity;
	size_t hwp_prefix_length;
	const vm_paddr_t *hwp_destination_intervals;
	size_t hwp_destination_count;
	struct hibernate_image hwp_image;
	struct hibernate_image_iterator hwp_iterator;
};

struct hibernate_capacity_budget {
	uint64_t physmem_pages;
	uint64_t arena_pages;
	uint64_t destination_union_pages;
	uint64_t restore_kernel_footprint_budget;
	uint64_t transition_table_pages;
};

struct hibernate_capacity_result {
	uint64_t eligible_source_pages;
	uint64_t required_source_pages;
	uint64_t shortfall_pages;
};

/* Page-table bound components for hibernate_table_page_bound(). */
#define HIBERNATE_ARENA_PT_LEAF_BASE_PAGES   UINT64_C(2048)
#define HIBERNATE_ARENA_PT_LEAF_STEP_PAGES   UINT64_C(512)
#define HIBERNATE_ARENA_PT_PD_BASE_PAGES     UINT64_C(128)
#define HIBERNATE_ARENA_PT_PD_STEP_PAGES     UINT64_C(1)
#define HIBERNATE_ARENA_COPY_RUN_BYTES	     UINT64_C(32)
#define HIBERNATE_ARENA_SOURCE_VECTOR_MEMORY_STEP (UINT64_C(1) << 30)
int hibernate_capacity_check(const struct hibernate_capacity_budget *b,
    struct hibernate_capacity_result *r);
int hibernate_reclaim_target(const struct hibernate_capacity_budget *,
    uint64_t, uint64_t, uint64_t *, uint64_t *);

int hibernate_table_page_bound(uint64_t dumpable_bytes, vm_paddr_t maxpa,
    uint64_t destination_pages, uint64_t run_count, uint64_t *pages_out);

bool hibernate_dst_interval_contains(const vm_paddr_t *, size_t, vm_paddr_t);
bool hibernate_dst_page_agrees(const vm_paddr_t *, size_t, const vm_paddr_t *,
    size_t, size_t *, vm_paddr_t, vm_paddr_t, vm_paddr_t);
int hibernate_writer_plan_assemble(struct hibernate_writer_plan *,
    const struct hibernate_cb *, const struct hibernate_pcb *);
int hibernate_writer_plan_interval_next(struct hibernate_writer_plan *,
    struct hibernate_image_interval *);
int hibernate_save_workspace_size(size_t, size_t *, size_t *);
int hibernate_writer_run_capacity(uint64_t dumpable_pages, size_t avail_count,
    size_t *capacity, size_t *bytes);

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
	bool hea_valid;
	bool hea_claimed;
};

struct hibernate_arena_sizing {
	uint64_t has_memory_steps;
	uint64_t has_private_pd_pages;
	uint64_t has_private_leaf_pages;
	uint64_t has_private_page_tables;
	uint64_t has_identity_map_pages;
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

/*
 * Every memory-, destination-, and run-count-sized transition table
 * lives in destination-disjoint staging pages.  The arena contains
 * only the fixed header, trampoline, stack, private PML4, identity-map backing,
 * handoff record, aux-descriptor space, alignment allowance, and bounded
 * slack.  Save and restore therefore derive the same 212,992-byte arena for
 * every supported memory size.
 */
#define HIBERNATE_ARENA_ALIGNMENT	     UINT64_C(4096)
#define HIBERNATE_ARENA_REQUIRED_BYTES	     UINT64_C(212992)
#define HIBERNATE_ARENA_HEADER_BYTES HIBERNATE_ARENA_ALIGNMENT
#define HIBERNATE_ARENA_TRAMPOLINE_PAGES     UINT64_C(3)
#define HIBERNATE_ARENA_TRAMPOLINE_BYTES \
	(HIBERNATE_ARENA_TRAMPOLINE_PAGES * HIBERNATE_ARENA_ALIGNMENT)
#define HIBERNATE_ARENA_STACK_BYTES	     UINT64_C(65536)
#define HIBERNATE_ARENA_HANDOFF_BYTES	     UINT64_C(4096)
#define HIBERNATE_ARENA_AUX_DESCRIPTOR_MAX   UINT64_C(64)
#define HIBERNATE_ARENA_AUX_DESCRIPTOR_BYTES UINT64_C(16)
#define HIBERNATE_ARENA_PT_PML4_PAGES	     UINT64_C(1)
/*
 * Save-side staging-table bound constants.  Lower-level private page
 * tables live in staging.  The fixed margins cover firmware holes,
 * range edges, and the non-identity landing page.
 */
#define HIBERNATE_ARENA_OBJECT_ALIGNMENTS    UINT64_C(7)
#define HIBERNATE_ARENA_BOUNDED_SLACK_BYTES  UINT64_C(65536)
#define HIBERNATE_ARENA_POLICY_DEFAULT_BYTES (UINT64_C(2) * 1024 * 1024 * 1024)
#define HIBERNATE_ARENA_PHYS_LIMIT	     UINT64_C(0x100000000)

/*
 * The 1 GiB step bounds the save-side staging tables.  No arena
 * component grows with memory size.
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

_Static_assert(sizeof(struct hibernate_arena_header) ==
	HIBERNATE_ARENA_HEADER_ENCODED_SIZE,
    "arena header size");
_Static_assert(_Alignof(struct hibernate_arena_header) ==
	HIBERNATE_ARENA_HEADER_ALIGNMENT,
    "arena header native alignment");

#define HIBERNATE_ARENA_HEADER_OFF_MAGIC		   0x00
#define HIBERNATE_ARENA_HEADER_OFF_VERSION		   0x08
#define HIBERNATE_ARENA_HEADER_OFF_HEADER_SIZE		   0x0c
#define HIBERNATE_ARENA_HEADER_OFF_ARENA_PA		   0x10
#define HIBERNATE_ARENA_HEADER_OFF_ARENA_SIZE		   0x18
#define HIBERNATE_ARENA_HEADER_OFF_PRIVATE_CR3_PA	   0x20
#define HIBERNATE_ARENA_HEADER_OFF_SAVED_CR3_PA		   0x28
#define HIBERNATE_ARENA_HEADER_OFF_TRAMPOLINE_PA	   0x30
#define HIBERNATE_ARENA_HEADER_OFF_TRAMPOLINE_IDENTITY_VA 0x38
#define HIBERNATE_ARENA_HEADER_OFF_ARENA_STACK_PA	   0x48
#define HIBERNATE_ARENA_HEADER_OFF_ARENA_STACK_SIZE	   0x50
#define HIBERNATE_ARENA_HEADER_OFF_SOURCE_VECTOR_PA	   0x58
#define HIBERNATE_ARENA_HEADER_OFF_FIRST_DESTINATION_PA  0x60
#define HIBERNATE_ARENA_HEADER_OFF_DESTINATION_PAGE_COUNT 0x68
#define HIBERNATE_ARENA_HEADER_OFF_ITERATOR_PA		   0x70
#define HIBERNATE_ARENA_HEADER_OFF_HANDOFF_RECORD_PA	   0x78
#define HIBERNATE_ARENA_HEADER_OFF_RESTORE_KERNEL_VA	   0x90
#define HIBERNATE_ARENA_HEADER_OFF_SAVED_CR0		   0x98
#define HIBERNATE_ARENA_HEADER_OFF_SAVED_CR4		   0xa0
#define HIBERNATE_ARENA_HEADER_OFF_SAVED_EFER		   0xa8
#define HIBERNATE_ARENA_HEADER_OFF_SAVED_PAT		   0xb0
#define HIBERNATE_ARENA_HEADER_OFF_SAVED_XCR0		   0xb8
#define HIBERNATE_ARENA_HEADER_OFF_GDTR			   0xc0
#define HIBERNATE_ARENA_HEADER_OFF_IDTR			   0xca
#define HIBERNATE_ARENA_HEADER_OFF_HANDOFF_LENGTH	   0xd4
#define HIBERNATE_ARENA_HEADER_OFF_TERMINAL_FLAGS	   0xe0
#define HIBERNATE_ARENA_HEADER_OFF_SAVED_ENTRY_RSP	   0xe8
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

#define HIBERNATE_HANDOFF_MAGIC UINT64_C(0x484f444e4148424e)
#define HIBERNATE_HANDOFF_VERSION 1
#define HIBERNATE_HANDOFF_ENCODED_SIZE (SPECNAMELEN + 65)
_Static_assert(sizeof(struct hibernate_handoff_record) ==
	HIBERNATE_HANDOFF_ENCODED_SIZE,
    "struct hibernate_handoff_record must match the packed handoff wire size");

#define HIBERNATE_ARENA_IDENTITY_PML4_PAGES UINT64_C(1)
#define HIBERNATE_ARENA_IDENTITY_PDPT_PAGES UINT64_C(1)
#define HIBERNATE_ARENA_IDENTITY_PD_PAGES   UINT64_C(4)
#define HIBERNATE_ARENA_IDENTITY_MAP_PAGES                                 \
	(HIBERNATE_ARENA_IDENTITY_PML4_PAGES +                             \
	    HIBERNATE_ARENA_IDENTITY_PDPT_PAGES +                          \
	    HIBERNATE_ARENA_IDENTITY_PD_PAGES)
#define HIBERNATE_ARENA_IDENTITY_MAP_BYTES \
	(HIBERNATE_ARENA_IDENTITY_MAP_PAGES * HIBERNATE_ARENA_ALIGNMENT)
#define HIB_FOOTPRINT_DEFAULT		0UL
#define	HIB_FOOTPRINT_MAX		16777216UL
#define	HIB_FRAG_PCT			25UL
#define	HIB_FRAG_DIV			100UL
#define	HIB_MAXPHYS_BYTES		131072UL	/* 128 KiB */
#define	HIB_SCRATCH_STACK_BYTES		65536UL		/* 64 KiB */
#define	HIB_RESERVATION_RECORD_BYTES	16UL		/* amd64 LP64 */
#define	HIBERNATE_READ_BATCH_PAGES	256
_Static_assert(HIBERNATE_READ_BATCH_PAGES * HIB_PAGE_SIZE == 1048576,
    "hibernate read batch must be 1 MiB");
int hibernate_arena_required(uint64_t memory_bytes,
    struct hibernate_arena_sizing *sizing);
int hibernate_arena_layout_sizing(uint64_t arena_size,
    struct hibernate_arena_sizing *sizing);
int hibernate_arena_split_pairs(const vm_paddr_t *input, size_t input_count,
    vm_paddr_t arena_start, vm_paddr_t arena_end, vm_paddr_t *output,
    size_t output_capacity, size_t *output_count);

int hibernate_arena_header_encode(uint8_t *, size_t,
    const struct hibernate_arena_header *);
int hibernate_handoff_record_encode(uint8_t *, size_t,
    const struct hibernate_handoff_record *);
extern struct hibernate_handoff_record hibernate_saved_handoff;
/*
 * Pure arithmetic helpers compiled in both kernel and userland modes.
 */
int hibernate_boot_occupancy_compute(uint64_t dumpable_pages,
    uint64_t arena_pages, uint64_t free_queue_pages,
    uint64_t *occupancy_pages_out);
int hibernate_restore_footprint_compute(uint64_t destination_union_pages,
    uint64_t occupancy_pages, uint64_t free_target_pages,
    uint64_t *derived_pages_out);

bool hibernate_pa_pairs_valid(const vm_paddr_t *, size_t);
int hibernate_pa_pairs_bytes(const vm_paddr_t *, size_t, uint64_t *);
bool hibernate_pa_pairs_contains(const vm_paddr_t *, size_t, vm_paddr_t,
    vm_paddr_t);

/*
 * Save-side write staging bound.  This is a pure write-batching
 * granularity for writes against the ABI 1 image provider; it is
 * never encoded on disk.
 */
#define HIBERNATE_WRITE_CHUNK_MAX     65536
#ifdef _KERNEL
/*
 * Kernel-only hibernate state.  The provider identity names the
 * configured swap provider; the configuration is read once from the
 * kern.hibernate.* tunables.
 */

struct hibernate_provider_id {
	char name[SPECNAMELEN];
	uint64_t media_size;
};

struct hibernate_config {
	char hc_name[SPECNAMELEN];
	unsigned int hc_wait_ms;
	bool hc_enabled;
};

int hibernate_config_get(struct hibernate_config *config);

/*
 * hibernate_restore_footprint_derive: compute the minimum restore-kernel
 * footprint in pages from destination_union_pages and occupancy_pages,
 * delegating to hibernate_restore_footprint_compute() with the live
 * free-page target.
 * Returns 0 on success with *derived_pages_out set; EOVERFLOW on overflow;
 * ENOMEM if the result exceeds HIB_FOOTPRINT_MAX.
 */
int hibernate_restore_footprint_derive(uint64_t destination_union_pages,
    uint64_t occupancy_pages, uint64_t *derived_pages_out);
void hibernate_boot_occupancy_sample(void);

struct g_consumer;
struct hibernate_staging;

enum hibernate_marker_owned {
	HM_OWNED_NONE,
	HM_OWNED_PENDING,
	HM_OWNED_CONSUMING
};

#define	HIBERNATE_QS_BSP	0x02
struct hibernate_qstate {
	register_t qs_rflags;
	uint32_t qs_stages;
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
	 * union encoded by the RUNS payload object.  The view is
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
	uint8_t *ha_runs_raw;		/* Exact encoded RUNS bytes (owned). */
	uint64_t ha_runs_raw_length;	/* Encoded RUNS byte count. */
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
		.ha_runs_raw = NULL,                             \
		.ha_runs_raw_length = 0,                         \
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

int hibernate_owner_publish(const struct hibernate_provider_id *id);
void hibernate_owner_deactivate(const struct hibernate_provider_id *id);
void hibernate_probe_begin(void);
void hibernate_probe_complete(void);
bool hibernate_probe_active(void);
void g_hibernate_mountroot_check(void);

/*
 * hibernate_reclaim_clean: drop clean file-backed pages from the mounts
 * suspend_all_fs() suspended and drain the free UMA caches, so the save
 * destination set is the non-reclaimable live set only.  Called from the
 * S4 save path after suspend_all_fs() and before the snapshot.  Returns 0
 * on success or an errno from a fail point.
 */
int hibernate_reclaim_clean(void);

bool hibernate_provider_conflicts(const struct hibernate_provider_id *id);
int hibernate_extent_hold(const struct hibernate_provider_id *id,
    uint64_t offset, uint64_t length);
void hibernate_extent_release(const struct hibernate_provider_id *id);

int hibernate_probe(struct hibernate_attempt *ha);

int hibernate_resume_attempt(struct hibernate_attempt *ha);
int hibernate_resume_complete(struct hibernate_attempt *ha);
int hibernate_handoff_pull(struct hibernate_attempt *ha);
void hibernate_attempt_cleanup(struct hibernate_attempt *ha);

struct hibernate_xsave_terminal;
struct vm_phys_reservation;

/*
 * Preallocated save-side workspace.  The ACPI save path owns every
 * pointed-to allocation and creates it before entering the
 * no-allocation window; provider code borrows the completed
 * workspace only for the ordered image transaction.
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
	vm_paddr_t *hww_free_scratch;
	size_t hww_free_scratch_capacity;
	vm_paddr_t *hww_destination_intervals;
	size_t hww_destination_capacity;
	uint8_t *hww_io_buffer;
	size_t hww_io_capacity;

	/*
	 * Transient per-save state, never encoded in ABI 1.  The digest and
	 * changed-slot tables each contain one uint64_t per physmem page,
	 * for 16 bytes per page in total.  The seeds are freshly drawn for
	 * each save.
	 */
	uint64_t *hww_digest;
	uint64_t *hww_changed_slot;
	uint64_t hww_changed_count;
	uint64_t hww_wrote_ahead_pages;
	uint64_t hww_pdwakeups_baseline;
	uint32_t hww_seed0;
	uint32_t hww_seed1;
	bool hww_digest_force_changed;

	uint32_t hww_crc32c;
	bool hww_image_committed;
};

enum hibernate_snapshot_refusal {
	HIB_SNAPSHOT_REFUSAL_NONE,
	HIB_SNAPSHOT_REFUSAL_RESTORE_STAGING,
	HIB_SNAPSHOT_REFUSAL_PROVIDER_CAPACITY,
	HIB_SNAPSHOT_REFUSAL_RESERVATION_SHORT,
	HIB_SNAPSHOT_REFUSAL_CHANGED_STAGING,
};

enum hibernate_snapshot_prepare_stage {
	HIB_SNAPSHOT_PREPARE_PUBLISH,
	HIB_SNAPSHOT_PREPARE_RECLAIM,
	HIB_SNAPSHOT_PREPARE_RESERVE,
	HIB_SNAPSHOT_PREPARE_PLAN,
	HIB_SNAPSHOT_PREPARE_ADMISSION,
	HIB_SNAPSHOT_PREPARE_PROVIDER,
	HIB_SNAPSHOT_PREPARE_WRITE_AHEAD,
	HIB_SNAPSHOT_PREPARE_MARKER_CLEAR,
	HIB_SNAPSHOT_PREPARE_MARKER_FLUSH,
};

struct hibernate_snapshot_stats {
	u_long hss_reserved;	/* Pages reserved before device suspend. */
	u_long hss_destination; /* Plan D, in pages. */
	u_long hss_changed;	/* Pages changed after snapshot preparation. */
	u_long hss_released;	/* Reservation records released after S3. */
	u_long hss_free;	/* Free pages after the release hook. */
	u_long hss_runs;	/* Destination interval count. */
	uint64_t hss_pdwakeups;	/* Page-daemon wakeups since preparation. */
	u_long hss_footprint;	/* Restore footprint, in pages. */
	u_long hss_tables;	/* Transition tables, in pages. */
	u_long hss_physmem;	/* Capacity-check physmem, in pages. */
	u_long hss_shortfall;	/* Restore-staging shortfall, in pages. */
	u_long hss_reservation_free;
	u_long hss_reservation_margin;
	u_long hss_reservation_want;
	u_long hss_reservation_captured;
	uint64_t hss_image_length;
	int hss_reservation_domain;
	enum hibernate_snapshot_refusal hss_refusal;
	enum hibernate_snapshot_prepare_stage hss_prepare_stage;
	int hss_error;		/* Recorded snapshot error. */
};

int hibernate_marker_clear_flush(struct hibernate_attempt *);
int hibernate_snapshot_prepare_write_ahead(void);
int hibernate_snapshot_copy(void);
int hibernate_snapshot_release(int sleep_result);
int hibernate_machdep_prepare(struct hibernate_attempt *ha);
void hibernate_machdep_enter(void) __dead2;
int hibernate_quiesce(struct hibernate_attempt *ha);
int hibernate_quiesce_rollback(struct hibernate_attempt *ha);
int hibernate_stop_cpus(cpuset_t target, cpuset_t *acknowledged);
int hibernate_restart_cpus(cpuset_t acknowledged);
int hibernate_init_aps(cpuset_t acknowledged);
int hibernate_payload_read(struct hibernate_attempt *ha, uint32_t *crc_out);
int hibernate_image_crc32c_verify(struct hibernate_attempt *ha, uint32_t crc);
int hibernate_md_table_pages(const struct hibernate_attempt *,
    const vm_paddr_t *, uint64_t, uint64_t, uint64_t *);
int hibernate_staging_transition_pages(const vm_paddr_t *, uint64_t,
    const vm_paddr_t *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
    const vm_paddr_t **, uint64_t *, const vm_paddr_t **, uint64_t *,
    const vm_paddr_t **, uint64_t *, const vm_paddr_t **, uint64_t *);
struct hibernate_save_cb;
struct hibernate_save_pcb;
int hibernate_snapshot_prepare(struct hibernate_attempt *ha,
    struct vm_phys_reservation *res, struct hibernate_writer_workspace *ws,
    struct hibernate_save_cb *hcb, struct hibernate_save_pcb *hpcb);
int hibernate_snapshot_pci_inventory_collect(void);
void hibernate_snapshot_reset(void);
void hibernate_snapshot_stats_get(struct hibernate_snapshot_stats *stats);
int hibernate_save_hcb_create(uint64_t hardware_signature,
    struct hibernate_save_cb **out);
void hibernate_save_hcb_free(struct hibernate_save_cb *hcb);
int hibernate_footprint_check(void);
int hibernate_image_write(struct hibernate_attempt *ha);
int hibernate_save_consumer_acquire(struct hibernate_attempt *ha);
void hibernate_save_consumer_complete(struct hibernate_attempt *ha,
    bool consumed);
void hibernate_save_consumer_release(struct hibernate_attempt *ha);
void hibernate_provider_release(struct hibernate_attempt *ha);
int hibernate_provider_read(struct hibernate_attempt *ha, uint64_t offset,
    void *buf, size_t length);
int hibernate_arena_normalize(const struct hibernate_arena_interval *input,
    size_t input_count, struct hibernate_arena_interval *output,
    size_t output_capacity, size_t *output_count);
int hibernate_arena_exclude_live(struct hibernate_arena_interval *intervals,
    size_t *count, size_t capacity, vm_paddr_t start, vm_paddr_t end);
int hibernate_arena_select(const struct hibernate_arena_interval *intervals,
    size_t count, uint64_t policy_bound, uint64_t memory_bytes, vm_paddr_t *pa,
    vm_size_t *size);
void hibernate_arena_unavailable(int error);
const char *hibernate_arena_refusal(void);
void hibernate_arena_reset(void);
int hibernate_arena_reserve(vm_paddr_t pa, vm_size_t size);
int hibernate_arena_sample_pages(uint64_t *pages_out);
int hibernate_arena_claim(struct hibernate_attempt *ha);
void hibernate_arena_release(struct hibernate_attempt *ha);
#define HIBERNATE_REFUSAL_STAGE_PROBE 0
void hibernate_refusal_print(int, int, const char *);
#endif /* _KERNEL */
#endif /* !_SYS_HIBERNATE_H_ */
