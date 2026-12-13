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
#endif /* !_SYS_HIBERNATE_H_ */
