/*
 * Copyright (c) 2026 The FreeBSD Foundation
 * Copyright (c) 2026 Lewis Lakerink <lewis@retsim.com>
 * Copyright (c) 2026 Swinburne University of Technology
 *
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Portions of this software were developed by Konstantin Belousov
 * <kib@FreeBSD.org>, and Olivier Certner <olce@FreeBSD.org> at Kumacom
 * SARL, under sponsorship from the FreeBSD Foundation.
 */

#ifndef _MACHINE_HIBERNATE_H
#define _MACHINE_HIBERNATE_H

#include <sys/types.h>
#include <sys/_stdint.h>
#include <sys/hibernate.h>

/*
 * Native save control block header.  This is a host-order in-memory
 * object consumed by the amd64 save path, not an ABI 1 wire object.
 */
struct hibernate_save_cb {
	uint64_t hc_version;	/* Version number. */
	/* ACPI FACS signature in the lower 32 bits. 0 if not filled. */
	uint64_t hc_hardware_signature;
};

/*
 * Native amd64 context used to populate the ABI 1 PCB.
 */
struct hibernate_save_pcb {
	uint64_t cr0;
	uint64_t cr3;		/* Kernel page table root. */
	uint64_t cr4;
	uint64_t rsp;		/* Stack for the entry point */
	uint64_t rip;		/* Entry point. */
	uint64_t r12;		/* Parameter for the entry point. */
};

#ifdef _KERNEL

/*
 * ABI 1 amd64 XSAVE policy and the consumed terminal descriptor.
 * The coordinator constructs and publishes this validated tuple.
 */
#define HIBERNATE_AMD64_XSAVE_ALIGNMENT		64U

struct hibernate_xsave_terminal {
	const void *hxt_staged_address;
	uint64_t hxt_length;
	uint64_t hxt_enabled_mask;
	uint32_t hxt_format;
};

/*
 * Live amd64 XSAVE fact collection and canonical PCB population.
 * hibernate_amd64_xsave_collect() validates the live XCR0 against
 * HIBERNATE_XCR0_SUPPORTED_MASK (fail closed on any unsupported or
 * inconsistent bit), derives the exact standard-format extent via
 * hibernate_xsave_extent() fed by live CPUID leaf 0xD facts, and
 * captures the complete non-compacted XSAVE image into the caller's
 * aligned preallocated buffer.  No allocation occurs.
 */
/* Page-aligned landing in hibernate_switch.S; does not return. */
void hibernate_restore_kernel(void) __dead2;

int hibernate_amd64_xsave_collect(void *buf, size_t buf_capacity,
    struct hibernate_xsave_terminal *out);

/*
 * hibernate_amd64_pcb_populate: populate every host-order canonical
 * PCB field from the saved machine context, the live control/MSR/
 * descriptor-table state, and the captured XSAVE terminal
 * descriptor.  Does not encode; the caller passes the PCB to
 * hibernate_pcb_encode().
 */
int hibernate_amd64_pcb_populate(const struct hibernate_save_pcb *hpcb,
    const struct hibernate_xsave_terminal *xt, struct hibernate_pcb *pcb);
int hibernate_md_platform_check(const char **reason);
int hibernate_amd64_cpu_validate(const struct hibernate_pcb *pcb,
    bool *refuse_la57, bool *refuse_mtrr);
struct hibernate_md_run;
struct hibernate_md_arena_layout;

int hibernate_setup_identity_map(vm_paddr_t identity_map_pa);
int hibernate_md_arena_layout_compute(const struct hibernate_attempt *ha,
    struct hibernate_md_arena_layout *out);
int hibernate_md_build_run_table(struct hibernate_attempt *ha,
    const vm_paddr_t *run_pages, uint64_t run_page_count,
    struct hibernate_md_run **runs_out, uint64_t *run_count_out);
int hibernate_md_source_validate(const struct hibernate_md_run *runs,
    uint64_t run_count, const vm_paddr_t *vector, uint64_t vector_count,
    vm_paddr_t *scratch, const struct hibernate_attempt *ha,
    vm_paddr_t arena_start, vm_paddr_t arena_end);
int hibernate_md_private_tree_build(struct hibernate_attempt *ha,
    const struct hibernate_md_arena_layout *layout,
    const struct hibernate_md_run *runs, uint64_t run_count,
    const vm_paddr_t *vector, uint64_t vector_count,
    const vm_paddr_t *vector_pages, uint64_t vector_page_count,
    const vm_paddr_t *run_pages, uint64_t run_page_count,
    const vm_paddr_t *table_pages, uint64_t table_page_count,
    vm_paddr_t *private_cr3_out);
#endif /* _KERNEL */
#endif /* _MACHINE_HIBERNATE_H */
