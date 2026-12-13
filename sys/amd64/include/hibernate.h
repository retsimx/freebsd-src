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


#endif /* _MACHINE_HIBERNATE_H */
