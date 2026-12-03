/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 The FreeBSD Foundation
 *
 * This software was developed by Olivier Certner <olce@FreeBSD.org> at Kumacom
 * SARL under sponsorship from the FreeBSD Foundation.
 */

#include <machine/asmacros.h>
#include <machine/specialreg.h>
#include "assym.inc"

	.text

/*
 * Page-aligned image-tree landing.  The first instruction installs hp_cr3;
 * recover the saved PCB and stack before making the first call.
 */
	.p2align 12
ENTRY(hibernate_restore_kernel)
	movq	%r8, %cr3
	movq	susppcbs(%rip), %rax
	movq	(%rax), %r12
	movq	PCB_RSP(%r12), %rsp
	leaq	PCB_GDT(%r12), %rdi
	call	lgdt
	movq	%r12, %rdi
	call	resumectx
END(hibernate_restore_kernel)

	.section .note.GNU-stack,"",%progbits
