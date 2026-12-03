/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Lewis Lakerink
 */

/*
 * hibernate_tramp_entry is the no-return RESTORE transition.  It switches to
 * the arena stack and private CR3, copies every declared destination page,
 * restores the staged XSAVE object, flushes global translations by toggling
 * CR4.PGE off and back to its validated value, then jumps directly to the
 * recorded landing VA.  The landing's first instruction installs the image
 * hp_cr3 carried in %r8.
 *
 * Prepare has already validated every header field and mapping used here.
 * No C code runs after the first destructive write; later failures are
 * terminal.
 */

#include <machine/asmacros.h>
#include <machine/specialreg.h>

#include "assym.inc"

/*
 * Local layout constants for one coalesced destination-run-table entry
 * (design S5.4: "{dest_pa, page_count}" pairs).  Not struct-offset ASSYM()
 * values because the run table has no C struct type -- it is a flat,
 * fixed-stride array built directly by hibernate_machdep_prepare().  The
 * stride tracks HIBERNATE_ARENA_COPY_RUN_BYTES in sys/sys/hibernate.h
 * (currently 32); the two 8-byte fields below account for the first 16 of
 * those bytes, the remainder being canary/reserved padding this file never
 * reads.
 */
	.set	HACR_DEST_PA, 0
	.set	HACR_PAGE_COUNT, 8
	.set	HACR_ENTRY_SIZE, 32

/* One 4 KiB page expressed as a qword count, for the per-page "rep movsq". */
	.set	HIBERNATE_TRAMP_PAGE_QWORDS, 512

	.text

ENTRY(hibernate_tramp_entry)
	/*
	 * %rdi = const struct hibernate_arena_header * (identity VA == PA).
	 * %rsi = validated staged XSAVE identity address.  Preserve it in
	 * %r9 while the destructive copy loop uses %rsi as source scratch.
	 * Dedicate %rbp to the header pointer for the whole private-CR3
	 * phase; never repurposed, never read again past step 7.
	 */
	movq	%rdi, %rbp
	movq	%rsi, %r9

	/*
	 * Step 1: switch onto the arena stack.  Nothing on the incoming
	 * C/thread stack is referenced again after this point.
	 */
	movq	HAH_ARENA_STACK_PA(%rbp), %rsp
	addq	HAH_ARENA_STACK_SIZE(%rbp), %rsp

	/*
	 * Step 2: load private CR3.  This is the FIRST CR3 load (switches
	 * INTO the arena-private domain); terminal step 2 below performs the
	 * SECOND, saved-domain CR3 load.
	 */
	movq	HAH_PRIVATE_CR3_PA(%rbp), %rax
	movq	%rax, %cr3

	/*
	 * Step 3: destructive copy loop (design S5.4).  RESTORE begins at the
	 * first write below.
	 *
	 *	%rax = run-table cursor (next run-table entry to read)
	 *	%r9  = validated staged XSAVE identity address (preserved from
	 *	       entry and not touched until step 4 consumes it)
	 *	%r10 = source-vector cursor (next source-PA entry to read)
	 *	%r12 = total pages remaining across all runs
	 *	%rdi = current destination PA (reloaded per run; auto-advances
	 *	       across pages within a run via "rep movsq")
	 *	%rdx = pages remaining in the current run
	 *	%rsi = current source PA (reloaded every page)
	 *	%rcx = per-page qword count for "rep movsq" (reloaded every
	 *	       page, since "rep" always leaves it at zero)
	 */
	movq	HAH_ITERATOR_PA(%rbp), %rax
	movq	HAH_SOURCE_VECTOR_PA(%rbp), %r10
	movq	HAH_DESTINATION_PAGE_COUNT(%rbp), %r12
	testq	%r12, %r12
	jz	.Lhibernate_tramp_copy_done

.Lhibernate_tramp_run_loop:
	movq	HACR_DEST_PA(%rax), %rdi
	movq	HACR_PAGE_COUNT(%rax), %rdx
	addq	$HACR_ENTRY_SIZE, %rax

.Lhibernate_tramp_page_loop:
	movq	(%r10), %rsi
	addq	$8, %r10
	movl	$HIBERNATE_TRAMP_PAGE_QWORDS, %ecx
	rep	movsq
	decq	%r12
	decq	%rdx
	jnz	.Lhibernate_tramp_page_loop
	testq	%r12, %r12
	jnz	.Lhibernate_tramp_run_loop

.Lhibernate_tramp_copy_done:
	/*
	 * Step 4: XRSTOR64 the separately staged, prepare-validated XSAVE
	 * object.  Restore its internal-ABI address to %rsi after the copy loop
	 * has finished using that register.  All-ones request mask: XRSTOR only
	 * restores components the area's own XSTATE_BV marks present.
	 */
	movq	%r9, %rsi
	movl	$0xffffffff, %eax
	movl	$0xffffffff, %edx
	xrstor64	(%rsi)

	movq	%cr4, %rax
	xorq	$CR4_PGE, %rax
	movq	%rax, %cr4
	xorq	$CR4_PGE, %rax
	movq	%rax, %cr4
	movq	HAH_SAVED_CR3_PA(%rbp), %r8
	movq	HAH_RESTORE_KERNEL_VA(%rbp), %rax
	jmp	*%rax

	/*
	 * hibernate_tramp_end bounds the position-independent object C copies
	 * into the arena.  It is exported so hibernate_machdep_prepare() can
	 * size the copy from the real linked extent instead of assuming it,
	 * and refuse if the extent ever exceeds the reserved arena component.
	 */
	.globl	hibernate_tramp_end
hibernate_tramp_end:
END(hibernate_tramp_entry)

	.section .note.GNU-stack,"",%progbits
