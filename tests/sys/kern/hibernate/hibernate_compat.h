/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Lewis Lakerink
 *
 * Narrow portability seam for compiling kern/kern_hibernate.c outside
 * the kernel (ATF tests, offline tools).  No layout or validation
 * policy lives here; only the minimum stub definitions needed to satisfy
 * the compiler.
 *
 * Include this file BEFORE any sys/ headers when building in userland.
 */

#ifndef _HIBERNATE_COMPAT_H_
#define _HIBERNATE_COMPAT_H_

/*
 * Prevent kernel-only headers from being included.
 * kern_hibernate.c includes <sys/systm.h> which is kernel-only.
 * We define _KERNEL_UT (userland translation) guard and provide
 * the minimal stubs sys/systm.h would otherwise supply.
 *
 * Strategy: define _KERNEL before any sys/ include so that
 * sys/param.h and sys/types.h do the right thing for the codec
 * primitives (le64dec, le32dec, le16dec, __builtin_*, bool), then
 * intercept <sys/systm.h> with a no-op via a -include or by
 * replacing it here before kern_hibernate.c is compiled.
 *
 * We use a simpler approach: the Makefile passes
 *   -D_HIBERNATE_USERLAND_BUILD
 * and kern_hibernate.c has a conditional include block that
 * substitutes userland headers when that macro is defined.
 *
 * This file is included by the Makefile via CFLAGS+= -include.
 * It must be idempotent and self-contained.
 */

#ifndef _HIBERNATE_USERLAND_BUILD
#define _HIBERNATE_USERLAND_BUILD
#endif

/*
 * Pull in the standard userland headers that cover everything
 * kern_hibernate.c needs outside the kernel:
 *   - stdint.h    : uint8_t, uint16_t, uint32_t, uint64_t, UINT32_C
 *   - stdbool.h   : bool, true, false
 *   - stddef.h    : size_t, NULL
 *   - string.h    : memcpy/memset (for __builtin_memcpy/__builtin_memset)
 *   - stdlib.h    : calloc/free (hib_malloc()/hib_free() userland
 *                   branch) and qsort (hib_vm_paddr_cmp() consumers)
 *   - sys/endian.h: le64dec, le32dec, le16dec (available in userland)
 *   - errno.h     : EINVAL, EOVERFLOW, ENOENT, E2BIG, ENOTSUP
 */
#include <sys/endian.h>

#ifndef le32toh
#define	le32toh(x)	le32dec(&(uint32_t){ (x) })
#endif

/*
 * Host tests include the authoritative libkern hash sources through
 * kern_hibernate.c.  Their FreeBSD headers are redundant here: the host
 * standard headers and endian shim below provide the required declarations.
 */
#define	_SYS_HASH_H_
#define	_SYS_STDINT_H_
#define	_MACHINE_ENDIAN_H_

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * sys/param.h is safe in userland (it guards _KERNEL-only sections).
 * sys/types.h is also safe.  Include them so that the codec source's
 * own #include <sys/param.h> is a no-op (include guard).
 */
#include <sys/types.h>
#include <sys/param.h>

#ifndef _SBINTIME_T_DECLARED
typedef int64_t sbintime_t;
#define	_SBINTIME_T_DECLARED
#endif

/*
 * Provide the ELF constants that kern_hibernate.c references from
 * <sys/elf64.h> and <sys/elf_common.h>.  In userland those headers
 * are available as <sys/elf64.h> and <sys/elf_common.h> but some
 * constants are gated on _KERNEL.  Define only what kern_hibernate.c
 * actually uses.
 */
#include <sys/elf64.h>
#include <sys/elf_common.h>

#ifndef DEV_BSIZE
#define DEV_BSIZE 512
#endif

#ifndef EOPNOTSUPP
#define EOPNOTSUPP ENOTSUP
#endif

#ifndef CR4_PCIDE
#define	CR4_PCIDE	0x00020000
#endif

struct dumperinfo;

typedef int dumper_t(void *_priv, void *_virtual, off_t _offset,
    size_t _length);

struct dumperinfo {
	dumper_t *dumper;
	void *priv;
	u_int blocksize;
	off_t mediaoffset;
	off_t mediasize;
};

/*
 * Minimal VM declarations used by the production writer-run builder and
 * verifier.  Kernel builds obtain the authoritative declarations from
 * <vm/vm_page.h> and <vm/vm_phys.h>; these test-only shapes exist solely
 * for the userland translation.
 */
struct vm_page {
	vm_paddr_t phys_addr;
};
typedef struct vm_page *vm_page_t;

#define VM_PAGE_TO_PHYS(m) ((m)->phys_addr)

struct vm_phys_reservation_page {
	vm_page_t vrp_page;
	int vrp_pool;
	int vrp_domain;
};

struct vm_phys_reservation {
	struct vm_phys_reservation_page *vr_pages;
	u_long vr_capacity;
	u_long vr_count;
};

struct vm_phys_seg {
	vm_paddr_t start;
	vm_paddr_t end;
};

extern struct vm_phys_seg vm_phys_segs[];
extern int vm_phys_nsegs;

/*
 * Test-only bound for synthetic dump_avail[] fixtures.  The kernel's
 * PHYS_AVAIL_COUNT from <vm/vm_param.h> remains authoritative.
 */
#ifndef PHYS_AVAIL_COUNT
#define PHYS_AVAIL_COUNT 128
#endif
#ifndef MAXMEMDOM
#define MAXMEMDOM 1
#endif
extern vm_paddr_t dump_avail[PHYS_AVAIL_COUNT];

/* ELFCLASS64 / ELFDATA2LSB / EV_CURRENT are always exposed. */
/* ET_FREEBSD_HIBERNATE_IMAGE and PT_FREEBSD_HIBERNATE_* are in elf_common.h. */

#include <sys/gsb_crc32.h>
#include <sys/hibernate.h>

#ifdef _HIBERNATE_USERLAND_BUILD
/*
 * TEST-ONLY resume-stage names and seams.  These declarations
 * live in the force-included compatibility header so production-source host
 * tests can drive kernel-only dependencies without adding a kernel ABI.
 */
enum hibernate_resume_stage {
	HIB_RESUME_PROBE = 0,
	HIB_RESUME_READ_METADATA,
	HIB_RESUME_VALIDATE,
	HIB_RESUME_ALLOCATE,
	HIB_RESUME_READ_PAYLOAD,
	HIB_RESUME_VERIFY,
	HIB_RESUME_MD_PREPARE,
	HIB_RESUME_CONSUMING,
	HIB_RESUME_QUIESCE,
	HIB_RESUME_STOP_CPUS,
	HIB_RESUME_RESTORE,
	HIB_RESUME_ENTER_SAVED,
	HIB_RESUME_STAGE_COUNT
};

extern volatile enum hibernate_resume_stage
    hibernate_resume_stage_log[HIB_RESUME_STAGE_COUNT];
extern volatile size_t hibernate_resume_stage_log_length;
extern int (*hibernate_test_probe_fn)(struct hibernate_attempt *);
extern void (*hibernate_test_provider_release_fn)(struct hibernate_attempt *);
extern int (*hibernate_test_quiesce_rollback_fn)(struct hibernate_attempt *);
extern int (*hibernate_test_restart_cpus_fn)(cpuset_t);
extern int (*hibernate_test_amd64_cpu_validate)(const struct hibernate_pcb *,
    bool *, bool *);
extern uint64_t hibernate_test_facs_signature;

/*
 * TEST-ONLY seams.  hibernate_test_provider_read_fn stands in for
 * hibernate_provider_read() (geom_hibernate.c, kernel-only); NULL means
 * "not wired", matching hibernate_test_probe_fn's convention.
 * hibernate_test_alloc_fail_after is the hib_malloc() failure-injection
 * counter (0 == never fail).
 */
extern int (*hibernate_test_provider_read_fn)(struct hibernate_attempt *,
    uint64_t, void *, size_t);
extern unsigned int hibernate_test_alloc_fail_after;

/*
 * TEST-ONLY ALLOCATE page-backend seams (H1).  struct hib_page_set's
 * userland shape (no vm_phys_reservation field; that field is kernel-
 * only) is defined here, force-included before kern_hibernate.c's own
 * (identical, _HIBERNATE_USERLAND_BUILD-guarded) definition is reached,
 * so both translation units -- kern_hibernate.c and the test file --
 * see the same layout.  kern_hibernate.c skips its own copy under
 * _HIBERNATE_USERLAND_BUILD so there is exactly one definition in each
 * build.
 */
struct hib_page_set {
	vm_paddr_t *hp_pa;
	u_long hp_count;
	u_long hp_wired;
	struct vm_phys_reservation hp_res;
};

extern int (*hibernate_test_pages_reserve_fn)(struct hibernate_attempt *,
    size_t, struct hib_page_set *);
extern int (*hibernate_test_destinations_reserve_fn)(struct hibernate_attempt *,
    struct vm_phys_reservation *);
extern int (*hibernate_test_free_pages_fn)(u_long *, size_t, u_long *);
extern u_long hibernate_test_free_target;
extern void *(*hibernate_test_pages_map_fn)(vm_paddr_t);
extern void (*hibernate_test_pages_release_fn)(struct hib_page_set *);
extern void (
    *hibernate_test_reservation_release_fn)(struct vm_phys_reservation *,
    u_long);

/*
 * TEST-ONLY coverage-refusal seam (H8).  NULL means "use
 * the real hibernate_image_interval_next()" (hibernate_image_walk()
 * remains the sole production caller); when installed, this seam
 * replaces that one call site so malformed interval sequences the
 * real iterator cannot produce (overlapping, backward, gapped,
 * repeated, interleaved, zero-length, overshooting, short-of-end) can
 * be injected directly.
 */
extern int (*hibernate_test_interval_next_fn)(struct hibernate_image_iterator *,
    struct hibernate_image_interval *);
#endif

/*
 * __builtin_add_overflow, __builtin_mul_overflow, __builtin_memcpy,
 * __builtin_memset are GCC/Clang builtins available unconditionally.
 * No stub needed.
 */

#endif /* _HIBERNATE_COMPAT_H_ */
