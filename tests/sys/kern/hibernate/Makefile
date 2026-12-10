# SPDX-License-Identifier: BSD-2-Clause
#
# ATF tests for the ABI 1 hibernate image codec and capacity
# arithmetic.
#
# Compiles kern/kern_hibernate.c directly from the source tree so that
# the tests exercise the identical authoritative code used by the kernel
# and the offline tool.  A narrow portability seam
# (hibernate_compat.h, included via CFLAGS -include) substitutes
# <sys/systm.h> with userland equivalents when
# _HIBERNATE_USERLAND_BUILD is defined; no layout or validation policy
# lives in the seam.

.include <src.opts.mk>

PACKAGE=	tests
TESTSDIR=	${TESTSBASE}/sys/kern/hibernate

ATF_TESTS_C+=	hibernate_arena_test
ATF_TESTS_C+=	hibernate_capacity_test
ATF_TESTS_C+=	hibernate_classify_test
ATF_TESTS_C+=	hibernate_format_test
ATF_TESTS_C+=	hibernate_handoff_test
ATF_TESTS_C+=	hibernate_leaf_requirement_test
ATF_TESTS_C+=	hibernate_platform_test
ATF_TESTS_C+=	hibernate_marker_test
ATF_TESTS_C+=	hibernate_pci_inventory_test
ATF_TESTS_C+=	hibernate_pci_validate_test
ATF_TESTS_C+=	hibernate_reservation_test
ATF_TESTS_C+=	vm_reserv_reclaim_test
ATF_TESTS_C+=	hibernate_resume_test
ATF_TESTS_C+=	hibernate_restore_test
ATF_TESTS_C+=	hibernate_writer_test

SRCS.hibernate_arena_test+=	hibernate_arena_test.c
SRCS.hibernate_arena_test+=	kern_hibernate.c
SRCS.hibernate_arena_test+=	gsb_crc32.c

SRCS.hibernate_capacity_test+=	hibernate_capacity_test.c
SRCS.hibernate_capacity_test+=	kern_hibernate.c
SRCS.hibernate_capacity_test+=	gsb_crc32.c

# hibernate_reservation_test.c includes sys/vm/vm_phys.c directly,
# compiling only vm_freelist_rem() and the hibernate reservation,
# release-tail, destination-capture, and queue-count primitives.  No
# other test links
# kern_hibernate.c or gsb_crc32.c for this binary.
SRCS.hibernate_reservation_test+=	hibernate_reservation_test.c

SRCS.vm_reserv_reclaim_test+=	../../vm/vm_reserv_reclaim_test.c

SRCS.hibernate_classify_test+=	hibernate_classify_test.c
SRCS.hibernate_classify_test+=	kern_hibernate.c
SRCS.hibernate_classify_test+=	gsb_crc32.c

SRCS.hibernate_format_test+=	hibernate_format_test.c
SRCS.hibernate_format_test+=	kern_hibernate.c
SRCS.hibernate_format_test+=	gsb_crc32.c

SRCS.hibernate_handoff_test+=	hibernate_handoff_test.c
SRCS.hibernate_handoff_test+=	kern_hibernate.c
SRCS.hibernate_handoff_test+=	gsb_crc32.c

SRCS.hibernate_leaf_requirement_test+=	hibernate_leaf_requirement_test.c

SRCS.hibernate_platform_test+=	hibernate_platform_test.c

SRCS.hibernate_marker_test+=	hibernate_marker_test.c
SRCS.hibernate_marker_test+=	kern_hibernate.c
SRCS.hibernate_marker_test+=	gsb_crc32.c

SRCS.hibernate_pci_inventory_test+=	hibernate_pci_inventory_test.c
SRCS.hibernate_pci_inventory_test+=	gsb_crc32.c

SRCS.hibernate_pci_validate_test+=	hibernate_pci_validate_test.c
SRCS.hibernate_pci_validate_test+=	kern_hibernate.c
SRCS.hibernate_pci_validate_test+=	gsb_crc32.c

SRCS.hibernate_resume_test+=	hibernate_resume_test.c
SRCS.hibernate_resume_test+=	kern_hibernate.c
SRCS.hibernate_resume_test+=	gsb_crc32.c

SRCS.hibernate_restore_test+=	hibernate_restore_test.c
SRCS.hibernate_restore_test+=	kern_hibernate.c
SRCS.hibernate_restore_test+=	gsb_crc32.c

SRCS.hibernate_writer_test+=	hibernate_writer_test.c
SRCS.hibernate_writer_test+=	kern_hibernate.c
SRCS.hibernate_writer_test+=	gsb_crc32.c

# Pull in kern_hibernate.c from the kernel source tree.
.PATH:	${SRCTOP}/sys/kern

# kern_hibernate.c supplies the single userland-only vm_phys_segs[] and
# vm_phys_nsegs fixture definitions for every binary that compiles it.
#
# gsb_crc32.c supplies calculate_crc32c() for kern_hibernate.c.
.PATH:	${SRCTOP}/sys/libkern

# hibernate_leaf_requirement_test.c includes hibernate_machdep.c directly
# (see that test file's header comment); make it visible the same way
# kern_hibernate.c is above.
.PATH:	${SRCTOP}/sys/amd64/amd64

# Dual-build portability seam: define _HIBERNATE_USERLAND_BUILD so
# kern_hibernate.c omits <sys/systm.h> and uses userland headers
# instead.  The compat header is force-included before any other
# header so that bool/size_t/errno are available.
CFLAGS.kern_hibernate.c+=	-D_HIBERNATE_USERLAND_BUILD
CFLAGS.kern_hibernate.c+=	-include ${.CURDIR}/hibernate_compat.h

# The codec uses __builtin_* which are always available in GCC/Clang.
# Suppress missing-prototypes for kern_hibernate.c (same pattern as
# subr_unit_test in the parent Makefile).
CFLAGS.kern_hibernate.c+=	-Wno-missing-prototypes

# sys/sys/hibernate.h uses _Static_assert and HIBERNATE_LAYOUT_ASSERT;
# those are compile-time-only and are safe in userland with C11.
CFLAGS.hibernate_arena_test.c+=	-D_HIBERNATE_USERLAND_BUILD
CFLAGS.hibernate_capacity_test.c+=	-D_HIBERNATE_USERLAND_BUILD
CFLAGS.hibernate_classify_test.c+=	-D_HIBERNATE_USERLAND_BUILD
CFLAGS.hibernate_format_test.c+=	-D_HIBERNATE_USERLAND_BUILD
CFLAGS.hibernate_handoff_test.c+=	-D_HIBERNATE_USERLAND_BUILD
CFLAGS.hibernate_leaf_requirement_test.c+=	-D_HIBERNATE_USERLAND_BUILD
CFLAGS.hibernate_platform_test.c+=	-D_HIBERNATE_USERLAND_BUILD
CFLAGS.hibernate_platform_test.c+=	-D_HIBERNATE_PLATFORM_CHECK_TEST
CFLAGS.hibernate_platform_test.c+=	-include ${.CURDIR}/hibernate_compat.h
CFLAGS.hibernate_marker_test.c+=	-D_HIBERNATE_USERLAND_BUILD
CFLAGS.hibernate_pci_inventory_test.c+=	-D_HIBERNATE_USERLAND_BUILD
CFLAGS.hibernate_pci_validate_test.c+=	-D_HIBERNATE_USERLAND_BUILD
CFLAGS.hibernate_resume_test.c+=	-D_HIBERNATE_USERLAND_BUILD
CFLAGS.hibernate_restore_test.c+=	-D_HIBERNATE_USERLAND_BUILD
CFLAGS.hibernate_writer_test.c+=	-D_HIBERNATE_USERLAND_BUILD

# hibernate_reservation_test.c defines _HIBERNATE_RESERVATION_TEST itself
# before including sys/vm/vm_phys.c, compiling only vm_freelist_rem()
# and the hibernate reservation/release-tail primitives (see that
# test file's header comment).  Make vm_phys.c visible via .PATH (below)
# and sys/ visible for its own #includes (sys/types.h, sys/queue.h).
.PATH:	${SRCTOP}/sys/vm
CFLAGS.hibernate_reservation_test.c+=	-I${SRCTOP}/sys
CFLAGS.hibernate_reservation_test.c+=	-Wno-missing-prototypes

WARNS?=	3

CFLAGS.vm_reserv_reclaim_test.c+=	-I${SRCTOP}/sys/vm

.include <bsd.test.mk>
