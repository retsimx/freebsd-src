# SPDX-License-Identifier: BSD-2-Clause
PACKAGE=	tests

TESTSDIR=	${TESTSBASE}/sys/vm

ATF_TESTS_C+=	mlock_test \
		mmap_test \
		page_fault_signal \
		shared_shadow_inval_test \
		vm_phys_hib_fixture_test \
		vm_reserv_reclaim_test

BINDIR=		${TESTSDIR}
ATF_TESTS_SH+=	mmap_map_32bit_test
PROGS+=		mmap_map_32bit_helper

SUBDIR=		soxstack
TESTS_SUBDIRS+=	stack

SUBDIR_DEPEND_stack=soxstack

CFLAGS.vm_reserv_reclaim_test.c+=	-I${SRCTOP}/sys/vm

.include <bsd.test.mk>
