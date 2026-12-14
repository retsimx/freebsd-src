PACKAGE=	tests

TESTSDIR=	${TESTSBASE}/sys/kern/hibernate

.PATH:		${SRCTOP}/sys/kern ${SRCTOP}/sys/libkern

ATF_TESTS_C+=	hibernate_classify_test
ATF_TESTS_C+=	hibernate_format_test
ATF_TESTS_C+=	hibernate_marker_test
ATF_TESTS_C+=	hibernate_pci_validate_test
ATF_TESTS_C+=	hibernate_writer_test
ATF_TESTS_C+=	hibernate_leaf_requirement_test
ATF_TESTS_C+=	hibernate_source_disjoint_test
ATF_TESTS_C+=	hibernate_capacity_test
ATF_TESTS_C+=	hibernate_arena_test
ATF_TESTS_C+=	hibernate_pa_pairs_test

# sys/kern/subr_hibernate.c is dual-use: it is compiled into the kernel
# with options HIBERNATE and into these host tests without _KERNEL.
# The libkern CRC32C and hash sources it calls are linked the same way,
# following the subr_physmem_test precedent in ../Makefile.
HIBERNATE_PROD_SRCS=	subr_hibernate.c gsb_crc32.c murmur3_32.c \
		jenkins_hash.c

SRCS.hibernate_classify_test+=	hibernate_classify_test.c \
		${HIBERNATE_PROD_SRCS}
SRCS.hibernate_format_test+=	hibernate_format_test.c \
		${HIBERNATE_PROD_SRCS}
SRCS.hibernate_marker_test+=	hibernate_marker_test.c \
		${HIBERNATE_PROD_SRCS}
SRCS.hibernate_pci_validate_test+=	hibernate_pci_validate_test.c \
		${HIBERNATE_PROD_SRCS}
SRCS.hibernate_writer_test+=	hibernate_writer_test.c \
		${HIBERNATE_PROD_SRCS}
SRCS.hibernate_capacity_test+=	hibernate_capacity_test.c \
		${HIBERNATE_PROD_SRCS}

# The leaf-requirement test compiles the requirement computation out
# of sys/amd64/amd64/hibernate_machdep.c directly under
# _HIBERNATE_LEAF_REQUIREMENT_TEST; no production objects are linked.
CFLAGS.hibernate_leaf_requirement_test+=	-D_KERNEL \
	-D_HIBERNATE_LEAF_REQUIREMENT_TEST \
	-I${SRCTOP}/sys/amd64/amd64
SRCS.hibernate_leaf_requirement_test+=	hibernate_leaf_requirement_test.c

CFLAGS.hibernate_source_disjoint_test+=	-D_KERNEL \
	-D_HIBERNATE_SOURCE_DISJOINT_TEST \
	-I${SRCTOP}/sys/amd64/amd64
SRCS.hibernate_source_disjoint_test+=	hibernate_source_disjoint_test.c
SRCS.hibernate_arena_test+=	hibernate_arena_test.c \
		${HIBERNATE_PROD_SRCS}
SRCS.hibernate_pa_pairs_test+=	hibernate_pa_pairs_test.c \
		${HIBERNATE_PROD_SRCS}

.include <bsd.test.mk>
