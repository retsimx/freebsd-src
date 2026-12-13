#
# Offline decoder for ABI 1 hibernate images.
#
# The dual-use codec in sys/kern/subr_hibernate.c is compiled directly
# so that the offline tool exercises the identical parser and iterator
# as the kernel rescue path.  No second ELF/CB/PCB parser exists in
# this directory.
#
# Usage:
#   make            # build hibernate_decode
#   make clean
#
# Runtime:
#   ./hibernate_decode <prefix-file>
#   Exit 0 = valid ABI 1 prefix; nonzero = malformed (message on stderr).

PROG=	hibernate_decode
SRCS=	hibernate_decode.c subr_hibernate.c gsb_crc32.c murmur3_32.c \
	jenkins_hash.c
MAN=

.PATH:	${SRCTOP}/sys/kern ${SRCTOP}/sys/libkern

CFLAGS+=	-I${SRCTOP}/sys -std=c11

.include <bsd.prog.mk>
