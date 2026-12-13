/*
 * Copyright (c) 2026 Lewis Lakerink <lewis@retsim.com>
 * Copyright (c) 2026 Swinburne University of Technology
 *
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * ATF tests for the ABI 1 lifecycle marker codec in
 * sys/kern/subr_hibernate.c: the 40-byte PENDING marker is checked
 * byte-for-byte against an independent little-endian golden array,
 * and the validating decoder's refusal boundaries are exercised
 * directly.  Marker I/O against a provider is kernel-only and is
 * covered by the QEMU refusal suite, not here.
 */

#include <sys/param.h>
#include <sys/endian.h>
#include <sys/errno.h>
#include <sys/hibernate.h>

#include <atf-c.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define TEST_MEDIA_SIZE	  (HIBERNATE_METADATA_SIZE + DEV_BSIZE)
#define TEST_IMAGE_OFFSET HIBERNATE_METADATA_SIZE
#define TEST_IMAGE_LENGTH DEV_BSIZE

static struct hibernate_marker
pending_marker(void)
{
	struct hibernate_marker marker;

	memset(&marker, 0, sizeof(marker));
	marker.hm_magic = HIBERNATE_MARKER_MAGIC;
	marker.hm_version = HIBERNATE_MARKER_VERSION;
	marker.hm_state = HIBERNATE_MARKER_STATE_PENDING;
	marker.hm_image_offset = TEST_IMAGE_OFFSET;
	marker.hm_image_length = TEST_IMAGE_LENGTH;
	marker.hm_crc32c = UINT32_C(0x1234abcd);
	return (marker);
}

/* Independent field-by-field encoder used to craft decoder inputs. */
static void
encode_marker_literal(uint8_t *sector, const struct hibernate_marker *marker)
{
	memset(sector, 0, DEV_BSIZE);
	le64enc(sector + HIBERNATE_MARKER_OFF_MAGIC, marker->hm_magic);
	le32enc(sector + HIBERNATE_MARKER_OFF_VERSION, marker->hm_version);
	le32enc(sector + HIBERNATE_MARKER_OFF_STATE, marker->hm_state);
	le64enc(sector + HIBERNATE_MARKER_OFF_IMAGE_OFFSET,
	    marker->hm_image_offset);
	le64enc(sector + HIBERNATE_MARKER_OFF_IMAGE_LENGTH,
	    marker->hm_image_length);
	le32enc(sector + HIBERNATE_MARKER_OFF_CRC32C, marker->hm_crc32c);
	le32enc(sector + HIBERNATE_MARKER_OFF_RESERVED_024, 0);
}

static void
require_marker_equal(const struct hibernate_marker *a,
    const struct hibernate_marker *b)
{
	ATF_CHECK_EQ(a->hm_magic, b->hm_magic);
	ATF_CHECK_EQ(a->hm_version, b->hm_version);
	ATF_CHECK_EQ(a->hm_state, b->hm_state);
	ATF_CHECK_EQ(a->hm_image_offset, b->hm_image_offset);
	ATF_CHECK_EQ(a->hm_image_length, b->hm_image_length);
	ATF_CHECK_EQ(a->hm_crc32c, b->hm_crc32c);
}

ATF_TC_WITHOUT_HEAD(golden_pending_encoding);
ATF_TC_BODY(golden_pending_encoding, tc)
{
	static const uint8_t expected[HIBERNATE_MARKER_ENCODED_SIZE] = { 0x54,
		0x41, 0x4e, 0x52, 0x45, 0x42, 0x49, 0x48, 0x01, 0x00, 0x00,
		0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0xcd, 0xab, 0x34, 0x12, 0x00, 0x00, 0x00, 0x00 };
	struct hibernate_marker marker, out;
	uint8_t sector[DEV_BSIZE];

	marker = pending_marker();
	memset(sector, 0xa5, sizeof(sector));
	hibernate_marker_encode(sector, &marker);
	ATF_CHECK_EQ_MSG(0, memcmp(expected, sector, sizeof(expected)),
	    "PENDING marker differs from independent little-endian golden array");

	memset(&out, 0xa5, sizeof(out));
	ATF_REQUIRE_EQ(0,
	    hibernate_marker_decode(0, TEST_MEDIA_SIZE, sector, &out));
	require_marker_equal(&marker, &out);
}

ATF_TC_WITHOUT_HEAD(validation_failures);
ATF_TC_BODY(validation_failures, tc)
{
	struct hibernate_marker marker, out;
	uint8_t sector[DEV_BSIZE];

	/* Zero magic with any other field set is not an absent marker. */
	marker = pending_marker();
	encode_marker_literal(sector, &marker);
	le64enc(sector + HIBERNATE_MARKER_OFF_MAGIC, 0);
	ATF_CHECK_EQ(EINVAL,
	    hibernate_marker_decode(0, TEST_MEDIA_SIZE, sector, &out));

	/* Wrong version. */
	marker = pending_marker();
	encode_marker_literal(sector, &marker);
	le32enc(sector + HIBERNATE_MARKER_OFF_VERSION,
	    HIBERNATE_MARKER_VERSION + 1);
	ATF_CHECK_EQ(EINVAL,
	    hibernate_marker_decode(0, TEST_MEDIA_SIZE, sector, &out));

	/* Unknown state. */
	marker = pending_marker();
	encode_marker_literal(sector, &marker);
	le32enc(sector + HIBERNATE_MARKER_OFF_STATE, UINT32_MAX);
	ATF_CHECK_EQ(EINVAL,
	    hibernate_marker_decode(0, TEST_MEDIA_SIZE, sector, &out));

	/* Nonzero reserved word. */
	marker = pending_marker();
	encode_marker_literal(sector, &marker);
	le32enc(sector + HIBERNATE_MARKER_OFF_RESERVED_024, 1);
	ATF_CHECK_EQ(EINVAL,
	    hibernate_marker_decode(0, TEST_MEDIA_SIZE, sector, &out));

	/* Zero image length. */
	marker = pending_marker();
	marker.hm_image_length = 0;
	encode_marker_literal(sector, &marker);
	ATF_CHECK_EQ(EINVAL,
	    hibernate_marker_decode(0, TEST_MEDIA_SIZE, sector, &out));

	/* Image extending past the end of the media. */
	marker = pending_marker();
	marker.hm_image_length = TEST_MEDIA_SIZE;
	encode_marker_literal(sector, &marker);
	ATF_CHECK_EQ(EINVAL,
	    hibernate_marker_decode(0, TEST_MEDIA_SIZE, sector, &out));

	/* A fully zero sector decodes as the absent marker. */
	memset(sector, 0, sizeof(sector));
	ATF_REQUIRE_EQ(0,
	    hibernate_marker_decode(0, TEST_MEDIA_SIZE, sector, &out));
	ATF_CHECK_EQ(0, out.hm_magic);
}

ATF_TC_WITHOUT_HEAD(validation_boundaries_and_marker_content);
ATF_TC_BODY(validation_boundaries_and_marker_content, tc)
{
	struct hibernate_marker marker, other;
	uint8_t sector[DEV_BSIZE];

	marker = pending_marker();

	/* The image may end exactly at the media end, but not before base. */
	encode_marker_literal(sector, &marker);
	ATF_REQUIRE_EQ(0,
	    hibernate_marker_decode(0, TEST_MEDIA_SIZE, sector, &other));
	ATF_CHECK_EQ(EINVAL,
	    hibernate_marker_decode(TEST_IMAGE_OFFSET + 1, TEST_MEDIA_SIZE,
		sector, &other));

	/* An image length that wraps the end offset is refused. */
	marker.hm_image_length = UINT64_MAX;
	encode_marker_literal(sector, &marker);
	ATF_CHECK_EQ(EINVAL,
	    hibernate_marker_decode(0, TEST_MEDIA_SIZE, sector, &other));

	/* A zero-sized media overflows the media-end computation. */
	marker = pending_marker();
	encode_marker_literal(sector, &marker);
	ATF_CHECK_EQ(EOVERFLOW, hibernate_marker_decode(0, 0, sector, &other));

	/* Only magic, version, offsets, length and CRC32C are immutable. */
	other = pending_marker();
	ATF_CHECK(hibernate_marker_immutable_equal(&marker, &other));
	other.hm_state = HIBERNATE_MARKER_STATE_CONSUMING;
	ATF_CHECK(hibernate_marker_immutable_equal(&marker, &other));
	other.hm_crc32c ^= 1;
	ATF_CHECK(!hibernate_marker_immutable_equal(&marker, &other));
	other = pending_marker();
	other.hm_image_offset++;
	ATF_CHECK(!hibernate_marker_immutable_equal(&marker, &other));
	other = pending_marker();
	other.hm_magic ^= 1;
	ATF_CHECK(!hibernate_marker_immutable_equal(&marker, &other));
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, golden_pending_encoding);
	ATF_TP_ADD_TC(tp, validation_failures);
	ATF_TP_ADD_TC(tp, validation_boundaries_and_marker_content);
	return (atf_no_error());
}
