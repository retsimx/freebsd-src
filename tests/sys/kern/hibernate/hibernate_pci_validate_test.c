/*
 * Copyright (c) 2026 Lewis Lakerink <lewis@retsim.com>
 * Copyright (c) 2026 Swinburne University of Technology
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/* Host coverage for PCI inventory validation and refusal diagnostics. */

#include <sys/param.h>
#include <sys/errno.h>
#include <sys/hibernate.h>

#include <atf-c.h>
#include <stdint.h>
#include <string.h>

ATF_TC_WITHOUT_HEAD(validate_match);
ATF_TC_BODY(validate_match, tc)
{
	char reason[] = "untouched";

	ATF_CHECK_EQ(0,
	    hibernate_pci_inventory_validate(4, UINT32_C(0xabcdef01), 4,
		UINT32_C(0xabcdef01), reason, sizeof(reason)));
	ATF_CHECK_STREQ("untouched", reason);
}

ATF_TC_WITHOUT_HEAD(validate_count_mismatch);
ATF_TC_BODY(validate_count_mismatch, tc)
{
	char reason[128];

	ATF_CHECK_EQ(EINVAL,
	    hibernate_pci_inventory_validate(4, UINT32_C(0xabcdef01), 5,
		UINT32_C(0xabcdef02), reason, sizeof(reason)));
	ATF_CHECK_STREQ(
	    "PCI inventory changed (image 4 functions crc32c 0xabcdef01, "
	    "this boot 5 functions crc32c 0xabcdef02)",
	    reason);
}

ATF_TC_WITHOUT_HEAD(validate_crc_mismatch);
ATF_TC_BODY(validate_crc_mismatch, tc)
{
	char reason[128];

	ATF_CHECK_EQ(EINVAL,
	    hibernate_pci_inventory_validate(4, UINT32_C(0xabcdef01), 4,
		UINT32_C(0xabcdef02), reason, sizeof(reason)));
	ATF_CHECK_STREQ(
	    "PCI inventory changed (image 4 functions crc32c 0xabcdef01, "
	    "this boot 4 functions crc32c 0xabcdef02)",
	    reason);
}

ATF_TC_WITHOUT_HEAD(validate_maximum_reason);
ATF_TC_BODY(validate_maximum_reason, tc)
{
	static const char expected[] =
	    "PCI inventory changed (image 4294967295 functions crc32c "
	    "0xffffffff, this boot 4294967295 functions crc32c 0xfffffffe)";
	char reason[160];

	ATF_REQUIRE(sizeof(expected) <= sizeof(reason));
	ATF_CHECK_EQ(EINVAL,
	    hibernate_pci_inventory_validate(UINT32_MAX, UINT32_MAX, UINT32_MAX,
		UINT32_MAX - 1, reason, sizeof(reason)));
	ATF_CHECK_STREQ(expected, reason);
}

ATF_TC_WITHOUT_HEAD(validate_truncated_reason);
ATF_TC_BODY(validate_truncated_reason, tc)
{
	char reason[8];

	memset(reason, 0xa5, sizeof(reason));
	ATF_CHECK_EQ(EINVAL,
	    hibernate_pci_inventory_validate(4, UINT32_C(0xabcdef01), 5,
		UINT32_C(0xabcdef02), reason, sizeof(reason)));
	ATF_CHECK(strlen(reason) < sizeof(reason));
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, validate_match);
	ATF_TP_ADD_TC(tp, validate_count_mismatch);
	ATF_TP_ADD_TC(tp, validate_crc_mismatch);
	ATF_TP_ADD_TC(tp, validate_maximum_reason);
	ATF_TP_ADD_TC(tp, validate_truncated_reason);
	return (atf_no_error());
}
