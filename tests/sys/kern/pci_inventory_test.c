/*
 * Copyright (c) 2026 Lewis Lakerink <lewis@retsim.com>
 * Copyright (c) 2026 Swinburne University of Technology
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * Host coverage for the shared canonical PCI inventory record primitives.
 * The kernel-only repeated-minimum walk is covered by QEMU match evidence.
 */

#include <sys/param.h>
#include <sys/gsb_crc32.h>

#include <dev/pci/pci_inventory.h>

#include <atf-c.h>
#include <stdint.h>
#include <string.h>

ATF_TC_WITHOUT_HEAD(golden_record);
ATF_TC_BODY(golden_record, tc)
{
	static const uint8_t expected[PCI_INVENTORY_RECORD_SIZE] = { 0x78, 0x56,
		0x34, 0x12, 0x9a, 0xbc, 0xde, 0x00, 0x22, 0x11, 0x44, 0x33,
		0x66, 0x55, 0x88, 0x77, 0x99, 0xaa, 0xbb, 0xcc };
	const struct pci_inventory_record entry = {
		.domain = UINT32_C(0x12345678),
		.vendor = UINT16_C(0x1122),
		.device = UINT16_C(0x3344),
		.subvendor = UINT16_C(0x5566),
		.subdevice = UINT16_C(0x7788),
		.bus = UINT8_C(0x9a),
		.slot = UINT8_C(0xbc),
		.func = UINT8_C(0xde),
		.baseclass = UINT8_C(0x99),
		.subclass = UINT8_C(0xaa),
		.progif = UINT8_C(0xbb),
		.revid = UINT8_C(0xcc),
	};
	uint8_t record[PCI_INVENTORY_RECORD_SIZE];

	memset(record, 0xa5, sizeof(record));
	pci_inventory_encode(record, &entry);
	ATF_CHECK(memcmp(expected, record, sizeof(record)) == 0);
	ATF_CHECK_EQ(0, record[7]);
}

ATF_TC_WITHOUT_HEAD(total_order);
ATF_TC_BODY(total_order, tc)
{
	static const struct pci_inventory_record ordered[] = {
		{
		    .domain = 0,
		    .bus = 0,
		    .slot = 0,
		    .func = 0,
		    .vendor = UINT16_C(0x0100),
		},
		{
		    .domain = 0,
		    .bus = 0,
		    .slot = 0,
		    .func = 0,
		    .vendor = UINT16_C(0x0001),
		},
		{
		    .domain = 0,
		    .bus = 0,
		    .slot = 0,
		    .func = 0,
		    .vendor = UINT16_C(0x0001),
		    .device = UINT16_C(0x0001),
		},
		{
		    .domain = 0,
		    .bus = 0,
		    .slot = 0,
		    .func = 0,
		    .vendor = UINT16_C(0x0001),
		    .device = UINT16_C(0x0001),
		    .baseclass = 1,
		},
		{ .domain = 0, .bus = 0, .slot = 0, .func = 1 },
		{ .domain = 0, .bus = 0, .slot = 1, .func = 0 },
		{ .domain = 0, .bus = 1, .slot = 0, .func = 0 },
		{ .domain = 1, .bus = 0, .slot = 0, .func = 0 },
	};
	uint8_t aencoded[PCI_INVENTORY_RECORD_SIZE];
	uint8_t bencoded[PCI_INVENTORY_RECORD_SIZE];
	int byte_order, compare_order;
	size_t i, j, k;

	for (i = 0; i < nitems(ordered); i++) {
		for (j = 0; j < nitems(ordered); j++) {
			pci_inventory_encode(aencoded, &ordered[i]);
			pci_inventory_encode(bencoded, &ordered[j]);
			byte_order = memcmp(aencoded, bencoded,
			    sizeof(aencoded));
			compare_order = pci_inventory_compare(&ordered[i],
			    &ordered[j]);
			ATF_CHECK_EQ(byte_order < 0, compare_order < 0);
			ATF_CHECK_EQ(byte_order == 0, compare_order == 0);
			ATF_CHECK_EQ(byte_order > 0, compare_order > 0);
		}
	}
	for (i = 0; i < nitems(ordered); i++)
		for (j = i + 1; j < nitems(ordered); j++)
			for (k = j + 1; k < nitems(ordered); k++)
				ATF_CHECK(pci_inventory_compare(&ordered[i],
					      &ordered[k]) < 0);
}

ATF_TC_WITHOUT_HEAD(crc_convention);
ATF_TC_BODY(crc_convention, tc)
{
	static const uint8_t hand_built[2 * PCI_INVENTORY_RECORD_SIZE] = { 0x00,
		0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x00, 0x34, 0x12, 0x78,
		0x56, 0xbc, 0x9a, 0xf0, 0xde, 0x01, 0x02, 0x03, 0x04, 0x01,
		0x00, 0x00, 0x00, 0x05, 0x06, 0x07, 0x00, 0x11, 0x11, 0x22,
		0x22, 0x33, 0x33, 0x44, 0x44, 0x08, 0x09, 0x0a, 0x0b };
	const struct pci_inventory_record entries[] = {
		{
		    .domain = 0,
		    .bus = 0,
		    .slot = 1,
		    .func = 2,
		    .vendor = UINT16_C(0x1234),
		    .device = UINT16_C(0x5678),
		    .subvendor = UINT16_C(0x9abc),
		    .subdevice = UINT16_C(0xdef0),
		    .baseclass = 1,
		    .subclass = 2,
		    .progif = 3,
		    .revid = 4,
		},
		{
		    .domain = 1,
		    .bus = 5,
		    .slot = 6,
		    .func = 7,
		    .vendor = UINT16_C(0x1111),
		    .device = UINT16_C(0x2222),
		    .subvendor = UINT16_C(0x3333),
		    .subdevice = UINT16_C(0x4444),
		    .baseclass = 8,
		    .subclass = 9,
		    .progif = 10,
		    .revid = 11,
		},
	};
	uint8_t encoded[sizeof(hand_built)];
	size_t i;

	for (i = 0; i < nitems(entries); i++)
		pci_inventory_encode(encoded + i * PCI_INVENTORY_RECORD_SIZE,
		    &entries[i]);
	ATF_REQUIRE(memcmp(hand_built, encoded, sizeof(encoded)) == 0);

	ATF_CHECK_EQ(UINT32_C(0xdf11cad2),
	    ~calculate_crc32c(~0U, encoded, sizeof(encoded)));
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, golden_record);
	ATF_TP_ADD_TC(tp, total_order);
	ATF_TP_ADD_TC(tp, crc_convention);
	return (atf_no_error());
}
