/*
 * Copyright (c) 2026 Lewis Lakerink <lewis@retsim.com>
 * Copyright (c) 2026 Swinburne University of Technology
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef _DEV_PCI_PCI_INVENTORY_H_
#define _DEV_PCI_PCI_INVENTORY_H_

#include <sys/types.h>

#define PCI_INVENTORY_RECORD_SIZE 20

struct pci_inventory_record {
	uint32_t domain;
	uint16_t vendor;
	uint16_t device;
	uint16_t subvendor;
	uint16_t subdevice;
	uint8_t bus;
	uint8_t slot;
	uint8_t func;
	uint8_t baseclass;
	uint8_t subclass;
	uint8_t progif;
	uint8_t revid;
};

static __inline void
pci_inventory_encode(uint8_t record[PCI_INVENTORY_RECORD_SIZE],
    const struct pci_inventory_record *entry)
{
	record[0] = entry->domain;
	record[1] = entry->domain >> 8;
	record[2] = entry->domain >> 16;
	record[3] = entry->domain >> 24;
	record[4] = entry->bus;
	record[5] = entry->slot;
	record[6] = entry->func;
	record[7] = 0;
	record[8] = entry->vendor;
	record[9] = entry->vendor >> 8;
	record[10] = entry->device;
	record[11] = entry->device >> 8;
	record[12] = entry->subvendor;
	record[13] = entry->subvendor >> 8;
	record[14] = entry->subdevice;
	record[15] = entry->subdevice >> 8;
	record[16] = entry->baseclass;
	record[17] = entry->subclass;
	record[18] = entry->progif;
	record[19] = entry->revid;
}

static __inline int
pci_inventory_compare_u8(uint8_t a, uint8_t b)
{
	return (a == b ? 0 : (a < b ? -1 : 1));
}

static __inline int
pci_inventory_compare_u16le(uint16_t a, uint16_t b)
{
	int result;

	result = pci_inventory_compare_u8(a, b);
	if (result == 0)
		result = pci_inventory_compare_u8(a >> 8, b >> 8);
	return (result);
}

static __inline int
pci_inventory_compare_u32le(uint32_t a, uint32_t b)
{
	int result;

	result = pci_inventory_compare_u8(a, b);
	if (result == 0)
		result = pci_inventory_compare_u8(a >> 8, b >> 8);
	if (result == 0)
		result = pci_inventory_compare_u8(a >> 16, b >> 16);
	if (result == 0)
		result = pci_inventory_compare_u8(a >> 24, b >> 24);
	return (result);
}

static __inline int
pci_inventory_compare(const struct pci_inventory_record *a,
    const struct pci_inventory_record *b)
{
	int result;

	result = pci_inventory_compare_u32le(a->domain, b->domain);
	if (result == 0)
		result = pci_inventory_compare_u8(a->bus, b->bus);
	if (result == 0)
		result = pci_inventory_compare_u8(a->slot, b->slot);
	if (result == 0)
		result = pci_inventory_compare_u8(a->func, b->func);
	if (result == 0)
		result = pci_inventory_compare_u16le(a->vendor, b->vendor);
	if (result == 0)
		result = pci_inventory_compare_u16le(a->device, b->device);
	if (result == 0)
		result = pci_inventory_compare_u16le(a->subvendor,
		    b->subvendor);
	if (result == 0)
		result = pci_inventory_compare_u16le(a->subdevice,
		    b->subdevice);
	if (result == 0)
		result = pci_inventory_compare_u8(a->baseclass, b->baseclass);
	if (result == 0)
		result = pci_inventory_compare_u8(a->subclass, b->subclass);
	if (result == 0)
		result = pci_inventory_compare_u8(a->progif, b->progif);
	if (result == 0)
		result = pci_inventory_compare_u8(a->revid, b->revid);
	return (result);
}

#endif /* !_DEV_PCI_PCI_INVENTORY_H_ */
