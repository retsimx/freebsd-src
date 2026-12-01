/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Lewis Lakerink
 *
 * Direct regression coverage of the production hibernate platform predicate
 * in sys/amd64/amd64/hibernate_machdep.c.
 */

#include <atf-c.h>
#include <stdio.h>

/* Mirror sys/sys/systm.h VM_GUEST_* values in kernel enum order. */
enum {
	VM_GUEST_NO,
	VM_GUEST_VM,
	VM_GUEST_XEN,
	VM_GUEST_HV,
	VM_GUEST_VMWARE,
	VM_GUEST_KVM,
	VM_GUEST_BHYVE,
	VM_GUEST_VBOX,
	VM_GUEST_PARALLELS,
	VM_GUEST_NVMM,
};

int vm_guest;

#define _HIBERNATE_PLATFORM_CHECK_TEST
#include "hibernate_machdep.c"

static int fake_sysctl_error;
static int fake_vmm_value;
static const char *fake_guest_name;
static size_t fake_guest_len;
static const char *fake_dmar;
static const char *fake_amdiommu;

static int
fake_sysctl(const char *name, void *value, size_t *size)
{
	size_t len;

	if (strcmp(name, "kern.vm_guest") == 0) {
		if (fake_sysctl_error != 0)
			return (fake_sysctl_error);
		if (fake_guest_name == NULL) {
			*size = 0;
			return (0);
		}
		len = fake_guest_len;
		if (len > *size)
			len = *size;
		memcpy(value, fake_guest_name, len);
		*size = fake_guest_len;
		return (0);
	}
	ATF_REQUIRE(strcmp(name, "hw.vmm.iommu.initialized") == 0);
	if (fake_sysctl_error != 0)
		return (fake_sysctl_error);
	ATF_REQUIRE(*size >= sizeof(fake_vmm_value));
	memcpy(value, &fake_vmm_value, sizeof(fake_vmm_value));
	*size = sizeof(fake_vmm_value);
	return (0);
}

static const char *
fake_iommu(const char *classname)
{
	if (strcmp(classname, "dmar") == 0)
		return (fake_dmar);
	ATF_REQUIRE(strcmp(classname, "amdiommu") == 0);
	return (fake_amdiommu);
}

static void
reset_platform(int guest)
{
	vm_guest = guest;
	fake_sysctl_error = 0;
	fake_vmm_value = 0;
	fake_guest_name = "test-guest";
	fake_guest_len = sizeof("test-guest");
	fake_dmar = NULL;
	fake_amdiommu = NULL;
}

static int
platform_check(const char **reason)
{
	/*
	 * The test seam deliberately leaves both statics uninitialised.  Assign
	 * both before every call so a missing fake can never become a NULL
	 * call.
	 */
	hibernate_platform_sysctl = fake_sysctl;
	hibernate_platform_iommu = fake_iommu;
	return (hibernate_md_platform_check(reason));
}

static void
check_refused(int error, const char *expected)
{
	const char *reason;

	reason = NULL;
	ATF_CHECK_EQ(error, platform_check(&reason));
	ATF_REQUIRE(reason != NULL);
	ATF_CHECK_STREQ(expected, reason);
}

ATF_TC_WITHOUT_HEAD(null_reason_refused);
ATF_TC_BODY(null_reason_refused, tc)
{
	reset_platform(VM_GUEST_NO);
	hibernate_platform_sysctl = fake_sysctl;
	hibernate_platform_iommu = fake_iommu;
	ATF_CHECK_EQ(EINVAL, hibernate_md_platform_check(NULL));
}

ATF_TC_WITHOUT_HEAD(all_guest_values);
ATF_TC_BODY(all_guest_values, tc)
{
	static const struct {
		int guest;
		bool supported;
	} cases[] = {
		{ VM_GUEST_NO, true },
		{ VM_GUEST_VM, false },
		{ VM_GUEST_XEN, false },
		{ VM_GUEST_HV, false },
		{ VM_GUEST_VMWARE, false },
		{ VM_GUEST_KVM, true },
		{ VM_GUEST_BHYVE, false },
		{ VM_GUEST_VBOX, false },
		{ VM_GUEST_PARALLELS, false },
		{ VM_GUEST_NVMM, false },
	};
	const char *reason;
	size_t i;

	for (i = 0; i < nitems(cases); i++) {
		reset_platform(cases[i].guest);
		reason = NULL;
		if (cases[i].supported) {
			ATF_CHECK_EQ(0, platform_check(&reason));
			ATF_CHECK(reason == NULL);
		} else {
			ATF_CHECK_EQ(EOPNOTSUPP, platform_check(&reason));
			ATF_REQUIRE(reason != NULL);
			ATF_CHECK_STREQ(
			    "hypervisor test-guest is not supported", reason);
		}
	}
}

ATF_TC_WITHOUT_HEAD(guest_name_lookup_failure);
ATF_TC_BODY(guest_name_lookup_failure, tc)
{
	reset_platform(VM_GUEST_XEN);
	fake_sysctl_error = EIO;
	check_refused(EOPNOTSUPP, "hypervisor is not supported");

	reset_platform(VM_GUEST_HV);
	fake_guest_name = NULL;
	check_refused(EOPNOTSUPP, "hypervisor is not supported");
}

ATF_TC_WITHOUT_HEAD(guest_name_invalid_lengths);
ATF_TC_BODY(guest_name_invalid_lengths, tc)
{
	static char oversized[80] = "unterminated guest name";
	static char unterminated[64];
	const char *reason;

	reset_platform(VM_GUEST_VMWARE);
	fake_guest_name = "";
	fake_guest_len = 1;
	check_refused(EOPNOTSUPP, "hypervisor is not supported");

	memset(unterminated, 'x', sizeof(unterminated));
	reset_platform(VM_GUEST_VBOX);
	fake_guest_name = unterminated;
	fake_guest_len = sizeof(unterminated);
	check_refused(EOPNOTSUPP, "hypervisor is not supported");

	memset(oversized, 'y', sizeof(oversized));
	reset_platform(VM_GUEST_PARALLELS);
	fake_guest_name = oversized;
	fake_guest_len = sizeof(oversized);
	reason = NULL;
	ATF_CHECK_EQ(EOPNOTSUPP, platform_check(&reason));
	ATF_REQUIRE(reason != NULL);
	ATF_CHECK_STREQ("hypervisor is not supported", reason);
}

ATF_TC_WITHOUT_HEAD(dmar_attached_and_absent);
ATF_TC_BODY(dmar_attached_and_absent, tc)
{
	const char *reason;

	reset_platform(VM_GUEST_NO);
	fake_dmar = "dmar0";
	check_refused(EOPNOTSUPP, "IOMMU dmar0 is active");

	reset_platform(VM_GUEST_NO);
	reason = (const char *)1;
	ATF_CHECK_EQ(0, platform_check(&reason));
	ATF_CHECK(reason == NULL);
}

ATF_TC_WITHOUT_HEAD(amdiommu_attached_and_absent);
ATF_TC_BODY(amdiommu_attached_and_absent, tc)
{
	const char *reason;

	reset_platform(VM_GUEST_KVM);
	fake_amdiommu = "amdiommu0";
	check_refused(EOPNOTSUPP, "IOMMU amdiommu0 is active");

	reset_platform(VM_GUEST_KVM);
	reason = (const char *)1;
	ATF_CHECK_EQ(0, platform_check(&reason));
	ATF_CHECK(reason == NULL);
}

ATF_TC_WITHOUT_HEAD(vmm_iommu_values);
ATF_TC_BODY(vmm_iommu_values, tc)
{
	const char *reason;

	reset_platform(VM_GUEST_NO);
	fake_vmm_value = 0;
	reason = (const char *)1;
	ATF_CHECK_EQ(0, platform_check(&reason));
	ATF_CHECK(reason == NULL);

	reset_platform(VM_GUEST_NO);
	fake_vmm_value = 7;
	check_refused(EOPNOTSUPP, "IOMMU in use by vmm");
}

ATF_TC_WITHOUT_HEAD(vmm_iommu_absent);
ATF_TC_BODY(vmm_iommu_absent, tc)
{
	const char *reason;

	reset_platform(VM_GUEST_NO);
	fake_sysctl_error = ENOENT;
	reason = (const char *)1;
	ATF_CHECK_EQ(0, platform_check(&reason));
	ATF_CHECK(reason == NULL);
}

ATF_TC_WITHOUT_HEAD(vmm_iommu_unexpected_error);
ATF_TC_BODY(vmm_iommu_unexpected_error, tc)
{
	reset_platform(VM_GUEST_NO);
	fake_sysctl_error = EIO;
	check_refused(EIO, "cannot determine whether vmm IOMMU is active");
}

ATF_TC_WITHOUT_HEAD(guest_precedence_over_multiple_iommus);
ATF_TC_BODY(guest_precedence_over_multiple_iommus, tc)
{
	reset_platform(VM_GUEST_NVMM);
	fake_dmar = "dmar0";
	fake_amdiommu = "amdiommu0";
	fake_vmm_value = 1;
	check_refused(EOPNOTSUPP, "hypervisor test-guest is not supported");
}

ATF_TC_WITHOUT_HEAD(dmar_precedence_over_amdiommu_and_vmm);
ATF_TC_BODY(dmar_precedence_over_amdiommu_and_vmm, tc)
{
	reset_platform(VM_GUEST_NO);
	fake_dmar = "dmar0";
	fake_amdiommu = "amdiommu0";
	fake_vmm_value = 1;
	check_refused(EOPNOTSUPP, "IOMMU dmar0 is active");
}

ATF_TC_WITHOUT_HEAD(amdiommu_precedence_over_vmm);
ATF_TC_BODY(amdiommu_precedence_over_vmm, tc)
{
	reset_platform(VM_GUEST_KVM);
	fake_amdiommu = "amdiommu0";
	fake_vmm_value = 1;
	check_refused(EOPNOTSUPP, "IOMMU amdiommu0 is active");
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, null_reason_refused);
	ATF_TP_ADD_TC(tp, all_guest_values);
	ATF_TP_ADD_TC(tp, guest_name_lookup_failure);
	ATF_TP_ADD_TC(tp, guest_name_invalid_lengths);
	ATF_TP_ADD_TC(tp, dmar_attached_and_absent);
	ATF_TP_ADD_TC(tp, amdiommu_attached_and_absent);
	ATF_TP_ADD_TC(tp, vmm_iommu_values);
	ATF_TP_ADD_TC(tp, vmm_iommu_absent);
	ATF_TP_ADD_TC(tp, vmm_iommu_unexpected_error);
	ATF_TP_ADD_TC(tp, guest_precedence_over_multiple_iommus);
	ATF_TP_ADD_TC(tp, dmar_precedence_over_amdiommu_and_vmm);
	ATF_TP_ADD_TC(tp, amdiommu_precedence_over_vmm);

	return (atf_no_error());
}
