/*
 * Copyright (c) 2026 The FreeBSD Foundation
 * Copyright (c) 2026 Lewis Lakerink <lewis@retsim.com>
 * Copyright (c) 2026 Swinburne University of Technology
 *
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Portions of this software were developed by Olivier Certner
 * <olce@FreeBSD.org> at Kumacom SARL under sponsorship from the FreeBSD
 * Foundation.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/bus.h>
#include <sys/sysctl.h>
#include <sys/errno.h>
#include <sys/hibernate.h>

#include <vm/vm.h>
#include <vm/pmap.h>

#include <machine/cpufunc.h>
#include <machine/fpu.h>
#include <machine/hibernate.h>
#include <machine/md_var.h>
#include <machine/pcb.h>
#include <machine/pmap.h>
#include <machine/specialreg.h>

#include <x86/x86_var.h>

/*
 * amd64 machine-dependent hibernate support.  Live XSAVE capture
 * and canonical PCB population used by the save path: the XSAVE
 * state is captured in standard (non-compacted)
 * format into a caller-owned buffer, and the PCB is filled from the
 * live control registers, MSRs and descriptor tables.
 */

/*
 * The caller must not migrate between the XCR0 read and the save.
 */
int
hibernate_amd64_xsave_collect(void *buf, size_t buf_capacity,
    struct hibernate_xsave_terminal *out)
{
	struct hibernate_xsave_component_fact facts[64];
	size_t nfacts;
	uint64_t live_xcr0;
	uint32_t extent;
	u_int cp[4];
	int bit, error;

	if (buf == NULL || out == NULL)
		return (EINVAL);
	if (((uintptr_t)buf & (HIBERNATE_AMD64_XSAVE_ALIGNMENT - 1)) != 0)
		return (EINVAL);
	if (!use_xsave)
		return (EINVAL);

	live_xcr0 = rxcr(XCR0);
	if ((live_xcr0 & HIBERNATE_XCR0_REQUIRED_MASK) !=
	    HIBERNATE_XCR0_REQUIRED_MASK ||
	    (live_xcr0 & ~HIBERNATE_XCR0_SUPPORTED_MASK) != 0)
		return (EINVAL);
	if (live_xcr0 != xsave_mask)
		return (EINVAL);

	nfacts = 0;
	for (bit = 2; bit < 64; bit++) {
		if ((live_xcr0 & (UINT64_C(1) << bit)) == 0)
			continue;
		if (nfacts >= nitems(facts))
			return (EINVAL);
		cpuid_count(0xd, bit, cp);
		facts[nfacts].hxcf_component = (uint32_t)bit;
		facts[nfacts].hxcf_size = cp[0];
		facts[nfacts].hxcf_offset = cp[1];
		nfacts++;
	}

	error = hibernate_xsave_extent(live_xcr0, facts, nfacts, &extent);
	if (error != 0)
		return (error);
	if (buf_capacity < (size_t)extent)
		return (EINVAL);

	memset(buf, 0, extent);
	fpusave(buf);

	out->hxt_staged_address = buf;
	out->hxt_length = extent;
	out->hxt_enabled_mask = live_xcr0;
	out->hxt_format = HIBERNATE_XSAVE_FORMAT;
	return (0);
}

int
hibernate_amd64_pcb_populate(const struct hibernate_save_pcb *hpcb,
    const struct hibernate_xsave_terminal *xt, struct hibernate_pcb *pcb)
{
	struct region_descriptor rd;
	uint64_t kgsbase;

	if (hpcb == NULL || xt == NULL || pcb == NULL)
		return (EINVAL);
	if (xt->hxt_staged_address == NULL ||
	    xt->hxt_length < HIBERNATE_PCB_XSAVE_MIN ||
	    xt->hxt_length > UINT32_MAX ||
	    xt->hxt_format != HIBERNATE_XSAVE_FORMAT)
		return (EINVAL);

	memset(pcb, 0, sizeof(*pcb));
	pcb->hp_version = 1;
	pcb->hp_encoded_size = HIBERNATE_PCB_ENCODED_SIZE;

	pcb->hp_cr0 = hpcb->cr0;
	pcb->hp_cr3 = hpcb->cr3;
	pcb->hp_cr4 = hpcb->cr4;
	pcb->hp_efer = rdmsr(MSR_EFER);
	pcb->hp_pat = rdmsr(MSR_PAT);
	pcb->hp_xcr0 = xt->hxt_enabled_mask;
	pcb->hp_rflags = (uint64_t)read_rflags();
	pcb->hp_rsp = hpcb->rsp;
	pcb->hp_rip = hpcb->rip;
	pcb->hp_r12_pcb_pa = vtophys((void *)(uintptr_t)hpcb->r12);

	sgdt(&rd);
	pcb->hp_gdtr_limit = (uint16_t)rd.rd_limit;
	pcb->hp_gdtr_base = (uint64_t)rd.rd_base;
	sidt(&rd);
	pcb->hp_idtr_limit = (uint16_t)rd.rd_limit;
	pcb->hp_idtr_base = (uint64_t)rd.rd_base;

	pcb->hp_fsbase = rdmsr(MSR_FSBASE);
	pcb->hp_gsbase = rdmsr(MSR_GSBASE);
	kgsbase = rdmsr(MSR_KGSBASE);
	pcb->hp_kgsbase = kgsbase;
	pcb->hp_star = rdmsr(MSR_STAR);
	pcb->hp_lstar = rdmsr(MSR_LSTAR);
	pcb->hp_cstar = rdmsr(MSR_CSTAR);
	pcb->hp_sfmask = rdmsr(MSR_SF_MASK);
	pcb->hp_kernel_gsbase = kgsbase;

	pcb->hp_xsave_length = (uint32_t)xt->hxt_length;
	pcb->hp_xsave_format = xt->hxt_format;
	pcb->hp_xsave_offset = 0;
	pcb->hp_xsave_enabled_mask = xt->hxt_enabled_mask;
	return (0);
}
/*
 * Platform support checks for the save path.  The sysctl and device
 * lookups are direct calls: the values they read (IOMMU presence,
 * platform sysctls) are properties of the running kernel, not seams.
 */

static int
hibernate_platform_sysctl_kernel(const char *name, void *value, size_t *size)
{
	size_t copied, capacity;
	int error;

	capacity = *size;
	copied = 0;
	error = kernel_sysctlbyname(curthread, __DECONST(char *, name), value,
	    &capacity, NULL, 0, &copied, 0);
	*size = copied;
	return (error);
}

static const char *
hibernate_platform_iommu_kernel(const char *classname)
{
	devclass_t dc;
	device_t dev;
	int unit;

	dc = devclass_find(classname);
	if (dc == NULL)
		return (NULL);
	for (unit = 0; unit < devclass_get_maxunit(dc); unit++) {
		dev = devclass_get_device(dc, unit);
		if (dev != NULL && device_is_attached(dev))
			return (device_get_nameunit(dev));
	}
	return (NULL);
}

static char hibernate_platform_reason[128];

int
hibernate_md_platform_check(const char **reason)
{
	char guest_name[64];
	const char *nameunit;
	size_t guest_len, i, value_len;
	int error, value;

	if (reason == NULL)
		return (EINVAL);
	*reason = NULL;

	if (vm_guest != VM_GUEST_NO && vm_guest != VM_GUEST_KVM) {
		guest_name[0] = '\0';
		guest_len = sizeof(guest_name);
		error = hibernate_platform_sysctl_kernel("kern.vm_guest", guest_name,
		    &guest_len);
		if (error == 0 && guest_len > 1) {
			if (guest_len > sizeof(guest_name))
				guest_len = sizeof(guest_name);
			for (i = 0; i < guest_len; i++) {
				if (guest_name[i] == '\0')
					break;
			}
			if (i > 0 && i < guest_len) {
				snprintf(hibernate_platform_reason,
				    sizeof(hibernate_platform_reason),
				    "hypervisor %s is not supported",
				    guest_name);
				*reason = hibernate_platform_reason;
				return (EOPNOTSUPP);
			}
		}
		*reason = "hypervisor is not supported";
		return (EOPNOTSUPP);
	}

	nameunit = hibernate_platform_iommu_kernel("dmar");
	if (nameunit != NULL) {
		snprintf(hibernate_platform_reason,
		    sizeof(hibernate_platform_reason), "IOMMU %s is active",
		    nameunit);
		*reason = hibernate_platform_reason;
		return (EOPNOTSUPP);
	}

	nameunit = hibernate_platform_iommu_kernel("amdiommu");
	if (nameunit != NULL) {
		snprintf(hibernate_platform_reason,
		    sizeof(hibernate_platform_reason), "IOMMU %s is active",
		    nameunit);
		*reason = hibernate_platform_reason;
		return (EOPNOTSUPP);
	}

	value = 0;
	value_len = sizeof(value);
	error = hibernate_platform_sysctl_kernel("hw.vmm.iommu.initialized", &value,
	    &value_len);
	if (error == ENOENT)
		return (0);
	if (error != 0) {
		*reason = "cannot determine whether vmm IOMMU is active";
		return (error);
	}
	if (value != 0) {
		*reason = "IOMMU in use by vmm";
		return (EOPNOTSUPP);
	}
	return (0);
}
