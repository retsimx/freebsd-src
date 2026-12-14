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

/*
 * The leaf-requirement and source-disjoint host tests compile only
 * the self-contained region-map computation below; everything else
 * in this file is kernel-only and compiled out under those macros.
 */
#if !defined(_HIBERNATE_LEAF_REQUIREMENT_TEST) && \
    !defined(_HIBERNATE_SOURCE_DISJOINT_TEST)
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/bus.h>
#include <sys/sysctl.h>
#include <sys/errno.h>
#include <sys/hibernate.h>
#include <sys/malloc.h>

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
#else
#include <sys/hibernate.h>
#endif

#if !defined(_HIBERNATE_LEAF_REQUIREMENT_TEST) && \
    !defined(_HIBERNATE_SOURCE_DISJOINT_TEST)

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

/*
 * Compare the decoded saved CPU state with the live restore CPU.  CR0_TS is
 * excluded because normal lazy-FPU handling may legitimately change it.
 * CR4_DE (debugging extensions) is excluded for the same reason: it tracks
 * transient hardware-watchpoint/debug-register use during the live save
 * session (e.g. ptrace(2) PT_SETDBREGS), not a CPU paging/feature
 * capability the restore kernel needs to match - it was observed set in
 * every save-side snapshot and clear on every freshly booted resume
 * kernel, with no in-tree code ever setting it explicitly.  The EFER mask
 * contains every bit currently defined by specialreg.h.  Each PAT entry
 * has three architecturally defined memory-type bits.
 */
#define HIBERNATE_CR0_MASK                                              \
	(CR0_PE | CR0_MP | CR0_EM | CR0_NE | CR0_WP | CR0_AM | CR0_NW | \
	    CR0_CD | CR0_PG)
#define HIBERNATE_CR4_MASK                                                     \
	(CR4_VME | CR4_PVI | CR4_TSD | CR4_PSE | CR4_PAE | CR4_MCE | CR4_PGE | \
	    CR4_PCE | CR4_FXSR | CR4_XMM | CR4_UMIP | CR4_LA57 | CR4_VMXE |    \
	    CR4_FSGSBASE | CR4_PCIDE | CR4_XSAVE | CR4_SMEP | CR4_SMAP |       \
	    CR4_PKE | CR4_CET | CR4_PKS | CR4_UINTR | CR4_LASS | CR4_LAM_SUP | \
	    CR4_FRED)
#define HIBERNATE_EFER_MASK                                                  \
	(EFER_SCE | EFER_LME | EFER_LMA | EFER_NXE | EFER_SVM | EFER_LMSLE | \
	    EFER_FFXSR | EFER_TCE | EFER_MCOMMIT | EFER_INTWB | EFER_UAIE |  \
	    EFER_AIBRSE)
#define	HIBERNATE_PAT_MASK	UINT64_C(0x0707070707070707)

int
hibernate_amd64_cpu_validate(const struct hibernate_pcb *pcb, bool *refuse_la57,
    bool *refuse_mtrr)
{
	struct hibernate_xsave_component_fact facts[64];
	uint64_t live_xcr0;
	uint32_t extent;
	size_t nfacts;
	u_int cp[4];
	int bit, error;

	if (pcb == NULL || refuse_la57 == NULL || refuse_mtrr == NULL)
		return (EINVAL);

	*refuse_la57 = la57 != 0;
	*refuse_mtrr = x86_mtrr_state_changed();
	if (*refuse_la57 || *refuse_mtrr)
		return (EINVAL);

	if (((uint64_t)rcr0() & HIBERNATE_CR0_MASK) !=
	    (pcb->hp_cr0 & HIBERNATE_CR0_MASK) ||
	    ((uint64_t)rcr4() & HIBERNATE_CR4_MASK) !=
	    (pcb->hp_cr4 & HIBERNATE_CR4_MASK) ||
	    (rdmsr(MSR_EFER) & HIBERNATE_EFER_MASK) !=
	    (pcb->hp_efer & HIBERNATE_EFER_MASK) ||
	    (rdmsr(MSR_PAT) & HIBERNATE_PAT_MASK) !=
	    (pcb->hp_pat & HIBERNATE_PAT_MASK))
		return (EINVAL);

	live_xcr0 = rxcr(XCR0);
	if (live_xcr0 != pcb->hp_xcr0 ||
	    live_xcr0 != pcb->hp_xsave_enabled_mask)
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
	if (extent != pcb->hp_xsave_length ||
	    pcb->hp_xsave_format != HIBERNATE_XSAVE_FORMAT)
		return (EINVAL);
	return (0);
}
#endif /* !_HIBERNATE_LEAF_REQUIREMENT_TEST && !_HIBERNATE_SOURCE_DISJOINT_TEST */

#if !defined(_HIBERNATE_SOURCE_DISJOINT_TEST)
/*
 * The private tree is a four-level identity map, so it reaches only the
 * lower canonical half of the address space.
 */
#define HIBERNATE_MD_PRIVATE_PA_LIMIT (UINT64_C(1) << 47)

/* Region-map geometry: bits per word, and words per 1 GiB and 512 GiB. */
#define HIBERNATE_MD_REGION_WORD 64
#define HIBERNATE_MD_REGION_PD_WORDS \
	(((vm_paddr_t)NBPDP / NBPDR) / HIBERNATE_MD_REGION_WORD)
#define HIBERNATE_MD_REGION_PDPT_WORDS \
	(((vm_paddr_t)NBPML4 / NBPDR) / HIBERNATE_MD_REGION_WORD)

struct hibernate_md_private_requirement {
	uint64_t hmq_pdpt; /* PDPT pages: distinct 512 GiB regions. */
	uint64_t hmq_pd;   /* PD pages: distinct 1 GiB regions. */
	uint64_t hmq_leaf; /* Leaf pages: distinct 2 MiB regions. */
};

#ifdef _HIBERNATE_LEAF_REQUIREMENT_TEST
/* Test seams: live-allocation count and allocation-failure injection. */
static unsigned int hibernate_md_test_region_map_live;
static uint64_t hibernate_md_test_region_map_words;
static bool hibernate_md_test_region_map_fail;

static uint64_t *
hibernate_md_region_map_alloc(uint64_t words)
{
	uint64_t *map;

	hibernate_md_test_region_map_words = words;
	if (hibernate_md_test_region_map_fail)
		return (NULL);
	map = calloc(words, sizeof(*map));
	if (map != NULL)
		hibernate_md_test_region_map_live++;
	return (map);
}

static void
hibernate_md_region_map_free(uint64_t *map)
{
	if (map != NULL)
		hibernate_md_test_region_map_live--;
	free(map);
}
#else
static uint64_t *
hibernate_md_region_map_alloc(uint64_t words)
{
	size_t bytes;

	if (__builtin_mul_overflow((size_t)words, sizeof(uint64_t), &bytes))
		return (NULL);
	return (malloc(bytes, M_TEMP, M_NOWAIT | M_ZERO));
}

static void
hibernate_md_region_map_free(uint64_t *map)
{
	free(map, M_TEMP);
}
#endif

/*
 * Mark every 2 MiB region intersecting [start, end) and add the regions
 * not marked before to *count.
 */
static int
hibernate_md_region_map_mark(uint64_t *map, uint64_t nregions, vm_paddr_t start,
    vm_paddr_t end, uint64_t *count)
{
	uint64_t bit, last, region;

	if (end <= start)
		return (EINVAL);
	last = (end - 1) >> PDRSHIFT;
	if (last >= nregions)
		return (EINVAL);
	for (region = start >> PDRSHIFT; region <= last; region++) {
		bit = UINT64_C(1) << (region % HIBERNATE_MD_REGION_WORD);
		if ((map[region / HIBERNATE_MD_REGION_WORD] & bit) != 0)
			continue;
		map[region / HIBERNATE_MD_REGION_WORD] |= bit;
		if (__builtin_add_overflow(*count, 1, count))
			return (EOVERFLOW);
	}
	return (0);
}

#ifdef _HIBERNATE_LEAF_REQUIREMENT_TEST
int
#else
static int
#endif
hibernate_md_private_requirement(const struct hibernate_attempt *ha,
    vm_paddr_t arena_end, const vm_paddr_t *vector, uint64_t vector_count,
    vm_paddr_t vector_pa, uint64_t vector_pages,
    struct hibernate_md_private_requirement *out)
{
	struct hibernate_md_private_requirement req;
	uint64_t *map;
	vm_paddr_t start, end, bytes, top, vector_end;
	uint64_t arena_regions, i, last_pd, last_pdpt, nregions, nwords;
	int error;

	if (!ha->ha_dst_valid || ha->ha_dst_intervals == NULL ||
	    ha->ha_dst_count == 0)
		return (EINVAL);
	if (vector_count != 0 && vector == NULL)
		return (EINVAL);
	if (arena_end <= ha->ha_arena_start)
		return (EINVAL);

	/* Size the bitmap from the highest address the tree must map. */
	top = arena_end;
	for (i = 0; i < ha->ha_dst_count; i++) {
		start = ha->ha_dst_intervals[i * 2];
		end = ha->ha_dst_intervals[i * 2 + 1];
		if (end <= start)
			return (EINVAL);
		if (end > top)
			top = end;
	}
	for (i = 0; i < vector_count; i++) {
		if (__builtin_add_overflow(vector[i], (vm_paddr_t)HIB_PAGE_SIZE,
			&end))
			return (EOVERFLOW);
		if (end > top)
			top = end;
	}
	if (__builtin_mul_overflow(vector_pages, (uint64_t)HIB_PAGE_SIZE,
		&bytes) ||
	    __builtin_add_overflow(vector_pa, bytes, &vector_end))
		return (EOVERFLOW);
	if (vector_pages != 0 && vector_end > top)
		top = vector_end;
	if (top > HIBERNATE_MD_PRIVATE_PA_LIMIT)
		return (E2BIG);
	nregions = howmany(top, (vm_paddr_t)NBPDR);
	nwords = howmany(nregions, HIBERNATE_MD_REGION_WORD);
	map = hibernate_md_region_map_alloc(nwords);
	if (map == NULL)
		return (ENOMEM);

	/* The arena's superpages need no leaf page. */
	arena_regions = 0;
	error = hibernate_md_region_map_mark(map, nregions, ha->ha_arena_start,
	    arena_end, &arena_regions);
	if (error != 0)
		goto out;

	/*
	 * Destination runs, scattered source pages, and the source-vector
	 * storage: count the distinct 2 MiB regions they fall in, not the
	 * pages themselves.  hibernate_md_private_leaf_get() allocates
	 * exactly one leaf page per distinct 2 MiB base, so counting pages
	 * would over-count by up to the 512-way PTE packing factor.
	 */
	req.hmq_leaf = 0;
	for (i = 0; i < ha->ha_dst_count; i++) {
		error = hibernate_md_region_map_mark(map, nregions,
		    ha->ha_dst_intervals[i * 2],
		    ha->ha_dst_intervals[i * 2 + 1], &req.hmq_leaf);
		if (error != 0)
			goto out;
	}
	for (i = 0; i < vector_count; i++) {
		error = hibernate_md_region_map_mark(map, nregions, vector[i],
		    vector[i] + HIB_PAGE_SIZE, &req.hmq_leaf);
		if (error != 0)
			goto out;
	}
	if (vector_pages != 0) {
		error = hibernate_md_region_map_mark(map, nregions, vector_pa,
		    vector_end, &req.hmq_leaf);
		if (error != 0)
			goto out;
	}

	/* One PD page per 1 GiB and one PDPT page per 512 GiB marked. */
	req.hmq_pd = 0;
	req.hmq_pdpt = 0;
	last_pd = UINT64_MAX;
	last_pdpt = UINT64_MAX;
	for (i = 0; i < nwords; i++) {
		if (map[i] == 0)
			continue;
		if (i / HIBERNATE_MD_REGION_PD_WORDS != last_pd) {
			last_pd = i / HIBERNATE_MD_REGION_PD_WORDS;
			req.hmq_pd++;
		}
		if (i / HIBERNATE_MD_REGION_PDPT_WORDS != last_pdpt) {
			last_pdpt = i / HIBERNATE_MD_REGION_PDPT_WORDS;
			req.hmq_pdpt++;
		}
	}

	/* Non-identity landing page: one page at each level. */
	error = EOVERFLOW;
	if (__builtin_add_overflow(req.hmq_leaf, 1, &req.hmq_leaf) ||
	    __builtin_add_overflow(req.hmq_pd, 1, &req.hmq_pd) ||
	    __builtin_add_overflow(req.hmq_pdpt, 1, &req.hmq_pdpt))
		goto out;

	*out = req;
	error = 0;
out:
	hibernate_md_region_map_free(map);
	return (error);
}

/*
 * Measure every staging page consumed by the private tree below its
 * arena-owned PML4.  hibernate_md_private_requirement() already counts the
 * non-identity landing page once at each lower level.  The explicit one-page
 * term is the window PDPT; the remaining terms count its PD and leaf pages.
 */
int
hibernate_md_table_pages(const struct hibernate_attempt *ha,
    const vm_paddr_t *src_pa, uint64_t src_count, uint64_t window_pages,
    uint64_t *pages_out)
{
	struct hibernate_md_private_requirement req;
	vm_paddr_t arena_end;
	uint64_t pages, window_pd, window_leaf;
	int error;

	if (ha == NULL || pages_out == NULL)
		return (EINVAL);
	*pages_out = 0;
	if (__builtin_add_overflow(ha->ha_arena_start,
		(vm_paddr_t)ha->ha_arena_size, &arena_end))
		return (EOVERFLOW);
	error = hibernate_md_private_requirement(ha, arena_end, src_pa,
	    src_count, 0, 0, &req);
	if (error != 0)
		return (error);

	window_pd = howmany(window_pages, UINT64_C(262144));
	window_leaf = howmany(window_pages, UINT64_C(512));
	pages = 1;
	if (__builtin_add_overflow(pages, req.hmq_pdpt, &pages) ||
	    __builtin_add_overflow(pages, req.hmq_pd, &pages) ||
	    __builtin_add_overflow(pages, req.hmq_leaf, &pages) ||
	    __builtin_add_overflow(pages, window_pd, &pages) ||
	    __builtin_add_overflow(pages, window_leaf, &pages))
		return (EOVERFLOW);
	*pages_out = pages;
	return (0);
}

#endif /* !_HIBERNATE_SOURCE_DISJOINT_TEST */
