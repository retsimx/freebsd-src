/*
 * Copyright (c) 2026 The FreeBSD Foundation
 *
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * This software was developed by Olivier Certner <olce@FreeBSD.org> at Kumacom
 * SARL under sponsorship from the FreeBSD Foundation.
 */

#include <sys/param.h>
/*
 * _HIBERNATE_LEAF_REQUIREMENT_TEST: narrow test-build mode.  Defining this
 * macro before including this file compiles only
 * hibernate_md_private_leaf_requirement() and
 * hibernate_md_leaf_budget_ok() -- self-contained functions with no
 * CR3/page-table/MD
 * dependency beyond the numeric constant NBPDR (sys/amd64/include/param.h,
 * already userland-safe) -- and skips every other declaration, include,
 * and function in this file, none of which are needed by or safe to
 * compile in a userland test build.
 */
#if !defined(_HIBERNATE_LEAF_REQUIREMENT_TEST) && \
    !defined(_HIBERNATE_PLATFORM_CHECK_TEST)
#include <sys/systm.h>
#include <sys/bus.h>
#include <sys/conf.h>
#include <sys/endian.h>
#include <sys/errno.h>
#include <sys/hibernate.h>
#include <sys/malloc.h>
#include <sys/proc.h>
#include <sys/sched.h>
#include <sys/smp.h>
#include <sys/sysctl.h>

#include <vm/vm.h>
#include <vm/pmap.h>
#include <vm/vm_page.h>
#include <vm/vm_param.h>

#include <machine/cpufunc.h>
#include <machine/fpu.h>
#include <machine/hibernate.h>
#include <machine/md_var.h>
#include <machine/pcb.h>
#include <machine/pmap.h>
#include <machine/psl.h>
#include <machine/segments.h>
#include <machine/specialreg.h>

#include <x86/x86_var.h>

#include <geom/geom.h>
#elif defined(_HIBERNATE_LEAF_REQUIREMENT_TEST)
#include <sys/hibernate.h>
#endif

#if !defined(_HIBERNATE_LEAF_REQUIREMENT_TEST)
typedef int hibernate_platform_sysctl_t(const char *, void *, size_t *);
typedef const char *hibernate_platform_iommu_t(const char *);

#ifndef _HIBERNATE_PLATFORM_CHECK_TEST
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

static hibernate_platform_sysctl_t *hibernate_platform_sysctl =
    hibernate_platform_sysctl_kernel;
static hibernate_platform_iommu_t *hibernate_platform_iommu =
    hibernate_platform_iommu_kernel;
#else
static hibernate_platform_sysctl_t *hibernate_platform_sysctl;
static hibernate_platform_iommu_t *hibernate_platform_iommu;
#endif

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
		error = hibernate_platform_sysctl("kern.vm_guest", guest_name,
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

	nameunit = hibernate_platform_iommu("dmar");
	if (nameunit != NULL) {
		snprintf(hibernate_platform_reason,
		    sizeof(hibernate_platform_reason), "IOMMU %s is active",
		    nameunit);
		*reason = hibernate_platform_reason;
		return (EOPNOTSUPP);
	}

	nameunit = hibernate_platform_iommu("amdiommu");
	if (nameunit != NULL) {
		snprintf(hibernate_platform_reason,
		    sizeof(hibernate_platform_reason), "IOMMU %s is active",
		    nameunit);
		*reason = hibernate_platform_reason;
		return (EOPNOTSUPP);
	}

	value = 0;
	value_len = sizeof(value);
	error = hibernate_platform_sysctl("hw.vmm.iommu.initialized", &value,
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
#endif

#if !defined(_HIBERNATE_LEAF_REQUIREMENT_TEST) && \
    !defined(_HIBERNATE_PLATFORM_CHECK_TEST)
/*
 * XXX
 *
 * Code below currently requires susppcbs[] to have been allocated in advance,
 * which is currently always the case as ACPI does the allocation and hibernate
 * cannot be triggered without ACPI.
 */
extern struct susppcb **susppcbs;

/*
 * Setup transient 1:1 mapping of low 4 GiB in kernel_pmap
 * mirroring mp_machdep.c:355-399.
 *
 * ha is NULL on the SAVE path (no destination-run concept exists there,
 * and no transition arena exists yet): the PML4/PDPT/PD backing pages are
 * drawn from the ordinary below-4GiB pool.
 *
 * On the RESUME path ha must already have ha_dst_valid true (guaranteed by
 * hibernate_machdep_prepare()'s own step-1 preconditions) and
 * identity_map_pa must be the HIBERNATE_ARENA_IDENTITY_MAP_BYTES-byte
 * arena offset hibernate_md_arena_layout_compute() assigned for this
 * component (one PML4 page, one PDPT page, four PD pages, in that order).
 *
 * The destructive copy that runs later in the
 * same no-return window (sys/kern/kern_hibernate.c,
 * hibernate_resume_attempt() -> hibernate_machdep_enter() ->
 * hibernate_tramp.S) overwrites every destination-run physical page with
 * saved-image payload bytes.  These backing pages were previously drawn
 * from the ordinary below-4GiB pool and proven disjoint from the
 * destination set only by a bounded retrying search
 * (hibernate_md_identity_backing_alloc(), removed) -- unlike every other
 * structure that must survive the copy (trampoline, arena header, handoff
 * record, private CR3 tree, run table), which all live inside the
 * transition arena and are disjoint from the destination set by
 * construction.  A full-memory hibernate's destination set covers
 * essentially all of RAM, so that search could not succeed and
 * deterministically returned ENOMEM at stage 6 (HIB_RESUME_MD_PREPARE).
 * Rule version 4 closes this by carving these pages from the arena
 * instead, the same rule every other copy-surviving structure already
 * follows.
 */
static int
hibernate_setup_identity_map(const struct hibernate_attempt *ha,
    vm_paddr_t identity_map_pa)
{
	static vm_page_t m_pml4, m_pdp, m_pd[4];
	static bool map_initialized = false;
	pml4_entry_t *v_pml4;
	pdp_entry_t *v_pdp;
	pd_entry_t *v_pd;
	vm_paddr_t pml4_pa, pdp_pa, pd_pa[4];
	int i, j;

	if (map_initialized)
		return (0);

	pml4_pa = 0;
	if (ha != NULL) {
		if (identity_map_pa == 0)
			return (EINVAL);
		pml4_pa = identity_map_pa;
		pdp_pa = pml4_pa +
		    HIBERNATE_ARENA_IDENTITY_PML4_PAGES * HIB_PAGE_SIZE;
		for (i = 0; i < 4; i++)
			pd_pa[i] = pdp_pa +
			    HIBERNATE_ARENA_IDENTITY_PDPT_PAGES *
				HIB_PAGE_SIZE +
			    (vm_paddr_t)i * HIB_PAGE_SIZE;
		if (la57)
			__builtin_memset(PHYS_TO_DMAP(pml4_pa), 0,
			    HIB_PAGE_SIZE);
		__builtin_memset(PHYS_TO_DMAP(pdp_pa), 0, HIB_PAGE_SIZE);
	} else {
		if (la57) {
			m_pml4 = pmap_page_alloc_below_4g(true);
			if (m_pml4 == NULL)
				return (ENOMEM);
			pml4_pa = VM_PAGE_TO_PHYS(m_pml4);
		}
		m_pdp = pmap_page_alloc_below_4g(true);
		if (m_pdp == NULL)
			return (ENOMEM);
		pdp_pa = VM_PAGE_TO_PHYS(m_pdp);
		for (i = 0; i < 4; i++) {
			m_pd[i] = pmap_page_alloc_below_4g(false);
			if (m_pd[i] == NULL)
				return (ENOMEM);
			pd_pa[i] = VM_PAGE_TO_PHYS(m_pd[i]);
		}
	}

	if (la57)
		v_pml4 = (pml4_entry_t *)PHYS_TO_DMAP(pml4_pa);
	else
		v_pml4 = &kernel_pmap->pm_pmltop[0];
	v_pdp = (pdp_entry_t *)PHYS_TO_DMAP(pdp_pa);

	for (i = 0; i < 4; i++) {
		v_pd = (pd_entry_t *)PHYS_TO_DMAP(pd_pa[i]);
		for (j = 0; j < NPDEPG; j++) {
			v_pd[j] = ((vm_paddr_t)i * NBPDP +
				      ((vm_paddr_t)j << PDRSHIFT)) |
			    X86_PG_V | X86_PG_RW | X86_PG_A | X86_PG_M | PG_PS;
		}
		v_pdp[i] = pd_pa[i] | X86_PG_V | X86_PG_RW | X86_PG_A |
		    X86_PG_M;
	}

	if (la57) {
		kernel_pmap->pm_pmltop[0] = pml4_pa | X86_PG_V | X86_PG_RW |
		    X86_PG_A | X86_PG_M;
	}
	v_pml4[0] = pdp_pa | X86_PG_V | X86_PG_RW | X86_PG_A | X86_PG_M;

	if ((read_rflags() & PSL_I) != 0)
		pmap_invalidate_all(kernel_pmap);
	else
		invltlb_glob();

	map_initialized = true;
	return (0);
}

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
	    (live_xcr0 & ~HIBERNATE_AMD64_XCR0_SUPPORTED_MASK) != 0)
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
	out->hxt_format = HIBERNATE_AMD64_XSAVE_FORMAT_STANDARD;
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
	    xt->hxt_format != HIBERNATE_AMD64_XSAVE_FORMAT_STANDARD)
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
 * Compare the decoded saved CPU state with the live restore CPU.  CR0_TS is
 * excluded because normal lazy-FPU handling may legitimately change it.
 * CR4_DE (debugging extensions) is excluded for the same reason: it tracks
 * transient hardware-watchpoint/debug-register use during the live save
 * session (e.g. ptrace(2) PT_SETDBREGS), not a CPU paging/feature
 * capability the restore kernel needs to match -- it was observed set in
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
	*refuse_mtrr = x86_hibernate_mtrr_transition_required();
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
	    pcb->hp_xsave_format != HIBERNATE_AMD64_XSAVE_FORMAT_STANDARD)
		return (EINVAL);
	return (0);
}

/*
 * hibernate_machdep_prepare() constructs the transition state.
 *
 * hibernate_tramp_entry is the no-return assembly entry point that
 * sys/amd64/amd64/hibernate_tramp.S provides; hibernate_restore_kernel
 * is the existing high-half restore entry defined in
 * sys/amd64/amd64/hibernate_switch.S.  The trampoline entry is declared in
 * machine/hibernate.h, while the restore entry is declared locally because
 * its prototype lives nowhere public.
 */
extern void hibernate_restore_kernel(void) __dead2;

static vm_paddr_t hibernate_md_arena_header_pa;
static vm_offset_t hibernate_md_trampoline_entry_va;

/*
 * One coalesced destination run, read by hibernate_tramp.S's copy loop
 * under private CR3.  Exactly HIBERNATE_ARENA_COPY_RUN_BYTES
 * (32) bytes; hmr_reserved is zero-filled and must stay zero so a future
 * field can be added without an ABI break.  This is the sole definition of
 * the run-table wire format; hibernate_tramp.S must match it
 * exactly.
 */
struct hibernate_md_run {
	uint64_t hmr_pa;    /* First destination PA in the run. */
	uint64_t hmr_count; /* Page count in the run. */
	uint64_t hmr_reserved0;
	uint64_t hmr_reserved1;
};
_Static_assert(sizeof(struct hibernate_md_run) ==
	HIBERNATE_ARENA_COPY_RUN_BYTES,
    "run-table entry width must match "
    "HIBERNATE_ARENA_COPY_RUN_BYTES");

/*
 * Fixed 64-bit guard pattern used only in storage that remains unused after
 * prepare: the inactive run-table tail and inactive private-page-table tail.
 * Live header, trampoline, stack, handoff, run, and paging bytes never carry
 * in-band guards.  The unused-tail guards are checked after all encoders, and
 * the live trampoline is independently compared byte-for-byte with its linked
 * source through the direct, private-identity, and saved-domain aliases.
 */
#define HIBERNATE_MD_CANARY UINT64_C(0x4b31304341524e59) /* canary */

/*
 * hibernate_md_arena_layout: byte offsets of every owned sub-object
 * within the claimed arena, derived by mirroring hibernate_arena_required()'s
 * exact component summing order (kern_hibernate.c).  This file does not
 * modify hibernate_arena_required(); it only reads the public
 * struct hibernate_arena_sizing fields it already returns and reapplies the
 * same, already-landed component order to locate each sub-object.
 */
struct hibernate_md_arena_layout {
	vm_paddr_t header_pa; /* 256 B: struct hibernate_arena_header. */
	vm_paddr_t
	    trampoline_pa;   /* HIBERNATE_ARENA_TRAMPOLINE_BYTES: copied code. */
	vm_paddr_t stack_pa; /* 65536 B: arena stack. */
	vm_paddr_t private_pt_pa; /* 29 pages: private CR3 PML4/PDPT/PD. */
	/*
	 * HIBERNATE_ARENA_IDENTITY_MAP_BYTES: hibernate_setup_identity_map()'s
	 * PML4/PDPT/PD backing pages (RESUME path only).
	 */
	vm_paddr_t identity_map_pa;
	vm_paddr_t handoff_pa;	  /* 4096 B: encoded handoff record. */
	vm_paddr_t source_vector_pa;  /* Linear source-PA vector. */
	uint64_t source_vector_bytes; /* has_source_vector_storage. */
	vm_paddr_t run_table_pa;  /* Coalesced destination run table. */
	uint64_t run_table_max;	  /* HIBERNATE_ARENA_COPY_RUN_MAX. */
};

/*
 * hibernate_md_arena_layout_compute: derive every sub-object's byte
 * offset by reapplying hibernate_arena_required()'s own, already-landed
 * component summing order (kern_hibernate.c) -- header, trampoline, stack,
 * private page tables, identity-map backing pages, handoff, source-vector
 * storage, then descriptor storage (the run table lives in the copy-run
 * sub-range of has_descriptor_storage; the aux-descriptor sub-range that
 * follows it is headroom this file does not use).  The source-vector storage
 * is the one component whose size depends on the amount of memory, so the
 * sizing is recovered from the claimed arena size.
 */
static int
hibernate_md_arena_layout_compute(const struct hibernate_attempt *ha,
    struct hibernate_md_arena_layout *out)
{
	struct hibernate_arena_sizing sizing;
	vm_paddr_t off;
	int error;

	error = hibernate_arena_layout_sizing(ha->ha_arena_size, &sizing);
	if (error != 0)
		return (error);

	off = ha->ha_arena_start;
	out->header_pa = off;
	off += HIBERNATE_ARENA_HEADER_BYTES;
	out->trampoline_pa = off;
	off += HIBERNATE_ARENA_TRAMPOLINE_BYTES;
	out->stack_pa = off;
	off += HIBERNATE_ARENA_STACK_BYTES;
	out->private_pt_pa = off;
	off += sizing.has_private_page_tables;
	out->identity_map_pa = off;
	off += sizing.has_identity_map_pages;
	out->handoff_pa = off;
	off += HIBERNATE_ARENA_HANDOFF_BYTES;
	out->source_vector_pa = off;
	out->source_vector_bytes = sizing.has_source_vector_storage;
	off += sizing.has_source_vector_storage;
	out->run_table_pa = off;
	out->run_table_max = HIBERNATE_ARENA_COPY_RUN_MAX;
	return (0);
}

/*
 * hibernate_md_canary_write: write the fixed canary pattern at the first
 * and last 8 bytes of the len-byte arena-owned object at pa.  len must be
 * at least 16.  No-op (defensive) if len < 16.
 */
static void
hibernate_md_canary_write(vm_paddr_t pa, uint64_t len)
{
	uint8_t *va;

	if (len < 16)
		return;
	va = (uint8_t *)PHYS_TO_DMAP(pa);
	le64enc(va, HIBERNATE_MD_CANARY);
	le64enc(va + len - 8, HIBERNATE_MD_CANARY);
}

static bool
hibernate_md_canary_check(vm_paddr_t pa, uint64_t len)
{
	const uint8_t *va;

	if (len < 16)
		return (true);
	va = (const uint8_t *)PHYS_TO_DMAP(pa);
	return (le64dec(va) == HIBERNATE_MD_CANARY &&
	    le64dec(va + len - 8) == HIBERNATE_MD_CANARY);
}

/*
 * hibernate_md_build_run_table: coalesce ha->ha_dst_intervals (already
 * validated, sorted, non-overlapping [start,end) pairs) into the
 * run table at layout->run_table_pa, and prove the resulting total page
 * count equals ha->ha_image.hi_destination_pages.  The
 * destination-union total, run-table total, and
 * hi_destination_pages are proven equal.  hibernate_tramp.S's copy loop
 * reads exactly HAH_DESTINATION_PAGE_COUNT (== hi_destination_pages)
 * source-vector entries and copies exactly that many pages; this run
 * table and validated source vector are already 1:1 aligned
 * by construction (P entries, P pages) with no synthetic entry needed.
 *
 * Returns 0 on success with *run_count_out set; ENOMEM if the run count
 * would exceed layout->run_table_max; EOVERFLOW on checked-arithmetic
 * failure; EINVAL if the recomputed total disagrees with
 * hi_destination_pages.
 */
static int
hibernate_md_build_run_table(struct hibernate_attempt *ha,
    const struct hibernate_md_arena_layout *layout, uint64_t *run_count_out)
{
	struct hibernate_md_run *runs;
	uint64_t i, n, total, start, end, count;

	runs = (struct hibernate_md_run *)PHYS_TO_DMAP(layout->run_table_pa);
	n = 0;
	total = 0;
	for (i = 0; i < ha->ha_dst_count; i++) {
		start = ha->ha_dst_intervals[i * 2];
		end = ha->ha_dst_intervals[i * 2 + 1];
		if (end <= start)
			return (EINVAL);
		if (((end - start) % HIB_PAGE_SIZE) != 0 ||
		    (start % HIB_PAGE_SIZE) != 0)
			return (EINVAL);
		count = (end - start) / HIB_PAGE_SIZE;
		if (n >= layout->run_table_max)
			return (ENOMEM);
		runs[n].hmr_pa = start;
		runs[n].hmr_count = count;
		runs[n].hmr_reserved0 = 0;
		runs[n].hmr_reserved1 = 0;
		n++;
		if (__builtin_add_overflow(total, count, &total))
			return (EOVERFLOW);
	}
	if (total != ha->ha_image.hi_destination_pages)
		return (EINVAL);
	*run_count_out = n;
	return (0);
}

/*
 * hib_pa_in_dst_md: local re-derivation of destination-union membership
 * for exactly one physical page, independent of hibernate_dst_interval_
 * contains(), which is deliberately not called here.  This is the
 * sole owner of the copy, overlap, and canary proof fixtures,
 * re-deriving membership directly from the same validated, published
 * array, using its own scan rather than the shared predicate
 * function.
 */
static bool
hib_pa_in_dst_md(const struct hibernate_attempt *ha, vm_paddr_t pa)
{
	uint64_t i;
	vm_paddr_t start, end;

	for (i = 0; i < ha->ha_dst_count; i++) {
		start = ha->ha_dst_intervals[i * 2];
		end = ha->ha_dst_intervals[i * 2 + 1];
		if (pa >= start && pa < end)
			return (true);
		if (start > pa)
			break;
	}
	return (false);
}

/*
 * hibernate_md_source_disjoint: independently checked source canary.
 * Re-derive that the P source-vector PAs are pairwise
 * distinct and disjoint from every destination run, rather than trusting
 * hib_pages_verify()'s result.  O(P log P) via an insertion sort of a
 * caller-owned scratch copy; P == hi_destination_pages, already bounded by
 * the capacity check, so this is not unbounded.
 *
 * scratch must have capacity for at least p entries.  Returns 0 if every
 * entry is unique and no entry falls within [arena_start, arena_end) or
 * any destination run; EINVAL otherwise.
 */
static int
hibernate_md_source_disjoint(const vm_paddr_t *vector, uint64_t p,
    vm_paddr_t *scratch, const struct hibernate_attempt *ha,
    vm_paddr_t arena_start, vm_paddr_t arena_end)
{
	uint64_t i, j;
	vm_paddr_t value, pa;

	for (i = 0; i < p; i++)
		scratch[i] = vector[i];
	for (i = 1; i < p; i++) {
		value = scratch[i];
		for (j = i; j > 0 && scratch[j - 1] > value; j--)
			scratch[j] = scratch[j - 1];
		scratch[j] = value;
	}
	for (i = 0; i < p; i++) {
		pa = scratch[i];
		if (i > 0 && scratch[i - 1] == pa)
			return (EINVAL);
		if (pa >= arena_start && pa < arena_end)
			return (EINVAL);
		if (hib_pa_in_dst_md(ha, pa))
			return (EINVAL);
	}
	return (0);
}

/*
 * The private tree has three independently bounded levels below its PML4:
 * four PDPT pages, eight PD pages, and sixteen leaf PT pages.  PD and leaf
 * records are keyed by their natural physical range so only entries that
 * cover transition data are installed.
 */
struct hibernate_md_private_pd {
	vm_paddr_t hmp_base;
	pd_entry_t *hmp_entries;
	u_int hmp_super;
};

struct hibernate_md_private_leaf {
	vm_paddr_t hml_base;
	pt_entry_t *hml_entries;
	u_int hml_pd;
};

struct hibernate_md_private_builder {
	const struct hibernate_md_arena_layout *hmb_layout;
	pml4_entry_t *hmb_pml4;
	pdp_entry_t *hmb_pdpt[HIBERNATE_ARENA_PT_PDPT_PAGES];
	vm_paddr_t hmb_superbase[HIBERNATE_ARENA_PT_PDPT_PAGES];
	struct hibernate_md_private_pd hmb_pd[HIBERNATE_ARENA_PT_PD_PAGES];
	/*
	 * hmb_leaf[] is heap-allocated (M_TEMP, M_NOWAIT), not a fixed
	 * stack array: HIBERNATE_ARENA_PT_LEAF_PAGES (rule version 2) is
	 * sized from a measured real-world destination-fragmentation
	 * count (see hibernate.h's rationale comment),
	 * not a small compile-time constant, so it no longer fits safely
	 * on the kernel stack (struct hibernate_md_private_builder is
	 * itself stack-resident in hibernate_md_private_tree_build()).
	 * hmb_leaf_capacity is the number of allocated-and-usable entries
	 * (HIBERNATE_ARENA_PT_LEAF_PAGES unless allocation is truncated;
	 * truncation is itself a fail-closed refusal, never a silent
	 * smaller budget -- see hibernate_md_private_tree_build()).
	 */
	struct hibernate_md_private_leaf *hmb_leaf;
	u_int hmb_leaf_capacity;
	vm_paddr_t hmb_pml4_pa;
	vm_paddr_t hmb_pdpt_base;
	vm_paddr_t hmb_pd_base;
	vm_paddr_t hmb_leaf_base;
	vm_paddr_t hmb_end;
	u_int hmb_nsuper;
	u_int hmb_npd;
	u_int hmb_nleaf;
};

static int
hibernate_md_private_page_at(struct hibernate_md_private_builder *builder,
    vm_paddr_t base, u_int index, uint64_t budget, vm_paddr_t *pa)
{
	vm_paddr_t offset;

	if (index >= budget ||
	    __builtin_mul_overflow((vm_paddr_t)index, (vm_paddr_t)HIB_PAGE_SIZE,
		&offset) ||
	    __builtin_add_overflow(base, offset, pa) ||
	    *pa > builder->hmb_end || builder->hmb_end - *pa < HIB_PAGE_SIZE)
		return (ENOMEM);
	__builtin_memset((void *)PHYS_TO_DMAP(*pa), 0, HIB_PAGE_SIZE);
	return (0);
}

static int
hibernate_md_private_super_get(struct hibernate_md_private_builder *builder,
    vm_paddr_t pa, u_int *index)
{
	vm_paddr_t base, table_pa;
	u_int i, pml4_index;
	int error;

	base = pa & ~(vm_paddr_t)(NBPML4 - 1);
	for (i = 0; i < builder->hmb_nsuper; i++) {
		if (builder->hmb_superbase[i] == base) {
			*index = i;
			return (0);
		}
	}
	if (builder->hmb_nsuper >= HIBERNATE_ARENA_PT_PDPT_PAGES)
		return (ENOMEM);
	i = builder->hmb_nsuper;
	error = hibernate_md_private_page_at(builder, builder->hmb_pdpt_base, i,
	    HIBERNATE_ARENA_PT_PDPT_PAGES, &table_pa);
	if (error != 0)
		return (error);
	builder->hmb_nsuper++;
	builder->hmb_superbase[i] = base;
	builder->hmb_pdpt[i] = (pdp_entry_t *)PHYS_TO_DMAP(table_pa);
	pml4_index = (u_int)((base >> PML4SHIFT) & (NPML4EPG - 1));
	if ((builder->hmb_pml4[pml4_index] & X86_PG_V) != 0)
		return (EINVAL);
	builder->hmb_pml4[pml4_index] = table_pa | X86_PG_V | X86_PG_RW;
	*index = i;
	return (0);
}

static int
hibernate_md_private_pd_get(struct hibernate_md_private_builder *builder,
    vm_paddr_t pa, u_int *index)
{
	vm_paddr_t base, table_pa;
	u_int i, super, pdpt_index;
	int error;

	base = pa & ~(vm_paddr_t)(NBPDP - 1);
	for (i = 0; i < builder->hmb_npd; i++) {
		if (builder->hmb_pd[i].hmp_base == base) {
			*index = i;
			return (0);
		}
	}
	if (builder->hmb_npd >= HIBERNATE_ARENA_PT_PD_PAGES)
		return (ENOMEM);
	error = hibernate_md_private_super_get(builder, pa, &super);
	if (error != 0)
		return (error);
	i = builder->hmb_npd;
	error = hibernate_md_private_page_at(builder, builder->hmb_pd_base, i,
	    HIBERNATE_ARENA_PT_PD_PAGES, &table_pa);
	if (error != 0)
		return (error);
	builder->hmb_npd++;
	builder->hmb_pd[i].hmp_base = base;
	builder->hmb_pd[i].hmp_entries = (pd_entry_t *)PHYS_TO_DMAP(table_pa);
	builder->hmb_pd[i].hmp_super = super;
	pdpt_index = (u_int)((base >> PDPSHIFT) & (NPDPEPG - 1));
	if ((builder->hmb_pdpt[super][pdpt_index] & X86_PG_V) != 0)
		return (EINVAL);
	builder->hmb_pdpt[super][pdpt_index] = table_pa | X86_PG_V | X86_PG_RW;
	*index = i;
	return (0);
}

static int
hibernate_md_private_leaf_get(struct hibernate_md_private_builder *builder,
    vm_paddr_t pa, u_int *index)
{
	vm_paddr_t base, table_pa;
	u_int i, pd, pde_index;
	int error;

	base = pa & ~(vm_paddr_t)(NBPDR - 1);
	for (i = 0; i < builder->hmb_nleaf; i++) {
		if (builder->hmb_leaf[i].hml_base == base) {
			*index = i;
			return (0);
		}
	}
	if (builder->hmb_nleaf >= builder->hmb_leaf_capacity)
		return (ENOMEM);
	error = hibernate_md_private_pd_get(builder, pa, &pd);
	if (error != 0)
		return (error);
	pde_index = (u_int)((base >> PDRSHIFT) & (NPDEPG - 1));
	if ((builder->hmb_pd[pd].hmp_entries[pde_index] & X86_PG_V) != 0)
		return (EINVAL);
	i = builder->hmb_nleaf;
	error = hibernate_md_private_page_at(builder, builder->hmb_leaf_base, i,
	    builder->hmb_leaf_capacity, &table_pa);
	if (error != 0)
		return (error);
	builder->hmb_nleaf++;
	builder->hmb_leaf[i].hml_base = base;
	builder->hmb_leaf[i].hml_entries = (pt_entry_t *)PHYS_TO_DMAP(table_pa);
	builder->hmb_leaf[i].hml_pd = pd;
	builder->hmb_pd[pd].hmp_entries[pde_index] = table_pa | X86_PG_V |
	    X86_PG_RW;
	*index = i;
	return (0);
}

/*
 * Add one exact 4 KiB identity mapping.  Repeated requests are harmless only
 * when both the frame and executable permission agree.
 */
static int
hibernate_md_private_page_map_flags(
    struct hibernate_md_private_builder *builder, vm_paddr_t pa,
    pt_entry_t flags)
{
	pt_entry_t entry, *pt, pde;
	vm_paddr_t super_base, super_pa;
	u_int leaf, pte_index, pd;
	int error;

	if ((pa & PAGE_MASK) != 0)
		return (EINVAL);

	/*
	 * hibernate_md_private_arena_map() installs 2 MiB identity
	 * superpages for every 2 MiB-aligned chunk intersecting the
	 * arena's byte range, using the minimum set of 2 MiB
	 * superpages.  Because the arena's byte range is not itself
	 * 2 MiB-aligned, the first/last superpage can cover physical
	 * memory outside the literal arena bytes -- and a destination,
	 * source-vector, or XSAVE page can legitimately fall in that
	 * already-mapped padding (observed: arena_start 0x7d1c4000's
	 * covering superpage at 0x7d000000 also covers an unrelated
	 * destination page at the same address).  Detect an existing,
	 * permission-compatible superpage translation here and treat the
	 * request as already satisfied, mirroring the PTE-level
	 * idempotent-if-compatible check below one level down, rather
	 * than reporting a hard EINVAL collision for a mapping the
	 * superpage already grants.  A real permission mismatch (e.g. the
	 * XSAVE page's required NX bit against a non-NX arena superpage)
	 * still correctly refuses.
	 */
	error = hibernate_md_private_pd_get(builder, pa, &pd);
	if (error != 0)
		return (error);
	pde = builder->hmb_pd[pd]
		  .hmp_entries[(u_int)((pa >> PDRSHIFT) & (NPDEPG - 1))];
	if ((pde & X86_PG_V) != 0 && (pde & PG_PS) != 0) {
		super_base = pde & PG_PS_FRAME;
		super_pa = super_base | (pa & PDRMASK);
		if (super_pa == pa &&
		    (pde & (X86_PG_V | X86_PG_RW)) == (X86_PG_V | X86_PG_RW) &&
		    (pde & X86_PG_NX) == (flags & X86_PG_NX))
			return (0);
		return (EINVAL);
	}

	error = hibernate_md_private_leaf_get(builder, pa, &leaf);
	if (error != 0)
		return (error);
	pt = builder->hmb_leaf[leaf].hml_entries;
	pte_index = (u_int)((pa >> PAGE_SHIFT) & (NPTEPG - 1));
	entry = pa | X86_PG_V | X86_PG_RW | flags;
	if ((pt[pte_index] & X86_PG_V) != 0) {
		if ((pt[pte_index] & (PG_FRAME | X86_PG_NX)) !=
		    (entry & (PG_FRAME | X86_PG_NX)))
			return (EINVAL);
		return (0);
	}
	pt[pte_index] = entry;
	return (0);
}

/*
 * Install the private tree's one non-identity mapping.  Pass the VA as the
 * index key because the private builder keys every level by the address being
 * mapped; the installed leaf's frame is the landing PA, not the VA.
 */
static int
hibernate_md_private_landing_map(struct hibernate_md_private_builder *builder,
    vm_offset_t va, vm_paddr_t pa)
{
	pt_entry_t entry, *pt;
	u_int leaf, pte_index;
	int error;

	if ((va & PAGE_MASK) != 0 || (pa & PAGE_MASK) != 0)
		return (EINVAL);
	error = hibernate_md_private_leaf_get(builder, (vm_paddr_t)va, &leaf);
	if (error != 0)
		return (error);
	pt = builder->hmb_leaf[leaf].hml_entries;
	pte_index = (u_int)((va >> PAGE_SHIFT) & (NPTEPG - 1));
	entry = pa | X86_PG_V | X86_PG_A;
	if ((pt[pte_index] & X86_PG_V) != 0) {
		if ((pt[pte_index] & PG_FRAME) != pa ||
		    (pt[pte_index] &
			(X86_PG_RW | X86_PG_U | X86_PG_NX | X86_PG_G)) != 0)
			return (EINVAL);
		return (0);
	}
	pt[pte_index] = entry;
	return (0);
}

static int
hibernate_md_private_page_map(struct hibernate_md_private_builder *builder,
    vm_paddr_t pa)
{
	return (hibernate_md_private_page_map_flags(builder, pa, 0));
}

/*
 * Map only the 2 MiB chunks intersecting the arena.  The first and last
 * chunks may include padding outside the arena, but untouched PDEs in the
 * same 1 GiB PD remain zero.
 */
static int
hibernate_md_private_arena_map(struct hibernate_md_private_builder *builder,
    vm_paddr_t start, vm_paddr_t end)
{
	vm_paddr_t pa;
	pd_entry_t *pd_entries;
	u_int pd, pde_index;
	int error;

	pa = start & ~(vm_paddr_t)(NBPDR - 1);
	while (pa < end) {
		error = hibernate_md_private_pd_get(builder, pa, &pd);
		if (error != 0)
			return (error);
		pd_entries = builder->hmb_pd[pd].hmp_entries;
		pde_index = (u_int)((pa >> PDRSHIFT) & (NPDEPG - 1));
		if ((pd_entries[pde_index] & X86_PG_V) != 0)
			return (EINVAL);
		pd_entries[pde_index] = pa | X86_PG_V | X86_PG_RW | PG_PS;
		if (__builtin_add_overflow(pa, (vm_paddr_t)NBPDR, &pa))
			return (EOVERFLOW);
	}
	return (0);
}

/*
 * hibernate_md_private_leaf_requirement: compute, with checked arithmetic
 * and no page-table side effects, the number of distinct 2 MiB-aligned
 * leaf regions hibernate_md_private_tree_build() will need to
 * identity-map: the arena, every coalesced destination run, every
 * scattered source page, the contiguous source-vector storage range,
 * and the non-identity landing page.
 *
 * Destination and source pages are counted together and exactly: each
 * 2 MiB region holding at least one of them is counted once, whichever
 * set its pages belong to and in whatever order they are named.  The
 * source vector is in destination order, so its source addresses follow
 * the staging allocator's order and need not ascend; a transient bitmap
 * with one bit per 2 MiB region below the highest named address records
 * the regions already seen.  The vector itself is only read: the
 * trampoline consumes it in destination order.  The bitmap is bounded by
 * HIBERNATE_MD_LEAF_REGION_MAX and freed on every return path.
 *
 * The arena, vector storage, and landing-page contributions are each
 * counted independently (never deduplicated against the page count or
 * each other): this can only overcount, never undercount, so the computed
 * requirement is a safe upper bound on the leaf pages the real pass will
 * consume.
 *
 * Returns 0 with *out set on success; EOVERFLOW on checked-arithmetic
 * failure; EINVAL if ha_dst_intervals is unpublished, empty, or malformed
 * (callers must not reach here before VALIDATE has published it); E2BIG
 * if an address lies above the bitmap bound; ENOMEM if the bitmap cannot
 * be allocated.
 */
#endif /* !_HIBERNATE_LEAF_REQUIREMENT_TEST */

#if !defined(_HIBERNATE_PLATFORM_CHECK_TEST)
/*
 * Bound of the leaf-requirement bitmap: one bit per 2 MiB region of the
 * low 4 TiB of physical address space, 256 KiB at most.
 */
#define HIBERNATE_MD_LEAF_REGION_MAX  (UINT64_C(1) << 21)
#define HIBERNATE_MD_LEAF_REGION_WORD 64

#ifdef _HIBERNATE_LEAF_REQUIREMENT_TEST
/* Test seams: live-allocation count and allocation-failure injection. */
static unsigned int hibernate_md_test_region_map_live;
static bool hibernate_md_test_region_map_fail;

static uint64_t *
hibernate_md_region_map_alloc(uint64_t words)
{
	uint64_t *map;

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
	return (malloc((size_t)words * sizeof(uint64_t), M_TEMP,
	    M_NOWAIT | M_ZERO));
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
		bit = UINT64_C(1) << (region % HIBERNATE_MD_LEAF_REGION_WORD);
		if ((map[region / HIBERNATE_MD_LEAF_REGION_WORD] & bit) != 0)
			continue;
		map[region / HIBERNATE_MD_LEAF_REGION_WORD] |= bit;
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
hibernate_md_private_leaf_requirement(const struct hibernate_attempt *ha,
    vm_paddr_t arena_end, const vm_paddr_t *vector, uint64_t vector_count,
    vm_paddr_t vector_pa, uint64_t vector_pages, uint64_t *out)
{
	uint64_t *map;
	vm_paddr_t region, start, end, bytes, top, vector_end;
	uint64_t count, i, nregions;
	int error;

	if (!ha->ha_dst_valid || ha->ha_dst_intervals == NULL ||
	    ha->ha_dst_count == 0)
		return (EINVAL);
	if (vector_count != 0 && vector == NULL)
		return (EINVAL);

	/* Size the bitmap from the highest destination or source address. */
	top = 0;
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
	if (__builtin_add_overflow(top, (vm_paddr_t)(NBPDR - 1), &top))
		return (EOVERFLOW);
	nregions = top >> PDRSHIFT;
	if (nregions > HIBERNATE_MD_LEAF_REGION_MAX)
		return (E2BIG);
	map = hibernate_md_region_map_alloc(
	    howmany(nregions, HIBERNATE_MD_LEAF_REGION_WORD));
	if (map == NULL)
		return (ENOMEM);

	/*
	 * Destination runs and scattered source pages: count the distinct
	 * 2 MiB regions they fall in, not the pages themselves.  The leaf
	 * budget is a count of hmb_leaf[] entries, and
	 * hibernate_md_private_leaf_get() allocates exactly one per distinct
	 * 2 MiB base, so counting pages would over-count by up to the
	 * 512-way PTE packing factor.
	 */
	count = 0;
	for (i = 0; i < ha->ha_dst_count; i++) {
		error = hibernate_md_region_map_mark(map, nregions,
		    ha->ha_dst_intervals[i * 2],
		    ha->ha_dst_intervals[i * 2 + 1], &count);
		if (error != 0)
			goto out;
	}
	for (i = 0; i < vector_count; i++) {
		error = hibernate_md_region_map_mark(map, nregions, vector[i],
		    vector[i] + HIB_PAGE_SIZE, &count);
		if (error != 0)
			goto out;
	}

	/* Arena: always counted, never deduplicated against the pages. */
	error = EOVERFLOW;
	region = ha->ha_arena_start & ~(vm_paddr_t)(NBPDR - 1);
	if (__builtin_add_overflow(count, 1, &count))
		goto out;
	while (region < arena_end) {
		if (__builtin_add_overflow(region, (vm_paddr_t)NBPDR, &region))
			goto out;
		if (region >= arena_end)
			break;
		if (__builtin_add_overflow(count, 1, &count))
			goto out;
	}

	/* Contiguous source-vector storage range. */
	if (__builtin_mul_overflow(vector_pages, (uint64_t)HIB_PAGE_SIZE,
		&bytes) ||
	    __builtin_add_overflow(vector_pa, bytes, &vector_end))
		goto out;
	if (vector_pages != 0) {
		region = vector_pa & ~(vm_paddr_t)(NBPDR - 1);
		if (__builtin_add_overflow(count, 1, &count))
			goto out;
		while (region < vector_end) {
			if (__builtin_add_overflow(region, (vm_paddr_t)NBPDR,
				&region))
				goto out;
			if (region >= vector_end)
				break;
			if (__builtin_add_overflow(count, 1, &count))
				goto out;
		}
	}

	/* Non-identity landing page: one region. */
	if (__builtin_add_overflow(count, 1, &count))
		goto out;

	*out = count;
	error = 0;
out:
	hibernate_md_region_map_free(map);
	return (error);
}

#ifdef _HIBERNATE_LEAF_REQUIREMENT_TEST
bool
#else
static bool
#endif
hibernate_md_leaf_budget_ok(uint64_t required, uint64_t budget)
{
	return (required <= budget);
}
#endif /* !_HIBERNATE_PLATFORM_CHECK_TEST */

#if !defined(_HIBERNATE_LEAF_REQUIREMENT_TEST) && \
    !defined(_HIBERNATE_PLATFORM_CHECK_TEST)

/*
 * Construct the arena-owned private CR3.  Arena execution/data is covered
 * by the minimum set of 2 MiB superpages.  Destination pages, source pages,
 * source-vector pages, and the staged XSAVE page use exact 4 KiB PTEs from
 * the leaf budget (HIBERNATE_ARENA_PT_LEAF_PAGES, rule version 2; see
 * hibernate.h).  No untouched PDE in a referenced 1 GiB region is
 * populated.
 *
 * hmb_leaf[] is heap-allocated here (not stack-resident) and freed on
 * every return path: HIBERNATE_ARENA_PT_LEAF_PAGES is sized from a
 * measured real-world requirement, not a small compile-time constant, so
 * it no longer fits safely in struct hibernate_md_private_builder's
 * stack frame.
 */
static int hibernate_md_private_global_validate(
    const struct hibernate_md_private_builder *builder);

static int
hibernate_md_private_tree_build(struct hibernate_attempt *ha,
    const struct hibernate_md_arena_layout *layout,
    const struct hibernate_md_run *runs, uint64_t run_count,
    const vm_paddr_t *vector, uint64_t vector_count,
    vm_paddr_t *private_cr3_out, uint64_t *leaf_pages_out)
{
	struct hibernate_md_private_builder builder;
	vm_paddr_t arena_end, pa, run_end, root_pa;
	uint64_t bytes, i, leaf_required;
	int error;

	if (__builtin_add_overflow(ha->ha_arena_start, ha->ha_arena_size,
		&arena_end))
		return (EOVERFLOW);

	/*
	 * Fail closed with a named, measured refusal before any allocation
	 * or page-table construction, rather than letting a generic ENOMEM
	 * surface deep inside hibernate_md_private_leaf_get() once the
	 * budget is already exhausted.  The source-vector storage is an
	 * arena component, so it is counted with the arena and no separate
	 * storage range is passed.
	 */
	error = hibernate_md_private_leaf_requirement(ha, arena_end, vector,
	    vector_count, 0, 0, &leaf_required);
	if (error != 0) {
		printf("hibernate: private-tree leaf-page requirement "
		       "not measurable: error %d; refusing\n",
		    error);
		return (error);
	}
	if (!hibernate_md_leaf_budget_ok(leaf_required,
		HIBERNATE_ARENA_PT_LEAF_PAGES)) {
		printf("hibernate: private-tree leaf-page budget exceeded: "
		       "measured requirement %ju distinct 2 MiB regions, "
		       "budget %ju (HIBERNATE_ARENA_PT_LEAF_PAGES); refusing\n",
		    (uintmax_t)leaf_required,
		    (uintmax_t)HIBERNATE_ARENA_PT_LEAF_PAGES);
		return (ENOMEM);
	}

	__builtin_memset(&builder, 0, sizeof(builder));
	builder.hmb_layout = layout;
	builder.hmb_pml4_pa = layout->private_pt_pa;
	if (__builtin_add_overflow(builder.hmb_pml4_pa,
		(vm_paddr_t)(HIBERNATE_ARENA_PT_PML4_PAGES * HIB_PAGE_SIZE),
		&builder.hmb_pdpt_base) ||
	    __builtin_add_overflow(builder.hmb_pdpt_base,
		(vm_paddr_t)(HIBERNATE_ARENA_PT_PDPT_PAGES * HIB_PAGE_SIZE),
		&builder.hmb_pd_base) ||
	    __builtin_add_overflow(builder.hmb_pd_base,
		(vm_paddr_t)(HIBERNATE_ARENA_PT_PD_PAGES * HIB_PAGE_SIZE),
		&builder.hmb_leaf_base) ||
	    __builtin_mul_overflow((vm_paddr_t)HIBERNATE_ARENA_PRIVATE_PT_PAGES,
		(vm_paddr_t)HIB_PAGE_SIZE, &bytes) ||
	    __builtin_add_overflow(layout->private_pt_pa, bytes,
		&builder.hmb_end))
		return (EOVERFLOW);

	builder.hmb_leaf_capacity = HIBERNATE_ARENA_PT_LEAF_PAGES;
	builder.hmb_leaf = (struct hibernate_md_private_leaf *)malloc(
	    (size_t)HIBERNATE_ARENA_PT_LEAF_PAGES * sizeof(*builder.hmb_leaf),
	    M_TEMP, M_NOWAIT | M_ZERO);
	if (builder.hmb_leaf == NULL)
		return (ENOMEM);

	root_pa = builder.hmb_pml4_pa;
	__builtin_memset((void *)PHYS_TO_DMAP(root_pa), 0, HIB_PAGE_SIZE);
	builder.hmb_pml4 = (pml4_entry_t *)PHYS_TO_DMAP(root_pa);
	*private_cr3_out = root_pa;

	error = hibernate_md_private_arena_map(&builder, ha->ha_arena_start,
	    arena_end);
	if (error != 0)
		goto out;

	for (i = 0; i < run_count; i++) {
		if (runs[i].hmr_count == 0) {
			error = EINVAL;
			goto out;
		}
		if (__builtin_mul_overflow(runs[i].hmr_count,
			(uint64_t)HIB_PAGE_SIZE, &bytes) ||
		    __builtin_add_overflow(runs[i].hmr_pa, bytes, &run_end)) {
			error = EOVERFLOW;
			goto out;
		}
		for (pa = runs[i].hmr_pa; pa < run_end; pa += HIB_PAGE_SIZE) {
			error = hibernate_md_private_page_map(&builder, pa);
			if (error != 0)
				goto out;
		}
	}
	for (i = 0; i < vector_count; i++) {
		error = hibernate_md_private_page_map(&builder, vector[i]);
		if (error != 0)
			goto out;
	}
	error = hibernate_md_private_landing_map(&builder,
	    ha->ha_image.hi_cb.hc_landing_va, ha->ha_image.hi_cb.hc_landing_pa);
	if (error != 0)
		goto out;

	error = hibernate_md_private_global_validate(&builder);
	if (error != 0)
		goto out;

	KASSERT(builder.hmb_nleaf <= builder.hmb_leaf_capacity,
	    ("hibernate private leaf-page budget exceeded"));
	KASSERT(builder.hmb_npd <= HIBERNATE_ARENA_PT_PD_PAGES,
	    ("hibernate private PD-page budget exceeded"));
	KASSERT(builder.hmb_nsuper <= HIBERNATE_ARENA_PT_PDPT_PAGES,
	    ("hibernate private PDPT-page budget exceeded"));
	*leaf_pages_out = builder.hmb_nleaf;
	printf("hibernate: md: private tree uses %u leaf pages, measured "
	       "requirement %ju, budget %ju\n",
	    builder.hmb_nleaf, (uintmax_t)leaf_required,
	    (uintmax_t)HIBERNATE_ARENA_PT_LEAF_PAGES);
	error = 0;
out:
	free(builder.hmb_leaf, M_TEMP);
	return (error);
}

static int
hibernate_md_private_global_validate(
    const struct hibernate_md_private_builder *builder)
{
	const uint64_t *entries;
	u_int i, j;

	entries = (const uint64_t *)builder->hmb_pml4;
	for (j = 0; j < NPML4EPG; j++)
		if ((entries[j] & (X86_PG_V | X86_PG_G)) ==
		    (X86_PG_V | X86_PG_G))
			return (EINVAL);
	for (i = 0; i < builder->hmb_nsuper; i++) {
		entries = (const uint64_t *)builder->hmb_pdpt[i];
		for (j = 0; j < NPDPEPG; j++)
			if ((entries[j] & (X86_PG_V | X86_PG_G)) ==
			    (X86_PG_V | X86_PG_G))
				return (EINVAL);
	}
	for (i = 0; i < builder->hmb_npd; i++) {
		entries = (const uint64_t *)builder->hmb_pd[i].hmp_entries;
		for (j = 0; j < NPDEPG; j++)
			if ((entries[j] & (X86_PG_V | X86_PG_G)) ==
			    (X86_PG_V | X86_PG_G))
				return (EINVAL);
	}
	for (i = 0; i < builder->hmb_nleaf; i++) {
		entries = (const uint64_t *)builder->hmb_leaf[i].hml_entries;
		for (j = 0; j < NPTEPG; j++)
			if ((entries[j] & (X86_PG_V | X86_PG_G)) ==
			    (X86_PG_V | X86_PG_G))
				return (EINVAL);
	}
	return (0);
}

/*
 * Result of an independent software page-table walk.  hmw_flags contains
 * the effective V/RW/U permissions accumulated across every traversed
 * level, rather than merely the terminal entry's bits.
 */
struct hibernate_md_walk {
	vm_paddr_t hmw_pa;
	uint64_t hmw_flags;
};

/*
 * Walk an arbitrary four-level amd64 page table rooted at root_pa.
 * This is deliberately independent of the private-tree constructor.
 */
static bool
hibernate_md_tree_walk(vm_paddr_t root_pa, vm_offset_t va,
    struct hibernate_md_walk *walk)
{
	pml4_entry_t *pml4;
	pdp_entry_t *pdp;
	pd_entry_t *pd;
	pt_entry_t *pt;
	uint64_t entry, flags;
	u_int index;

	flags = X86_PG_V | X86_PG_RW | X86_PG_U;
	pml4 = (pml4_entry_t *)PHYS_TO_DMAP(root_pa & PG_FRAME);
	index = (u_int)((va >> PML4SHIFT) & (NPML4EPG - 1));
	entry = pml4[index];
	if ((entry & X86_PG_V) == 0)
		return (false);
	flags &= entry | ~(X86_PG_V | X86_PG_RW | X86_PG_U);
	flags |= entry & (X86_PG_NX | X86_PG_G);

	pdp = (pdp_entry_t *)PHYS_TO_DMAP(entry & PG_FRAME);
	index = (u_int)((va >> PDPSHIFT) & (NPDPEPG - 1));
	entry = pdp[index];
	if ((entry & X86_PG_V) == 0)
		return (false);
	flags &= entry | ~(X86_PG_V | X86_PG_RW | X86_PG_U);
	flags |= entry & (X86_PG_NX | X86_PG_G);
	if ((entry & PG_PS) != 0) {
		walk->hmw_pa = (entry & PG_PS_PDP_FRAME) | (va & PDPMASK);
		walk->hmw_flags = flags;
		return (true);
	}

	pd = (pd_entry_t *)PHYS_TO_DMAP(entry & PG_FRAME);
	index = (u_int)((va >> PDRSHIFT) & (NPDEPG - 1));
	entry = pd[index];
	if ((entry & X86_PG_V) == 0)
		return (false);
	flags &= entry | ~(X86_PG_V | X86_PG_RW | X86_PG_U);
	flags |= entry & (X86_PG_NX | X86_PG_G);
	if ((entry & PG_PS) != 0) {
		walk->hmw_pa = (entry & PG_PS_FRAME) | (va & PDRMASK);
		walk->hmw_flags = flags;
		return (true);
	}

	pt = (pt_entry_t *)PHYS_TO_DMAP(entry & PG_FRAME);
	index = (u_int)((va >> PAGE_SHIFT) & (NPTEPG - 1));
	entry = pt[index];
	if ((entry & X86_PG_V) == 0)
		return (false);
	flags &= entry | ~(X86_PG_V | X86_PG_RW | X86_PG_U);
	flags |= entry & (X86_PG_NX | X86_PG_G);
	walk->hmw_pa = (entry & PG_FRAME) | (va & PAGE_MASK);
	walk->hmw_flags = flags;
	return (true);
}

static bool
hibernate_md_walk_matches(vm_paddr_t root_pa, vm_offset_t va,
    vm_paddr_t expected_pa, uint64_t expected_flags)
{
	struct hibernate_md_walk walk;
	const uint64_t permission_mask = X86_PG_V | X86_PG_RW | X86_PG_U;

	if (!hibernate_md_tree_walk(root_pa, va, &walk))
		return (false);
	return (walk.hmw_pa == expected_pa &&
	    (walk.hmw_flags & permission_mask) == expected_flags);
}

static int
hibernate_md_no_selfcopy_validate(const struct hibernate_md_run *runs,
    uint64_t run_count, const vm_paddr_t *vector, uint64_t vector_count)
{
	vm_paddr_t destination, offset;
	uint64_t i, j, page;

	page = 0;
	for (i = 0; i < run_count; i++) {
		for (j = 0; j < runs[i].hmr_count; j++) {
			if (page >= vector_count ||
			    __builtin_mul_overflow(j, (uint64_t)HIB_PAGE_SIZE,
				&offset) ||
			    __builtin_add_overflow(runs[i].hmr_pa, offset,
				&destination))
				return (EINVAL);
			if (vector[page] == destination)
				return (EINVAL);
			page++;
		}
	}
	return (page == vector_count ? 0 : EINVAL);
}

/*
 * Independently prove every mapping the private-domain trampoline may touch.
 * All arithmetic used to enumerate runs and arena pages is checked.  The
 * source-vector storage is an arena component and is proven with the arena.
 */
static int
hibernate_md_private_tree_validate(const struct hibernate_attempt *ha,
    const struct hibernate_md_run *runs, uint64_t run_count,
    const vm_paddr_t *vector, uint64_t vector_count, vm_paddr_t private_cr3)
{
	vm_paddr_t arena_end, pa, run_end;
	uint64_t bytes, i;

	if (__builtin_add_overflow(ha->ha_arena_start, ha->ha_arena_size,
		&arena_end))
		return (EOVERFLOW);
	for (pa = ha->ha_arena_start; pa < arena_end; pa += HIB_PAGE_SIZE) {
		if (!hibernate_md_walk_matches(private_cr3, pa, pa,
			X86_PG_V | X86_PG_RW))
			return (EINVAL);
	}

	for (i = 0; i < run_count; i++) {
		if (__builtin_mul_overflow(runs[i].hmr_count,
			(uint64_t)HIB_PAGE_SIZE, &bytes) ||
		    __builtin_add_overflow(runs[i].hmr_pa, bytes, &run_end))
			return (EOVERFLOW);
		for (pa = runs[i].hmr_pa; pa < run_end; pa += HIB_PAGE_SIZE) {
			if (!hibernate_md_walk_matches(private_cr3, pa, pa,
				X86_PG_V | X86_PG_RW))
				return (EINVAL);
		}
	}

	for (i = 0; i < vector_count; i++) {
		if (!hibernate_md_walk_matches(private_cr3, vector[i],
			vector[i], X86_PG_V | X86_PG_RW))
			return (EINVAL);
	}
	{
		struct hibernate_md_walk walk;

		if (!hibernate_md_tree_walk(private_cr3,
			ha->ha_image.hi_cb.hc_landing_va, &walk) ||
		    walk.hmw_pa != ha->ha_image.hi_cb.hc_landing_pa ||
		    (walk.hmw_flags &
			(X86_PG_V | X86_PG_RW | X86_PG_U | X86_PG_NX |
			    X86_PG_G)) != X86_PG_V)
			return (EINVAL);
	}
	return (0);
}

/*
 * Validate one saved descriptor-table register value.  Refuse an
 * invalid descriptor table before the no-return boundary.  The
 * base must be canonical in the kernel half and the limit must describe at
 * least the mandatory descriptors; the covered range must not wrap.
 */
static bool
hibernate_md_dtr_valid(uint16_t limit, uint64_t base)
{
	uint64_t end;

	if (base >> 48 != 0xffff)
		return (false);
	if (limit < 7)
		return (false);
	if (__builtin_add_overflow(base, (uint64_t)limit, &end))
		return (false);
	return (end >= base);
}

int
hibernate_machdep_prepare(struct hibernate_attempt *ha)
{
	struct hibernate_md_arena_layout layout;
	struct hibernate_arena_header hah;
	struct hibernate_handoff_record hhr;
	struct hibernate_md_run *runs;
	vm_paddr_t vector_pa, vector_end, private_cr3, arena_end;
	const vm_paddr_t *vector_va;
	vm_paddr_t *scratch;
	uint64_t vector_bytes;
	uintptr_t trampoline_size;
	vm_offset_t trampoline_identity_va;
	uint64_t private_canary_len, private_canary_off;
	uint64_t private_leaf_pages;
	uint64_t run_canary_len, run_canary_off;
	uint64_t run_count, p;
	uint64_t di, phys_limit;
	bool refuse_la57, refuse_mtrr;
	uint8_t *header_buf, *handoff_buf, *trampoline_buf;
	int error;

	/* 1. Preconditions. */
	if (ha == NULL)
		return (EINVAL);
	if (!ha->ha_has_arena || !ha->ha_dst_valid)
		return (EINVAL);
	if (!ha->ha_has_safe_pages || ha->ha_staging == NULL)
		return (EINVAL);

	/* 2. Arena-bridge-boundary proof. */
	error = hibernate_md_arena_layout_compute(ha, &layout);
	if (error != 0)
		return (error);
	if (ha->ha_image.hi_cb.hc_arena_start != ha->ha_arena_start ||
	    ha->ha_image.hi_cb.hc_arena_size != ha->ha_arena_size) {
		return (EINVAL);
	}
	if (__builtin_add_overflow(ha->ha_arena_start, ha->ha_arena_size,
		&arena_end))
		return (EOVERFLOW);

	/*
	 * hibernate_setup_identity_map() is idempotent (its own
	 * map_initialized guard).  The freshly booted resume kernel needs
	 * this low-4GiB identity range for the saved-domain validation that
	 * follows: the later identity-VA proofs in this function walk
	 * kernel_pmap directly, not the private CR3, and so require the
	 * range to already exist.
	 */
	error = hibernate_setup_identity_map(ha, layout.identity_map_pa);
	if (error != 0)
		return (error);

	/* 3. CPU-state compatibility (unchanged call). */
	error = hibernate_amd64_cpu_validate(&ha->ha_image.hi_pcb, &refuse_la57,
	    &refuse_mtrr);
	if (error != 0)
		return (error);
	if (refuse_la57 || refuse_mtrr)
		return (EINVAL);

	/*
	 * The staged source-PA vector lives on scattered pages, while the
	 * arena header and the trampoline name it by one physical address.
	 * Copy it into the arena's contiguous source-vector component and
	 * use that copy from here on.  The accessor is implemented in
	 * sys/kern/kern_hibernate.c.
	 */
	vector_pa = layout.source_vector_pa;
	error = hibernate_staging_source_vector_copy(ha,
	    (void *)PHYS_TO_DMAP(vector_pa), layout.source_vector_bytes,
	    &vector_bytes);
	if (error != 0)
		return (error);
	if (__builtin_add_overflow(vector_pa, vector_bytes, &vector_end) ||
	    vector_pa < ha->ha_arena_start || vector_end > arena_end)
		return (EINVAL);
	vector_va = (const vm_paddr_t *)PHYS_TO_DMAP(vector_pa);
	p = ha->ha_image.hi_destination_pages;

	/*
	 * Prove that the saved object is non-empty, no larger than its sole
	 * staging page, and exactly matches the saved-PCB length.
	 */
	if (ha->ha_image.hi_xsave_length == 0 ||
	    ha->ha_image.hi_xsave_length > HIB_PAGE_SIZE ||
	    ha->ha_image.hi_xsave_length !=
		ha->ha_image.hi_pcb.hp_xsave_length) {
		return (EINVAL);
	}

	/*
	 * Physical-address-width compatibility.  Every
	 * mapped or dereferenced PA must be representable in
	 * the CPU's supported physical-address width, so that no mapping or
	 * access is silently truncated by the hardware.
	 */
	if (cpu_maxphyaddr == 0 || cpu_maxphyaddr > 64)
		return (EINVAL);
	phys_limit = UINT64_C(1) << cpu_maxphyaddr;
	if ((uint64_t)arena_end > phys_limit)
		return (EINVAL);
	for (di = 0; di < ha->ha_dst_count; di++) {
		if ((uint64_t)ha->ha_dst_intervals[di * 2 + 1] > phys_limit)
			return (EINVAL);
	}

	/*
	 * Descriptor-table validity: reject an
	 * invalid saved GDTR/IDTR before publishing it to the restore path.
	 */
	if (!hibernate_md_dtr_valid(ha->ha_image.hi_pcb.hp_gdtr_limit,
		ha->ha_image.hi_pcb.hp_gdtr_base) ||
	    !hibernate_md_dtr_valid(ha->ha_image.hi_pcb.hp_idtr_limit,
		ha->ha_image.hi_pcb.hp_idtr_base)) {
		return (EINVAL);
	}

	/* 4. Coalesced destination run table. */
	error = hibernate_md_build_run_table(ha, &layout, &run_count);
	if (error != 0)
		return (error);
	runs = (struct hibernate_md_run *)PHYS_TO_DMAP(layout.run_table_pa);
	error = hibernate_md_no_selfcopy_validate(runs, run_count, vector_va,
	    p);
	if (error != 0)
		return (error);

	/* 5.4 steps 1-3: overlap/disjointness canaries. */
	if (p > SIZE_MAX / sizeof(vm_paddr_t))
		return (EOVERFLOW);
	scratch = (vm_paddr_t *)malloc((size_t)p * sizeof(vm_paddr_t), M_TEMP,
	    M_NOWAIT);
	if (scratch == NULL)
		return (ENOMEM);
	error = hibernate_md_source_disjoint(vector_va, p, scratch, ha,
	    ha->ha_arena_start, arena_end);
	free(scratch, M_TEMP);
	if (error != 0)
		return (error);
	/* 5. Build the private CR3 tree. */
	error = hibernate_md_private_tree_build(ha, &layout, runs, run_count,
	    vector_va, p, &private_cr3, &private_leaf_pages);
	if (error != 0)
		return (error);

	/*
	 * Copy the complete position-independent object into the arena and
	 * prove it through the private identity mapping.
	 */
	trampoline_buf = (uint8_t *)PHYS_TO_DMAP(layout.trampoline_pa);
	if (__builtin_add_overflow(
		(uintptr_t)hibernate_tramp_end - (uintptr_t)hibernate_tramp_entry,
		(uintptr_t)(HIBERNATE_ARENA_ALIGNMENT - 1), &trampoline_size))
		return (EOVERFLOW);
	trampoline_size &= ~(uintptr_t)(HIBERNATE_ARENA_ALIGNMENT - 1);
	if (trampoline_size == 0 ||
	    trampoline_size > (uintptr_t)HIBERNATE_ARENA_TRAMPOLINE_BYTES)
		return (E2BIG);
	bcopy((const void *)hibernate_tramp_entry, trampoline_buf,
	    trampoline_size);
	trampoline_identity_va = (vm_offset_t)layout.trampoline_pa;

	error = hibernate_md_private_tree_validate(ha, runs, run_count,
	    vector_va, p, private_cr3);
	if (error != 0)
		return (error);
	if (bcmp((const void *)hibernate_tramp_entry, trampoline_buf,
		trampoline_size) != 0 ||
	    bcmp((const void *)hibernate_tramp_entry,
		(const void *)trampoline_identity_va, trampoline_size) != 0)
		return (EINVAL);

	/*
	 * Compute both additional canary ranges before any canary write.
	 * The active run entries and active page-table pages remain untouched.
	 */
	if (__builtin_mul_overflow(run_count, (uint64_t)sizeof(*runs),
		&run_canary_off) ||
	    __builtin_mul_overflow(layout.run_table_max - run_count,
		(uint64_t)sizeof(*runs), &run_canary_len))
		return (EOVERFLOW);
	if (private_leaf_pages > HIBERNATE_ARENA_PT_LEAF_PAGES)
		return (EINVAL);
	if (__builtin_add_overflow((uint64_t)(HIBERNATE_ARENA_PT_PML4_PAGES +
				       HIBERNATE_ARENA_PT_PDPT_PAGES +
				       HIBERNATE_ARENA_PT_PD_PAGES),
		private_leaf_pages, &private_canary_off) ||
	    __builtin_mul_overflow(private_canary_off, (uint64_t)HIB_PAGE_SIZE,
		&private_canary_off) ||
	    __builtin_mul_overflow((uint64_t)HIBERNATE_ARENA_PT_LEAF_PAGES -
		    private_leaf_pages,
		(uint64_t)HIB_PAGE_SIZE, &private_canary_len))
		return (EOVERFLOW);

	/*
	 * 7. Guard only unused storage tails.  Header, trampoline, stack,
	 * handoff, active runs, and active paging structures remain pristine
	 * because they are subsequently encoded, executed, or consumed.
	 */
	if (run_canary_len >= 16)
		hibernate_md_canary_write(layout.run_table_pa + run_canary_off,
		    run_canary_len);
	if (private_canary_len >= 16)
		hibernate_md_canary_write(layout.private_pt_pa +
			private_canary_off,
		    private_canary_len);

	/*
	 * All fallible preconditions and validation checks precede header
	 * encoding, including the consumer requirement used by the handoff.
	 */
	if (ha->ha_cp == NULL || ha->ha_cp->provider == NULL ||
	    ha->ha_cp->provider->name[0] == '\0')
		return (EINVAL);
	if (strlen(ha->ha_cp->provider->name) >= sizeof(hhr.hhr_provider_name))
		return (ENAMETOOLONG);

	/* 8. Encode the handoff record, then the arena header last. */
	__builtin_memset(&hhr, 0, sizeof(hhr));
	hhr.hhr_magic = HIBERNATE_HANDOFF_MAGIC;
	hhr.hhr_version = HIBERNATE_HANDOFF_VERSION;
	hhr.hhr_encoded_size = HIBERNATE_HANDOFF_ENCODED_SIZE;
	__builtin_memset(hhr.hhr_provider_name, 0,
	    sizeof(hhr.hhr_provider_name));
	(void)strlcpy(hhr.hhr_provider_name, ha->ha_cp->provider->name,
	    sizeof(hhr.hhr_provider_name));
	hhr.hhr_provider_media_size = ha->ha_provider_size;
	hhr.hhr_provider_writable = 1;
	hhr.hhr_marker_offset = (uint64_t)ha->ha_marker_offset;
	hhr.hhr_image_offset = ha->ha_image.hi_cb.hc_payload_start;
	hhr.hhr_image_length = ha->ha_image.hi_cb.hc_image_length;
	hhr.hhr_marker_sequence = 0;
	hhr.hhr_marker_state = (uint32_t)ha->ha_marker_result.marker.hm_state;
	hhr.hhr_completion_provider_acquired = ha->ha_has_provider ? 1 : 0;
	hhr.hhr_completion_consumer_attached = 0;

	handoff_buf = (uint8_t *)PHYS_TO_DMAP(layout.handoff_pa);
	error = hibernate_handoff_record_encode(handoff_buf,
	    HIBERNATE_HANDOFF_ENCODED_SIZE, &hhr);
	if (error != 0)
		return (error);

	__builtin_memset(&hah, 0, sizeof(hah));
	hah.hah_magic = HIBERNATE_ARENA_HEADER_MAGIC;
	hah.hah_version = HIBERNATE_ARENA_HEADER_VERSION;
	hah.hah_header_size = HIBERNATE_ARENA_HEADER_ENCODED_SIZE;
	hah.hah_arena_pa = ha->ha_arena_start;
	hah.hah_arena_size = ha->ha_arena_size;
	hah.hah_private_cr3_pa = private_cr3;
	hah.hah_saved_cr3_pa = ha->ha_image.hi_pcb.hp_cr3;
	hah.hah_trampoline_pa = layout.trampoline_pa;
	hah.hah_trampoline_identity_va = trampoline_identity_va;
	hah.hah_reserved_040 = 0;
	hah.hah_arena_stack_pa = layout.stack_pa;
	hah.hah_arena_stack_size = HIBERNATE_ARENA_STACK_BYTES;
	hah.hah_source_vector_pa = vector_pa;
	hah.hah_first_destination_pa = run_count != 0 ? runs[0].hmr_pa : 0;
	hah.hah_destination_page_count = p;
	hah.hah_iterator_pa = layout.run_table_pa;
	hah.hah_handoff_record_pa = layout.handoff_pa;
	hah.hah_reserved_080 = 0;
	hah.hah_reserved_088 = 0;
	hah.hah_restore_kernel_va = ha->ha_image.hi_cb.hc_landing_va;
	hah.hah_saved_cr0 = ha->ha_image.hi_pcb.hp_cr0;
	hah.hah_saved_cr4 = ha->ha_image.hi_pcb.hp_cr4;
	hah.hah_saved_efer = ha->ha_image.hi_pcb.hp_efer;
	hah.hah_saved_pat = ha->ha_image.hi_pcb.hp_pat;
	hah.hah_saved_xcr0 = ha->ha_image.hi_pcb.hp_xcr0;
	hah.hah_gdtr.hap_limit = ha->ha_image.hi_pcb.hp_gdtr_limit;
	hah.hah_gdtr.hap_base = ha->ha_image.hi_pcb.hp_gdtr_base;
	hah.hah_idtr.hap_limit = ha->ha_image.hi_pcb.hp_idtr_limit;
	hah.hah_idtr.hap_base = ha->ha_image.hi_pcb.hp_idtr_base;
	hah.hah_reserved_0d8 = 0;
	hah.hah_terminal_flags = 0;
	hah.hah_saved_entry_rsp = 0;
	/*
	 * The handoff record length is retained in the arena for the resumed
	 * kernel to consume from the saved DMAP (#59).  The terminal assembly
	 * no longer copies the record; this field is the canonical encoded
	 * width and is the only accepted value.
	 */
	hah.hah_handoff_length = HIBERNATE_HANDOFF_ENCODED_SIZE;

	header_buf = (uint8_t *)PHYS_TO_DMAP(layout.header_pa);
	error = hibernate_arena_header_encode(header_buf,
	    HIBERNATE_ARENA_HEADER_ENCODED_SIZE, &hah);
	if (error != 0)
		return (error);

	/*
	 * Final prepare-to-enter integrity proof.  The executable page must
	 * equal the linked source through the direct map and both validated
	 * aliases.  Check unused-tail guards only after all encoders and
	 * page-table writes have completed.
	 */
	if (bcmp((const void *)hibernate_tramp_entry, trampoline_buf,
		trampoline_size) != 0 ||
	    bcmp((const void *)hibernate_tramp_entry,
		(const void *)trampoline_identity_va, trampoline_size) != 0 ||
	    (run_canary_len >= 16 &&
		!hibernate_md_canary_check(layout.run_table_pa + run_canary_off,
		    run_canary_len)) ||
	    (private_canary_len >= 16 &&
		!hibernate_md_canary_check(layout.private_pt_pa +
			private_canary_off,
		    private_canary_len)))
		return (EINVAL);

	printf("hibernate: md: self-copies 0, landing va=0x%jx pa=0x%jx\n",
	    (uintmax_t)ha->ha_image.hi_cb.hc_landing_va,
	    (uintmax_t)ha->ha_image.hi_cb.hc_landing_pa);
	hibernate_md_arena_header_pa = layout.header_pa;
	/*
	 * Publish the arena identity address of the entry only now that every
	 * check has passed: the terminal jump must land in the prepared arena
	 * copy, not in linked high-half text that the private tree does not
	 * map.
	 */
	hibernate_md_trampoline_entry_va = trampoline_identity_va;

	/* 9. Success. */
	return (0);
}

void
hibernate_machdep_enter(void)
{
	__asm__ __volatile__("movq %0, %%rdi\n\t"
			     "jmp *%1"
	    :
	    : "m"(hibernate_md_arena_header_pa),
	    "r"(hibernate_md_trampoline_entry_va)
	    : "rdi");
	__builtin_unreachable();
}
#endif /* !_HIBERNATE_LEAF_REQUIREMENT_TEST */
