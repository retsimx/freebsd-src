/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2002-2006 Rice University
 * Copyright (c) 2007 Alan L. Cox <alc@cs.rice.edu>
 * All rights reserved.
 *
 * This software was developed for the FreeBSD Project by Alan L. Cox,
 * Olivier Crameri, Peter Druschel, Sitaram Iyer, and Juan Navarro.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE COPYRIGHT
 * HOLDERS OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS
 * OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED
 * AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY
 * WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * _HIBERNATE_RESERVATION_TEST: narrow test-build mode.
 *
 * When this macro is defined, only vm_freelist_rem() and the
 * hibernate page-reservation primitives below are compiled.  The test
 * translation unit supplies minimal fixture types and stubs for the
 * lower-level primitives those functions call (vm_phys_free_pages(),
 * vm_domain_free_*(), vm_phys_enqueue_contig(), vm_phys_segs[],
 * vm_ndomains, vm_freelist_to_flind[], vm_phys_free_queues[]) before
 * including this file.  No buddy-allocator, NUMA, sysctl, or DDB code
 * is compiled in this mode.  The normal kernel build is the full
 * translation unit and is unaffected.
 */
#ifndef _HIBERNATE_RESERVATION_TEST
/*
 *	Physical memory system implementation
 *
 * Any external functions defined by this module are only to be used by the
 * virtual memory system.
 */

#include <sys/cdefs.h>
#include "opt_ddb.h"
#include "opt_vm.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/domainset.h>
#include <sys/lock.h>
#include <sys/kernel.h>
#include <sys/kthread.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/rwlock.h>
#include <sys/sbuf.h>
#include <sys/sched.h>
#include <sys/sysctl.h>
#include <sys/tree.h>
#include <sys/tslog.h>
#include <sys/unistd.h>
#include <sys/vmmeter.h>

#include <ddb/ddb.h>

#include <vm/vm.h>
#include <vm/vm_extern.h>
#include <vm/vm_param.h>
#include <vm/vm_kern.h>
#include <vm/vm_page.h>
#include <vm/vm_phys.h>
#include <vm/vm_pagequeue.h>

#include <sys/hibernate.h>

_Static_assert(sizeof(long) * NBBY >= VM_PHYSSEG_MAX,
    "Too many physsegs.");
_Static_assert(sizeof(long long) >= sizeof(vm_paddr_t),
    "vm_paddr_t too big for ffsll, flsll.");

#ifdef NUMA
struct mem_affinity __read_mostly *mem_affinity;
int __read_mostly *mem_locality;

static int numa_disabled;
static SYSCTL_NODE(_vm, OID_AUTO, numa, CTLFLAG_RD | CTLFLAG_MPSAFE, 0,
    "NUMA options");
SYSCTL_INT(_vm_numa, OID_AUTO, disabled, CTLFLAG_RDTUN | CTLFLAG_NOFETCH,
    &numa_disabled, 0, "NUMA-awareness in the allocators is disabled");
#endif

int __read_mostly vm_ndomains = 1;
domainset_t __read_mostly all_domains = DOMAINSET_T_INITIALIZER(0x1);

struct vm_phys_seg __read_mostly vm_phys_segs[VM_PHYSSEG_MAX];
int __read_mostly vm_phys_nsegs;
static struct vm_phys_seg vm_phys_early_segs[8];
static int vm_phys_early_nsegs;

struct vm_phys_fictitious_seg;
static int vm_phys_fictitious_cmp(struct vm_phys_fictitious_seg *,
    struct vm_phys_fictitious_seg *);

RB_HEAD(fict_tree, vm_phys_fictitious_seg) vm_phys_fictitious_tree =
    RB_INITIALIZER(&vm_phys_fictitious_tree);

struct vm_phys_fictitious_seg {
	RB_ENTRY(vm_phys_fictitious_seg) node;
	/* Memory region data */
	vm_paddr_t	start;
	vm_paddr_t	end;
	vm_page_t	first_page;
	vm_memattr_t	memattr;
};

RB_GENERATE_STATIC(fict_tree, vm_phys_fictitious_seg, node,
    vm_phys_fictitious_cmp);

static struct rwlock_padalign vm_phys_fictitious_reg_lock;
MALLOC_DEFINE(M_FICT_PAGES, "vm_fictitious", "Fictitious VM pages");

static struct vm_freelist __aligned(CACHE_LINE_SIZE)
    vm_phys_free_queues[MAXMEMDOM][VM_NFREELIST][VM_NFREEPOOL]
    [VM_NFREEORDER_MAX];

static int __read_mostly vm_nfreelists;

/*
 * These "avail lists" are globals used to communicate boot-time physical
 * memory layout to other parts of the kernel.  Each physically contiguous
 * region of memory is defined by a start address at an even index and an
 * end address at the following odd index.  Each list is terminated by a
 * pair of zero entries.
 *
 * dump_avail tells the dump code what regions to include in a crash dump, and
 * phys_avail is all of the remaining physical memory that is available for
 * the vm system.
 *
 * Initially dump_avail and phys_avail are identical.  Boot time memory
 * allocations remove extents from phys_avail that may still be included
 * in dumps.
 */
vm_paddr_t phys_avail[PHYS_AVAIL_COUNT];
vm_paddr_t dump_avail[PHYS_AVAIL_COUNT];

/*
 * Provides the mapping from VM_FREELIST_* to free list indices (flind).
 */
static int __read_mostly vm_freelist_to_flind[VM_NFREELIST];
static int __read_mostly vm_default_freepool;

CTASSERT(VM_FREELIST_DEFAULT == 0);

#ifdef VM_FREELIST_DMA32
#define	VM_DMA32_BOUNDARY	((vm_paddr_t)1 << 32)
#endif

/*
 * Enforce the assumptions made by vm_phys_add_seg() and vm_phys_init() about
 * the ordering of the free list boundaries.
 */
#if defined(VM_LOWMEM_BOUNDARY) && defined(VM_DMA32_BOUNDARY)
CTASSERT(VM_LOWMEM_BOUNDARY < VM_DMA32_BOUNDARY);
#endif

static int sysctl_vm_phys_free(SYSCTL_HANDLER_ARGS);
SYSCTL_OID(_vm, OID_AUTO, phys_free,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    sysctl_vm_phys_free, "A",
    "Phys Free Info");

static int sysctl_vm_phys_segs(SYSCTL_HANDLER_ARGS);
SYSCTL_OID(_vm, OID_AUTO, phys_segs,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    sysctl_vm_phys_segs, "A",
    "Phys Seg Info");

static int sysctl_vm_phys_fictitious_segs(SYSCTL_HANDLER_ARGS);
SYSCTL_OID(_vm, OID_AUTO, phys_fictitious_segs,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    sysctl_vm_phys_fictitious_segs, "A",
    "Fictitious Phys Seg Info");

#ifdef NUMA
static int sysctl_vm_phys_locality(SYSCTL_HANDLER_ARGS);
SYSCTL_OID(_vm, OID_AUTO, phys_locality,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    sysctl_vm_phys_locality, "A",
    "Phys Locality Info");
#endif

SYSCTL_INT(_vm, OID_AUTO, ndomains, CTLFLAG_RD,
    &vm_ndomains, 0, "Number of physical memory domains available.");

static void _vm_phys_create_seg(vm_paddr_t start, vm_paddr_t end, int domain);
static void vm_phys_create_seg(vm_paddr_t start, vm_paddr_t end);
static void vm_phys_split_pages(vm_page_t m, int oind, struct vm_freelist *fl,
    int order, int pool, int tail);

static bool __diagused
vm_phys_pool_valid(int pool)
{
#ifdef VM_FREEPOOL_LAZYINIT
	if (pool == VM_FREEPOOL_LAZYINIT)
		return (false);
#endif
	return (pool >= 0 && pool < VM_NFREEPOOL);
}

/*
 * Red-black tree helpers for vm fictitious range management.
 */
static inline int
vm_phys_fictitious_in_range(struct vm_phys_fictitious_seg *p,
    struct vm_phys_fictitious_seg *range)
{
	if (p->start >= range->end)
		return (1);
	if (p->start < range->start)
		return (-1);

	return (0);
}

static int
vm_phys_fictitious_cmp(struct vm_phys_fictitious_seg *p1,
    struct vm_phys_fictitious_seg *p2)
{

	/* Check if this is a search for a page */
	if (p1->end == 0)
		return (vm_phys_fictitious_in_range(p1, p2));

	KASSERT(p2->end != 0,
    ("Invalid range passed as second parameter to vm fictitious comparison"));

	/* Searching to add a new range */
	if (p1->end <= p2->start)
		return (-1);
	if (p1->start >= p2->end)
		return (1);

	panic("Trying to add overlapping vm fictitious ranges:\n"
	    "[%#jx:%#jx] and [%#jx:%#jx]", (uintmax_t)p1->start,
	    (uintmax_t)p1->end, (uintmax_t)p2->start, (uintmax_t)p2->end);
}

int
vm_phys_domain_match(int prefer __numa_used, vm_paddr_t low __numa_used,
    vm_paddr_t high __numa_used)
{
#ifdef NUMA
	domainset_t mask;
	int i;

	if (vm_ndomains == 1 || mem_affinity == NULL)
		return (0);

	DOMAINSET_ZERO(&mask);
	/*
	 * Check for any memory that overlaps low, high.
	 */
	for (i = 0; mem_affinity[i].end != 0; i++)
		if (mem_affinity[i].start <= high &&
		    mem_affinity[i].end >= low)
			DOMAINSET_SET(mem_affinity[i].domain, &mask);
	if (prefer != -1 && DOMAINSET_ISSET(prefer, &mask))
		return (prefer);
	if (DOMAINSET_EMPTY(&mask))
		panic("vm_phys_domain_match:  Impossible constraint");
	return (DOMAINSET_FFS(&mask) - 1);
#else
	return (0);
#endif
}

/*
 * Outputs the state of the physical memory allocator, specifically,
 * the amount of physical memory in each free list.
 */
static int
sysctl_vm_phys_free(SYSCTL_HANDLER_ARGS)
{
	struct sbuf sbuf;
	struct vm_freelist *fl;
	int dom, error, flind, oind, pind;

	error = sysctl_wire_old_buffer(req, 0);
	if (error != 0)
		return (error);
	sbuf_new_for_sysctl(&sbuf, NULL, 128 * vm_ndomains, req);
	for (dom = 0; dom < vm_ndomains; dom++) {
		sbuf_printf(&sbuf,"\nDOMAIN %d:\n", dom);
		for (flind = 0; flind < vm_nfreelists; flind++) {
			sbuf_printf(&sbuf, "\nFREE LIST %d:\n"
			    "\n  ORDER (SIZE)  |  NUMBER"
			    "\n              ", flind);
			for (pind = 0; pind < VM_NFREEPOOL; pind++)
				sbuf_printf(&sbuf, "  |  POOL %d", pind);
			sbuf_printf(&sbuf, "\n--            ");
			for (pind = 0; pind < VM_NFREEPOOL; pind++)
				sbuf_printf(&sbuf, "-- --      ");
			sbuf_printf(&sbuf, "--\n");
			for (oind = VM_NFREEORDER - 1; oind >= 0; oind--) {
				sbuf_printf(&sbuf, "  %2d (%6dK)", oind,
				    1 << (PAGE_SHIFT - 10 + oind));
				for (pind = 0; pind < VM_NFREEPOOL; pind++) {
				fl = vm_phys_free_queues[dom][flind][pind];
					sbuf_printf(&sbuf, "  |  %6d",
					    fl[oind].lcnt);
				}
				sbuf_printf(&sbuf, "\n");
			}
		}
	}
	error = sbuf_finish(&sbuf);
	sbuf_delete(&sbuf);
	return (error);
}

/*
 * Outputs the set of physical memory segments.
 */
static int
sysctl_vm_phys_segs(SYSCTL_HANDLER_ARGS)
{
	struct sbuf sbuf;
	struct vm_phys_seg *seg;
	int error, segind;

	error = sysctl_wire_old_buffer(req, 0);
	if (error != 0)
		return (error);
	sbuf_new_for_sysctl(&sbuf, NULL, 128, req);
	for (segind = 0; segind < vm_phys_nsegs; segind++) {
		sbuf_printf(&sbuf, "\nSEGMENT %d:\n\n", segind);
		seg = &vm_phys_segs[segind];
		sbuf_printf(&sbuf, "start:     %#jx\n",
		    (uintmax_t)seg->start);
		sbuf_printf(&sbuf, "end:       %#jx\n",
		    (uintmax_t)seg->end);
		sbuf_printf(&sbuf, "domain:    %d\n", seg->domain);
		sbuf_printf(&sbuf, "free list: %p\n", seg->free_queues);
	}
	error = sbuf_finish(&sbuf);
	sbuf_delete(&sbuf);
	return (error);
}

static int
sysctl_vm_phys_fictitious_segs(SYSCTL_HANDLER_ARGS)
{
	struct sbuf sbuf;
	struct vm_phys_fictitious_seg *seg;
	int error;

	error = sysctl_wire_old_buffer(req, 0);
	if (error != 0)
		return (error);
	sbuf_new_for_sysctl(&sbuf, NULL, 128, req);
	rw_rlock(&vm_phys_fictitious_reg_lock);
	RB_FOREACH(seg, fict_tree, &vm_phys_fictitious_tree) {
		const char *name;
		char buf[8];

		sbuf_printf(&sbuf, "\nstart:     %#jx\n",
		    (uintmax_t)seg->start);
		sbuf_printf(&sbuf, "end:       %#jx\n",
		    (uintmax_t)seg->end);
		name = vm_memattr_name(seg->memattr);
		if (name == NULL) {
			(void)snprintf(buf, sizeof(buf), "0x%02x", seg->memattr);
			name = buf;
		}
		sbuf_printf(&sbuf, "attr:      %s\n", name);
	}
	rw_runlock(&vm_phys_fictitious_reg_lock);
	error = sbuf_finish(&sbuf);
	sbuf_delete(&sbuf);
	return (error);
}

/*
 * Return affinity, or -1 if there's no affinity information.
 */
int
vm_phys_mem_affinity(int f __numa_used, int t __numa_used)
{

#ifdef NUMA
	if (mem_locality == NULL)
		return (-1);
	if (f >= vm_ndomains || t >= vm_ndomains)
		return (-1);
	return (mem_locality[f * vm_ndomains + t]);
#else
	return (-1);
#endif
}

#ifdef NUMA
/*
 * Outputs the VM locality table.
 */
static int
sysctl_vm_phys_locality(SYSCTL_HANDLER_ARGS)
{
	struct sbuf sbuf;
	int error, i, j;

	error = sysctl_wire_old_buffer(req, 0);
	if (error != 0)
		return (error);
	sbuf_new_for_sysctl(&sbuf, NULL, 128, req);

	sbuf_printf(&sbuf, "\n");

	for (i = 0; i < vm_ndomains; i++) {
		sbuf_printf(&sbuf, "%d: ", i);
		for (j = 0; j < vm_ndomains; j++) {
			sbuf_printf(&sbuf, "%d ", vm_phys_mem_affinity(i, j));
		}
		sbuf_printf(&sbuf, "\n");
	}
	error = sbuf_finish(&sbuf);
	sbuf_delete(&sbuf);
	return (error);
}
#endif

static void
vm_freelist_add(struct vm_freelist *fl, vm_page_t m, int order, int pool,
    int tail)
{
	/*
	 * The paging queues and the free page lists utilize the same field,
	 * plinks.q, within the vm_page structure.  When a physical page is
	 * freed, it is lazily removed from the paging queues to reduce the
	 * cost of removal through batching.  Here, we must ensure that any
	 * deferred dequeue on the physical page has completed before using
	 * its plinks.q field.
	 */
	if (__predict_false(vm_page_astate_load(m).queue != PQ_NONE))
		vm_page_dequeue(m);

	m->order = order;
	m->pool = pool;
	if (tail)
		TAILQ_INSERT_TAIL(&fl[order].pl, m, plinks.q);
	else
		TAILQ_INSERT_HEAD(&fl[order].pl, m, plinks.q);
	fl[order].lcnt++;
}
#endif /* !_HIBERNATE_RESERVATION_TEST */

/*
 * vm_freelist_rem() is compiled unconditionally: hib_reserve_all_domain()
 * below calls it directly to remove a buddy block from a free
 * queue, and no copy of it lives in the test translation unit.
 */
static void
vm_freelist_rem(struct vm_freelist *fl, vm_page_t m, int order)
{

	TAILQ_REMOVE(&fl[order].pl, m, plinks.q);
	fl[order].lcnt--;
	m->order = VM_NFREEORDER;
}

#ifndef _HIBERNATE_RESERVATION_TEST
/*
 * Create a physical memory segment.
 */
static void
_vm_phys_create_seg(vm_paddr_t start, vm_paddr_t end, int domain)
{
	struct vm_phys_seg *seg;

	if (!(0 <= domain && domain < vm_ndomains))
		panic("%s: Invalid domain %d ('vm_ndomains' is %d)",
		    __func__, domain, vm_ndomains);
	if (vm_phys_nsegs >= VM_PHYSSEG_MAX)
		panic("Not enough storage for physical segments, "
		    "increase VM_PHYSSEG_MAX");

	seg = &vm_phys_segs[vm_phys_nsegs++];
	while (seg > vm_phys_segs && seg[-1].start >= end) {
		*seg = *(seg - 1);
		seg--;
	}
	seg->start = start;
	seg->end = end;
	seg->domain = domain;
	if (seg != vm_phys_segs && seg[-1].end > start)
		panic("Overlapping physical segments: Current [%#jx,%#jx) "
		    "at index %zu, previous [%#jx,%#jx)",
		    (uintmax_t)start, (uintmax_t)end, seg - vm_phys_segs,
		    (uintmax_t)seg[-1].start, (uintmax_t)seg[-1].end);
}

static void
vm_phys_create_seg(vm_paddr_t start, vm_paddr_t end)
{
#ifdef NUMA
	int i;

	if (mem_affinity == NULL) {
		_vm_phys_create_seg(start, end, 0);
		return;
	}

	for (i = 0;; i++) {
		if (mem_affinity[i].end == 0)
			panic("Reached end of affinity info");
		if (mem_affinity[i].end <= start)
			continue;
		if (mem_affinity[i].start > start)
			panic("No affinity info for start %jx",
			    (uintmax_t)start);
		if (mem_affinity[i].end >= end) {
			_vm_phys_create_seg(start, end,
			    mem_affinity[i].domain);
			break;
		}
		_vm_phys_create_seg(start, mem_affinity[i].end,
		    mem_affinity[i].domain);
		start = mem_affinity[i].end;
	}
#else
	_vm_phys_create_seg(start, end, 0);
#endif
}

/*
 * Add a physical memory segment.
 */
void
vm_phys_add_seg(vm_paddr_t start, vm_paddr_t end)
{
	vm_paddr_t paddr;

	if ((start & PAGE_MASK) != 0)
		panic("%s: start (%jx) is not page aligned", __func__,
		    (uintmax_t)start);
	if ((end & PAGE_MASK) != 0)
		panic("%s: end (%jx) is not page aligned", __func__,
		    (uintmax_t)end);
	if (start > end)
		panic("%s: start (%jx) > end (%jx)!", __func__,
		    (uintmax_t)start, (uintmax_t)end);

	if (start == end)
		return;

	/*
	 * Split the physical memory segment if it spans two or more free
	 * list boundaries.
	 */
	paddr = start;
#ifdef	VM_FREELIST_LOWMEM
	if (paddr < VM_LOWMEM_BOUNDARY && end > VM_LOWMEM_BOUNDARY) {
		vm_phys_create_seg(paddr, VM_LOWMEM_BOUNDARY);
		paddr = VM_LOWMEM_BOUNDARY;
	}
#endif
#ifdef	VM_FREELIST_DMA32
	if (paddr < VM_DMA32_BOUNDARY && end > VM_DMA32_BOUNDARY) {
		vm_phys_create_seg(paddr, VM_DMA32_BOUNDARY);
		paddr = VM_DMA32_BOUNDARY;
	}
#endif
	vm_phys_create_seg(paddr, end);
}

/*
 * Initialize the physical memory allocator.
 *
 * Requires that vm_page_array is initialized!
 */
void
vm_phys_init(void)
{
	struct vm_freelist *fl;
	struct vm_phys_seg *end_seg, *prev_seg, *seg, *tmp_seg;
#if defined(VM_DMA32_NPAGES_THRESHOLD) || defined(VM_PHYSSEG_SPARSE)
	u_long npages;
#endif
	int dom, flind, freelist, oind, pind, segind;

	/*
	 * Compute the number of free lists, and generate the mapping from the
	 * manifest constants VM_FREELIST_* to the free list indices.
	 *
	 * Initially, the entries of vm_freelist_to_flind[] are set to either
	 * 0 or 1 to indicate which free lists should be created.
	 */
#ifdef	VM_DMA32_NPAGES_THRESHOLD
	npages = 0;
#endif
	for (segind = vm_phys_nsegs - 1; segind >= 0; segind--) {
		seg = &vm_phys_segs[segind];
#ifdef	VM_FREELIST_LOWMEM
		if (seg->end <= VM_LOWMEM_BOUNDARY)
			vm_freelist_to_flind[VM_FREELIST_LOWMEM] = 1;
		else
#endif
#ifdef	VM_FREELIST_DMA32
		if (
#ifdef	VM_DMA32_NPAGES_THRESHOLD
		    /*
		     * Create the DMA32 free list only if the amount of
		     * physical memory above physical address 4G exceeds the
		     * given threshold.
		     */
		    npages > VM_DMA32_NPAGES_THRESHOLD &&
#endif
		    seg->end <= VM_DMA32_BOUNDARY)
			vm_freelist_to_flind[VM_FREELIST_DMA32] = 1;
		else
#endif
		{
#ifdef	VM_DMA32_NPAGES_THRESHOLD
			npages += atop(seg->end - seg->start);
#endif
			vm_freelist_to_flind[VM_FREELIST_DEFAULT] = 1;
		}
	}
	/* Change each entry into a running total of the free lists. */
	for (freelist = 1; freelist < VM_NFREELIST; freelist++) {
		vm_freelist_to_flind[freelist] +=
		    vm_freelist_to_flind[freelist - 1];
	}
	vm_nfreelists = vm_freelist_to_flind[VM_NFREELIST - 1];
	KASSERT(vm_nfreelists > 0, ("vm_phys_init: no free lists"));
	/* Change each entry into a free list index. */
	for (freelist = 0; freelist < VM_NFREELIST; freelist++)
		vm_freelist_to_flind[freelist]--;

	/*
	 * Initialize the first_page and free_queues fields of each physical
	 * memory segment.
	 */
#ifdef VM_PHYSSEG_SPARSE
	npages = 0;
#endif
	for (segind = 0; segind < vm_phys_nsegs; segind++) {
		seg = &vm_phys_segs[segind];
#ifdef VM_PHYSSEG_SPARSE
		seg->first_page = &vm_page_array[npages];
		npages += atop(seg->end - seg->start);
#else
		seg->first_page = PHYS_TO_VM_PAGE(seg->start);
#endif
#ifdef	VM_FREELIST_LOWMEM
		if (seg->end <= VM_LOWMEM_BOUNDARY) {
			flind = vm_freelist_to_flind[VM_FREELIST_LOWMEM];
			KASSERT(flind >= 0,
			    ("vm_phys_init: LOWMEM flind < 0"));
		} else
#endif
#ifdef	VM_FREELIST_DMA32
		if (seg->end <= VM_DMA32_BOUNDARY) {
			flind = vm_freelist_to_flind[VM_FREELIST_DMA32];
			KASSERT(flind >= 0,
			    ("vm_phys_init: DMA32 flind < 0"));
		} else
#endif
		{
			flind = vm_freelist_to_flind[VM_FREELIST_DEFAULT];
			KASSERT(flind >= 0,
			    ("vm_phys_init: DEFAULT flind < 0"));
		}
		seg->free_queues = &vm_phys_free_queues[seg->domain][flind];
	}

	/*
	 * Coalesce physical memory segments that are contiguous and share the
	 * same per-domain free queues.
	 */
	prev_seg = vm_phys_segs;
	seg = &vm_phys_segs[1];
	end_seg = &vm_phys_segs[vm_phys_nsegs];
	while (seg < end_seg) {
		if (prev_seg->end == seg->start &&
		    prev_seg->free_queues == seg->free_queues) {
			prev_seg->end = seg->end;
			KASSERT(prev_seg->domain == seg->domain,
			    ("vm_phys_init: free queues cannot span domains"));
			vm_phys_nsegs--;
			end_seg--;
			for (tmp_seg = seg; tmp_seg < end_seg; tmp_seg++)
				*tmp_seg = *(tmp_seg + 1);
		} else {
			prev_seg = seg;
			seg++;
		}
	}

	/*
	 * Initialize the free queues.
	 */
	for (dom = 0; dom < vm_ndomains; dom++) {
		for (flind = 0; flind < vm_nfreelists; flind++) {
			for (pind = 0; pind < VM_NFREEPOOL; pind++) {
				fl = vm_phys_free_queues[dom][flind][pind];
				for (oind = 0; oind < VM_NFREEORDER; oind++)
					TAILQ_INIT(&fl[oind].pl);
			}
		}
	}

#ifdef VM_FREEPOOL_LAZYINIT
	vm_default_freepool = VM_FREEPOOL_LAZYINIT;
#else
	vm_default_freepool = VM_FREEPOOL_DEFAULT;
#endif

	rw_init(&vm_phys_fictitious_reg_lock, "vmfctr");
}

/*
 * Register info about the NUMA topology of the system.
 *
 * Invoked by platform-dependent code prior to vm_phys_init().
 */
void
vm_phys_register_domains(int ndomains __numa_used,
    struct mem_affinity *affinity __numa_used, int *locality __numa_used)
{
#ifdef NUMA
	int i;

	/*
	 * For now the only override value that we support is 1, which
	 * effectively disables NUMA-awareness in the allocators.
	 */
	TUNABLE_INT_FETCH("vm.numa.disabled", &numa_disabled);
	if (numa_disabled)
		ndomains = 1;

	if (ndomains > 1) {
		vm_ndomains = ndomains;
		mem_affinity = affinity;
		mem_locality = locality;
	}

	for (i = 0; i < vm_ndomains; i++)
		DOMAINSET_SET(i, &all_domains);
#endif
}

/*
 * Split a contiguous, power of two-sized set of physical pages.
 *
 * When this function is called by a page allocation function, the caller
 * should request insertion at the head unless the order [order, oind) queues
 * are known to be empty.  The objective being to reduce the likelihood of
 * long-term fragmentation by promoting contemporaneous allocation and
 * (hopefully) deallocation.
 */
static __inline void
vm_phys_split_pages(vm_page_t m, int oind, struct vm_freelist *fl, int order,
    int pool, int tail)
{
	vm_page_t m_buddy;

	while (oind > order) {
		oind--;
		m_buddy = &m[1 << oind];
		KASSERT(m_buddy->order == VM_NFREEORDER,
		    ("vm_phys_split_pages: page %p has unexpected order %d",
		    m_buddy, m_buddy->order));
		vm_freelist_add(fl, m_buddy, oind, pool, tail);
        }
}

static void
vm_phys_enq_chunk(struct vm_freelist *fl, vm_page_t m, int order, int pool,
    int tail)
{
	KASSERT(order >= 0 && order < VM_NFREEORDER,
	    ("%s: invalid order %d", __func__, order));

	vm_freelist_add(fl, m, order, pool, tail);
#ifdef VM_FREEPOOL_LAZYINIT
	if (__predict_false(pool == VM_FREEPOOL_LAZYINIT)) {
		vm_page_t m_next;
		vm_paddr_t pa;
		int npages;

		npages = 1 << order;
		m_next = m + npages;
		pa = m->phys_addr + ptoa(npages);
		if (pa < vm_phys_segs[m->segind].end) {
			vm_page_init_page(m_next, pa, m->segind,
			    VM_FREEPOOL_LAZYINIT);
		}
	}
#endif
}

/*
 * Add the physical pages [m, m + npages) at the beginning of a power-of-two
 * aligned and sized set to the specified free list.
 *
 * When this function is called by a page allocation function, the caller
 * should request insertion at the head unless the lower-order queues are
 * known to be empty.  The objective being to reduce the likelihood of long-
 * term fragmentation by promoting contemporaneous allocation and (hopefully)
 * deallocation.
 *
 * The physical page m's buddy must not be free.
 */
static void
vm_phys_enq_beg(vm_page_t m, u_int npages, struct vm_freelist *fl, int pool,
    int tail)
{
        int order;

	KASSERT(npages == 0 ||
	    (VM_PAGE_TO_PHYS(m) &
	    ((PAGE_SIZE << ilog2(npages)) - 1)) == 0,
	    ("%s: page %p and npages %u are misaligned",
	    __func__, m, npages));
        while (npages > 0) {
		KASSERT(m->order == VM_NFREEORDER,
		    ("%s: page %p has unexpected order %d",
		    __func__, m, m->order));
		order = ilog2(npages);
		KASSERT(order < VM_NFREEORDER,
		    ("%s: order %d is out of range", __func__, order));
		vm_phys_enq_chunk(fl, m, order, pool, tail);
		m += 1 << order;
		npages -= 1 << order;
	}
}

/*
 * Add the physical pages [m, m + npages) at the end of a power-of-two aligned
 * and sized set to the specified free list.
 *
 * When this function is called by a page allocation function, the caller
 * should request insertion at the head unless the lower-order queues are
 * known to be empty.  The objective being to reduce the likelihood of long-
 * term fragmentation by promoting contemporaneous allocation and (hopefully)
 * deallocation.
 *
 * If npages is zero, this function does nothing and ignores the physical page
 * parameter m.  Otherwise, the physical page m's buddy must not be free.
 */
static vm_page_t
vm_phys_enq_range(vm_page_t m, u_int npages, struct vm_freelist *fl, int pool,
    int tail)
{
	int order;

	KASSERT(npages == 0 ||
	    ((VM_PAGE_TO_PHYS(m) + npages * PAGE_SIZE) &
	    ((PAGE_SIZE << ilog2(npages)) - 1)) == 0,
	    ("vm_phys_enq_range: page %p and npages %u are misaligned",
	    m, npages));
	while (npages > 0) {
		KASSERT(m->order == VM_NFREEORDER,
		    ("vm_phys_enq_range: page %p has unexpected order %d",
		    m, m->order));
		order = ffs(npages) - 1;
		vm_phys_enq_chunk(fl, m, order, pool, tail);
		m += 1 << order;
		npages -= 1 << order;
	}
	return (m);
}

/*
 * Complete initialization a contiguous, power of two-sized set of physical
 * pages.
 *
 * If the pages currently belong to the lazy init pool, then the corresponding
 * page structures must be initialized.  In this case it is assumed that the
 * first page in the run has already been initialized.
 */
static void
vm_phys_finish_init(vm_page_t m, int order)
{
#ifdef VM_FREEPOOL_LAZYINIT
	if (__predict_false(m->pool == VM_FREEPOOL_LAZYINIT)) {
		vm_paddr_t pa;
		int segind;

		TSENTER();
		pa = m->phys_addr + PAGE_SIZE;
		segind = m->segind;
		for (vm_page_t m_tmp = m + 1; m_tmp < &m[1 << order];
		    m_tmp++, pa += PAGE_SIZE)
			vm_page_init_page(m_tmp, pa, segind, VM_NFREEPOOL);
		TSEXIT();
	}
#endif
}

/*
 * Tries to allocate the specified number of pages from the specified pool
 * within the specified domain.  Returns the actual number of allocated pages
 * and a pointer to each page through the array ma[].
 *
 * The returned pages may not be physically contiguous.  However, in contrast
 * to performing multiple, back-to-back calls to vm_phys_alloc_pages(..., 0),
 * calling this function once to allocate the desired number of pages will
 * avoid wasted time in vm_phys_split_pages().  The allocated pages have no
 * valid pool field set.
 *
 * The free page queues for the specified domain must be locked.
 */
int
vm_phys_alloc_npages(int domain, int pool, int npages, vm_page_t ma[])
{
	struct vm_freelist *alt, *fl;
	vm_page_t m;
	int avail, end, flind, freelist, i, oind, pind;

	KASSERT(domain >= 0 && domain < vm_ndomains,
	    ("vm_phys_alloc_npages: domain %d is out of range", domain));
	KASSERT(vm_phys_pool_valid(pool),
	    ("vm_phys_alloc_npages: pool %d is out of range", pool));
	KASSERT(npages <= 1 << (VM_NFREEORDER - 1),
	    ("vm_phys_alloc_npages: npages %d is out of range", npages));
	vm_domain_free_assert_locked(VM_DOMAIN(domain));
	i = 0;
	for (freelist = 0; freelist < VM_NFREELIST; freelist++) {
		flind = vm_freelist_to_flind[freelist];
		if (flind < 0)
			continue;
		fl = vm_phys_free_queues[domain][flind][pool];
		for (oind = 0; oind < VM_NFREEORDER; oind++) {
			while ((m = TAILQ_FIRST(&fl[oind].pl)) != NULL) {
				vm_freelist_rem(fl, m, oind);
				avail = i + (1 << oind);
				end = imin(npages, avail);
				while (i < end)
					ma[i++] = m++;
				if (i == npages) {
					/*
					 * Return excess pages to fl.  Its order
					 * [0, oind) queues are empty.
					 */
					vm_phys_enq_range(m, avail - i, fl,
					    pool, 1);
					return (npages);
				}
			}
		}
		for (oind = VM_NFREEORDER - 1; oind >= 0; oind--) {
			for (pind = vm_default_freepool; pind < VM_NFREEPOOL;
			    pind++) {
				alt = vm_phys_free_queues[domain][flind][pind];
				while ((m = TAILQ_FIRST(&alt[oind].pl)) !=
				    NULL) {
					vm_freelist_rem(alt, m, oind);
					vm_phys_finish_init(m, oind);
					avail = i + (1 << oind);
					end = imin(npages, avail);
					while (i < end)
						ma[i++] = m++;
					if (i == npages) {
						/*
						 * Return excess pages to fl.
						 * Its order [0, oind) queues
						 * are empty.
						 */
						vm_phys_enq_range(m, avail - i,
						    fl, pool, 1);
						return (npages);
					}
				}
			}
		}
	}
	return (i);
}

/*
 * Allocate a contiguous, power of two-sized set of physical pages from the
 * specified free list.  The free list must be specified using one of the
 * manifest constants VM_FREELIST_*.
 *
 * The free page queues must be locked.
 */
static vm_page_t
vm_phys_alloc_freelist_pages(int domain, int freelist, int pool, int order)
{
	struct vm_freelist *alt, *fl;
	vm_page_t m;
	int oind, pind, flind;

	KASSERT(domain >= 0 && domain < vm_ndomains,
	    ("vm_phys_alloc_freelist_pages: domain %d is out of range",
	    domain));
	KASSERT(freelist < VM_NFREELIST,
	    ("vm_phys_alloc_freelist_pages: freelist %d is out of range",
	    freelist));
	KASSERT(vm_phys_pool_valid(pool),
	    ("vm_phys_alloc_freelist_pages: pool %d is out of range", pool));
	KASSERT(order < VM_NFREEORDER,
	    ("vm_phys_alloc_freelist_pages: order %d is out of range", order));

	flind = vm_freelist_to_flind[freelist];
	/* Check if freelist is present */
	if (flind < 0)
		return (NULL);

	vm_domain_free_assert_locked(VM_DOMAIN(domain));
	fl = &vm_phys_free_queues[domain][flind][pool][0];
	for (oind = order; oind < VM_NFREEORDER; oind++) {
		m = TAILQ_FIRST(&fl[oind].pl);
		if (m != NULL) {
			vm_freelist_rem(fl, m, oind);
			/* The order [order, oind) queues are empty. */
			vm_phys_split_pages(m, oind, fl, order, pool, 1);
			return (m);
		}
	}

	/*
	 * The given pool was empty.  Find the largest
	 * contiguous, power-of-two-sized set of pages in any
	 * pool.  Transfer these pages to the given pool, and
	 * use them to satisfy the allocation.
	 */
	for (oind = VM_NFREEORDER - 1; oind >= order; oind--) {
		for (pind = vm_default_freepool; pind < VM_NFREEPOOL; pind++) {
			alt = &vm_phys_free_queues[domain][flind][pind][0];
			m = TAILQ_FIRST(&alt[oind].pl);
			if (m != NULL) {
				vm_freelist_rem(alt, m, oind);
				vm_phys_finish_init(m, oind);
				/* The order [order, oind) queues are empty. */
				vm_phys_split_pages(m, oind, fl, order, pool, 1);
				return (m);
			}
		}
	}
	return (NULL);
}

/*
 * Allocate a contiguous, power of two-sized set of physical pages
 * from the free lists.
 *
 * The free page queues must be locked.
 */
vm_page_t
vm_phys_alloc_pages(int domain, int pool, int order)
{
	vm_page_t m;
	int freelist;

	for (freelist = 0; freelist < VM_NFREELIST; freelist++) {
		m = vm_phys_alloc_freelist_pages(domain, freelist, pool, order);
		if (m != NULL)
			return (m);
	}
	return (NULL);
}

/*
 * Find the vm_page corresponding to the given physical address, which must lie
 * within the given physical memory segment.
 */
vm_page_t
vm_phys_seg_paddr_to_vm_page(struct vm_phys_seg *seg, vm_paddr_t pa)
{
	KASSERT(pa >= seg->start && pa < seg->end,
	    ("%s: pa %#jx is out of range", __func__, (uintmax_t)pa));

	return (&seg->first_page[atop(pa - seg->start)]);
}

/*
 * Find the vm_page corresponding to the given physical address.
 */
vm_page_t
vm_phys_paddr_to_vm_page(vm_paddr_t pa)
{
	struct vm_phys_seg *seg;

	if ((seg = vm_phys_paddr_to_seg(pa)) != NULL)
		return (vm_phys_seg_paddr_to_vm_page(seg, pa));
	return (NULL);
}

vm_page_t
vm_phys_fictitious_to_vm_page(vm_paddr_t pa)
{
	struct vm_phys_fictitious_seg tmp, *seg;
	vm_page_t m;

	m = NULL;
	tmp.start = pa;
	tmp.end = 0;

	rw_rlock(&vm_phys_fictitious_reg_lock);
	seg = RB_FIND(fict_tree, &vm_phys_fictitious_tree, &tmp);
	rw_runlock(&vm_phys_fictitious_reg_lock);
	if (seg == NULL)
		return (NULL);

	m = &seg->first_page[atop(pa - seg->start)];
	KASSERT((m->flags & PG_FICTITIOUS) != 0, ("%p not fictitious", m));

	return (m);
}

static inline void
vm_phys_fictitious_init_range(vm_page_t range, vm_paddr_t start,
    long page_count, vm_memattr_t memattr)
{
	long i;

	bzero(range, page_count * sizeof(*range));
	for (i = 0; i < page_count; i++) {
		vm_page_initfake(&range[i], start + PAGE_SIZE * i, memattr);
		range[i].oflags &= ~VPO_UNMANAGED;
		range[i].busy_lock = VPB_UNBUSIED;
	}
}

int
vm_phys_fictitious_reg_range(vm_paddr_t start, vm_paddr_t end,
    vm_memattr_t memattr)
{
	struct vm_phys_fictitious_seg *seg;
	vm_page_t fp;
	long page_count;
#ifdef VM_PHYSSEG_DENSE
	long pi, pe;
	long dpage_count;
#endif

	KASSERT(start < end,
	    ("Start of segment isn't less than end (start: %jx end: %jx)",
	    (uintmax_t)start, (uintmax_t)end));

	page_count = (end - start) / PAGE_SIZE;

#ifdef VM_PHYSSEG_DENSE
	pi = atop(start);
	pe = atop(end);
	if (pi >= first_page && (pi - first_page) < vm_page_array_size) {
		fp = &vm_page_array[pi - first_page];
		if ((pe - first_page) > vm_page_array_size) {
			/*
			 * We have a segment that starts inside
			 * of vm_page_array, but ends outside of it.
			 *
			 * Use vm_page_array pages for those that are
			 * inside of the vm_page_array range, and
			 * allocate the remaining ones.
			 */
			dpage_count = vm_page_array_size - (pi - first_page);
			vm_phys_fictitious_init_range(fp, start, dpage_count,
			    memattr);
			page_count -= dpage_count;
			start += ptoa(dpage_count);
			goto alloc;
		}
		/*
		 * We can allocate the full range from vm_page_array,
		 * so there's no need to register the range in the tree.
		 */
		vm_phys_fictitious_init_range(fp, start, page_count, memattr);
		return (0);
	} else if (pe > first_page && (pe - first_page) < vm_page_array_size) {
		/*
		 * We have a segment that ends inside of vm_page_array,
		 * but starts outside of it.
		 */
		fp = &vm_page_array[0];
		dpage_count = pe - first_page;
		vm_phys_fictitious_init_range(fp, ptoa(first_page), dpage_count,
		    memattr);
		end -= ptoa(dpage_count);
		page_count -= dpage_count;
		goto alloc;
	} else if (pi < first_page && pe > (first_page + vm_page_array_size)) {
		/*
		 * Trying to register a fictitious range that expands before
		 * and after vm_page_array.
		 */
		return (EINVAL);
	} else {
alloc:
#endif
		fp = malloc(page_count * sizeof(struct vm_page), M_FICT_PAGES,
		    M_WAITOK);
#ifdef VM_PHYSSEG_DENSE
	}
#endif
	vm_phys_fictitious_init_range(fp, start, page_count, memattr);

	seg = malloc(sizeof(*seg), M_FICT_PAGES, M_WAITOK | M_ZERO);
	seg->start = start;
	seg->end = end;
	seg->first_page = fp;
	seg->memattr = memattr;

	rw_wlock(&vm_phys_fictitious_reg_lock);
	RB_INSERT(fict_tree, &vm_phys_fictitious_tree, seg);
	rw_wunlock(&vm_phys_fictitious_reg_lock);

	return (0);
}

void
vm_phys_fictitious_unreg_range(vm_paddr_t start, vm_paddr_t end)
{
	struct vm_phys_fictitious_seg *seg, tmp;
#ifdef VM_PHYSSEG_DENSE
	long pi, pe;
#endif

	KASSERT(start < end,
	    ("Start of segment isn't less than end (start: %jx end: %jx)",
	    (uintmax_t)start, (uintmax_t)end));

#ifdef VM_PHYSSEG_DENSE
	pi = atop(start);
	pe = atop(end);
	if (pi >= first_page && (pi - first_page) < vm_page_array_size) {
		if ((pe - first_page) <= vm_page_array_size) {
			/*
			 * This segment was allocated using vm_page_array
			 * only, there's nothing to do since those pages
			 * were never added to the tree.
			 */
			return;
		}
		/*
		 * We have a segment that starts inside
		 * of vm_page_array, but ends outside of it.
		 *
		 * Calculate how many pages were added to the
		 * tree and free them.
		 */
		start = ptoa(first_page + vm_page_array_size);
	} else if (pe > first_page && (pe - first_page) < vm_page_array_size) {
		/*
		 * We have a segment that ends inside of vm_page_array,
		 * but starts outside of it.
		 */
		end = ptoa(first_page);
	} else if (pi < first_page && pe > (first_page + vm_page_array_size)) {
		/* Since it's not possible to register such a range, panic. */
		panic(
		    "Unregistering not registered fictitious range [%#jx:%#jx]",
		    (uintmax_t)start, (uintmax_t)end);
	}
#endif
	tmp.start = start;
	tmp.end = 0;

	rw_wlock(&vm_phys_fictitious_reg_lock);
	seg = RB_FIND(fict_tree, &vm_phys_fictitious_tree, &tmp);
	if (seg == NULL || seg->start != start || seg->end != end) {
		rw_wunlock(&vm_phys_fictitious_reg_lock);
		panic(
		    "Unregistering not registered fictitious range [%#jx:%#jx]",
		    (uintmax_t)start, (uintmax_t)end);
	}
	RB_REMOVE(fict_tree, &vm_phys_fictitious_tree, seg);
	rw_wunlock(&vm_phys_fictitious_reg_lock);
	free(seg->first_page, M_FICT_PAGES);
	free(seg, M_FICT_PAGES);
}

/*
 * Free a contiguous, power of two-sized set of physical pages.
 * The pool field in the first page determines the destination pool.
 *
 * The free page queues must be locked.
 */
void
vm_phys_free_pages(vm_page_t m, int pool, int order)
{
	struct vm_freelist *fl;
	struct vm_phys_seg *seg;
	vm_paddr_t pa;
	vm_page_t m_buddy;

	KASSERT(m->order == VM_NFREEORDER,
	    ("%s: page %p has unexpected order %d",
	    __func__, m, m->order));
	KASSERT(vm_phys_pool_valid(pool),
	    ("%s: unexpected pool param %d", __func__, pool));
	KASSERT(order < VM_NFREEORDER,
	    ("%s: order %d is out of range", __func__, order));
	seg = &vm_phys_segs[m->segind];
	vm_domain_free_assert_locked(VM_DOMAIN(seg->domain));
	if (order < VM_NFREEORDER - 1) {
		pa = VM_PAGE_TO_PHYS(m);
		do {
			pa ^= ((vm_paddr_t)1 << (PAGE_SHIFT + order));
			if (pa < seg->start || pa >= seg->end)
				break;
			m_buddy = vm_phys_seg_paddr_to_vm_page(seg, pa);
			if (m_buddy->order != order)
				break;
			fl = (*seg->free_queues)[m_buddy->pool];
			vm_freelist_rem(fl, m_buddy, order);
			vm_phys_finish_init(m_buddy, order);
			order++;
			pa &= ~(((vm_paddr_t)1 << (PAGE_SHIFT + order)) - 1);
			m = vm_phys_seg_paddr_to_vm_page(seg, pa);
		} while (order < VM_NFREEORDER - 1);
	}
	fl = (*seg->free_queues)[pool];
	vm_freelist_add(fl, m, order, pool, 1);
}

#ifdef VM_FREEPOOL_LAZYINIT
/*
 * Initialize all pages lingering in the lazy init pool of a NUMA domain, moving
 * them to the default pool.  This is a prerequisite for some rare operations
 * which need to scan the page array and thus depend on all pages being
 * initialized.
 */
static void
vm_phys_lazy_init_domain(int domain, bool locked)
{
	static bool initdone[MAXMEMDOM];
	struct vm_domain *vmd;
	struct vm_freelist *fl;
	vm_page_t m;
	int pind;
	bool unlocked;

	if (__predict_true(atomic_load_bool(&initdone[domain])))
		return;

	vmd = VM_DOMAIN(domain);
	if (locked)
		vm_domain_free_assert_locked(vmd);
	else
		vm_domain_free_lock(vmd);
	if (atomic_load_bool(&initdone[domain]))
		goto out;
	pind = VM_FREEPOOL_LAZYINIT;
	for (int freelist = 0; freelist < VM_NFREELIST; freelist++) {
		int flind;

		flind = vm_freelist_to_flind[freelist];
		if (flind < 0)
			continue;
		fl = vm_phys_free_queues[domain][flind][pind];
		for (int oind = 0; oind < VM_NFREEORDER; oind++) {
			if (atomic_load_int(&fl[oind].lcnt) == 0)
				continue;
			while ((m = TAILQ_FIRST(&fl[oind].pl)) != NULL) {
				/*
				 * Avoid holding the lock across the
				 * initialization unless there's a free page
				 * shortage.
				 */
				vm_freelist_rem(fl, m, oind);
				unlocked = vm_domain_allocate(vmd,
				    VM_ALLOC_NORMAL, 1 << oind);
				if (unlocked)
					vm_domain_free_unlock(vmd);
				vm_phys_finish_init(m, oind);
				if (unlocked) {
					vm_domain_freecnt_inc(vmd, 1 << oind);
					vm_domain_free_lock(vmd);
				}
				vm_phys_free_pages(m, VM_FREEPOOL_DEFAULT,
				    oind);
			}
		}
	}
	atomic_store_bool(&initdone[domain], true);
out:
	if (!locked)
		vm_domain_free_unlock(vmd);
}

static void
vm_phys_lazy_init(void)
{
	for (int domain = 0; domain < vm_ndomains; domain++)
		vm_phys_lazy_init_domain(domain, false);
	atomic_store_int(&vm_default_freepool, VM_FREEPOOL_DEFAULT);
}

static void
vm_phys_lazy_init_kthr(void *arg __unused)
{
	vm_phys_lazy_init();
	kthread_exit();
}

static void
vm_phys_lazy_sysinit(void *arg __unused)
{
	struct thread *td;
	int error;

	error = kthread_add(vm_phys_lazy_init_kthr, NULL, curproc, &td,
	    RFSTOPPED, 0, "vmlazyinit");
	if (error == 0) {
		thread_lock(td);
		sched_prio(td, PRI_MIN_IDLE);
		sched_add(td, SRQ_BORING);
	} else {
		printf("%s: could not create lazy init thread: %d\n",
		    __func__, error);
		vm_phys_lazy_init();
	}
}
SYSINIT(vm_phys_lazy_init, SI_SUB_SMP, SI_ORDER_ANY, vm_phys_lazy_sysinit,
    NULL);
#endif /* VM_FREEPOOL_LAZYINIT */

/*
 * Free a contiguous, arbitrarily sized set of physical pages, without
 * merging across set boundaries.  Assumes no pages have a valid pool field.
 *
 * The free page queues must be locked.
 */
void
vm_phys_enqueue_contig(vm_page_t m, int pool, u_long npages)
{
	struct vm_freelist *fl;
	struct vm_phys_seg *seg;
	vm_page_t m_end;
	vm_paddr_t diff, lo;
	int order;

	/*
	 * Avoid unnecessary coalescing by freeing the pages in the largest
	 * possible power-of-two-sized subsets.
	 */
	vm_domain_free_assert_locked(vm_pagequeue_domain(m));
	seg = &vm_phys_segs[m->segind];
	fl = (*seg->free_queues)[pool];
	m_end = m + npages;
	/* Free blocks of increasing size. */
	lo = atop(VM_PAGE_TO_PHYS(m));
	if (m < m_end &&
	    (diff = lo ^ (lo + npages - 1)) != 0) {
		order = min(ilog2(diff), VM_NFREEORDER - 1);
		m = vm_phys_enq_range(m, roundup2(lo, 1 << order) - lo, fl,
		    pool, 1);
	}

	/* Free blocks of maximum size. */
	order = VM_NFREEORDER - 1;
	while (m + (1 << order) <= m_end) {
		KASSERT(seg == &vm_phys_segs[m->segind],
		    ("%s: page range [%p,%p) spans multiple segments",
		    __func__, m_end - npages, m));
		vm_phys_enq_chunk(fl, m, order, pool, 1);
		m += 1 << order;
	}
	/* Free blocks of diminishing size. */
	vm_phys_enq_beg(m, m_end - m, fl, pool, 1);
}

/*
 * Free a contiguous, arbitrarily sized set of physical pages.
 * Assumes that every page but the first has no valid pool field.
 * Uses the pool value in the first page if valid, otherwise default.
 *
 * The free page queues must be locked.
 */
void
vm_phys_free_contig(vm_page_t m, int pool, u_long npages)
{
	vm_paddr_t lo;
	vm_page_t m_start, m_end;
	unsigned max_order, order_start, order_end;

	vm_domain_free_assert_locked(vm_pagequeue_domain(m));

	lo = atop(VM_PAGE_TO_PHYS(m));
	max_order = min(ilog2(lo ^ (lo + npages)), VM_NFREEORDER - 1);

	m_start = m;
	order_start = ffsll(lo) - 1;
	if (order_start < max_order)
		m_start += 1 << order_start;
	m_end = m + npages;
	order_end = ffsll(lo + npages) - 1;
	if (order_end < max_order)
		m_end -= 1 << order_end;
	/*
	 * Avoid unnecessary coalescing by freeing the pages at the start and
	 * end of the range last.
	 */
	if (m_start < m_end)
		vm_phys_enqueue_contig(m_start, pool, m_end - m_start);
	if (order_start < max_order)
		vm_phys_free_pages(m, pool, order_start);
	if (order_end < max_order)
		vm_phys_free_pages(m_end, pool, order_end);
}

/*
 * Identify the first address range within segment segind or greater
 * that matches the domain, lies within the low/high range, and has
 * enough pages.  Return -1 if there is none.
 */
int
vm_phys_find_range(vm_page_t bounds[], int segind, int domain,
    u_long npages, vm_paddr_t low, vm_paddr_t high)
{
	vm_paddr_t pa_end, pa_start;
	struct vm_phys_seg *end_seg, *seg;

	KASSERT(npages > 0, ("npages is zero"));
	KASSERT(domain >= 0 && domain < vm_ndomains, ("domain out of range"));
	end_seg = &vm_phys_segs[vm_phys_nsegs];
	for (seg = &vm_phys_segs[segind]; seg < end_seg; seg++) {
		if (seg->domain != domain)
			continue;
		if (seg->start >= high)
			return (-1);
		pa_start = MAX(low, seg->start);
		pa_end = MIN(high, seg->end);
		if (pa_end - pa_start < ptoa(npages))
			continue;
#ifdef VM_FREEPOOL_LAZYINIT
		/*
		 * The pages on the free lists must be initialized.
		 */
		vm_phys_lazy_init_domain(domain, false);
#endif
		bounds[0] = vm_phys_seg_paddr_to_vm_page(seg, pa_start);
		bounds[1] = &seg->first_page[atop(pa_end - seg->start)];
		return (seg - vm_phys_segs);
	}
	return (-1);
}

/*
 * Search for the given physical page "m" in the free lists.  If the search
 * succeeds, remove "m" from the free lists and return true.  Otherwise, return
 * false, indicating that "m" is not in the free lists.
 *
 * The free page queues must be locked.
 */
bool
vm_phys_unfree_page(vm_paddr_t pa)
{
	struct vm_freelist *fl;
	struct vm_phys_seg *seg;
	vm_paddr_t pa_half;
	vm_page_t m, m_set, m_tmp;
	int order, pool;

	seg = vm_phys_paddr_to_seg(pa);
	vm_domain_free_assert_locked(VM_DOMAIN(seg->domain));

#ifdef VM_FREEPOOL_LAZYINIT
	/*
	 * The pages on the free lists must be initialized.
	 */
	vm_phys_lazy_init_domain(seg->domain, true);
#endif

	/*
	 * First, find the contiguous, power of two-sized set of free
	 * physical pages containing the given physical page "m" and
	 * assign it to "m_set".
	 */
	m = vm_phys_paddr_to_vm_page(pa);
	for (m_set = m, order = 0; m_set->order == VM_NFREEORDER &&
	    order < VM_NFREEORDER - 1; ) {
		order++;
		pa = m->phys_addr & (~(vm_paddr_t)0 << (PAGE_SHIFT + order));
		if (pa >= seg->start)
			m_set = vm_phys_seg_paddr_to_vm_page(seg, pa);
		else
			return (false);
	}
	if (m_set->order < order)
		return (false);
	if (m_set->order == VM_NFREEORDER)
		return (false);
	KASSERT(m_set->order < VM_NFREEORDER,
	    ("vm_phys_unfree_page: page %p has unexpected order %d",
	    m_set, m_set->order));

	/*
	 * Next, remove "m_set" from the free lists.  Finally, extract
	 * "m" from "m_set" using an iterative algorithm: While "m_set"
	 * is larger than a page, shrink "m_set" by returning the half
	 * of "m_set" that does not contain "m" to the free lists.
	 */
	pool = m_set->pool;
	fl = (*seg->free_queues)[pool];
	order = m_set->order;
	vm_freelist_rem(fl, m_set, order);
	while (order > 0) {
		order--;
		pa_half = m_set->phys_addr ^ (1 << (PAGE_SHIFT + order));
		if (m->phys_addr < pa_half)
			m_tmp = vm_phys_seg_paddr_to_vm_page(seg, pa_half);
		else {
			m_tmp = m_set;
			m_set = vm_phys_seg_paddr_to_vm_page(seg, pa_half);
		}
		vm_freelist_add(fl, m_tmp, order, pool, 0);
	}
	KASSERT(m_set == m, ("vm_phys_unfree_page: fatal inconsistency"));
	return (true);
}

/*
 * Find a run of contiguous physical pages, meeting alignment requirements, from
 * a list of max-sized page blocks, where we need at least two consecutive
 * blocks to satisfy the (large) page request.
 */
static vm_page_t
vm_phys_find_freelist_contig(struct vm_freelist *fl, u_long npages,
    vm_paddr_t low, vm_paddr_t high, u_long alignment, vm_paddr_t boundary)
{
	struct vm_phys_seg *seg;
	vm_page_t m, m_iter, m_ret;
	vm_paddr_t max_size, size;
	int max_order;

	max_order = VM_NFREEORDER - 1;
	size = npages << PAGE_SHIFT;
	max_size = (vm_paddr_t)1 << (PAGE_SHIFT + max_order);
	KASSERT(size > max_size, ("size is too small"));

	/*
	 * In order to avoid examining any free max-sized page block more than
	 * twice, identify the ones that are first in a physically-contiguous
	 * sequence of such blocks, and only for those walk the sequence to
	 * check if there are enough free blocks starting at a properly aligned
	 * block.  Thus, no block is checked for free-ness more than twice.
	 */
	TAILQ_FOREACH(m, &fl[max_order].pl, plinks.q) {
		/*
		 * Skip m unless it is first in a sequence of free max page
		 * blocks >= low in its segment.
		 */
		seg = &vm_phys_segs[m->segind];
		if (VM_PAGE_TO_PHYS(m) < MAX(low, seg->start))
			continue;
		if (VM_PAGE_TO_PHYS(m) >= max_size &&
		    VM_PAGE_TO_PHYS(m) - max_size >= MAX(low, seg->start) &&
		    max_order == m[-1 << max_order].order)
			continue;

		/*
		 * Advance m_ret from m to the first of the sequence, if any,
		 * that satisfies alignment conditions and might leave enough
		 * space.
		 */
		m_ret = m;
		while (!vm_addr_ok(VM_PAGE_TO_PHYS(m_ret),
		    size, alignment, boundary) &&
		    VM_PAGE_TO_PHYS(m_ret) + size <= MIN(high, seg->end) &&
		    max_order == m_ret[1 << max_order].order)
			m_ret += 1 << max_order;

		/*
		 * Skip m unless some block m_ret in the sequence is properly
		 * aligned, and begins a sequence of enough pages less than
		 * high, and in the same segment.
		 */
		if (VM_PAGE_TO_PHYS(m_ret) + size > MIN(high, seg->end))
			continue;

		/*
		 * Skip m unless the blocks to allocate starting at m_ret are
		 * all free.
		 */
		for (m_iter = m_ret;
		    m_iter < m_ret + npages && max_order == m_iter->order;
		    m_iter += 1 << max_order) {
		}
		if (m_iter < m_ret + npages)
			continue;
		return (m_ret);
	}
	return (NULL);
}

/*
 * Find a run of contiguous physical pages from the specified free list
 * table.
 */
static vm_page_t
vm_phys_find_queues_contig(
    struct vm_freelist (*queues)[VM_NFREEPOOL][VM_NFREEORDER_MAX],
    u_long npages, vm_paddr_t low, vm_paddr_t high,
    u_long alignment, vm_paddr_t boundary)
{
	struct vm_freelist *fl;
	vm_page_t m_ret;
	vm_paddr_t pa, pa_end, size;
	int oind, order, pind;

	KASSERT(npages > 0, ("npages is 0"));
	KASSERT(powerof2(alignment), ("alignment is not a power of 2"));
	KASSERT(powerof2(boundary), ("boundary is not a power of 2"));
	/* Compute the queue that is the best fit for npages. */
	order = flsl(npages - 1);
	/* Search for a large enough free block. */
	size = npages << PAGE_SHIFT;
	for (oind = order; oind < VM_NFREEORDER; oind++) {
		for (pind = vm_default_freepool; pind < VM_NFREEPOOL; pind++) {
			fl = (*queues)[pind];
			TAILQ_FOREACH(m_ret, &fl[oind].pl, plinks.q) {
				/*
				 * Determine if the address range starting at pa
				 * is within the given range, satisfies the
				 * given alignment, and does not cross the given
				 * boundary.
				 */
				pa = VM_PAGE_TO_PHYS(m_ret);
				pa_end = pa + size;
				if (low <= pa && pa_end <= high &&
				    vm_addr_ok(pa, size, alignment, boundary))
					return (m_ret);
			}
		}
	}
	if (order < VM_NFREEORDER)
		return (NULL);
	/* Search for a long-enough sequence of max-order blocks. */
	for (pind = vm_default_freepool; pind < VM_NFREEPOOL; pind++) {
		fl = (*queues)[pind];
		m_ret = vm_phys_find_freelist_contig(fl, npages,
		    low, high, alignment, boundary);
		if (m_ret != NULL)
			return (m_ret);
	}
	return (NULL);
}

/*
 * Allocate a contiguous set of physical pages of the given size
 * "npages" from the free lists.  All of the physical pages must be at
 * or above the given physical address "low" and below the given
 * physical address "high".  The given value "alignment" determines the
 * alignment of the first physical page in the set.  If the given value
 * "boundary" is non-zero, then the set of physical pages cannot cross
 * any physical address boundary that is a multiple of that value.  Both
 * "alignment" and "boundary" must be a power of two.  Sets the pool
 * field to DEFAULT in the first allocated page.
 */
vm_page_t
vm_phys_alloc_contig(int domain, u_long npages, vm_paddr_t low, vm_paddr_t high,
    u_long alignment, vm_paddr_t boundary)
{
	vm_paddr_t pa_end, pa_start;
	struct vm_freelist *fl;
	vm_page_t m, m_run;
	struct vm_phys_seg *seg;
	struct vm_freelist (*queues)[VM_NFREEPOOL][VM_NFREEORDER_MAX];
	int oind, segind;

	KASSERT(npages > 0, ("npages is 0"));
	KASSERT(powerof2(alignment), ("alignment is not a power of 2"));
	KASSERT(powerof2(boundary), ("boundary is not a power of 2"));
	vm_domain_free_assert_locked(VM_DOMAIN(domain));
	if (low >= high)
		return (NULL);
	queues = NULL;
	m_run = NULL;
	for (segind = vm_phys_nsegs - 1; segind >= 0; segind--) {
		seg = &vm_phys_segs[segind];
		if (seg->start >= high || seg->domain != domain)
			continue;
		if (low >= seg->end)
			break;
		if (low <= seg->start)
			pa_start = seg->start;
		else
			pa_start = low;
		if (high < seg->end)
			pa_end = high;
		else
			pa_end = seg->end;
		if (pa_end - pa_start < ptoa(npages))
			continue;
		/*
		 * If a previous segment led to a search using
		 * the same free lists as would this segment, then
		 * we've actually already searched within this
		 * too.  So skip it.
		 */
		if (seg->free_queues == queues)
			continue;
		queues = seg->free_queues;
		m_run = vm_phys_find_queues_contig(queues, npages,
		    low, high, alignment, boundary);
		if (m_run != NULL)
			break;
	}
	if (m_run == NULL)
		return (NULL);

	/* Allocate pages from the page-range found. */
	for (m = m_run; m < &m_run[npages]; m = &m[1 << oind]) {
		fl = (*queues)[m->pool];
		oind = m->order;
		vm_freelist_rem(fl, m, oind);
		vm_phys_finish_init(m, oind);
	}
	/* Return excess pages to the free lists. */
	fl = (*queues)[VM_FREEPOOL_DEFAULT];
	vm_phys_enq_range(&m_run[npages], m - &m_run[npages], fl,
	    VM_FREEPOOL_DEFAULT, 0);

	/* Return page verified to satisfy conditions of request. */
	pa_start = VM_PAGE_TO_PHYS(m_run);
	KASSERT(low <= pa_start,
	    ("memory allocated below minimum requested range"));
	KASSERT(pa_start + ptoa(npages) <= high,
	    ("memory allocated above maximum requested range"));
	seg = &vm_phys_segs[m_run->segind];
	KASSERT(seg->domain == domain,
	    ("memory not allocated from specified domain"));
	KASSERT(vm_addr_ok(pa_start, ptoa(npages), alignment, boundary),
	    ("memory alignment/boundary constraints not satisfied"));
	return (m_run);
}

/*
 * Return the index of the first unused slot which may be the terminating
 * entry.
 */
static int
vm_phys_avail_count(void)
{
	int i;

	for (i = 0; i < PHYS_AVAIL_COUNT; i += 2)
		if (phys_avail[i] == 0 && phys_avail[i + 1] == 0)
			return (i);
	panic("Improperly terminated phys_avail[]");
}

/*
 * Assert that a phys_avail entry is valid.
 */
static void
vm_phys_avail_check(int i)
{
	if (i % 2 != 0)
		panic("Chunk start index %d is not even.", i);
	if (phys_avail[i] & PAGE_MASK)
		panic("Unaligned phys_avail[%d]: %#jx", i,
		    (intmax_t)phys_avail[i]);
	if (phys_avail[i + 1] & PAGE_MASK)
		panic("Unaligned phys_avail[%d + 1]: %#jx", i,
		    (intmax_t)phys_avail[i + 1]);
	if (phys_avail[i + 1] < phys_avail[i])
		panic("phys_avail[%d]: start %#jx > end %#jx", i,
		    (intmax_t)phys_avail[i], (intmax_t)phys_avail[i + 1]);
}

/*
 * Return the index of an overlapping phys_avail entry or -1.
 */
#ifdef NUMA
static int
vm_phys_avail_find(vm_paddr_t pa)
{
	int i;

	for (i = 0; phys_avail[i + 1]; i += 2)
		if (phys_avail[i] <= pa && phys_avail[i + 1] > pa)
			return (i);
	return (-1);
}
#endif

/*
 * Return the index of the largest entry.
 */
int
vm_phys_avail_largest(void)
{
	vm_paddr_t sz, largesz;
	int largest;
	int i;

	largest = 0;
	largesz = 0;
	for (i = 0; phys_avail[i + 1]; i += 2) {
		sz = vm_phys_avail_size(i);
		if (sz > largesz) {
			largesz = sz;
			largest = i;
		}
	}

	return (largest);
}

vm_paddr_t
vm_phys_avail_size(int i)
{

	return (phys_avail[i + 1] - phys_avail[i]);
}

/*
 * Split a chunk in phys_avail[] at the address 'pa'.
 *
 * 'pa' must be within a chunk (slots i and i + 1) or one of its boundaries.
 * Returns zero on actual split, in which case the two new chunks occupy slots
 * i to i + 3, else EJUSTRETURN if 'pa' was one of the boundaries (and no split
 * actually occurred) else ENOSPC if there are not enough slots in phys_avail[]
 * to represent the additional chunk caused by the split.
 */
static int
vm_phys_avail_split(vm_paddr_t pa, int i)
{
	int cnt;

	vm_phys_avail_check(i);
	if (pa < phys_avail[i] || pa > phys_avail[i + 1])
		panic("%s: Address %#jx not in range at slot %d [%#jx;%#jx].",
		    __func__, (uintmax_t)pa, i,
		    (uintmax_t)phys_avail[i], (uintmax_t)phys_avail[i + 1]);
	if (pa == phys_avail[i] || pa == phys_avail[i + 1])
		return (EJUSTRETURN);
	cnt = vm_phys_avail_count();
	if (cnt >= PHYS_AVAIL_ENTRIES)
		return (ENOSPC);
	memmove(&phys_avail[i + 2], &phys_avail[i],
	    (cnt - i) * sizeof(phys_avail[0]));
	phys_avail[i + 1] = pa;
	phys_avail[i + 2] = pa;
	vm_phys_avail_check(i);
	vm_phys_avail_check(i+2);

	return (0);
}

/*
 * Check if a given physical address can be included as part of a crash dump.
 */
bool
vm_phys_is_dumpable(vm_paddr_t pa)
{
	vm_page_t m;
	int i;

	if ((m = vm_phys_paddr_to_vm_page(pa)) != NULL)
		return ((m->flags & PG_NODUMP) == 0);

	for (i = 0; dump_avail[i] != 0 || dump_avail[i + 1] != 0; i += 2) {
		if (pa >= dump_avail[i] && pa < dump_avail[i + 1])
			return (true);
	}
	return (false);
}

void
vm_phys_early_add_seg(vm_paddr_t start, vm_paddr_t end)
{
	struct vm_phys_seg *seg;

	if (vm_phys_early_nsegs == -1)
		panic("%s: called after initialization", __func__);
	if (vm_phys_early_nsegs == nitems(vm_phys_early_segs))
		panic("%s: ran out of early segments", __func__);

	seg = &vm_phys_early_segs[vm_phys_early_nsegs++];
	seg->start = start;
	seg->end = end;
}

/*
 * This routine allocates NUMA node specific memory before the page
 * allocator is bootstrapped.
 */
vm_paddr_t
vm_phys_early_alloc(int domain, size_t alloc_size)
{
#ifdef NUMA
	int mem_index;
#endif
	int i, biggestone;
	vm_paddr_t pa, mem_start, mem_end, size, biggestsize, align;

	KASSERT(domain == -1 || (domain >= 0 && domain < vm_ndomains),
	    ("%s: invalid domain index %d", __func__, domain));

	/*
	 * Search the mem_affinity array for the biggest address
	 * range in the desired domain.  This is used to constrain
	 * the phys_avail selection below.
	 */
	biggestsize = 0;
	mem_start = 0;
	mem_end = -1;
#ifdef NUMA
	mem_index = 0;
	if (mem_affinity != NULL) {
		for (i = 0;; i++) {
			size = mem_affinity[i].end - mem_affinity[i].start;
			if (size == 0)
				break;
			if (domain != -1 && mem_affinity[i].domain != domain)
				continue;
			if (size > biggestsize) {
				mem_index = i;
				biggestsize = size;
			}
		}
		mem_start = mem_affinity[mem_index].start;
		mem_end = mem_affinity[mem_index].end;
	}
#endif

	/*
	 * Now find biggest physical segment in within the desired
	 * numa domain.
	 */
	biggestsize = 0;
	biggestone = 0;
	for (i = 0; phys_avail[i + 1] != 0; i += 2) {
		/* skip regions that are out of range */
		if (phys_avail[i+1] - alloc_size < mem_start ||
		    phys_avail[i+1] > mem_end)
			continue;
		size = vm_phys_avail_size(i);
		if (size > biggestsize) {
			biggestone = i;
			biggestsize = size;
		}
	}
	alloc_size = round_page(alloc_size);

	/*
	 * Grab single pages from the front to reduce fragmentation.
	 */
	if (alloc_size == PAGE_SIZE) {
		pa = phys_avail[biggestone];
		phys_avail[biggestone] += PAGE_SIZE;
		vm_phys_avail_check(biggestone);
		return (pa);
	}

	/*
	 * Naturally align large allocations.
	 */
	align = phys_avail[biggestone + 1] & (alloc_size - 1);
	if (alloc_size + align > biggestsize)
		panic("cannot find a large enough size\n");
	if (align != 0 &&
	    vm_phys_avail_split(phys_avail[biggestone + 1] - align,
	    biggestone) != 0)
		/* Wasting memory. */
		phys_avail[biggestone + 1] -= align;

	phys_avail[biggestone + 1] -= alloc_size;
	vm_phys_avail_check(biggestone);
	pa = phys_avail[biggestone + 1];
	return (pa);
}

void
vm_phys_early_startup(void)
{
	struct vm_phys_seg *seg;
	int i;

	if (phys_avail[1] == 0)
		panic("phys_avail[] is empty");

	for (i = 0; phys_avail[i + 1] != 0; i += 2) {
		phys_avail[i] = round_page(phys_avail[i]);
		phys_avail[i + 1] = trunc_page(phys_avail[i + 1]);
	}

	for (i = 0; i < vm_phys_early_nsegs; i++) {
		seg = &vm_phys_early_segs[i];
		vm_phys_add_seg(seg->start, seg->end);
	}
	vm_phys_early_nsegs = -1;

#ifdef NUMA
	/* Force phys_avail to be split by domain. */
	if (mem_affinity != NULL) {
		int idx;

		for (i = 0; mem_affinity[i].end != 0; i++) {
			idx = vm_phys_avail_find(mem_affinity[i].start);
			if (idx != -1)
				vm_phys_avail_split(mem_affinity[i].start, idx);
			idx = vm_phys_avail_find(mem_affinity[i].end);
			if (idx != -1)
				vm_phys_avail_split(mem_affinity[i].end, idx);
		}
	}
#endif
}
#endif /* !_HIBERNATE_RESERVATION_TEST */

/*
 * Hibernate page-reservation primitives.
 *
 * vm_phys_hibernate_reserve_all() captures the complete eligible SAVE-side
 * FREE page set.  vm_phys_hibernate_reserve_count() captures exactly count
 * eligible RESTORE-side pages that are neither destinations nor arena pages.
 * vm_phys_hibernate_release() returns all captured pages to the physical
 * allocator in reverse acquisition order.
 *
 * FREE is defined solely as membership in vm_phys_free_queues while the
 * corresponding per-domain free lock is held.  No page-queue flag or
 * replacement-queue membership is consulted.
 *
 * Traversal discipline (one monotonic physical-address cursor per domain):
 *   1. Remove the current queue head with vm_freelist_rem().
 *   2. Classify constituent pages in increasing physical address order.
 *   3. Record eligible order-0 pages.
 *   4. Return excluded or excess pages with vm_phys_enq_range(); these
 *      are re-enqueued behind the physical cursor and cannot be recaptured
 *      during the same call.
 *   5. Advance past the removed block and repeat.
 *
 * Domains are visited in ascending numeric order.  Only one domain free lock
 * is held at a time.  Release acquires only the single recorded domain lock
 * for each record.
 */

/*
 * hib_page_in_arena: return true when physical address pa falls within the
 * validated transition arena described by ha.
 */
static bool
hib_page_in_arena(const struct hibernate_attempt *ha, vm_paddr_t pa)
{
	vm_paddr_t arena_end;

	if (ha->ha_arena_size == 0)
		return (false);
	/*
	 * Use subtraction-based membership to avoid unsigned wrap in the
	 * arena-end addition.  pa is in [start, start+size) iff
	 * pa >= start && pa - start < size.
	 */
	if (pa < ha->ha_arena_start)
		return (false);
	arena_end = ha->ha_arena_start + ha->ha_arena_size;
	/* Detect wrap: if end wrapped, the entire address space is arena. */
	if (arena_end < ha->ha_arena_start)
		return (true);
	return (pa < arena_end);
}

/*
 * hib_page_is_destination: attempt-explicit destination membership test.
 *
 * Unlike the public hibernate_page_is_destination(), which reads the
 * ambient global attempt, this reads the validated destination-interval
 * view from the passed attempt, so reserve_count() classifies against the
 * same attempt it validated.  Returns false when no view is published.
 */
static bool
hib_page_is_destination(const struct hibernate_attempt *ha, vm_page_t m)
{
	vm_paddr_t pa, start, end;
	uint64_t hi, lo, mid;

	if (ha == NULL || !ha->ha_dst_valid ||
	    ha->ha_dst_intervals == NULL || ha->ha_dst_count == 0)
		return (false);

	pa = VM_PAGE_TO_PHYS(m);
	lo = 0;
	hi = ha->ha_dst_count;
	while (lo < hi) {
		mid = lo + (hi - lo) / 2;
		start = ha->ha_dst_intervals[mid * 2];
		if (start <= pa)
			lo = mid + 1;
		else
			hi = mid;
	}
	if (lo == 0)
		return (false);
	start = ha->ha_dst_intervals[(lo - 1) * 2];
	end = ha->ha_dst_intervals[(lo - 1) * 2 + 1];
	return (pa >= start && pa < end);
}

/*
 * hib_validate_reservation: common argument validation for both entry points.
 * Returns 0 on success, EINVAL on bad arguments.
 */
static int
hib_validate_reservation(const struct hibernate_attempt *ha,
    const struct vm_phys_reservation *res)
{

	if (ha == NULL || res == NULL)
		return (EINVAL);
	/*
	 * Reject a malformed transition-arena tuple once, here, rather than
	 * letting hib_page_in_arena() treat a wrapped start + size as covering
	 * every page at or above start.
	 */
	if (ha->ha_arena_size != 0 &&
	    ha->ha_arena_start + ha->ha_arena_size < ha->ha_arena_start)
		return (EINVAL);
	if (res->vr_count != 0)
		return (EINVAL);
	if (res->vr_capacity > 0 && res->vr_pages == NULL)
		return (EINVAL);
	/*
	 * AC16: reject an unrepresentable reservation representation before
	 * any traversal.  The caller sizes the record array as vr_capacity
	 * records; that byte size must be representable in size_t.  A
	 * capacity that cannot be represented is EOVERFLOW, not EINVAL.
	 */
	if (res->vr_capacity >
	    SIZE_MAX / sizeof(struct vm_phys_reservation_page))
		return (EOVERFLOW);
	return (0);
}

/*
 * hib_append_page: append one order-0 page to res under the domain lock.
 *
 * Returns 0 on success, ENOSPC when capacity is exhausted (reserve_all),
 * or EOVERFLOW on counter wrap.  On failure the caller must return the
 * remainder of the current block and unlock the domain before calling
 * vm_phys_hibernate_release().
 */
static int
hib_append_page(struct vm_phys_reservation *res, vm_page_t m,
    int pool, int domain)
{
	u_long new_count;

	if (res->vr_count >= res->vr_capacity)
		return (ENOSPC);
	new_count = res->vr_count + 1;
	if (new_count == 0)
		return (EOVERFLOW);
	res->vr_pages[res->vr_count].vrp_page = m;
	res->vr_pages[res->vr_count].vrp_pool = pool;
	res->vr_pages[res->vr_count].vrp_domain = domain;
	res->vr_count = new_count;
	return (0);
}

/*
 * hib_release_range: return records [keep, vr_count) to the physical
 * allocator in reverse acquisition order.
 *
 * The caller must run after interrupts have been restored.  Each page is
 * returned under its domain free lock, loses PG_ZERO, and is then counted
 * through the normal free-count accounting path.
 */
static void
hib_release_range(struct vm_phys_reservation *res, u_long keep)
{
	struct vm_phys_reservation_page *rp;
	struct vm_phys_seg *seg;
	struct vm_domain *vmd;
	u_long i;

	if (res == NULL)
		return;

	/*
	 * Validate the record shape before indexing the array, so a malformed
	 * caller-described reservation cannot cause a NULL or out-of-bounds
	 * access.  Under INVARIANTS this trips the assertion; in production it
	 * refuses rather than dereferencing an unproven array.
	 */
	if (keep > res->vr_count || (res->vr_count != 0 &&
	    (res->vr_pages == NULL || res->vr_count > res->vr_capacity))) {
		KASSERT(0, ("%s: malformed reservation (keep %lu, count %lu, "
		    "capacity %lu, pages %p)", __func__, keep, res->vr_count,
		    res->vr_capacity, res->vr_pages));
		return;
	}

	i = res->vr_count;
	while (i-- > keep) {
		rp = &res->vr_pages[i];

		KASSERT(rp->vrp_domain >= 0 &&
		    rp->vrp_domain < vm_ndomains,
		    ("%s: record %lu has invalid domain %d",
		    __func__, i, rp->vrp_domain));
		KASSERT(vm_phys_pool_valid(rp->vrp_pool),
		    ("%s: record %lu has invalid pool %d",
		    __func__, i, rp->vrp_pool));
		KASSERT(rp->vrp_page != NULL,
		    ("%s: record %lu has NULL page", __func__, i));

		seg = &vm_phys_segs[rp->vrp_page->segind];
		KASSERT(seg->domain == rp->vrp_domain,
		    ("%s: record %lu page domain %d != recorded domain %d",
		    __func__, i, seg->domain, rp->vrp_domain));
		vmd = VM_DOMAIN(rp->vrp_domain);

		vm_domain_free_lock(vmd);
		vm_domain_free_assert_locked(vmd);

		KASSERT(rp->vrp_page->order == VM_NFREEORDER,
		    ("%s: record %lu page %p has order %d, want VM_NFREEORDER",
		    __func__, i, rp->vrp_page, rp->vrp_page->order));

		rp->vrp_page->flags &= ~PG_ZERO;
		vm_phys_free_pages(rp->vrp_page, rp->vrp_pool, 0);

		vm_domain_free_unlock(vmd);
		vm_domain_freecnt_inc(vmd, 1);

#ifdef INVARIANTS
		/* Poison record to catch duplicate-release bugs. */
		rp->vrp_page = NULL;
		rp->vrp_pool = -1;
		rp->vrp_domain = -1;
#endif
		res->vr_count = i;
	}
}

/*
 * vm_phys_hibernate_release: return all captured pages to the physical
 * allocator in reverse acquisition order.
 */
void
vm_phys_hibernate_release(struct vm_phys_reservation *res)
{

	hib_release_range(res, 0);
}

/*
 * vm_phys_hibernate_release_tail: return records [keep, vr_count) to the
 * physical allocator in reverse acquisition order.
 */
void
vm_phys_hibernate_release_tail(struct vm_phys_reservation *res, u_long keep)
{

	hib_release_range(res, keep);
}

/*
 * hib_process_block_all: classify one removed buddy block for reserve_all.
 *
 * Pages in the transition arena are returned via vm_phys_enq_range().
 * Eligible pages are appended with hib_append_page().  Contiguous excluded
 * runs are coalesced before re-enqueue to preserve buddy alignment.
 *
 * Returns 0 on success, ENOSPC when vr_capacity is exhausted (caller must
 * unlock domain and call vm_phys_hibernate_release()), or EOVERFLOW.
 * On a non-zero return, any remaining pages in the block starting at m[k]
 * have already been returned to fl.
 */
static int
hib_process_block_all(struct hibernate_attempt *ha,
    struct vm_phys_reservation *res, vm_page_t m_block, u_int block_pages,
    struct vm_freelist *fl, int pind, int domain)
{
	vm_page_t m, m_excl_head;
	vm_paddr_t pa;
	u_int excl_count, k;
	int error;

	m_excl_head = NULL;
	excl_count = 0;

	for (k = 0; k < block_pages; k++) {
		m = m_block + k;
		pa = VM_PAGE_TO_PHYS(m);

		if (hib_page_in_arena(ha, pa)) {
			/* Excluded: accumulate contiguous run. */
			if (m_excl_head == NULL)
				m_excl_head = m;
			excl_count++;
		} else {
			/* Eligible: flush any pending excluded run first. */
			if (m_excl_head != NULL) {
				/*
				 * An excluded run can begin at any
				 * offset in a removed buddy block
				 * and have any length, so it
				 * does not generally satisfy
				 * vm_phys_enq_range()'s buddy-alignment
				 * precondition.  vm_phys_enqueue_contig()
				 * decomposes it correctly (same tail=1
				 * behavior).
				 */
				vm_phys_enqueue_contig(m_excl_head, pind,
				    excl_count);
				m_excl_head = NULL;
				excl_count = 0;
			}
			error = hib_append_page(res, m, pind, domain);
			if (error != 0) {
				/*
				 * Capacity exhausted or overflow.  Return
				 * the tail of the block (m onward) to fl;
				 * the caller unlocks and rolls back.
				 */
				vm_phys_enqueue_contig(m, pind,
				    block_pages - k);
				return (error);
			}
		}
	}

	/* Return any trailing excluded span. */
	if (m_excl_head != NULL)
		vm_phys_enqueue_contig(m_excl_head, pind, excl_count);

	return (0);
}

/*
 * hib_process_block_count: classify one removed buddy block for
 * reserve_count.
 *
 * Pages that are destinations or arena pages are returned to fl.  Eligible
 * pages are appended until exactly want pages have been recorded; any
 * remaining pages in the block are then returned to fl.
 *
 * Returns 0 on success or EOVERFLOW.  On a non-zero return the caller must
 * unlock the domain and call vm_phys_hibernate_release().
 */
static int
hib_process_block_count(struct hibernate_attempt *ha,
    struct vm_phys_reservation *res, vm_page_t m_block, u_int block_pages,
    struct vm_freelist *fl, int pind, int domain, u_long want)
{
	vm_page_t m, m_ret_head;
	vm_paddr_t pa;
	u_int k, ret_count;
	int error;

	m_ret_head = NULL;
	ret_count = 0;

	for (k = 0; k < block_pages; k++) {
		m = m_block + k;
		pa = VM_PAGE_TO_PHYS(m);

		if (res->vr_count == want ||
		    hib_page_in_arena(ha, pa) ||
		    hib_page_is_destination(ha, m)) {
			/* Ineligible or excess: accumulate return run. */
			if (m_ret_head == NULL)
				m_ret_head = m;
			ret_count++;
		} else {
			/* Eligible: flush any pending return run first. */
			if (m_ret_head != NULL) {
				/*
				 * An ineligible or excess run
				 * accumulated here begins at an arbitrary
				 * offset within the buddy block removed by
				 * the caller and has an arbitrary length, so
				 * it does not generally satisfy
				 * vm_phys_enq_range()'s buddy-alignment
				 * precondition (observed panic:
				 * "vm_phys_enq_range: page ... and npages
				 * ... are misaligned").
				 * vm_phys_enqueue_contig() is the existing
				 * stock helper for enqueuing an arbitrary
				 * contiguous, arbitrarily aligned run: it
				 * internally decomposes it into valid
				 * buddy-sized chunks (same tail=1 behavior
				 * as every vm_phys_enq_range(..., 1) call
				 * this replaces).
				 */
				vm_phys_enqueue_contig(m_ret_head, pind,
				    ret_count);
				m_ret_head = NULL;
				ret_count = 0;
			}
			error = hib_append_page(res, m, pind, domain);
			if (error != 0) {
				/* EOVERFLOW: return tail and signal. */
				vm_phys_enqueue_contig(m, pind,
				    block_pages - k);
				return (error);
			}
		}
	}

	/* Return any trailing ineligible/excess run. */
	if (m_ret_head != NULL)
		vm_phys_enqueue_contig(m_ret_head, pind, ret_count);

	return (0);
}

/*
 * hib_reserve_all_domain: process one domain for reserve_all under its
 * free lock.  Returns 0 on success, or ENOSPC/EOVERFLOW with the lock
 * released and the block tail already returned to the freelist.
 */
static int
hib_reserve_all_domain(struct hibernate_attempt *ha,
    struct vm_phys_reservation *res, int domain)
{
	struct vm_freelist *fl;
	vm_page_t m_block;
	u_int block_pages;
	long lcnt_snap, n;
	int error, flind, freelist, oind, pind;

	vm_domain_free_assert_locked(VM_DOMAIN(domain));

	for (freelist = 0; freelist < VM_NFREELIST; freelist++) {
		flind = vm_freelist_to_flind[freelist];
		if (flind < 0)
			continue;
		for (pind = 0; pind < VM_NFREEPOOL; pind++) {
			fl = vm_phys_free_queues[domain][flind][pind];
			for (oind = 0; oind < VM_NFREEORDER; oind++) {
				/*
				 * Bounded traversal: snapshot the queue
				 * length before processing.  hib_process_block_all()
				 * may re-enqueue excluded spans at the TAIL
				 * of fl[oind] via vm_phys_enq_range(..., 1).
				 * By limiting iteration to the pre-snapshot
				 * count we visit each original block exactly
				 * once and never recapture a re-enqueued
				 * span.  This proves termination: the loop
				 * body removes exactly one block per
				 * iteration (via vm_freelist_rem), so after
				 * lcnt_snap iterations the original head
				 * blocks are exhausted.
				 */
				lcnt_snap = fl[oind].lcnt;
				for (n = 0; n < lcnt_snap; n++) {
					m_block = TAILQ_FIRST(&fl[oind].pl);
					if (m_block == NULL)
						break;
					block_pages = 1u << oind;
					KASSERT(m_block->order == oind,
					    ("%s: head order %d != oind %d",
					    __func__, m_block->order, oind));
					KASSERT(
					    vm_phys_segs[
					    m_block->segind].domain == domain,
					    ("%s: block domain mismatch",
					    __func__));
					vm_freelist_rem(fl, m_block, oind);
					error = hib_process_block_all(ha, res,
					    m_block, block_pages, fl,
					    pind, domain);
					if (error != 0)
						return (error);
				}
			}
		}
	}
	return (0);
}

/*
 * hib_process_block_destinations: classify one removed buddy block for
 * reserve_destinations.  Record destinations outside the arena and return
 * every other page to the allocator.
 */
static int
hib_process_block_destinations(struct hibernate_attempt *ha,
    struct vm_phys_reservation *res, vm_page_t m_block, u_int block_pages,
    int pind, int domain)
{
	vm_page_t m, m_ret_head;
	vm_paddr_t pa;
	u_int k, ret_count;
	int error;

	m_ret_head = NULL;
	ret_count = 0;
	for (k = 0; k < block_pages; k++) {
		m = m_block + k;
		pa = VM_PAGE_TO_PHYS(m);
		if (hib_page_in_arena(ha, pa) ||
		    !hib_page_is_destination(ha, m)) {
			if (m_ret_head == NULL)
				m_ret_head = m;
			ret_count++;
			continue;
		}
		if (m_ret_head != NULL) {
			vm_phys_enqueue_contig(m_ret_head, pind, ret_count);
			m_ret_head = NULL;
			ret_count = 0;
		}
		error = hib_append_page(res, m, pind, domain);
		if (error != 0) {
			vm_phys_enqueue_contig(m, pind, block_pages - k);
			return (error);
		}
	}
	if (m_ret_head != NULL)
		vm_phys_enqueue_contig(m_ret_head, pind, ret_count);
	return (0);
}

/*
 * hib_reserve_destinations_domain: process one domain for destination
 * capture under its free lock using the existing bounded traversal shape.
 */
static int
hib_reserve_destinations_domain(struct hibernate_attempt *ha,
    struct vm_phys_reservation *res, int domain)
{
	struct vm_freelist *fl;
	vm_page_t m_block;
	u_int block_pages;
	long lcnt_snap, n;
	int error, flind, freelist, oind, pind;

	vm_domain_free_assert_locked(VM_DOMAIN(domain));
	for (freelist = 0; freelist < VM_NFREELIST; freelist++) {
		flind = vm_freelist_to_flind[freelist];
		if (flind < 0)
			continue;
		for (pind = 0; pind < VM_NFREEPOOL; pind++) {
			fl = vm_phys_free_queues[domain][flind][pind];
			for (oind = 0; oind < VM_NFREEORDER; oind++) {
				lcnt_snap = fl[oind].lcnt;
				for (n = 0; n < lcnt_snap; n++) {
					m_block = TAILQ_FIRST(&fl[oind].pl);
					if (m_block == NULL)
						break;
					block_pages = 1u << oind;
					KASSERT(m_block->order == oind,
					    ("%s: head order %d != oind %d",
					    __func__, m_block->order, oind));
					KASSERT(
					    vm_phys_segs[
					    m_block->segind].domain == domain,
					    ("%s: block domain mismatch",
					    __func__));
					vm_freelist_rem(fl, m_block, oind);
					error = hib_process_block_destinations(
					    ha, res, m_block, block_pages, pind,
					    domain);
					if (error != 0)
						return (error);
				}
			}
		}
	}
	return (0);
}

/*
 * hib_reserve_count_domain: process one domain for reserve_count under its
 * free lock.  Returns 0 on success, or EOVERFLOW with the lock released and
 * the block tail already returned to the freelist.  Sets *donep = true when
 * the exact count has been reached.
 */
static int
hib_reserve_count_domain(struct hibernate_attempt *ha,
    struct vm_phys_reservation *res, int domain, u_long want, bool *donep)
{
	struct vm_freelist *fl;
	vm_page_t m_block;
	u_int block_pages;
	long lcnt_snap, n;
	int error, flind, freelist, oind, pind;

	vm_domain_free_assert_locked(VM_DOMAIN(domain));
	*donep = false;

	for (freelist = 0; freelist < VM_NFREELIST; freelist++) {
		flind = vm_freelist_to_flind[freelist];
		if (flind < 0)
			continue;
		for (pind = 0; pind < VM_NFREEPOOL; pind++) {
			fl = vm_phys_free_queues[domain][flind][pind];
			for (oind = 0; oind < VM_NFREEORDER; oind++) {
				/*
				 * Bounded traversal: snapshot the queue
				 * length before processing.  Excluded or
				 * excess spans re-enqueued at the TAIL via
				 * vm_phys_enq_range(..., 1) are not
				 * reconsidered in this call.  Each iteration
				 * removes exactly one block, so termination
				 * is guaranteed after lcnt_snap iterations.
				 */
				lcnt_snap = fl[oind].lcnt;
				for (n = 0; n < lcnt_snap; n++) {
					if (res->vr_count == want) {
						*donep = true;
						return (0);
					}
					m_block = TAILQ_FIRST(&fl[oind].pl);
					if (m_block == NULL)
						break;
					block_pages = 1u << oind;
					KASSERT(m_block->order == oind,
					    ("%s: head order %d != oind %d",
					    __func__, m_block->order, oind));
					KASSERT(
					    vm_phys_segs[
					    m_block->segind].domain == domain,
					    ("%s: block domain mismatch",
					    __func__));
					vm_freelist_rem(fl, m_block, oind);
					error = hib_process_block_count(ha,
					    res, m_block, block_pages, fl,
					    pind, domain, want);
					if (error != 0)
						return (error);
				}
			}
		}
	}
	if (res->vr_count == want)
		*donep = true;
	return (0);
}

/*
 * vm_phys_hibernate_reserve_all: capture the complete eligible SAVE-side
 * FREE page set into res.
 *
 * A page is eligible when it is a member of vm_phys_free_queues under the
 * domain free lock and is not in the transition arena.  Every such page is
 * captured; no arena-excluded page is recorded.
 *
 * Returns:
 *   0       Complete eligible set captured; res->vr_count pages recorded.
 *   EBUSY   HIB_RESERVE_TRYLOCK could not acquire a domain free lock; pages
 *           from earlier domains remain recorded.
 *   EINVAL  Null or invalid argument, nonzero vr_count on entry, or flags
 *           other than HIB_RESERVE_TRYLOCK.
 *   ENOSPC  vr_capacity cannot hold the complete set; full rollback in
 *           blocking mode.
 */
int
vm_phys_hibernate_reserve_all(struct hibernate_attempt *ha,
    struct vm_phys_reservation *res, int flags)
{
	struct vm_domain *vmd;
	u_long count;
	int domain, error;

	if ((flags & ~HIB_RESERVE_TRYLOCK) != 0)
		return (EINVAL);
	error = hib_validate_reservation(ha, res);
	if (error != 0)
		return (error);

	for (domain = 0; domain < vm_ndomains; domain++) {
		vmd = VM_DOMAIN(domain);
		if ((flags & HIB_RESERVE_TRYLOCK) != 0) {
			if (!vm_domain_free_trylock(vmd))
				return (EBUSY);
		} else
			vm_domain_free_lock(vmd);
		vm_domain_free_assert_locked(vmd);
		count = res->vr_count;
		error = hib_reserve_all_domain(ha, res, domain);
		if ((flags & HIB_RESERVE_TRYLOCK) != 0) {
			/*
			 * This may transiently wrap if a suspended AP
			 * decremented the count before acquiring this lock.
			 * Nothing reads the count in the snapshot section; the
			 * post-interrupt release hook restores it through
			 * normal accounting.
			 */
			atomic_subtract_int(&vmd->vmd_free_count,
			    res->vr_count - count);
		}
		vm_domain_free_unlock(vmd);
		if (error != 0) {
			if ((flags & HIB_RESERVE_TRYLOCK) != 0)
				return (error);
			vm_phys_hibernate_release(res);
			KASSERT(res->vr_count == 0,
			    ("%s: release left vr_count %lu",
			    __func__, res->vr_count));
			return (error);
		}
	}

	return (0);
}

/*
 * vm_phys_hibernate_reserve_count: capture exactly count eligible
 * RESTORE-side FREE pages into res.
 *
 * A page is eligible when it is FREE (buddy-list membership under the domain
 * free lock), is not a destination page (hibernate_page_is_destination()),
 * and is not in the transition arena.
 *
 * Returns:
 *   0       Exactly count pages captured.
 *   EINVAL  Null or invalid argument, nonzero vr_count, unpublished
 *           destination view, or count exceeds vr_capacity.
 *   EOVERFLOW Count or representation overflow.
 *   ENOMEM  Eligible-page shortage; full rollback, vr_count == 0.
 */
int
vm_phys_hibernate_reserve_count(struct hibernate_attempt *ha, size_t count,
    struct vm_phys_reservation *res)
{
	u_long want;
	int domain, error;
	bool done;

	error = hib_validate_reservation(ha, res);
	if (error != 0)
		return (error);

	/* Destination view must be published for RESTORE classification. */
	if (!ha->ha_dst_valid)
		return (EINVAL);

	/* count == 0: valid; nothing to capture after validating record. */
	if (count == 0)
		return (0);

	/* count must fit in u_long (type of vr_count). */
	if (count > (size_t)(u_long)-1)
		return (EOVERFLOW);
	want = (u_long)count;

	/* Preallocated array must accommodate the requested count. */
	if (want > res->vr_capacity)
		return (EINVAL);

	for (domain = 0; domain < vm_ndomains; domain++) {
		u_long domain_start;

		vm_domain_free_lock(VM_DOMAIN(domain));
		vm_domain_free_assert_locked(VM_DOMAIN(domain));
		domain_start = res->vr_count;
		error = hib_reserve_count_domain(ha, res, domain, want, &done);
		atomic_subtract_int(&VM_DOMAIN(domain)->vmd_free_count,
		    res->vr_count - domain_start);
		vm_domain_free_unlock(VM_DOMAIN(domain));
		if (error != 0) {
			vm_phys_hibernate_release(res);
			KASSERT(res->vr_count == 0,
			    ("%s: release left vr_count %lu",
			    __func__, res->vr_count));
			return (error);
		}
		if (done)
			return (0);
	}

	/* All domains exhausted before reaching count: full rollback. */
	vm_phys_hibernate_release(res);
	KASSERT(res->vr_count == 0,
	    ("%s: release left vr_count %lu", __func__, res->vr_count));
	return (ENOMEM);
}

/*
 * vm_phys_hibernate_reserve_destinations: capture every FREE destination
 * page outside the transition arena.
 */
int
vm_phys_hibernate_reserve_destinations(struct hibernate_attempt *ha,
    struct vm_phys_reservation *res)
{
	struct vm_domain *vmd;
	u_long domain_start, destination_pages;
	int domain, error;

	error = hib_validate_reservation(ha, res);
	if (error != 0)
		return (error);
	if (!ha->ha_dst_valid || ha->ha_dst_intervals == NULL ||
	    ha->ha_dst_count == 0)
		return (EINVAL);
	if (ha->ha_image.hi_destination_pages > (uint64_t)(u_long)-1)
		return (EOVERFLOW);
	destination_pages = (u_long)ha->ha_image.hi_destination_pages;
	if (res->vr_capacity < destination_pages)
		return (EINVAL);

	for (domain = 0; domain < vm_ndomains; domain++) {
		vmd = VM_DOMAIN(domain);
		vm_domain_free_lock(vmd);
		vm_domain_free_assert_locked(vmd);
		domain_start = res->vr_count;
		error = hib_reserve_destinations_domain(ha, res, domain);
		atomic_subtract_int(&vmd->vmd_free_count,
		    res->vr_count - domain_start);
		vm_domain_free_unlock(vmd);
		if (error != 0) {
			vm_phys_hibernate_release(res);
			KASSERT(res->vr_count == 0,
			    ("%s: release left vr_count %lu",
			    __func__, res->vr_count));
			return (error);
		}
	}
	return (0);
}

/*
 * vm_phys_hibernate_free_pages: count pages represented by every physical
 * free queue, by domain and in total.
 */
int
vm_phys_hibernate_free_pages(u_long *domain_pages, size_t domain_capacity,
    u_long *total_pages)
{
	struct vm_domain *vmd;
	struct vm_freelist *fl;
	u_long count, pages, total;
	int domain, flind, oind, pind;

	if (domain_pages == NULL || total_pages == NULL ||
	    domain_capacity < (size_t)vm_ndomains)
		return (EINVAL);
	total = 0;
	for (domain = 0; domain < vm_ndomains; domain++) {
		vmd = VM_DOMAIN(domain);
		vm_domain_free_lock(vmd);
		vm_domain_free_assert_locked(vmd);
		count = 0;
		for (flind = 0; flind < vm_nfreelists; flind++) {
			for (pind = 0; pind < VM_NFREEPOOL; pind++) {
				fl = vm_phys_free_queues[domain][flind][pind];
				for (oind = 0; oind < VM_NFREEORDER; oind++) {
					if (fl[oind].lcnt < 0 ||
					    (u_long)fl[oind].lcnt >
					    ((u_long)-1 >> oind)) {
						vm_domain_free_unlock(vmd);
						return (EOVERFLOW);
					}
					pages = (u_long)fl[oind].lcnt << oind;
					if (count > (u_long)-1 - pages) {
						vm_domain_free_unlock(vmd);
						return (EOVERFLOW);
					}
					count += pages;
				}
			}
		}
		vm_domain_free_unlock(vmd);
		if (total > (u_long)-1 - count)
			return (EOVERFLOW);
		domain_pages[domain] = count;
		total += count;
	}
	*total_pages = total;
	return (0);
}

#ifndef _HIBERNATE_RESERVATION_TEST
#ifdef DDB
/*
 * Show the number of physical pages in each of the free lists.
 */
DB_SHOW_COMMAND_FLAGS(freepages, db_show_freepages, DB_CMD_MEMSAFE)
{
	struct vm_freelist *fl;
	int flind, oind, pind, dom;

	for (dom = 0; dom < vm_ndomains; dom++) {
		db_printf("DOMAIN: %d\n", dom);
		for (flind = 0; flind < vm_nfreelists; flind++) {
			db_printf("FREE LIST %d:\n"
			    "\n  ORDER (SIZE)  |  NUMBER"
			    "\n              ", flind);
			for (pind = 0; pind < VM_NFREEPOOL; pind++)
				db_printf("  |  POOL %d", pind);
			db_printf("\n--            ");
			for (pind = 0; pind < VM_NFREEPOOL; pind++)
				db_printf("-- --      ");
			db_printf("--\n");
			for (oind = VM_NFREEORDER - 1; oind >= 0; oind--) {
				db_printf("  %2.2d (%6.6dK)", oind,
				    1 << (PAGE_SHIFT - 10 + oind));
				for (pind = 0; pind < VM_NFREEPOOL; pind++) {
				fl = vm_phys_free_queues[dom][flind][pind];
					db_printf("  |  %6.6d", fl[oind].lcnt);
				}
				db_printf("\n");
			}
			db_printf("\n");
		}
		db_printf("\n");
	}
}
#endif
#endif /* !_HIBERNATE_RESERVATION_TEST */
