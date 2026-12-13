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
 *	Physical memory system definitions
 */

#ifndef	_VM_PHYS_H_
#define	_VM_PHYS_H_

#ifdef _KERNEL

#include <vm/_vm_phys.h>

extern vm_paddr_t phys_avail[];

/* Domains must be dense (non-sparse) and zero-based. */
struct mem_affinity {
	vm_paddr_t start;
	vm_paddr_t end;
	int domain;
};
#ifdef NUMA
extern struct mem_affinity *mem_affinity;
extern int *mem_locality;
#endif

/*
 * The following functions are only to be used by the virtual memory system.
 */
void vm_phys_add_seg(vm_paddr_t start, vm_paddr_t end);
vm_page_t vm_phys_alloc_contig(int domain, u_long npages, vm_paddr_t low,
    vm_paddr_t high, u_long alignment, vm_paddr_t boundary);
int vm_phys_alloc_npages(int domain, int pool, int npages, vm_page_t ma[]);
vm_page_t vm_phys_alloc_pages(int domain, int pool, int order);
int vm_phys_domain_match(int prefer, vm_paddr_t low, vm_paddr_t high);
void vm_phys_enqueue_contig(vm_page_t m, int pool, u_long npages);
int vm_phys_fictitious_reg_range(vm_paddr_t start, vm_paddr_t end,
    vm_memattr_t memattr);
void vm_phys_fictitious_unreg_range(vm_paddr_t start, vm_paddr_t end);
vm_page_t vm_phys_fictitious_to_vm_page(vm_paddr_t pa);
int vm_phys_find_range(vm_page_t bounds[], int segind, int domain,
    u_long npages, vm_paddr_t low, vm_paddr_t high);
void vm_phys_free_contig(vm_page_t m, int pool, u_long npages);
void vm_phys_free_pages(vm_page_t m, int pool, int order);
void vm_phys_init(void);
vm_page_t vm_phys_paddr_to_vm_page(vm_paddr_t pa);
vm_page_t vm_phys_seg_paddr_to_vm_page(struct vm_phys_seg *seg, vm_paddr_t pa);
void vm_phys_register_domains(int ndomains, struct mem_affinity *affinity,
    int *locality);
bool vm_phys_unfree_page(vm_paddr_t pa);
int vm_phys_mem_affinity(int f, int t);
void vm_phys_early_add_seg(vm_paddr_t start, vm_paddr_t end);
vm_paddr_t vm_phys_early_alloc(int domain, size_t alloc_size);
void vm_phys_early_startup(void);
int vm_phys_avail_largest(void);
vm_paddr_t vm_phys_avail_size(int i);
bool vm_phys_is_dumpable(vm_paddr_t pa);

/*
 * Hibernate page-reservation interface.
 *
 * vm_phys_hibernate_reserve_all() takes each domain free lock and captures
 * exactly the FREE non-arena pages above twice vmd_free_target.  A domain at
 * or below that margin contributes no pages.  Errors roll back the complete
 * reservation.
 *
 * vm_phys_hibernate_reserve_count() captures exactly count eligible
 * RESTORE-side destination-disjoint pages.
 * vm_phys_hibernate_reserve_destinations() captures every FREE destination
 * page outside the transition arena.  vm_phys_hibernate_free_pages() reports
 * the checked free-queue page counts for each domain and in total.
 * vm_phys_hibernate_release() returns all captured pages to the allocator in
 * reverse acquisition order;
 * vm_phys_hibernate_release_tail() returns records [keep, vr_count).
 *
 * FREE is defined solely as buddy-block membership in vm_phys_free_queues
 * under the applicable per-domain free lock.  No page-queue or flag test
 * is used.
 *
 * Return codes for reserve_all / reserve_count / reserve_destinations:
 *   0        Complete set (reserve_all) or exact count (reserve_count).
 *   EINVAL   Null or invalid argument, nonzero vr_count on entry, or invalid
 *            destination/arena view for reserve_count.
 *   EOVERFLOW Count, block-size, or representation overflow.
 *   ENOSPC   (reserve_all or reserve_destinations) vr_capacity cannot hold
 *            the complete set; full rollback is performed in blocking mode.
 *   ENOMEM   (reserve_count only) Eligible-page shortage; full rollback
 *            performed.
 */

struct vm_phys_hibernate_view {
	vm_paddr_t	 arena_start;
	uint64_t	 arena_size;	/* 0 = no arena */
	const vm_paddr_t *dst_intervals; /* sorted [start,end) pairs */
	uint64_t	 dst_count;
	bool		 dst_valid;
};

struct vm_phys_reservation_page {
	vm_page_t	vrp_page;
	int		vrp_pool;
	int		vrp_domain;
};

struct vm_phys_reservation {
	struct vm_phys_reservation_page	*vr_pages;
	u_long				 vr_capacity;
	u_long				 vr_count;
};

struct vm_phys_hibernate_shortfall {
	int		vhs_domain;
	u_long		vhs_free;
	u_long		vhs_margin;
	u_long		vhs_want;
	u_long		vhs_captured;
};

int vm_phys_hibernate_reserve_all(const struct vm_phys_hibernate_view *,
    struct vm_phys_reservation *,
    struct vm_phys_hibernate_shortfall *);
int vm_phys_hibernate_reserve_count(const struct vm_phys_hibernate_view *,
    size_t, struct vm_phys_reservation *);
int vm_phys_hibernate_reserve_destinations(
    const struct vm_phys_hibernate_view *, uint64_t,
    struct vm_phys_reservation *);
int vm_phys_hibernate_free_pages(u_long *, size_t, u_long *);
void vm_phys_hibernate_release(struct vm_phys_reservation *res);
void vm_phys_hibernate_release_tail(struct vm_phys_reservation *res,
    u_long keep);


static inline int
vm_phys_domain(vm_paddr_t pa __numa_used)
{
#ifdef NUMA
	int i;

	if (vm_ndomains == 1)
		return (0);
	for (i = 0; mem_affinity[i].end != 0; i++)
		if (mem_affinity[i].start <= pa &&
		    mem_affinity[i].end >= pa)
			return (mem_affinity[i].domain);
	return (-1);
#else
	return (0);
#endif
}

/*
 * Find the segind for the first segment at or after the given physical address.
 */
static inline int
vm_phys_lookup_segind(vm_paddr_t pa)
{
	u_int hi, lo, mid;

	lo = 0;
	hi = vm_phys_nsegs;
	while (lo != hi) {
		/*
		 * for i in [0, lo), segs[i].end <= pa
		 * for i in [hi, nsegs), segs[i].end > pa
		 */
		mid = lo + (hi - lo) / 2;
		if (vm_phys_segs[mid].end <= pa)
			lo = mid + 1;
		else
			hi = mid;
	}
	return (lo);
}

/*
 * Find the segment corresponding to the given physical address.
 */
static inline struct vm_phys_seg *
vm_phys_paddr_to_seg(vm_paddr_t pa)
{
	struct vm_phys_seg *seg;
	int segind;

	segind = vm_phys_lookup_segind(pa);
	if (segind < vm_phys_nsegs) {
		seg = &vm_phys_segs[segind];
		if (pa >= seg->start)
			return (seg);
	}
	return (NULL);
}

#endif	/* _KERNEL */
#endif	/* !_VM_PHYS_H_ */
