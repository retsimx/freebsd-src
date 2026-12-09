/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Lewis Lakerink
 *
 * Host ATF coverage for VM reservation and release-tail
 * accounting.
 *
 * This file compiles the real production functions by defining
 * _HIBERNATE_RESERVATION_TEST and including sys/vm/vm_phys.c directly
 * (the "include production source with a test macro" technique).  Under
 * that macro,
 * vm_phys.c skips its normal top-of-file kernel-only includes and its
 * buddy-allocator/NUMA/sysctl/DDB machinery, compiling only:
 *
 *   - vm_freelist_rem()                     (called unconditionally)
 *   - the whole hibernate reservation block: hib_page_in_arena(),
 *     hib_page_is_destination(), hib_validate_reservation(),
 *     hib_append_page(), hib_release_range(),
 *     vm_phys_hibernate_release(), vm_phys_hibernate_release_tail(),
 *     hib_process_block_count(), hib_reserve_count_domain(),
 *     vm_phys_hibernate_reserve_all(), vm_phys_hibernate_reserve_count()
 *
 * No copy of this logic lives in this file.  Everything the block
 * calls that is normally supplied by other kernel-only headers/files
 * (vm_phys_free_pages(), vm_domain_free_*(), vm_domain_freecnt_inc(),
 * atomic_subtract_int(), vm_phys_enqueue_contig(), vm_phys_pool_valid(),
 * vm_phys_segs[]/vm_phys_nsegs, vm_ndomains, vm_freelist_to_flind[],
 * vm_phys_free_queues[], struct vm_domain, struct vm_page, struct
 * vm_freelist/pglist, struct hibernate_attempt, struct
 * vm_phys_reservation{,_page}, KASSERT) is supplied below as a minimal,
 * documented test-only fixture, per the issue's "smallest viable
 * technique" guidance.
 *
 * Fixture simplification: VM_NFREEORDER == 1, so every buddy "block" is
 * exactly one order-0 page.  This removes all buddy-splitting/coalescing
 * concerns (out of scope for this test; vm_phys_free_pages() and
 * vm_phys_enqueue_contig() are stubbed, not re-implemented) while still
 * exercising the real traversal, classification, reservation, and
 * release code paths over real free-list TAILQs.
 *
 * KASSERT here is a non-fatal diagnostic (increments test_kassert_trips,
 * prints, and returns normally) rather than an abort/panic.  The
 * code's own malformed-reservation path already follows its KASSERT
 * with an explicit `return;` specifically so that a non-INVARIANTS
 * (or, here, a non-fatal-KASSERT) build still refuses safely; this test
 * relies on exactly that same explicit control flow, and separately
 * checks test_kassert_trips to confirm detection fired.
 */

#include <sys/types.h>
#include <sys/queue.h>

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <errno.h>

/* ------------------------------------------------------------------ */
/* Minimal fixture constants.                                           */
/* ------------------------------------------------------------------ */
#define	VM_NFREEORDER	3	/* exercise orders 0, 1, and 2 */
#define	VM_NFREEPOOL	2	/* mirrors VM_FREEPOOL_DEFAULT/_DIRECT */
#define	VM_NFREELIST	3	/* DEFAULT, DMA32, LOWMEM */
#define	VM_FREELIST_DEFAULT	0
#define	VM_FREELIST_DMA32	1
#define	VM_FREELIST_LOWMEM	2
#define	TEST_NDOMAINS	2	/* domain 0 and domain 1 */
#define	TEST_NSEGS	2	/* one segment per domain, 1:1 */
#define	PG_ZERO		0x04	/* mirrors sys/vm/vm_page.h */

/* ------------------------------------------------------------------ */
/* KASSERT: non-fatal test-only diagnostic (see file header comment). */
/* ------------------------------------------------------------------ */
static unsigned int test_kassert_trips;
#define KASSERT(cond, msg) do {					\
	if (!(cond)) {							\
		test_kassert_trips++;					\
		printf("KASSERT trip at %s:%d: ", __FILE__, __LINE__);	\
		printf msg;						\
		printf("\n");						\
	}								\
} while (0)

/* ------------------------------------------------------------------ */
/* struct vm_page / pglist / vm_freelist: minimal shapes matching the  */
/* exact fields and TAILQ member name (plinks.q) the code reads.        */
/* ------------------------------------------------------------------ */
struct vm_page;
TAILQ_HEAD(pglist, vm_page);

struct vm_page {
	union {
		TAILQ_ENTRY(vm_page) q;
	} plinks;
	vm_paddr_t	phys_addr;
	uint8_t		order;
	uint8_t		pool;
	uint8_t		flags;
	int		segind;
};
typedef struct vm_page *vm_page_t;
#define	VM_PAGE_TO_PHYS(m)	((m)->phys_addr)

struct vm_freelist {
	struct pglist	pl;
	int		lcnt;
};

/* ------------------------------------------------------------------ */
/* Segments and domain count.                                          */
/* ------------------------------------------------------------------ */
struct vm_phys_seg {
	vm_paddr_t	start;
	vm_paddr_t	end;
	int		domain;
};
struct vm_phys_seg vm_phys_segs[TEST_NSEGS];
int vm_phys_nsegs = TEST_NSEGS;
int vm_ndomains = TEST_NDOMAINS;
static int vm_nfreelists = VM_NFREELIST;

/* ------------------------------------------------------------------ */
/* Free-list globals the production code indexes directly by name.      */
/* ------------------------------------------------------------------ */
int vm_freelist_to_flind[VM_NFREELIST] = { 0, 1, 2 };
struct vm_freelist vm_phys_free_queues[TEST_NDOMAINS][VM_NFREELIST]
    [VM_NFREEPOOL][VM_NFREEORDER];

/* ------------------------------------------------------------------ */
/* struct vm_domain + VM_DOMAIN()/vm_domain_free_*()/freecnt_inc().     */
/*                                                                      */
/* The fixture supplies the blocking domain-lock operation used by the */
/* production reservation path.                                        */
/* ------------------------------------------------------------------ */
struct vm_domain {
	int	vmd_domain;
	u_int	vmd_free_count;
	u_int	vmd_free_target;
	bool	vmd_locked;
};
static struct vm_domain test_vm_dom[TEST_NDOMAINS];
#define	VM_DOMAIN(n)	(&test_vm_dom[(n)])

static inline void
vm_domain_free_lock(struct vm_domain *d)
{
	assert(!d->vmd_locked);
	d->vmd_locked = true;
}

static inline void
vm_domain_free_unlock(struct vm_domain *d)
{
	assert(d->vmd_locked);
	d->vmd_locked = false;
}

static inline void
vm_domain_free_assert_locked(struct vm_domain *d)
{
	assert(d->vmd_locked);
}

/*
 * Test-only accounting stub.  Mirrors the "normal accounting" path's
 * net effect (increment free count) without the bitset-transition/
 * pagedaemon-wakeup machinery of the real vm_pagequeue.h inline, which
 * is outside sys/vm/vm_phys.c and so outside this task's scope.
 */
static inline void
vm_domain_freecnt_inc(struct vm_domain *d, int adj)
{
	d->vmd_free_count += (u_int)adj;
}

/*
 * Test-only non-atomic stub; the fixture is single-threaded.
 */
static inline void
atomic_subtract_int(u_int *p, u_int val)
{
	*p -= val;
}

/* ------------------------------------------------------------------ */
/* vm_phys_free_pages(): records each release in call order so a test  */
/* can assert reverse-acquisition-order release directly.               */
/* ------------------------------------------------------------------ */
#define	TEST_MAX_FREED	64
static vm_page_t test_freed_pages[TEST_MAX_FREED];
static unsigned int test_freed_count;

static void
vm_phys_free_pages(vm_page_t m, int pool, int order)
{

	(void)pool;
	(void)order;
	assert(test_freed_count < TEST_MAX_FREED);
	test_freed_pages[test_freed_count++] = m;
}

static inline bool
vm_phys_pool_valid(int pool)
{

	return (pool >= 0 && pool < VM_NFREEPOOL);
}

/*
 * Test-only no-op: excluded/excess buddy spans are not exercised by
 * this focused reservation/release test (every fixture page is
 * eligible; hib_page_in_arena() always returns false with
 * ha_arena_size == 0).  The production re-enqueue/coalescing behavior
 * of vm_phys_enqueue_contig() is out of scope here.
 */
static void
vm_phys_enqueue_contig(vm_page_t m, int pool, u_long npages)
{

	(void)m;
	(void)pool;
	(void)npages;
}

/* ------------------------------------------------------------------ */
/* Minimal struct hibernate_attempt: only the fields hib_page_in_arena()*/
/* and hib_page_is_destination() read.                                  */
/* ------------------------------------------------------------------ */
struct hibernate_attempt {
	struct {
		uint64_t hi_destination_pages;
	} ha_image;
	vm_paddr_t	ha_arena_start;
	uint64_t	ha_arena_size;
	vm_paddr_t	*ha_dst_intervals;
	uint64_t	ha_dst_count;
	bool		ha_dst_valid;
};

/* ------------------------------------------------------------------ */
/* vm_phys_reservation{,_page}: mirrors the real header contract.       */
/* ------------------------------------------------------------------ */
struct vm_phys_reservation_page {
	vm_page_t	vrp_page;
	int		vrp_pool;
	int		vrp_domain;
};
struct vm_phys_reservation {
	struct vm_phys_reservation_page	*vr_pages;
	u_long					 vr_capacity;
	u_long					 vr_count;
};

struct vm_phys_hibernate_shortfall {
	int		vhs_domain;
	u_long		vhs_free;
	u_long		vhs_margin;
	u_long		vhs_want;
	u_long		vhs_captured;
};

/* ------------------------------------------------------------------ */
/* Compile the authoritative production reservation code.               */
/* ------------------------------------------------------------------ */
#define _HIBERNATE_RESERVATION_TEST
#include "vm_phys.c"

#include <atf-c.h>

static u_long
test_queue_pages(int domain)
{
	u_long pages;
	int error;

	vm_domain_free_lock(VM_DOMAIN(domain));
	error = hib_free_queue_pages_locked(domain, &pages);
	vm_domain_free_unlock(VM_DOMAIN(domain));
	assert(error == 0);
	return (pages);
}

/* ------------------------------------------------------------------ */
/* Shared test fixture helpers.                                         */
/* ------------------------------------------------------------------ */
#define	TEST_MAX_PAGES	64
static struct vm_page test_pages[TEST_MAX_PAGES];
static unsigned int test_pages_used;

static void
test_reset(void)
{
	struct vm_freelist *queue;
	int d, fl, o, p;

	memset(test_vm_dom, 0, sizeof(test_vm_dom));
	vm_nfreelists = VM_NFREELIST;
	vm_freelist_to_flind[0] = 0;
	vm_freelist_to_flind[1] = 1;
	vm_freelist_to_flind[2] = 2;
	for (d = 0; d < TEST_NDOMAINS; d++)
		test_vm_dom[d].vmd_domain = d;

	memset(vm_phys_free_queues, 0, sizeof(vm_phys_free_queues));
	for (d = 0; d < TEST_NDOMAINS; d++) {
		for (fl = 0; fl < VM_NFREELIST; fl++) {
			for (p = 0; p < VM_NFREEPOOL; p++) {
				for (o = 0; o < VM_NFREEORDER; o++) {
					queue =
					    &vm_phys_free_queues[d][fl][p][o];
					TAILQ_INIT(&queue->pl);
				}
			}
		}
	}

	memset(vm_phys_segs, 0, sizeof(vm_phys_segs));
	vm_phys_segs[0].domain = 0;
	vm_phys_segs[0].start = 0;
	vm_phys_segs[0].end = 0x100000000ULL;
	vm_phys_segs[1].domain = 1;
	vm_phys_segs[1].start = 0x100000000ULL;
	vm_phys_segs[1].end = 0x200000000ULL;

	test_freed_count = 0;
	test_kassert_trips = 0;
	test_pages_used = 0;
}

static vm_page_t
test_alloc_page(int domain, vm_paddr_t pa)
{
	vm_page_t m;

	assert(test_pages_used < TEST_MAX_PAGES);
	m = &test_pages[test_pages_used++];
	memset(m, 0, sizeof(*m));
	m->phys_addr = pa;
	m->segind = domain;	/* vm_phys_segs[domain].domain == domain */
	m->order = 0;
	m->pool = 0;
	m->flags = PG_ZERO;	/* free pages carry the zero-fill promise */
	return (m);
}

/* Enqueue order-0 pages onto one real free-list TAILQ. */
static void
test_populate_freelist(int domain, int freelist, int pool, unsigned int n,
    vm_paddr_t base_pa)
{
	unsigned int i;
	vm_page_t m;

	for (i = 0; i < n; i++) {
		m = test_alloc_page(domain, base_pa + (vm_paddr_t)i * 0x1000);
		TAILQ_INSERT_TAIL(
		    &vm_phys_free_queues[domain][freelist][pool][0].pl,
		    m, plinks.q);
		vm_phys_free_queues[domain][freelist][pool][0].lcnt++;
	}
}

/* Existing tests use DEFAULT unless they are explicitly checking order. */
static void
test_populate_free(int domain, int pool, unsigned int n, vm_paddr_t base_pa)
{

	test_populate_freelist(domain, VM_FREELIST_DEFAULT, pool, n, base_pa);
}

/*
 * Build a reservation record set using the real, authoritative
 * hib_append_page() (static in vm_phys.c, visible here because this
 * file includes vm_phys.c directly into the same translation unit).
 *
 * Precondition parity with production: every real caller of
 * hib_append_page() (through hib_process_block_count()) runs only after
 * the enclosing hib_reserve_count_domain() has already
 * called vm_freelist_rem() on the page's block, which sets
 * m->order = VM_NFREEORDER.  hib_release_range()'s KASSERT checks
 * exactly that invariant.  Set it here so this fixture matches the
 * real precondition instead of exercising hib_release_range() against
 * a state no production caller ever produces.
 */
static void
test_build_reservation(struct vm_phys_reservation *res,
    struct vm_phys_reservation_page *storage, u_long capacity,
    vm_page_t *pages, int *pools, int *domains, u_long n)
{
	u_long i;
	int error;

	memset(res, 0, sizeof(*res));
	res->vr_pages = storage;
	res->vr_capacity = capacity;
	res->vr_count = 0;
	for (i = 0; i < n; i++) {
		pages[i]->order = VM_NFREEORDER;
		error = hib_append_page(res, pages[i], pools[i], domains[i]);
		assert(error == 0);
	}
}

/* ==================================================================== */
/* Group A: vm_phys_hibernate_release_tail(res, keep)                    */
/* ==================================================================== */

ATF_TC_WITHOUT_HEAD(release_tail_keep_zero);
ATF_TC_BODY(release_tail_keep_zero, tc)
{
	struct vm_phys_reservation res;
	struct vm_phys_reservation_page storage[8];
	vm_page_t pages[5];
	int pools[5] = { 0, 0, 0, 0, 0 };
	int domains[5] = { 0, 0, 0, 0, 0 };
	u_long i;

	test_reset();
	for (i = 0; i < 5; i++)
		pages[i] = test_alloc_page(0, 0x1000 * (i + 1));
	test_build_reservation(&res, storage, 8, pages, pools, domains, 5);
	ATF_CHECK_EQ(5, res.vr_count);

	vm_phys_hibernate_release_tail(&res, 0);

	ATF_CHECK_EQ(0, res.vr_count);
	ATF_CHECK_EQ(5, test_freed_count);
	/* Reverse acquisition order: last appended releases first. */
	for (i = 0; i < 5; i++)
		ATF_CHECK(test_freed_pages[i] == pages[4 - i]);
	for (i = 0; i < 5; i++)
		ATF_CHECK_EQ(0, pages[i]->flags & PG_ZERO);
	ATF_CHECK_EQ(5, test_vm_dom[0].vmd_free_count);
}

ATF_TC_WITHOUT_HEAD(release_tail_keep_middle);
ATF_TC_BODY(release_tail_keep_middle, tc)
{
	struct vm_phys_reservation res;
	struct vm_phys_reservation_page storage[8];
	vm_page_t pages[6];
	int pools[6] = { 0, 0, 0, 0, 0, 0 };
	int domains[6] = { 0, 0, 0, 0, 0, 0 };
	u_long i;

	test_reset();
	for (i = 0; i < 6; i++)
		pages[i] = test_alloc_page(0, 0x1000 * (i + 1));
	test_build_reservation(&res, storage, 8, pages, pools, domains, 6);

	vm_phys_hibernate_release_tail(&res, 3);

	ATF_CHECK_EQ(3, res.vr_count);
	ATF_CHECK_EQ(3, test_freed_count);
	ATF_CHECK(test_freed_pages[0] == pages[5]);
	ATF_CHECK(test_freed_pages[1] == pages[4]);
	ATF_CHECK(test_freed_pages[2] == pages[3]);
	/* Kept records [0,3) are untouched: still recorded, not released. */
	ATF_CHECK(res.vr_pages[0].vrp_page == pages[0]);
	ATF_CHECK(res.vr_pages[1].vrp_page == pages[1]);
	ATF_CHECK(res.vr_pages[2].vrp_page == pages[2]);
	for (i = 0; i < 3; i++)
		ATF_CHECK(pages[i]->flags & PG_ZERO); /* kept: unchanged */
	ATF_CHECK_EQ(3, test_vm_dom[0].vmd_free_count);
}

ATF_TC_WITHOUT_HEAD(release_tail_keep_all_noop);
ATF_TC_BODY(release_tail_keep_all_noop, tc)
{
	struct vm_phys_reservation res;
	struct vm_phys_reservation_page storage[8];
	vm_page_t pages[4];
	int pools[4] = { 0, 0, 0, 0 };
	int domains[4] = { 0, 0, 0, 0 };
	u_long i;

	test_reset();
	for (i = 0; i < 4; i++)
		pages[i] = test_alloc_page(0, 0x1000 * (i + 1));
	test_build_reservation(&res, storage, 8, pages, pools, domains, 4);

	vm_phys_hibernate_release_tail(&res, 4); /* keep == vr_count */

	ATF_CHECK_EQ(4, res.vr_count);
	ATF_CHECK_EQ(0, test_freed_count);
	ATF_CHECK_EQ(0, test_vm_dom[0].vmd_free_count);
	ATF_CHECK_EQ(0, test_kassert_trips);
}

ATF_TC_WITHOUT_HEAD(release_tail_invalid_keep_refuses);
ATF_TC_BODY(release_tail_invalid_keep_refuses, tc)
{
	struct vm_phys_reservation res;
	struct vm_phys_reservation_page storage[8];
	vm_page_t pages[3];
	int pools[3] = { 0, 0, 0 };
	int domains[3] = { 0, 0, 0 };
	u_long i;

	test_reset();
	for (i = 0; i < 3; i++)
		pages[i] = test_alloc_page(0, 0x1000 * (i + 1));
	test_build_reservation(&res, storage, 8, pages, pools, domains, 3);

	vm_phys_hibernate_release_tail(&res, 5); /* 5 > vr_count (3) */

	ATF_CHECK_EQ(3, res.vr_count);		/* unchanged, not corrupted */
	ATF_CHECK_EQ(0, test_freed_count);	/* nothing released */
	ATF_CHECK_EQ(0, test_vm_dom[0].vmd_free_count); /* no accounting fired */
	ATF_CHECK(test_kassert_trips > 0);	/* malformed-reservation path hit */
	for (i = 0; i < 3; i++)
		ATF_CHECK(pages[i]->flags & PG_ZERO); /* untouched */
}

ATF_TC_WITHOUT_HEAD(release_tail_pgzero_and_freecount);
ATF_TC_BODY(release_tail_pgzero_and_freecount, tc)
{
	struct vm_phys_reservation res;
	struct vm_phys_reservation_page storage[4];
	vm_page_t pages[2];
	int pools[2] = { 0, 1 };
	int domains[2] = { 0, 0 };

	test_reset();
	pages[0] = test_alloc_page(0, 0x1000);
	pages[0]->flags = PG_ZERO; /* carries the zero-fill promise */
	pages[1] = test_alloc_page(0, 0x2000);
	pages[1]->flags = 0;	    /* did not carry it to begin with */
	test_build_reservation(&res, storage, 4, pages, pools, domains, 2);

	ATF_CHECK_EQ(0, test_vm_dom[0].vmd_free_count);
	vm_phys_hibernate_release_tail(&res, 0);

	ATF_CHECK_EQ(0, pages[0]->flags & PG_ZERO);
	ATF_CHECK_EQ(0, pages[1]->flags & PG_ZERO);
	/* Normal accounting: free count restored, once per released page. */
	ATF_CHECK_EQ(2, test_vm_dom[0].vmd_free_count);
}

/* ==================================================================== */
/* Group B: blocking reserve_all per-domain margin                       */
/* ==================================================================== */

ATF_TC_WITHOUT_HEAD(reserve_all_retains_margin_and_release_restores);
ATF_TC_BODY(reserve_all_retains_margin_and_release_restores, tc)
{
	struct vm_phys_reservation res;
	struct vm_phys_reservation_page storage[16];
	struct hibernate_attempt ha;
	u_long i;
	int error;

	test_reset();
	test_populate_free(0, 0, 8, 0x10000000);
	test_populate_free(1, 0, 6, 0x100000000ULL);
	test_vm_dom[0].vmd_free_count = 8;
	test_vm_dom[0].vmd_free_target = 2;
	test_vm_dom[1].vmd_free_count = 6;
	test_vm_dom[1].vmd_free_target = 2;
	memset(&ha, 0, sizeof(ha));
	memset(&res, 0, sizeof(res));
	res.vr_pages = storage;
	res.vr_capacity = 16;

	error = vm_phys_hibernate_reserve_all(&ha, &res, NULL);
	ATF_REQUIRE_EQ(0, error);
	ATF_CHECK_EQ(6, res.vr_count);
	ATF_CHECK_EQ(4, test_vm_dom[0].vmd_free_count);
	ATF_CHECK_EQ(4, test_vm_dom[1].vmd_free_count);
	for (i = 0; i < res.vr_count; i++)
		ATF_CHECK(res.vr_pages[i].vrp_page->flags & PG_ZERO);

	vm_phys_hibernate_release(&res);
	ATF_CHECK_EQ(0, res.vr_count);
	ATF_CHECK_EQ(8, test_vm_dom[0].vmd_free_count);
	ATF_CHECK_EQ(6, test_vm_dom[1].vmd_free_count);
	ATF_CHECK_EQ(6, test_freed_count);
	for (i = 0; i < test_freed_count; i++)
		ATF_CHECK_EQ(0, test_freed_pages[i]->flags & PG_ZERO);
}

ATF_TC_WITHOUT_HEAD(reserve_all_aliased_freelist_sum);
ATF_TC_BODY(reserve_all_aliased_freelist_sum, tc)
{
	struct vm_phys_reservation res;
	struct vm_phys_reservation_page storage[8];
	struct hibernate_attempt ha;
	int error;

	test_reset();
	vm_nfreelists = 2;
	vm_freelist_to_flind[0] = 0;
	vm_freelist_to_flind[1] = 0;
	vm_freelist_to_flind[2] = 1;
	test_populate_freelist(0, 0, 0, 4, 0x10000000);
	test_populate_freelist(0, 1, 0, 2, 0x20000000);
	test_vm_dom[0].vmd_free_count = 6;
	test_vm_dom[0].vmd_free_target = 1;
	memset(&ha, 0, sizeof(ha));
	memset(&res, 0, sizeof(res));
	res.vr_pages = storage;
	res.vr_capacity = 8;

	ATF_CHECK_EQ(6, test_queue_pages(0));
	error = vm_phys_hibernate_reserve_all(&ha, &res, NULL);
	ATF_REQUIRE_EQ(0, error);
	ATF_CHECK_EQ(4, res.vr_count);
	ATF_CHECK_EQ(2, test_vm_dom[0].vmd_free_count);
	ATF_CHECK_EQ(2, test_queue_pages(0));
}

ATF_TC_WITHOUT_HEAD(reserve_all_hidden_pages_use_queue_target);
ATF_TC_BODY(reserve_all_hidden_pages_use_queue_target, tc)
{
	struct vm_phys_reservation res;
	struct vm_phys_reservation_page storage[8];
	struct hibernate_attempt ha;
	int error;

	test_reset();
	test_populate_free(0, 0, 8, 0x10000000);
	test_vm_dom[0].vmd_free_count = 12;
	test_vm_dom[0].vmd_free_target = 2;
	memset(&ha, 0, sizeof(ha));
	memset(&res, 0, sizeof(res));
	res.vr_pages = storage;
	res.vr_capacity = 8;

	error = vm_phys_hibernate_reserve_all(&ha, &res, NULL);
	ATF_REQUIRE_EQ(0, error);
	ATF_CHECK_EQ(4, res.vr_count);
	ATF_CHECK_EQ(8, test_vm_dom[0].vmd_free_count);
	ATF_CHECK_EQ(4, test_queue_pages(0));

	vm_phys_hibernate_release(&res);
	ATF_CHECK_EQ(12, test_vm_dom[0].vmd_free_count);
	/*
	 * The fixture's vm_phys_free_pages() records releases but does not
	 * re-enqueue them, so only accounting restoration is modelled here.
	 */
	ATF_CHECK_EQ(4, test_queue_pages(0));
}

ATF_TC_WITHOUT_HEAD(reserve_all_counter_lag_bounds_target);
ATF_TC_BODY(reserve_all_counter_lag_bounds_target, tc)
{
	struct vm_phys_reservation res;
	struct vm_phys_reservation_page storage[8];
	struct hibernate_attempt ha;
	int error;

	test_reset();
	test_populate_free(0, 0, 8, 0x10000000);
	test_vm_dom[0].vmd_free_count = 6;
	test_vm_dom[0].vmd_free_target = 2;
	memset(&ha, 0, sizeof(ha));
	memset(&res, 0, sizeof(res));
	res.vr_pages = storage;
	res.vr_capacity = 8;

	error = vm_phys_hibernate_reserve_all(&ha, &res, NULL);
	ATF_REQUIRE_EQ(0, error);
	ATF_CHECK_EQ(2, res.vr_count);
	ATF_CHECK_EQ(4, test_vm_dom[0].vmd_free_count);
	ATF_CHECK_EQ(6, test_queue_pages(0));
}

ATF_TC_WITHOUT_HEAD(reserve_all_capacity_shortfall_rolls_back);
ATF_TC_BODY(reserve_all_capacity_shortfall_rolls_back, tc)
{
	struct vm_phys_reservation res;
	struct vm_phys_reservation_page storage[3];
	struct hibernate_attempt ha;
	int error;

	test_reset();
	test_populate_free(0, 0, 8, 0x10000000);
	test_vm_dom[0].vmd_free_count = 8;
	test_vm_dom[0].vmd_free_target = 2;
	memset(&ha, 0, sizeof(ha));
	memset(&res, 0, sizeof(res));
	res.vr_pages = storage;
	res.vr_capacity = 3;

	error = vm_phys_hibernate_reserve_all(&ha, &res, NULL);
	ATF_CHECK_EQ(ENOSPC, error);
	ATF_CHECK_EQ(0, res.vr_count);
	ATF_CHECK_EQ(8, test_vm_dom[0].vmd_free_count);
	/*
	 * Three captured pages were rolled back through the fixture's
	 * non-enqueuing vm_phys_free_pages() stub.  The four untouched queue
	 * pages remain observable; accounting restoration is checked above.
	 */
	ATF_CHECK_EQ(4, test_queue_pages(0));
}

ATF_TC_WITHOUT_HEAD(reserve_all_freelist_order);
ATF_TC_BODY(reserve_all_freelist_order, tc)
{
	struct vm_phys_reservation res;
	struct vm_phys_reservation_page storage[3];
	struct hibernate_attempt ha;
	int error;

	test_reset();
	test_populate_freelist(0, VM_FREELIST_LOWMEM, 0, 1, 0x30000000);
	test_populate_freelist(0, VM_FREELIST_DMA32, 0, 1, 0x20000000);
	test_populate_freelist(0, VM_FREELIST_DEFAULT, 0, 1, 0x10000000);
	test_vm_dom[0].vmd_free_count = 3;
	memset(&ha, 0, sizeof(ha));
	memset(&res, 0, sizeof(res));
	res.vr_pages = storage;
	res.vr_capacity = 3;

	error = vm_phys_hibernate_reserve_all(&ha, &res, NULL);
	ATF_REQUIRE_EQ(0, error);
	ATF_REQUIRE_EQ(3, res.vr_count);
	ATF_CHECK_EQ(0x10000000,
	    VM_PAGE_TO_PHYS(res.vr_pages[0].vrp_page));
	ATF_CHECK_EQ(0x20000000,
	    VM_PAGE_TO_PHYS(res.vr_pages[1].vrp_page));
	ATF_CHECK_EQ(0x30000000,
	    VM_PAGE_TO_PHYS(res.vr_pages[2].vrp_page));
}

ATF_TC_WITHOUT_HEAD(reserve_all_at_or_below_margin_contributes_zero);
ATF_TC_BODY(reserve_all_at_or_below_margin_contributes_zero, tc)
{
	struct vm_phys_reservation res;
	struct vm_phys_reservation_page storage[8];
	struct hibernate_attempt ha;
	int error;

	test_reset();
	test_populate_free(0, 0, 4, 0x10000000);
	test_populate_free(1, 0, 3, 0x100000000ULL);
	test_vm_dom[0].vmd_free_count = 4;
	test_vm_dom[0].vmd_free_target = 2;
	test_vm_dom[1].vmd_free_count = 3;
	test_vm_dom[1].vmd_free_target = 2;
	memset(&ha, 0, sizeof(ha));
	memset(&res, 0, sizeof(res));
	res.vr_pages = storage;
	res.vr_capacity = 8;

	error = vm_phys_hibernate_reserve_all(&ha, &res, NULL);
	ATF_CHECK_EQ(0, error);
	ATF_CHECK_EQ(0, res.vr_count);
	ATF_CHECK_EQ(4, test_vm_dom[0].vmd_free_count);
	ATF_CHECK_EQ(3, test_vm_dom[1].vmd_free_count);
	ATF_CHECK_EQ(0, test_freed_count);
}

/* ==================================================================== */
/* Group C: restore accounting, destination capture, and queue counts.   */
/* ==================================================================== */

ATF_TC_WITHOUT_HEAD(reserve_count_untouched_smoke);
ATF_TC_BODY(reserve_count_untouched_smoke, tc)
{
	struct vm_phys_reservation res;
	struct vm_phys_reservation_page storage[4];
	struct hibernate_attempt ha;
	int error;

	test_reset();
	memset(&ha, 0, sizeof(ha));
	ha.ha_dst_valid = true; /* required: EINVAL otherwise */
	memset(&res, 0, sizeof(res));
	res.vr_pages = storage;
	res.vr_capacity = 4;
	res.vr_count = 0;

	/* count == 0 is documented as valid: nothing to capture. */
	error = vm_phys_hibernate_reserve_count(&ha, 0, &res);

	ATF_CHECK_EQ(0, error);
	ATF_CHECK_EQ(0, res.vr_count);
}

ATF_TC_WITHOUT_HEAD(reserve_count_exact_accounting_and_release);
ATF_TC_BODY(reserve_count_exact_accounting_and_release, tc)
{
	struct vm_phys_reservation res;
	struct vm_phys_reservation_page storage[8];
	struct hibernate_attempt ha;
	int error;

	test_reset();
	test_populate_free(0, 0, 3, 0x10000000);
	test_populate_free(1, 0, 3, 0x100000000ULL);
	test_vm_dom[0].vmd_free_count = 10;
	test_vm_dom[1].vmd_free_count = 10;
	memset(&ha, 0, sizeof(ha));
	ha.ha_dst_valid = true;
	memset(&res, 0, sizeof(res));
	res.vr_pages = storage;
	res.vr_capacity = 8;

	error = vm_phys_hibernate_reserve_count(&ha, 5, &res);
	ATF_REQUIRE_EQ(0, error);
	ATF_CHECK_EQ(5, res.vr_count);
	ATF_CHECK_EQ(7, test_vm_dom[0].vmd_free_count);
	ATF_CHECK_EQ(8, test_vm_dom[1].vmd_free_count);

	vm_phys_hibernate_release(&res);
	ATF_CHECK_EQ(0, res.vr_count);
	ATF_CHECK_EQ(10, test_vm_dom[0].vmd_free_count);
	ATF_CHECK_EQ(10, test_vm_dom[1].vmd_free_count);
}

ATF_TC_WITHOUT_HEAD(reserve_count_shortage_rollback_exact);
ATF_TC_BODY(reserve_count_shortage_rollback_exact, tc)
{
	struct vm_phys_reservation res;
	struct vm_phys_reservation_page storage[8];
	struct hibernate_attempt ha;
	int error;

	test_reset();
	test_populate_free(0, 0, 2, 0x10000000);
	test_populate_free(1, 0, 1, 0x100000000ULL);
	test_vm_dom[0].vmd_free_count = 8;
	test_vm_dom[1].vmd_free_count = 4;
	memset(&ha, 0, sizeof(ha));
	ha.ha_dst_valid = true;
	memset(&res, 0, sizeof(res));
	res.vr_pages = storage;
	res.vr_capacity = 8;

	error = vm_phys_hibernate_reserve_count(&ha, 4, &res);
	ATF_CHECK_EQ(ENOMEM, error);
	ATF_CHECK_EQ(0, res.vr_count);
	ATF_CHECK_EQ(8, test_vm_dom[0].vmd_free_count);
	ATF_CHECK_EQ(4, test_vm_dom[1].vmd_free_count);
}

static void
destination_fixture(struct hibernate_attempt *ha, vm_paddr_t *intervals,
    uint64_t pages)
{
	memset(ha, 0, sizeof(*ha));
	ha->ha_image.hi_destination_pages = pages;
	ha->ha_dst_intervals = intervals;
	ha->ha_dst_count = 1;
	ha->ha_dst_valid = true;
}

ATF_TC_WITHOUT_HEAD(reserve_destinations_all);
ATF_TC_BODY(reserve_destinations_all, tc)
{
	struct vm_phys_reservation res;
	struct vm_phys_reservation_page storage[4];
	struct hibernate_attempt ha;
	vm_paddr_t intervals[2] = { 0x10000000, 0x10004000 };
	int error;

	test_reset();
	test_populate_free(0, 0, 4, 0x10000000);
	test_vm_dom[0].vmd_free_count = 9;
	destination_fixture(&ha, intervals, 4);
	memset(&res, 0, sizeof(res));
	res.vr_pages = storage;
	res.vr_capacity = 4;

	error = vm_phys_hibernate_reserve_destinations(&ha, &res);
	ATF_REQUIRE_EQ(0, error);
	ATF_CHECK_EQ(4, res.vr_count);
	ATF_CHECK_EQ(5, test_vm_dom[0].vmd_free_count);

	vm_phys_hibernate_release(&res);
	ATF_CHECK_EQ(0, res.vr_count);
	ATF_CHECK_EQ(9, test_vm_dom[0].vmd_free_count);
	ATF_CHECK_EQ(4, test_freed_count);
}

ATF_TC_WITHOUT_HEAD(reserve_destinations_none);
ATF_TC_BODY(reserve_destinations_none, tc)
{
	struct vm_phys_reservation res;
	struct vm_phys_reservation_page storage[3];
	struct hibernate_attempt ha;
	vm_paddr_t intervals[2] = { 0x20000000, 0x20003000 };
	int error;

	test_reset();
	test_populate_free(0, 0, 3, 0x10000000);
	test_vm_dom[0].vmd_free_count = 6;
	destination_fixture(&ha, intervals, 3);
	memset(&res, 0, sizeof(res));
	res.vr_pages = storage;
	res.vr_capacity = 3;

	error = vm_phys_hibernate_reserve_destinations(&ha, &res);
	ATF_CHECK_EQ(0, error);
	ATF_CHECK_EQ(0, res.vr_count);
	ATF_CHECK_EQ(6, test_vm_dom[0].vmd_free_count);
}

ATF_TC_WITHOUT_HEAD(reserve_destinations_mixed_arena);
ATF_TC_BODY(reserve_destinations_mixed_arena, tc)
{
	struct vm_phys_reservation res;
	struct vm_phys_reservation_page storage[4];
	struct hibernate_attempt ha;
	vm_paddr_t intervals[2] = { 0x10001000, 0x10005000 };
	int error;

	test_reset();
	test_populate_free(0, 0, 6, 0x10000000);
	test_vm_dom[0].vmd_free_count = 10;
	destination_fixture(&ha, intervals, 4);
	ha.ha_arena_start = 0x10003000;
	ha.ha_arena_size = 0x1000;
	memset(&res, 0, sizeof(res));
	res.vr_pages = storage;
	res.vr_capacity = 4;

	error = vm_phys_hibernate_reserve_destinations(&ha, &res);
	ATF_REQUIRE_EQ(0, error);
	ATF_CHECK_EQ(3, res.vr_count);
	ATF_CHECK_EQ(7, test_vm_dom[0].vmd_free_count);
	ATF_CHECK_EQ(0x10001000, VM_PAGE_TO_PHYS(res.vr_pages[0].vrp_page));
	ATF_CHECK_EQ(0x10002000, VM_PAGE_TO_PHYS(res.vr_pages[1].vrp_page));
	ATF_CHECK_EQ(0x10004000, VM_PAGE_TO_PHYS(res.vr_pages[2].vrp_page));
}

ATF_TC_WITHOUT_HEAD(reserve_destinations_capacity_rollback);
ATF_TC_BODY(reserve_destinations_capacity_rollback, tc)
{
	struct vm_phys_reservation res;
	struct vm_phys_reservation_page storage[4];
	struct hibernate_attempt ha;
	vm_paddr_t intervals[2] = { 0x10000000, 0x10005000 };
	int error;

	test_reset();
	test_populate_free(0, 0, 5, 0x10000000);
	test_vm_dom[0].vmd_free_count = 12;
	destination_fixture(&ha, intervals, 4);
	memset(&res, 0, sizeof(res));
	res.vr_pages = storage;
	res.vr_capacity = 4;

	error = vm_phys_hibernate_reserve_destinations(&ha, &res);
	ATF_CHECK_EQ(ENOSPC, error);
	ATF_CHECK_EQ(0, res.vr_count);
	ATF_CHECK_EQ(12, test_vm_dom[0].vmd_free_count);
	ATF_CHECK_EQ(4, test_freed_count);
}

ATF_TC_WITHOUT_HEAD(free_pages_sums_queues);
ATF_TC_BODY(free_pages_sums_queues, tc)
{
	u_long domain_pages[TEST_NDOMAINS], total;
	int error;

	test_reset();
	vm_phys_free_queues[0][0][0][0].lcnt = 3;
	vm_phys_free_queues[0][0][1][1].lcnt = 2;
	vm_phys_free_queues[1][0][0][2].lcnt = 2;

	error = vm_phys_hibernate_free_pages(domain_pages, TEST_NDOMAINS,
	    &total);
	ATF_REQUIRE_EQ(0, error);
	ATF_CHECK_EQ(7, domain_pages[0]);
	ATF_CHECK_EQ(8, domain_pages[1]);
	ATF_CHECK_EQ(15, total);
	ATF_CHECK_EQ(EINVAL,
	    vm_phys_hibernate_free_pages(NULL, TEST_NDOMAINS, &total));
	ATF_CHECK_EQ(EINVAL,
	    vm_phys_hibernate_free_pages(domain_pages, 1, &total));
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, release_tail_keep_zero);
	ATF_TP_ADD_TC(tp, release_tail_keep_middle);
	ATF_TP_ADD_TC(tp, release_tail_keep_all_noop);
	ATF_TP_ADD_TC(tp, release_tail_invalid_keep_refuses);
	ATF_TP_ADD_TC(tp, release_tail_pgzero_and_freecount);
	ATF_TP_ADD_TC(tp, reserve_all_retains_margin_and_release_restores);
	ATF_TP_ADD_TC(tp, reserve_all_aliased_freelist_sum);
	ATF_TP_ADD_TC(tp, reserve_all_hidden_pages_use_queue_target);
	ATF_TP_ADD_TC(tp, reserve_all_counter_lag_bounds_target);
	ATF_TP_ADD_TC(tp, reserve_all_capacity_shortfall_rolls_back);
	ATF_TP_ADD_TC(tp, reserve_all_freelist_order);
	ATF_TP_ADD_TC(tp, reserve_all_at_or_below_margin_contributes_zero);
	ATF_TP_ADD_TC(tp, reserve_count_untouched_smoke);
	ATF_TP_ADD_TC(tp, reserve_count_exact_accounting_and_release);
	ATF_TP_ADD_TC(tp, reserve_count_shortage_rollback_exact);
	ATF_TP_ADD_TC(tp, reserve_destinations_all);
	ATF_TP_ADD_TC(tp, reserve_destinations_none);
	ATF_TP_ADD_TC(tp, reserve_destinations_mixed_arena);
	ATF_TP_ADD_TC(tp, reserve_destinations_capacity_rollback);
	ATF_TP_ADD_TC(tp, free_pages_sums_queues);
	return (atf_no_error());
}
