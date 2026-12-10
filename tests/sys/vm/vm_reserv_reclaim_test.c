/*-
 * Copyright (c) 2026 Lewis Lakerink
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * Host ATF coverage for vm_reserv_reclaim_partial().
 *
 * This translation unit includes the authoritative production function from
 * sys/vm/vm_reserv.c under _VM_RESERV_RECLAIM_TEST.  The fixture supplies only
 * its queue records, lock assertions, dequeue/break primitives, and a buddy
 * ownership ledger.  It does not copy the traversal or model a VM allocator.
 */

#include <sys/types.h>
#include <sys/queue.h>

#include <atf-c.h>
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#define	FX_DOMAINS	2
#define	FX_RECORDS	12
#define	FX_PAGES	8
#define	VM_LEVEL_0_NPAGES	FX_PAGES
#define	VM_NRESERVLEVEL	1
#define	_KERNEL

struct vm_page;
struct vm_object;
struct pctrie_iter;
typedef struct vm_page *vm_page_t;
typedef struct vm_object *vm_object_t;
typedef u_long vm_pindex_t;
typedef uint64_t vm_paddr_t;
typedef int boolean_t;

#include <vm/vm_reserv.h>

struct vm_reserv {
	TAILQ_ENTRY(vm_reserv) partpopq;
	void		*object;
	uint16_t	 popcnt;
	uint8_t		 domain;
	char		 inpartpopq;
	bool		 locked;
	bool		 broken;
	uint8_t		 populated[FX_PAGES];
	uint8_t		 buddy_owned[FX_PAGES];
};
typedef struct vm_reserv *vm_reserv_t;
TAILQ_HEAD(vm_reserv_queue, vm_reserv);

struct vm_reserv_domain {
	struct vm_reserv_queue	partpop;
	struct vm_reserv	marker;
	bool			domain_locked;
	bool			scan_locked;
};
static struct vm_reserv_domain vm_rvd[FX_DOMAINS];
static struct vm_reserv fx_records[FX_RECORDS];
static u_int fx_nrecords;
static int vm_ndomains = FX_DOMAINS;
static bool fx_reserv_locked;
static bool fx_free_locked;
static int fx_post_break_error;
static struct vm_reserv_reclaim_result fx_preload;
static vm_reserv_t fx_requeue_first;
static vm_reserv_t fx_requeue_second;
static vm_reserv_t fx_append_after_break;
static u_int fx_interleave_calls;

#define	bzero(p, n)		memset((p), 0, (n))
#define	KASSERT(c, m)		assert(c)
#define	VM_DOMAIN(d)		(d)
#define	vm_domain_free_assert_unlocked(d) do {				\
	(void)(d);							\
	assert(!fx_free_locked);					\
} while (0)
#define	vm_reserv_domain_lock(d) do {					\
	assert(!vm_rvd[(d)].domain_locked);				\
	vm_rvd[(d)].domain_locked = true;				\
} while (0)
#define	vm_reserv_domain_unlock(d) do {					\
	assert(vm_rvd[(d)].domain_locked);				\
	vm_rvd[(d)].domain_locked = false;				\
} while (0)
#define	vm_reserv_domain_scan_lock(d) do {				\
	assert(!vm_rvd[(d)].scan_locked);				\
	vm_rvd[(d)].scan_locked = true;					\
} while (0)
#define	vm_reserv_domain_scan_unlock(d) do {				\
	assert(vm_rvd[(d)].scan_locked);				\
	vm_rvd[(d)].scan_locked = false;				\
} while (0)

static bool
vm_reserv_trylock(vm_reserv_t rv)
{
	if (rv->locked)
		return (false);
	assert(!fx_reserv_locked);
	rv->locked = true;
	fx_reserv_locked = true;
	return (true);
}

static void
vm_reserv_unlock(vm_reserv_t rv)
{
	ATF_REQUIRE(rv->locked);
	ATF_REQUIRE(fx_reserv_locked);
	rv->locked = false;
	fx_reserv_locked = false;
}

static void
vm_reserv_dequeue(vm_reserv_t rv)
{
	ATF_REQUIRE(vm_rvd[rv->domain].domain_locked);
	ATF_REQUIRE(rv->locked);
	ATF_REQUIRE(rv->inpartpopq);
	TAILQ_REMOVE(&vm_rvd[rv->domain].partpop, rv, partpopq);
	rv->inpartpopq = false;
}

static void
vm_reserv_break(vm_reserv_t rv)
{
	u_int i;

	ATF_REQUIRE(rv->locked);
	ATF_REQUIRE(!vm_rvd[rv->domain].domain_locked);
	ATF_REQUIRE(!fx_free_locked);
	fx_free_locked = true;
	for (i = 0; i < FX_PAGES; i++) {
		if (rv->populated[i] != 0)
			continue;
		ATF_CHECK_EQ_MSG(0, rv->buddy_owned[i],
		    "page %u became buddy-owned more than once", i);
		rv->buddy_owned[i] = 1;
	}
	fx_free_locked = false;
	rv->object = NULL;
	rv->popcnt = 0;
	rv->broken = true;
}

#define	VM_RESERV_RECLAIM_TEST_PREPARE(result) do {			\
	(result)->exposed = fx_preload.exposed;				\
	(result)->scanned = fx_preload.scanned;				\
	(result)->broken = fx_preload.broken;				\
	(result)->skipped = fx_preload.skipped;				\
} while (0)
static int
fx_post_break(u_int domain, vm_reserv_t marker)
{
	struct vm_reserv_queue *queue;

	if (fx_post_break_error != 0)
		return (fx_post_break_error);
	if (fx_requeue_first == NULL && fx_append_after_break == NULL)
		return (0);
	assert(!vm_rvd[domain].domain_locked);
	assert(marker == &vm_rvd[domain].marker);
	queue = &vm_rvd[domain].partpop;
	if (fx_requeue_first != NULL) {
		TAILQ_REMOVE(queue, fx_requeue_first, partpopq);
		TAILQ_INSERT_TAIL(queue, fx_requeue_first, partpopq);
		TAILQ_REMOVE(queue, fx_requeue_second, partpopq);
		TAILQ_INSERT_TAIL(queue, fx_requeue_second, partpopq);
		fx_requeue_first = NULL;
		fx_requeue_second = NULL;
	}
	if (fx_append_after_break != NULL) {
		fx_append_after_break->inpartpopq = true;
		TAILQ_INSERT_TAIL(queue, fx_append_after_break, partpopq);
		fx_append_after_break = NULL;
	}
	fx_interleave_calls++;
	return (0);
}

#define	VM_RESERV_RECLAIM_TEST_POST_BREAK(domain, marker)		\
	fx_post_break((domain), (marker))
#define	_VM_RESERV_RECLAIM_TEST
#include "vm_reserv.c"

static void
fx_reset(void)
{
	u_int domain;

	memset(fx_records, 0, sizeof(fx_records));
	memset(&fx_preload, 0, sizeof(fx_preload));
	memset(vm_rvd, 0, sizeof(vm_rvd));
	for (domain = 0; domain < FX_DOMAINS; domain++)
		TAILQ_INIT(&vm_rvd[domain].partpop);
	fx_nrecords = 0;
	fx_reserv_locked = false;
	fx_free_locked = false;
	fx_post_break_error = 0;
	fx_requeue_first = NULL;
	fx_requeue_second = NULL;
	fx_append_after_break = NULL;
	fx_interleave_calls = 0;
}

static vm_reserv_t
fx_add(u_int domain, u_int popcnt, bool locked)
{
	vm_reserv_t rv;
	u_int i;

	assert(domain < FX_DOMAINS);
	assert(popcnt > 0 && popcnt < FX_PAGES);
	assert(fx_nrecords < FX_RECORDS);
	rv = &fx_records[fx_nrecords++];
	rv->domain = domain;
	rv->popcnt = popcnt;
	rv->object = rv;
	rv->locked = locked;
	rv->inpartpopq = true;
	for (i = 0; i < popcnt; i++)
		rv->populated[i] = 1;
	TAILQ_INSERT_TAIL(&vm_rvd[domain].partpop, rv, partpopq);
	return (rv);
}

static vm_reserv_t
fx_add_detached(u_int domain, u_int popcnt)
{
	vm_reserv_t rv;
	u_int i;

	assert(domain < FX_DOMAINS);
	assert(popcnt > 0 && popcnt < FX_PAGES);
	assert(fx_nrecords < FX_RECORDS);
	rv = &fx_records[fx_nrecords++];
	rv->domain = domain;
	rv->popcnt = popcnt;
	rv->object = rv;
	for (i = 0; i < popcnt; i++)
		rv->populated[i] = 1;
	return (rv);
}

static void
fx_check_clean(void)
{
	u_int domain;

	ATF_CHECK(!fx_reserv_locked);
	ATF_CHECK(!fx_free_locked);
	for (domain = 0; domain < FX_DOMAINS; domain++) {
		ATF_CHECK(!vm_rvd[domain].domain_locked);
		ATF_CHECK(!vm_rvd[domain].scan_locked);
	}
}

static void
fx_check_ownership(vm_reserv_t rv, u_int survivors)
{
	u_int i;

	for (i = 0; i < FX_PAGES; i++) {
		if (i < survivors) {
			ATF_CHECK_EQ(1, rv->populated[i]);
			ATF_CHECK_EQ(0, rv->buddy_owned[i]);
		} else
			ATF_CHECK_EQ(rv->broken ? 1 : 0, rv->buddy_owned[i]);
	}
}

ATF_TC_WITHOUT_HEAD(arguments_zero_empty);
ATF_TC_BODY(arguments_zero_empty, tc)
{
	struct vm_reserv_reclaim_result result;

	fx_reset();
	ATF_CHECK_EQ(EINVAL, vm_reserv_reclaim_partial(1, NULL));
	ATF_CHECK_EQ(0, vm_reserv_reclaim_partial(0, &result));
	ATF_CHECK_EQ(0, result.requested);
	ATF_CHECK_EQ(0, result.exposed);
	ATF_CHECK_EQ(0, result.scanned);
	ATF_CHECK_EQ(0, result.broken);
	ATF_CHECK_EQ(0, result.skipped);
	ATF_CHECK_EQ(0, vm_reserv_reclaim_partial(1, &result));
	ATF_CHECK_EQ(0, result.exposed);
	fx_check_clean();
}

ATF_TC_WITHOUT_HEAD(smaller_equal_larger_targets);
ATF_TC_BODY(smaller_equal_larger_targets, tc)
{
	struct vm_reserv_reclaim_result result;
	vm_reserv_t a, b;

	fx_reset();
	a = fx_add(0, 5, false);
	b = fx_add(0, 4, false);
	ATF_REQUIRE_EQ(0, vm_reserv_reclaim_partial(2, &result));
	ATF_CHECK_EQ(3, result.exposed);
	ATF_CHECK_EQ(1, result.scanned);
	ATF_CHECK_EQ(1, result.broken);
	ATF_CHECK(a->broken);
	ATF_CHECK(b->inpartpopq);
	fx_check_ownership(a, 5);
	fx_check_ownership(b, 4);

	fx_reset();
	a = fx_add(0, 4, false);
	ATF_REQUIRE_EQ(0, vm_reserv_reclaim_partial(4, &result));
	ATF_CHECK_EQ(4, result.exposed);
	fx_check_ownership(a, 4);

	fx_reset();
	fx_add(0, 6, false);
	fx_add(0, 5, false);
	ATF_REQUIRE_EQ(0, vm_reserv_reclaim_partial(99, &result));
	ATF_CHECK_EQ(5, result.exposed);
	ATF_CHECK_EQ(2, result.scanned);
	ATF_CHECK_EQ(2, result.broken);
	ATF_CHECK(TAILQ_EMPTY(&vm_rvd[0].partpop));
	fx_check_clean();
}

ATF_TC_WITHOUT_HEAD(head_tail_only_stop_and_domains);
ATF_TC_BODY(head_tail_only_stop_and_domains, tc)
{
	struct vm_reserv_reclaim_result result;
	vm_reserv_t head, middle, tail;

	fx_reset();
	head = fx_add(0, 7, false);
	ATF_REQUIRE_EQ(0, vm_reserv_reclaim_partial(1, &result));
	ATF_CHECK(head->broken);
	ATF_CHECK(TAILQ_EMPTY(&vm_rvd[0].partpop));

	fx_reset();
	head = fx_add(0, 7, true);
	middle = fx_add(0, 6, false);
	tail = fx_add(0, 7, false);
	fx_add(1, 5, false);
	ATF_REQUIRE_EQ(0, vm_reserv_reclaim_partial(5, &result));
	ATF_CHECK(head->inpartpopq);
	ATF_CHECK(middle->broken);
	ATF_CHECK(tail->broken);
	ATF_CHECK(fx_records[3].broken);
	ATF_CHECK_EQ(6, result.exposed);
	ATF_CHECK_EQ(6, result.scanned);
	ATF_CHECK_EQ(3, result.skipped);
	ATF_CHECK_EQ(3, result.broken);
	fx_check_ownership(fx_records + 3, 5);
	fx_check_clean();
}

ATF_TC_WITHOUT_HEAD(requeue_restart_covers_candidates);
ATF_TC_BODY(requeue_restart_covers_candidates, tc)
{
	struct vm_reserv_reclaim_result result;
	vm_reserv_t a, b, c, d;

	/*
	 * Initial queue A,B,C,D.  A is skipped and B is broken.  While the
	 * domain lock is dropped, move A and C to the tail, producing
	 * marker,D,A,C.  Restart passes then break D and C before a final
	 * zero-break traversal over locked A concludes the domain.
	 */
	fx_reset();
	a = fx_add(0, 7, true);
	b = fx_add(0, 7, false);
	c = fx_add(0, 7, false);
	d = fx_add(0, 7, false);
	fx_requeue_first = a;
	fx_requeue_second = c;
	ATF_REQUIRE_EQ(0, vm_reserv_reclaim_partial(99, &result));
	ATF_CHECK_EQ(1, fx_interleave_calls);
	ATF_CHECK_EQ(6, result.scanned);
	ATF_CHECK_EQ(3, result.skipped);
	ATF_CHECK_EQ(3, result.broken);
	ATF_CHECK_EQ(3, result.exposed);
	ATF_CHECK(a->inpartpopq);
	ATF_CHECK(b->broken);
	ATF_CHECK(c->broken);
	ATF_CHECK(d->broken);
	fx_check_clean();
}

ATF_TC_WITHOUT_HEAD(cap_exhaustion_returns_eagain);
ATF_TC_BODY(cap_exhaustion_returns_eagain, tc)
{
	struct vm_reserv_reclaim_result result;
	vm_reserv_t initial, appended;

	fx_reset();
	initial = fx_add(0, 7, false);
	appended = fx_add_detached(0, 7);
	fx_append_after_break = appended;
	ATF_REQUIRE_EQ(EAGAIN, vm_reserv_reclaim_partial(99, &result));
	ATF_CHECK_EQ(99, result.requested);
	ATF_CHECK_EQ(2, result.scanned);
	ATF_CHECK_EQ(0, result.skipped);
	ATF_CHECK_EQ(1, result.broken);
	ATF_CHECK_EQ(1, result.exposed);
	ATF_CHECK(initial->broken);
	ATF_CHECK(appended->inpartpopq);
	ATF_CHECK(!appended->broken);
	ATF_CHECK_EQ(1, fx_interleave_calls);
	fx_check_clean();
}

ATF_TC_WITHOUT_HEAD(cross_domain_cap_is_global_at_entry);
ATF_TC_BODY(cross_domain_cap_is_global_at_entry, tc)
{
	struct vm_reserv_reclaim_result result;
	vm_reserv_t appended, domain0, domain1;

	/*
	 * The entry snapshot contains one record in each domain, so the global
	 * successful-break cap is two.  Breaking domain0 appends a second
	 * domain0 record.  Both permitted breaks occur in domain0; examination
	 * of the still-lockable entry record in domain1 must return EAGAIN.
	 */
	fx_reset();
	domain0 = fx_add(0, 7, false);
	domain1 = fx_add(1, 7, false);
	appended = fx_add_detached(0, 7);
	fx_append_after_break = appended;
	ATF_REQUIRE_EQ(EAGAIN, vm_reserv_reclaim_partial(99, &result));
	ATF_CHECK_EQ(99, result.requested);
	ATF_CHECK_EQ(3, result.scanned);
	ATF_CHECK_EQ(0, result.skipped);
	ATF_CHECK_EQ(2, result.broken);
	ATF_CHECK_EQ(2, result.exposed);
	ATF_CHECK(domain0->broken);
	ATF_CHECK(appended->broken);
	ATF_CHECK(domain1->inpartpopq);
	ATF_CHECK(!domain1->broken);
	ATF_CHECK_EQ(1, fx_interleave_calls);
	fx_check_clean();
}

ATF_TC_WITHOUT_HEAD(overflow_preserves_candidate);
ATF_TC_BODY(overflow_preserves_candidate, tc)
{
	struct vm_reserv_reclaim_result result;
	vm_reserv_t rv;

	fx_reset();
	rv = fx_add(0, 4, false);
	fx_preload.scanned = ~0UL;
	ATF_CHECK_EQ(EOVERFLOW, vm_reserv_reclaim_partial(8, &result));
	ATF_CHECK_EQ(~0UL, result.scanned);
	ATF_CHECK_EQ(0, result.broken);
	ATF_CHECK(rv->inpartpopq);
	ATF_CHECK(!rv->broken);
	fx_check_ownership(rv, 4);
	fx_check_clean();
}

ATF_TC_WITHOUT_HEAD(post_break_error_cleanup);
ATF_TC_BODY(post_break_error_cleanup, tc)
{
	struct vm_reserv_reclaim_result result;
	vm_reserv_t rv;

	fx_reset();
	rv = fx_add(0, 4, false);
	fx_add(0, 5, false);
	fx_post_break_error = EIO;
	ATF_CHECK_EQ(EIO, vm_reserv_reclaim_partial(8, &result));
	ATF_CHECK_EQ(4, result.exposed);
	ATF_CHECK_EQ(1, result.scanned);
	ATF_CHECK_EQ(1, result.broken);
	ATF_CHECK(rv->broken);
	ATF_CHECK_EQ(1, !TAILQ_EMPTY(&vm_rvd[0].partpop));
	fx_check_ownership(rv, 4);
	fx_check_clean();
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, arguments_zero_empty);
	ATF_TP_ADD_TC(tp, smaller_equal_larger_targets);
	ATF_TP_ADD_TC(tp, head_tail_only_stop_and_domains);
	ATF_TP_ADD_TC(tp, requeue_restart_covers_candidates);
	ATF_TP_ADD_TC(tp, cap_exhaustion_returns_eagain);
	ATF_TP_ADD_TC(tp, cross_domain_cap_is_global_at_entry);
	ATF_TP_ADD_TC(tp, overflow_preserves_candidate);
	ATF_TP_ADD_TC(tp, post_break_error_cleanup);
	return (atf_no_error());
}
