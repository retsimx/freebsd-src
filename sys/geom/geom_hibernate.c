/*
 * Copyright (c) 2026 Lewis Lakerink <lewis@retsim.com>
 * Copyright (c) 2026 Swinburne University of Technology
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/bio.h>
#include <sys/callout.h>
#include <sys/conf.h>
#include <sys/hibernate.h>
#include <sys/kernel.h>
#include <sys/kthread.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/reboot.h>

#include <geom/geom.h>
#include <geom/geom_int.h>

/*
 * Aligned reads are issued as BIOs of at most G_HIBERNATE_READ_BIO_BYTES,
 * with at most G_HIBERNATE_READ_BIOS outstanding.  One PAGES batch is
 * exactly one such round.
 */
#define	G_HIBERNATE_READ_BIO_BYTES	65536
#define	G_HIBERNATE_READ_BIOS		16
_Static_assert(HIBERNATE_READ_BATCH_PAGES * HIB_PAGE_SIZE ==
    G_HIBERNATE_READ_BIO_BYTES * G_HIBERNATE_READ_BIOS,
    "a PAGES batch must be one round of read BIOs");

struct g_hibernate_softc {
	struct mtx lock;
	struct g_geom *geom;
	struct g_consumer *consumer;
	struct proc *worker;
	struct hibernate_provider_id id;
	struct hibernate_attempt attempt;
	struct callout deadline;
	off_t media_base;
	u_int io_inflight;
	bool admission_open;
	bool exclusive_held;
	bool borrowed;
	bool extent_held;
	bool teardown_requested;
	bool teardown_done;
	bool worker_done;
};

static struct hibernate_config g_hibernate_config;
static struct hibernate_marker_result g_hibernate_result = {
	.class = HMC_ABSENT,
	.error = 0,
};
static struct callout g_hibernate_deadline_callout;
static struct root_hold_token *g_hibernate_root_hold;
static struct g_hibernate_softc *g_hibernate_owner;
static volatile u_int g_hibernate_complete;
static volatile u_int g_hibernate_claimed;

static void g_hibernate_teardown_event(void *, int);
static void g_hibernate_teardown_topology(struct g_hibernate_softc *);

/*
 * Drop the restore consumer's exclusive count exactly once.  The caller
 * holds the topology lock because g_access() mutates topology state.
 */
static void
g_hibernate_drop_exclusive(struct g_hibernate_softc *sc)
{
	struct g_consumer *cp;
	bool held;

	g_topology_assert();
	mtx_lock(&sc->lock);
	held = sc->exclusive_held;
	sc->exclusive_held = false;
	cp = sc->consumer;
	mtx_unlock(&sc->lock);
	if (held && cp != NULL)
		(void)g_access(cp, 0, 0, -1);
}

static struct hibernate_marker_result
g_hibernate_error_result(int error)
{
	struct hibernate_marker_result result;

	memset(&result, 0, sizeof(result));
	result.class = HMC_IO_ERROR;
	result.error = error != 0 ? error : EIO;
	return (result);
}

static void
g_hibernate_complete_probe(const struct hibernate_marker_result *result)
{
	struct root_hold_token *hold;

	/*
	 * Store the result before publishing completion, so a reader
	 * that observes g_hibernate_complete also observes the result
	 * it accompanies.
	 */
	if (result != NULL)
		g_hibernate_result = *result;
	if (!atomic_cmpset_int(&g_hibernate_complete, 0, 1))
		return;
	hibernate_probe_complete();
	hold = g_hibernate_root_hold;
	g_hibernate_root_hold = NULL;
	if (hold != NULL)
		root_mount_rel(hold);
}

static bool
g_hibernate_publish_error(struct g_hibernate_softc *sc, int error)
{
	struct hibernate_marker_result result;
	bool published;

	result = g_hibernate_error_result(error);
	mtx_lock(&sc->lock);
	published = sc->admission_open;
	if (published) {
		sc->attempt.ha_marker_result = result;
		sc->admission_open = false;
		sc->teardown_requested = true;
	}
	mtx_unlock(&sc->lock);
	if (published)
		g_hibernate_complete_probe(&result);
	return (published);
}

static bool
g_hibernate_release_owner(struct g_hibernate_softc *sc)
{
	bool extent_held;

	mtx_lock(&sc->lock);
	if (sc->teardown_done || !sc->worker_done || sc->io_inflight != 0) {
		mtx_unlock(&sc->lock);
		return (false);
	}
	sc->teardown_done = true;
	extent_held = sc->extent_held;
	sc->extent_held = false;
	mtx_unlock(&sc->lock);

	if (extent_held)
		hibernate_extent_release(&sc->id);
	hibernate_owner_deactivate(&sc->id);
	return (true);
}

/*
 * Borrow geom_hibernate's configured consumer for save-side preflight.
 * Lock order is topology, then sc->lock, matching restore teardown.
 */
int
hibernate_save_consumer_acquire(struct hibernate_attempt *ha)
{
	struct g_hibernate_softc *sc;
	struct g_consumer *cp;
	off_t media_base;
	uint64_t media_size;
	int error;

	if (ha == NULL)
		return (EINVAL);
	if (ha->ha_cp != NULL)
		return (EBUSY);

	g_topology_lock();
	sc = g_hibernate_owner;
	if (sc == NULL) {
		error = ENOENT;
		goto out;
	}

	mtx_lock(&sc->lock);
	cp = sc->consumer;
	if (cp == NULL || cp->provider == NULL) {
		mtx_unlock(&sc->lock);
		error = ENOENT;
		goto out;
	}
	/* Borrow only a live owner whose restore probe has finished. */
	if (sc->teardown_requested || sc->teardown_done) {
		mtx_unlock(&sc->lock);
		error = ENOENT;
		goto out;
	}
	if (sc->admission_open) {
		mtx_unlock(&sc->lock);
		error = EBUSY;
		goto out;
	}
	/* Avoid racing g_hibernate_worker()'s own exclusive-access drop. */
	if (!sc->worker_done) {
		mtx_unlock(&sc->lock);
		error = EBUSY;
		goto out;
	}
	if (sc->borrowed) {
		mtx_unlock(&sc->lock);
		error = EBUSY;
		goto out;
	}
	if (sc->id.media_size == 0 ||
	    strnlen(sc->id.name, sizeof(sc->id.name)) == 0 ||
	    strnlen(sc->id.name, sizeof(sc->id.name)) == sizeof(sc->id.name)) {
		mtx_unlock(&sc->lock);
		error = EINVAL;
		goto out;
	}
	media_base = sc->media_base;
	media_size = sc->id.media_size;
	if (media_base < 0 ||
	    media_size > (uint64_t)(OFF_MAX - media_base)) {
		mtx_unlock(&sc->lock);
		error = EOVERFLOW;
		goto out;
	}
	sc->io_inflight++;
	sc->borrowed = true;
	mtx_unlock(&sc->lock);

	error = g_access(cp, 0, 0, 1);
	if (error != 0) {
		mtx_lock(&sc->lock);
		sc->io_inflight--;
		sc->borrowed = false;
		mtx_unlock(&sc->lock);
		goto out;
	}

	mtx_lock(&sc->lock);
	sc->exclusive_held = true;
	mtx_unlock(&sc->lock);
	ha->ha_cp = cp;
	ha->ha_cp_base = media_base;
	ha->ha_marker_offset = media_base;
	ha->ha_provider_offset = 0;
	ha->ha_provider_size = media_size;
	ha->ha_has_provider = true;
out:
	g_topology_unlock();
	return (error);
}

void
hibernate_save_consumer_complete(struct hibernate_attempt *ha, bool consumed)
{
	struct g_hibernate_softc *sc;
	bool release_extent;

	if (ha == NULL)
		return;

	g_topology_lock();
	if (!ha->ha_has_provider)
		goto out;
	sc = g_hibernate_owner;
	KASSERT(sc != NULL && ha->ha_cp != NULL && ha->ha_cp == sc->consumer,
	    ("%s: save consumer ownership mismatch", __func__));
	if (sc == NULL || ha->ha_cp == NULL || ha->ha_cp != sc->consumer)
		panic("%s: save consumer ownership mismatch", __func__);
	g_hibernate_drop_exclusive(sc);
	mtx_lock(&sc->lock);
	KASSERT(sc->borrowed, ("%s: save consumer not borrowed", __func__));
	KASSERT(sc->io_inflight != 0, ("%s: save borrow not held", __func__));
	if (sc->io_inflight != 0)
		sc->io_inflight--;
	sc->borrowed = false;
	release_extent = consumed && ha->ha_has_extent && sc->extent_held;
	if (release_extent)
		sc->extent_held = false;
	mtx_unlock(&sc->lock);
	if (release_extent) {
		hibernate_extent_release(&sc->id);
		ha->ha_has_extent = false;
	}
	ha->ha_cp = NULL;
	ha->ha_cp_base = 0;
	ha->ha_marker_offset = 0;
	ha->ha_provider_offset = 0;
	ha->ha_provider_size = 0;
	ha->ha_has_provider = false;
	if (ha->ha_has_root_hold) {
		if (g_hibernate_root_hold != NULL) {
			root_mount_rel(g_hibernate_root_hold);
			g_hibernate_root_hold = NULL;
		}
		ha->ha_has_root_hold = false;
	}
out:
	g_topology_unlock();
}

void
hibernate_save_consumer_release(struct hibernate_attempt *ha)
{
	struct g_hibernate_softc *sc;

	if (ha == NULL)
		return;

	g_topology_lock();
	sc = g_hibernate_owner;
	if (ha->ha_has_provider && sc != NULL) {
		g_hibernate_drop_exclusive(sc);
		mtx_lock(&sc->lock);
		KASSERT(sc->borrowed,
		    ("%s: save consumer not borrowed", __func__));
		if (sc->io_inflight != 0)
			sc->io_inflight--;
		sc->borrowed = false;
		mtx_unlock(&sc->lock);
	}
	ha->ha_cp = NULL;
	ha->ha_cp_base = 0;
	ha->ha_marker_offset = 0;
	ha->ha_provider_offset = 0;
	ha->ha_provider_size = 0;
	ha->ha_has_provider = false;
	g_topology_unlock();
}

void
hibernate_provider_release(struct hibernate_attempt *ha)
{
	struct g_hibernate_softc *sc;
	bool extent_held;

	if (ha == NULL)
		return;

	/*
	 * Reuse the existing teardown primitives; clear each flag only
	 * after its action completes.  Idempotent.
	 */
	sc = g_hibernate_owner;
	if (ha->ha_has_extent && sc != NULL) {
		mtx_lock(&sc->lock);
		extent_held = sc->extent_held;
		sc->extent_held = false;
		mtx_unlock(&sc->lock);
		if (extent_held)
			hibernate_extent_release(&sc->id);
		ha->ha_has_extent = false;
	}
	if (ha->ha_has_provider && sc != NULL) {
		g_topology_lock();
		g_hibernate_drop_exclusive(sc);
		g_topology_unlock();
		if (g_hibernate_release_owner(sc))
			(void)g_waitfor_event(g_hibernate_teardown_event, sc,
			    M_WAITOK, NULL);
		ha->ha_has_provider = false;
	}
	if (ha->ha_has_root_hold) {
		if (g_hibernate_root_hold != NULL) {
			root_mount_rel(g_hibernate_root_hold);
			g_hibernate_root_hold = NULL;
		}
		ha->ha_has_root_hold = false;
	}
}

/*
 * hibernate_provider_read() streams bytes through the access-held
 * consumer with the topology lock absent.  It performs no write, no
 * marker operation, and no extent/topology change; it adds no access
 * count beyond the one g_hibernate_taste() already holds.
 *
 * Aligned reads are submitted in rounds of up to G_HIBERNATE_READ_BIOS
 * BIOs.  Every BIO submitted in a round is waited for (biowait()) and
 * destroyed before another round is submitted, the unaligned branch is
 * taken, or the function returns, including when a BIO in the round
 * failed, so no I/O is outstanding when this function returns.  The
 * error returned is that of the first failing BIO in submission order.
 */
int
hibernate_provider_read(struct hibernate_attempt *ha, uint64_t offset,
    void *buf, size_t length)
{
	uint8_t bounce[DEV_BSIZE];
	struct bio *bios[G_HIBERNATE_READ_BIOS];
	struct g_hibernate_softc *sc;
	struct g_consumer *cp;
	struct bio *bp;
	uint8_t *dst;
	uint64_t end, sector_off;
	size_t chunk, n, copy_off, copy_len;
	u_int i, nbio;
	int berror, error;

	g_topology_assert_not();

	sc = g_hibernate_owner;
	if (ha == NULL || buf == NULL || length == 0 || sc == NULL ||
	    !ha->ha_has_provider)
		return (EINVAL);

	if (__builtin_add_overflow(offset, length, &end))
		return (EOVERFLOW);

	mtx_lock(&sc->lock);
	cp = sc->consumer;
	if (cp == NULL || cp->provider == NULL || sc->teardown_done) {
		mtx_unlock(&sc->lock);
		return (ENXIO);
	}
	if (ha->ha_cp != cp) {
		mtx_unlock(&sc->lock);
		return (EINVAL);
	}
	if (end > sc->id.media_size) {
		mtx_unlock(&sc->lock);
		return (EINVAL);
	}
	sc->io_inflight++;
	mtx_unlock(&sc->lock);

	dst = buf;
	error = 0;
	while (length > 0) {
		if ((offset % DEV_BSIZE) != 0 || length < DEV_BSIZE) {
			sector_off = rounddown(offset, DEV_BSIZE);
			copy_off = (size_t)(offset - sector_off);
			copy_len = MIN(length, DEV_BSIZE - copy_off);

			bp = g_alloc_bio();
			bp->bio_cmd = BIO_READ;
			bp->bio_offset = sector_off;
			bp->bio_data = bounce;
			bp->bio_length = DEV_BSIZE;
			bp->bio_done = NULL;
			g_io_request(bp, cp);
			error = biowait(bp, "hibrd");
			if (error == 0 && bp->bio_completed != bp->bio_length)
				error = EIO;
			g_destroy_bio(bp);
			if (error != 0)
				break;

			memcpy(dst, bounce + copy_off, copy_len);
			n = copy_len;
		} else {
			/*
			 * Submit up to G_HIBERNATE_READ_BIOS aligned BIOs,
			 * then wait for every one of them.
			 */
			n = 0;
			for (nbio = 0; nbio < G_HIBERNATE_READ_BIOS; nbio++) {
				chunk = rounddown(MIN(length - n,
				    MIN((size_t)G_HIBERNATE_READ_BIO_BYTES,
				    (size_t)maxphys)), DEV_BSIZE);
				if (chunk == 0)
					break;
				bp = g_alloc_bio();
				bp->bio_cmd = BIO_READ;
				bp->bio_offset = offset + n;
				bp->bio_data = dst + n;
				bp->bio_length = chunk;
				bp->bio_done = NULL;
				bios[nbio] = bp;
				g_io_request(bp, cp);
				n += chunk;
			}
			/*
			 * A chunk that rounds to zero submits nothing and
			 * makes no progress; fail instead of spinning.
			 */
			if (nbio == 0) {
				error = EIO;
				break;
			}
			for (i = 0; i < nbio; i++) {
				bp = bios[i];
				berror = biowait(bp, "hibrd");
				if (berror == 0 &&
				    bp->bio_completed != bp->bio_length)
					berror = EIO;
				if (error == 0)
					error = berror;
				g_destroy_bio(bp);
			}
			if (error != 0)
				break;
		}

		dst += n;
		offset += n;
		length -= n;
	}

	mtx_lock(&sc->lock);
	sc->io_inflight--;
	mtx_unlock(&sc->lock);

	return (error);
}


/*
 * Return the probe spelling for a typed on-disk marker class.  I/O errors
 * deliberately have no invented marker state.
 */
static const char *g_hibernate_marker_name(enum hibernate_marker_class class)
{
	switch (class) {
	case HMC_ABSENT:
		return ("none");
	case HMC_PENDING:
		return ("pending");
	case HMC_STALE_CONSUMING:
		return ("consuming");
	case HMC_CONSUMED:
		return ("consumed");
	case HMC_MALFORMED:
		return ("malformed");
	case HMC_IO_ERROR:
		break;
	}
	return (NULL);
}

static void
g_hibernate_worker(void *arg)
{
	struct g_hibernate_softc *sc;
	struct g_kerneldump kd;
	struct hibernate_attempt attempt;
	struct hibernate_marker_result result;
	uint64_t extent_end, extent_length;
	bool admitted, bound, extent_held, teardown;
	int error, length;

	sc = arg;
	g_topology_assert_not();
	attempt = (struct hibernate_attempt)HIBERNATE_ATTEMPT_INIT;
	hibernate_boot_occupancy_sample();
	memset(&kd, 0, sizeof(kd));
	kd.offset = 0;
	kd.length = OFF_MAX;
	length = sizeof(kd);
	error = g_io_getattr("GEOM::kerneldump", sc->consumer, &length, &kd);
	/*
	 * The translation writes gkd->offset in place and does not set
	 * bio_completed, so a zero return length is not a short reply.
	 */
	if (error == 0 &&
	    (kd.offset < 0 ||
		sc->id.media_size > (uint64_t)(OFF_MAX - kd.offset)))
		error = EOVERFLOW;

	mtx_lock(&sc->lock);
	admitted = sc->admission_open;
	bound = false;
	if (admitted) {
		sc->io_inflight++;
		attempt.ha_cp = sc->consumer;
		if (error == 0) {
			sc->media_base = kd.offset;
			attempt.ha_marker_offset = sc->media_base;
			attempt.ha_cp_base = sc->media_base;
			attempt.ha_provider_offset = 0;
			attempt.ha_provider_size = sc->id.media_size;
			bound = attempt.ha_cp != NULL &&
			    attempt.ha_cp->provider != NULL &&
			    attempt.ha_cp_base >= 0 &&
			    attempt.ha_provider_size >= DEV_BSIZE &&
			    attempt.ha_marker_offset - attempt.ha_cp_base == 0;
		}
	}
	mtx_unlock(&sc->lock);

	error = !admitted ? ECANCELED :
	    error != 0	  ? error :
	    !bound	  ? EINVAL :
			    hibernate_probe(&attempt);
	result = attempt.ha_marker_result;
	if (admitted && error == 0 && result.class != HMC_IO_ERROR)
		printf("hibernate: probe: %s: marker %s\n",
		    attempt.ha_cp->provider->name,
		    g_hibernate_marker_name(result.class));
	if (admitted && error == 0 &&
	    (result.class == HMC_PENDING ||
		result.class == HMC_STALE_CONSUMING)) {
		g_topology_lock();
		error = g_access(attempt.ha_cp, 0, 0, 1);
		g_topology_unlock();
		if (error == 0) {
			mtx_lock(&sc->lock);
			sc->exclusive_held = true;
			mtx_unlock(&sc->lock);
		} else
			result = g_hibernate_error_result(error);
	}
	/*
	 * hibernate_extent_hold() is provider-relative: offset zero is the
	 * partition base, while marker image offsets and ha_cp_base are
	 * disk-absolute.  Hold the complete marker-plus-image range from the
	 * partition base through the absolute image end.
	 */
	if (admitted && error == 0 && result.class != HMC_ABSENT &&
	    result.class != HMC_MALFORMED) {
		if (__builtin_add_overflow(result.marker.hm_image_offset,
			result.marker.hm_image_length, &extent_end) ||
		    extent_end < (uint64_t)attempt.ha_cp_base)
			error = EOVERFLOW;
		else {
			extent_length = extent_end -
			    (uint64_t)attempt.ha_cp_base;
			error = hibernate_extent_hold(&sc->id, 0,
			    extent_length);
			if (error == 0) {
				mtx_lock(&sc->lock);
				sc->extent_held = true;
				mtx_unlock(&sc->lock);
			}
		}
		if (error != 0)
			result = g_hibernate_error_result(error);
	}

	if (admitted && error != 0)
		hibernate_refusal_print(HIBERNATE_REFUSAL_STAGE_PROBE, error,
		    NULL);

	/*
	 * Stop and drain the deadline before final publication.  If timeout won
	 * the race, admission is already closed and its result remains final.
	 */
	callout_drain(&sc->deadline);

	mtx_lock(&sc->lock);
	if (admitted)
		sc->io_inflight--;
	if (sc->admission_open) {
		sc->attempt.ha_marker_result = result;
		sc->admission_open = false;
		teardown = error != 0;
		if (teardown)
			sc->teardown_requested = true;
		admitted = true;
	} else {
		teardown = sc->teardown_requested;
		admitted = false;
	}
	extent_held = sc->extent_held;
	mtx_unlock(&sc->lock);

	/*
	 * Hand the classified attempt to the coordinator here
	 * before signalling worker completion.  The coordinator owns every
	 * RESTORE-attempt marker clear/flush, including the narrow
	 * classification clear for a stale, consumed, or malformed marker.
	 */
	if (admitted && error == 0 &&
	    (result.class == HMC_PENDING ||
	    result.class == HMC_STALE_CONSUMING ||
	    result.class == HMC_CONSUMED ||
	    result.class == HMC_MALFORMED)) {
		attempt.ha_has_root_hold = true;
		attempt.ha_has_provider = true;
		attempt.ha_has_extent = extent_held;
		hibernate_resume_attempt(&attempt);
		result = attempt.ha_marker_result;
	}
	if (admitted && error == 0 && result.class == HMC_ABSENT)
		hibernate_owner_deactivate(&sc->id);
	if (admitted)
		g_hibernate_complete_probe(&result);

	/*
	 * Any returning coordinator path has ended the restore attempt.
	 * Cleanup normally dropped exclusivity through provider release;
	 * this idempotent drop also covers early-return and teardown races.
	 */
	g_topology_lock();
	g_hibernate_drop_exclusive(sc);
	g_topology_unlock();

	mtx_lock(&sc->lock);
	sc->worker_done = true;
	wakeup(sc);
	mtx_unlock(&sc->lock);

	if (teardown && g_hibernate_release_owner(sc))
		(void)g_waitfor_event(g_hibernate_teardown_event, sc, M_WAITOK,
		    NULL);
	kproc_exit(0);
}

static void
g_hibernate_deadline(void *arg)
{
	struct g_hibernate_softc *sc;
	struct hibernate_marker_result result;

	sc = arg;
	result = g_hibernate_error_result(ETIMEDOUT);
	if (sc != NULL) {
		(void)g_hibernate_publish_error(sc, ETIMEDOUT);
		return;
	}
	/*
	 * Compete atomically with taste for the unresolved discovery attempt.
	 * State 1 belongs to taste; state 2 belongs to this deadline.
	 */
	if (atomic_cmpset_acq_int(&g_hibernate_claimed, 0, 2))
		g_hibernate_complete_probe(&result);
}

static void
g_hibernate_teardown_topology(struct g_hibernate_softc *sc)
{
	struct g_consumer *cp;
	struct g_geom *gp;

	g_topology_assert();
	g_hibernate_drop_exclusive(sc);
	cp = sc->consumer;
	gp = sc->geom;
	if (cp != NULL) {
		g_access(cp, -1, -1, 0);
		if (cp->provider != NULL)
			g_detach(cp);
		g_destroy_consumer(cp);
		sc->consumer = NULL;
	}
	if (gp != NULL) {
		g_wither_geom(gp, ENXIO);
		sc->geom = NULL;
	}
	if (g_hibernate_owner == sc)
		g_hibernate_owner = NULL;
}

static void
g_hibernate_teardown_event(void *arg, int flag)
{
	(void)flag;
	g_hibernate_teardown_topology(arg);
}

static void
g_hibernate_orphan(struct g_consumer *cp)
{
	struct g_hibernate_softc *sc;
	bool drained;

	g_topology_assert();
	sc = cp->geom->softc;
	if (sc == NULL)
		return;

	(void)g_hibernate_publish_error(sc, ENXIO);
	mtx_lock(&sc->lock);
	sc->teardown_requested = true;
	drained = sc->worker_done && sc->io_inflight == 0;
	mtx_unlock(&sc->lock);

	/*
	 * A running worker observes teardown_requested after finishing I/O.
	 * A completed worker has no coordinator left, so orphan owns teardown.
	 */
	if (drained && g_hibernate_release_owner(sc))
		g_hibernate_teardown_topology(sc);
}

/*
 * Convert the configured provider-wait milliseconds to callout ticks
 * without overflowing 32-bit arithmetic: the parser accepts values up
 * to UINT_MAX, so the product is computed in 64 bits, clamped to
 * INT_MAX, and never less than one tick.
 */
static int
g_hibernate_wait_ticks(void)
{
	int64_t ticks;

	ticks = (int64_t)g_hibernate_config.hc_wait_ms * hz / 1000;
	if (ticks > INT_MAX)
		ticks = INT_MAX;
	return (MAX(1, (int)ticks));
}

static struct g_geom *
g_hibernate_taste(struct g_class *mp, struct g_provider *pp, int flags)
{
	struct g_hibernate_softc *sc;
	struct hibernate_marker_result result;
	struct g_consumer *cp;
	struct g_geom *gp;
	size_t length;
	int error;

	(void)flags;
	g_topology_assert();
	if (!g_hibernate_config.hc_enabled ||
	    atomic_load_acq_int(&g_hibernate_complete) != 0 ||
	    strcmp(pp->name, g_hibernate_config.hc_name) != 0)
		return (NULL);
	if (!atomic_cmpset_acq_int(&g_hibernate_claimed, 0, 1))
		return (NULL);
	sc = malloc(sizeof(*sc), M_GEOM, M_WAITOK | M_ZERO);
	mtx_init(&sc->lock, "geom hibernate", NULL, MTX_DEF);
	callout_init(&sc->deadline, 1);
	printf("hibernate: provider: %s sectorsize=%u mediasize=%ju "
	       "encrypted=%s\n",
	    pp->name, pp->sectorsize, (uintmax_t)pp->mediasize,
	    strcmp(pp->geom->class->name, "ELI") == 0 ? "yes" : "no");
	if (pp->sectorsize != DEV_BSIZE) {
		printf("hibernate: provider: %s: unsupported sectorsize %u "
		       "(need %u)\n",
		    pp->name, pp->sectorsize, DEV_BSIZE);
		error = EINVAL;
		goto fail;
	}
	if (pp->mediasize <= 0) {
		error = EINVAL;
		goto fail;
	}
	length = strlcpy(sc->id.name, pp->name, sizeof(sc->id.name));
	if (length >= sizeof(sc->id.name)) {
		error = ENAMETOOLONG;
		goto fail;
	}
	sc->id.media_size = (uint64_t)pp->mediasize;
	sc->attempt = (struct hibernate_attempt)HIBERNATE_ATTEMPT_INIT;

	gp = g_new_geomf(mp, "hibernate.%s", pp->name);
	gp->softc = sc;
	gp->orphan = g_hibernate_orphan;
	sc->geom = gp;
	cp = g_new_consumer(gp);
	sc->consumer = cp;
	error = g_attach(cp, pp);
	if (error != 0)
		goto fail_geom;
	error = g_access(cp, 1, 1, 0);
	if (error != 0)
		goto fail_attached;
	if (strcmp(pp->name, sc->id.name) != 0 ||
	    (uint64_t)pp->mediasize != sc->id.media_size ||
	    pp->sectorsize != DEV_BSIZE) {
		error = ENXIO;
		goto fail_access;
	}
	error = hibernate_owner_publish(&sc->id);
	if (error != 0)
		goto fail_access;

	sc->admission_open = true;
	g_hibernate_owner = sc;
	error = kproc_create(g_hibernate_worker, sc, &sc->worker, 0, 0,
	    "g_hibernate");
	if (error != 0)
		goto fail_owner;
	callout_reset(&sc->deadline, g_hibernate_wait_ticks(),
	    g_hibernate_deadline, sc);
	/*
	 * Topology context cannot drain.  The atomic discovery claim
	 * prevents a running callback from completing this attempt.
	 */
	callout_stop(&g_hibernate_deadline_callout);
	return (gp);

fail_owner:
	g_hibernate_owner = NULL;
	sc->admission_open = false;
	hibernate_owner_deactivate(&sc->id);
fail_access:
	g_access(cp, -1, -1, 0);
fail_attached:
	g_detach(cp);
fail_geom:
	g_destroy_consumer(cp);
	g_destroy_geom(gp);
fail:
	result = g_hibernate_error_result(error);
	sc->attempt.ha_marker_result = result;
	/*
	 * Retain the taste-owned claim through completion.  Reopening state
	 * zero would let a running discovery callback publish ETIMEDOUT.
	 */
	mtx_destroy(&sc->lock);
	free(sc, M_GEOM);
	g_hibernate_complete_probe(&result);
	return (NULL);
}

/*
 * Decide, after the discovery probe has completed and GEOM is idle, whether
 * the configured provider is usable.  An absent, late, or unpublished
 * provider means the marker cannot be cleared, so the boot halts instead
 * of mounting root and later resuming a stale PENDING image over changed
 * filesystems.
 */
void
g_hibernate_mountroot_check(void)
{
	struct hibernate_marker_result result;
	struct hibernate_config cfg;
	struct g_provider *pp;
	bool present;

	if (hibernate_config_get(&cfg) != 0 || !cfg.hc_enabled)
		return;
	/*
	 * Enabled but unpublished: the probe has not completed, so there
	 * is no result to trust.  Fail closed like the absent case.
	 */
	if (atomic_load_acq_int(&g_hibernate_complete) == 0) {
		printf("hibernate: provider: %s: unpublished; "
		    "refusing root mount\n", cfg.hc_name);
		kern_reboot(RB_HALT | RB_NOSYNC);
	}
	result = g_hibernate_result;

	g_topology_lock();
	pp = g_provider_by_name(cfg.hc_name);
	present = pp != NULL;
	g_topology_unlock();

	if (!present) {
		printf("hibernate: provider: %s: absent; refusing root mount\n",
		    cfg.hc_name);
		kern_reboot(RB_HALT | RB_NOSYNC);
	}
	if (result.class == HMC_IO_ERROR && result.error == ETIMEDOUT) {
		printf("hibernate: provider: %s: late; refusing root mount\n",
		    cfg.hc_name);
		kern_reboot(RB_HALT | RB_NOSYNC);
	}
}

static void
g_hibernate_init(struct g_class *mp)
{
	struct hibernate_marker_result result;
	int error;

	(void)mp;
	callout_init(&g_hibernate_deadline_callout, 1);
	error = hibernate_config_get(&g_hibernate_config);
	if (error != 0) {
		g_hibernate_root_hold = root_mount_hold("hibernate");
		hibernate_probe_begin();
		result = g_hibernate_error_result(error);
		printf("GEOM_HIBERNATE: invalid configuration: %d\n", error);
		g_hibernate_complete_probe(&result);
		return;
	}
	if (!g_hibernate_config.hc_enabled)
		return;
	g_hibernate_root_hold = root_mount_hold("hibernate");
	hibernate_probe_begin();
	callout_reset(&g_hibernate_deadline_callout,
	    g_hibernate_wait_ticks(), g_hibernate_deadline, NULL);
}

static struct g_class g_hibernate_class = {
	.name = "HIBERNATE",
	.version = G_VERSION,
	.init = g_hibernate_init,
	.taste = g_hibernate_taste,
};

DECLARE_GEOM_CLASS(g_hibernate_class, g_hibernate);
