/*
 * Copyright (c) 2026 Lewis Lakerink <lewis@retsim.com>
 * Copyright (c) 2026 Swinburne University of Technology
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/hibernate.h>
#include <sys/kernel.h>
#include <sys/libkern.h>
#include <sys/mutex.h>
#include <sys/sysctl.h>
#include <sys/vmmeter.h>

#include <machine/atomic.h>

#include <sys/malloc.h>

#include <geom/geom.h>

/*
 * Kernel-side ACPI S4 hibernate support (amd64).  The pure image
 * codec lives in subr_hibernate.c; this file owns the kernel-only
 * state: boot configuration, provider ownership, the save/restore
 * coordinator and the snapshot machinery.  It is compiled only with
 * options HIBERNATE.
 *
 * Boot-time configuration and restore-footprint derivation: the
 * kern.hibernate.* tunables are read once, the minimum restore
 * footprint is derived from the occupancy term and fixed layout
 * terms, and derivation failures are recorded for the save path to
 * refuse on.  The transition arena record is zero-initialised here
 * and filled by arena selection in early boot.
 */

/*
 * What the last hibernate_arena_select() needed and what the memory map
 * offered.  Early boot selects once; the record names the demand when no
 * arena could be placed.
 */
static struct hibernate_arena_capacity {
	uint64_t hac_required;	  /* Arena bytes the rule needs. */
	uint64_t hac_largest_run; /* Largest eligible run below 4 GiB. */
	uint64_t hac_policy;	  /* Policy bound in bytes. */
	uint64_t hac_memory;	  /* Dumpable memory sized for. */
} g_hibernate_arena_capacity;

static SYSCTL_NODE(_kern, OID_AUTO, hibernate, CTLFLAG_RW | CTLFLAG_MPSAFE, 0,
    "Hibernate parameters");

/*
 * What early boot needed for the transition arena and what the memory map
 * offered, for diagnostics: the largest run bounds the amount of memory
 * this machine can hibernate.
 */
SYSCTL_U64(_kern_hibernate, OID_AUTO, arena_required, CTLFLAG_RD,
    &g_hibernate_arena_capacity.hac_required, 0,
    "Transition arena bytes required for this boot's memory");
SYSCTL_U64(_kern_hibernate, OID_AUTO, arena_largest_run, CTLFLAG_RD,
    &g_hibernate_arena_capacity.hac_largest_run, 0,
    "Largest eligible run below 4 GiB for the transition arena in bytes");
SYSCTL_U64(_kern_hibernate, OID_AUTO, arena_memory, CTLFLAG_RD,
    &g_hibernate_arena_capacity.hac_memory, 0,
    "Dumpable memory in bytes the transition arena is sized for");

/*
 * Configured restore-footprint floor.  Read once at boot; protected by
 * CTLFLAG_RDTUN so it cannot be changed at runtime.
 */
static u_long hibernate_restore_footprint_pages = HIB_FOOTPRINT_DEFAULT;
SYSCTL_ULONG(_kern_hibernate, OID_AUTO, restore_footprint_pages, CTLFLAG_RDTUN,
    &hibernate_restore_footprint_pages, 0,
    "Restore-kernel footprint floor in pages (0 = derived only, max 16777216)");

/*
 * Derived footprint in pages, set by hibernate_restore_footprint_derive().
 * Exposed read-only for diagnostics.
 */
static u_long hibernate_restore_footprint_derived;
SYSCTL_ULONG(_kern_hibernate, OID_AUTO, restore_footprint_derived, CTLFLAG_RD,
    &hibernate_restore_footprint_derived, 0,
    "Derived minimum restore-kernel footprint in pages (computed at boot)");

/*
 * Effective footprint budget (max of configured floor and derived minimum).
 */
static u_long hibernate_restore_footprint_effective;
SYSCTL_ULONG(_kern_hibernate, OID_AUTO, restore_footprint_effective, CTLFLAG_RD,
    &hibernate_restore_footprint_effective, 0,
    "Effective restore-kernel footprint budget in pages");

/*
 * Footprint derivation/configuration status, set by
 * hibernate_footprint_sysinit.  0 = valid (the effective footprint
 * is usable).  EOVERFLOW = arithmetic overflow during derivation.
 * ENOMEM = derived minimum exceeded HIB_FOOTPRINT_MAX.  EINVAL =
 * configured floor was invalid (already corrected to the default,
 * but save attempts must still refuse).
 */
static int hibernate_footprint_status;

static struct hibernate_config hibernate_config;
static int hibernate_config_error;

/*
 * Parse the kern.hibernate.* tunables once at boot.  A parse error is
 * recorded in hibernate_config_error and returned by
 * hibernate_config_get(); the parsed fields are preserved and callers
 * fail closed on the error.  Running from SYSINIT leaves the record
 * immutable before any concurrent caller can copy it.
 */
static void
hibernate_config_init(void *unused __unused)
{
	char *dev, *resume, *wait;
	unsigned long value;
	bool resume_enabled;
	char *end;
	size_t length;
	int error;

	memset(&hibernate_config, 0, sizeof(hibernate_config));
	hibernate_config.hc_wait_ms = 15000;
	error = 0;
	resume_enabled = true;

	resume = kern_getenv("kern.hibernate.resume");
	if (resume != NULL) {
		if (strcmp(resume, "0") == 0)
			resume_enabled = false;
		else if (strcmp(resume, "1") != 0)
			error = EINVAL;
		freeenv(resume);
	}

	dev = kern_getenv("kern.hibernate.dev");
	if (dev != NULL) {
		length = strnlen(dev, SPECNAMELEN);
		if (length == 0) {
			hibernate_config.hc_enabled = false;
		} else if (length == SPECNAMELEN ||
		    strncmp(dev, "/dev/", 5) == 0 || dev[0] == ' ' ||
		    dev[length - 1] == ' ') {
			error = length == SPECNAMELEN ? ENAMETOOLONG :
							EINVAL;
		} else {
			memcpy(hibernate_config.hc_name, dev,
			    length + 1);
			hibernate_config.hc_enabled = resume_enabled;
		}
		freeenv(dev);
	}

	wait = kern_getenv("kern.hibernate.wait_ms");
	if (wait != NULL) {
		end = NULL;
		value = strtoul(wait, &end, 10);
		if (end == wait || *end != '\0' || value == 0 ||
		    value > UINT_MAX)
			error = EINVAL;
		else
			hibernate_config.hc_wait_ms = (unsigned int)value;
		freeenv(wait);
	}
	hibernate_config_error = error;
}
SYSINIT(hibernate_config_boot, SI_SUB_KMEM, SI_ORDER_ANY,
    hibernate_config_init, NULL);

int
hibernate_config_get(struct hibernate_config *config)
{

	if (config == NULL)
		return (EINVAL);
	*config = hibernate_config;
	return (hibernate_config_error);
}

/*
 * hibernate_restore_footprint_derive: compute the checked minimum restore-
 * kernel footprint in pages from the occupancy term and fixed layout
 * terms.  Called once before any hibernate freeze.
 *
 * Components (all rounded up to whole pages):
 *   1. Fresh-kernel occupancy pages.
 *   2. Metadata prefix storage (at most HIB_METADATA_MAX_BYTES).
 *   3. Per-page workspace: destination_union_pages * 72, checked.
 *   4. One maximum BIO/backend transfer buffer (HIB_MAXPHYS_BYTES bytes).
 *   5. Arena-external MD workspace (HIB_SCRATCH_STACK_BYTES bytes).
 *   6. One fixed page for record allocation/alignment overhead.
 *   7. 25% fragmentation margin (checked ceiling division).
 *   8. Free-page target.
 *
 * Returns 0 on success and writes *derived_pages_out.
 * Returns EOVERFLOW on any arithmetic overflow.
 * Returns ENOMEM when the derived minimum exceeds HIB_FOOTPRINT_MAX.
 *
 * destination_union_pages is the number of destination pages the caller
 * has computed; it sizes the per-page workspace term above.  Callers
 * that do not yet know the exact count should pass a conservative
 * upper bound (e.g. physmem).
 */
static int
hibernate_restore_footprint_derive(uint64_t destination_union_pages,
    uint64_t *derived_pages_out)
{
	/*
	 * Delegate to hibernate_restore_footprint_compute() in
	 * subr_hibernate.c, supplying the live wired-page count as
	 * the occupancy term.
	 */
	return (hibernate_restore_footprint_compute(destination_union_pages,
	    (uint64_t)vm_wire_count(), 0, derived_pages_out));
}

/*
 * hibernate_footprint_sysinit: validate the configured floor and derive
 * the minimum footprint at boot, before any freeze.
 *
 * Reads hibernate_restore_footprint_pages (the RDTUN sysctl/tunable),
 * validates it, derives the minimum, and computes the effective budget.
 * Results are stored in the read-only diagnostic sysctls.
 *
 * Errors are recorded in hibernate_footprint_status and must be consumed
 * by the save path before the freeze via hibernate_footprint_check().
 */
static void
hibernate_footprint_sysinit(void *unused __unused)
{
	uint64_t derived, effective;
	u_long configured;
	int error;

	/*
	 * Fetch the tunable value (CTLFLAG_RDTUN copies it into the static
	 * at early boot; we read it directly).
	 */
	configured = hibernate_restore_footprint_pages;

	/* A zero floor is valid: it means no operator floor is set. */
	if (configured > HIB_FOOTPRINT_MAX) {
		printf("hibernate: restore_footprint_pages %lu invalid "
		       "(range 0..%lu); using default %lu\n",
		    configured, HIB_FOOTPRINT_MAX, HIB_FOOTPRINT_DEFAULT);
		/*
		 * Record EINVAL so the save path can refuse; reset to the
		 * default so the effective value remains useful for
		 * diagnostics.
		 */
		hibernate_footprint_status = EINVAL;
		configured = HIB_FOOTPRINT_DEFAULT;
		hibernate_restore_footprint_pages = configured;
		/*
		 * Fall through so derivation sets the effective default.
		 */
	}

	/*
	 * Derive using physmem as a conservative upper bound for the
	 * destination_union_pages argument (worst case: all pages are
	 * destinations).
	 */
	error = hibernate_restore_footprint_derive((uint64_t)physmem, &derived);
	if (error == EOVERFLOW) {
		printf("hibernate: footprint derivation overflow; "
		       "save attempts will be refused\n");
		hibernate_footprint_status = EOVERFLOW;
		hibernate_restore_footprint_derived = 0;
		hibernate_restore_footprint_effective = (u_long)
		    HIB_FOOTPRINT_MAX;
		return;
	}
	if (error == ENOMEM) {
		printf("hibernate: derived footprint exceeds maximum "
		       "(%lu pages); save attempts will be refused\n",
		    HIB_FOOTPRINT_MAX);
		hibernate_footprint_status = ENOMEM;
		hibernate_restore_footprint_derived = (u_long)HIB_FOOTPRINT_MAX;
		hibernate_restore_footprint_effective = (u_long)
		    HIB_FOOTPRINT_MAX;
		return;
	}

	hibernate_restore_footprint_derived = (u_long)derived;

	effective = (derived > (uint64_t)configured) ? derived :
						       (uint64_t)configured;
	if (effective > HIB_FOOTPRINT_MAX)
		effective = HIB_FOOTPRINT_MAX;
	hibernate_restore_footprint_effective = (u_long)effective;
	/*
	 * If hibernate_footprint_status was set to EINVAL above (invalid
	 * configured floor), leave it set so the save path refuses.
	 * Otherwise the derivation succeeded: status remains 0.
	 */
}
SYSINIT(hibernate_footprint, SI_SUB_KMEM, SI_ORDER_ANY,
    hibernate_footprint_sysinit, NULL);

/*
 * Provider ownership: exactly one GEOM taste may claim the
 * configured provider, and the claim is visible to the dumper
 * conflict check while the extent is held.
 */


struct hibernate_provider_owner {
	struct hibernate_provider_id id;
	struct mtx lock;
	uint64_t extent_offset;
	uint64_t extent_length;
	volatile u_int published;
	volatile u_int active;
	bool extent_held;
};

static struct hibernate_provider_owner hibernate_owner;
MTX_SYSINIT(hibernate_owner, &hibernate_owner.lock, "hibernate owner", MTX_DEF);

static volatile u_int hibernate_probe_pending;

static bool
hibernate_provider_id_valid(const struct hibernate_provider_id *id)
{
	size_t length;

	if (id == NULL || id->media_size == 0)
		return (false);
	length = strnlen(id->name, sizeof(id->name));
	return (length != 0 && length < sizeof(id->name));
}

static bool
hibernate_provider_id_equal(const struct hibernate_provider_id *a,
    const struct hibernate_provider_id *b)
{
	return (a->media_size == b->media_size &&
	    memcmp(a->name, b->name, sizeof(a->name)) == 0);
}

int
hibernate_owner_publish(const struct hibernate_provider_id *id)
{
	if (!hibernate_provider_id_valid(id))
		return (EINVAL);
	mtx_lock(&hibernate_owner.lock);
	if (hibernate_owner.published != 0) {
		mtx_unlock(&hibernate_owner.lock);
		return (hibernate_provider_id_equal(&hibernate_owner.id, id) ?
			EALREADY :
			EBUSY);
	}
	hibernate_owner.id = *id;
	atomic_store_rel_int(&hibernate_owner.active, 1);
	atomic_store_rel_int(&hibernate_owner.published, 1);
	mtx_unlock(&hibernate_owner.lock);
	return (0);
}

void
hibernate_owner_deactivate(const struct hibernate_provider_id *id)
{
	if (!hibernate_provider_id_valid(id) ||
	    atomic_load_acq_int(&hibernate_owner.published) == 0)
		return;
	mtx_lock(&hibernate_owner.lock);
	if (hibernate_provider_id_equal(&hibernate_owner.id, id))
		atomic_store_rel_int(&hibernate_owner.active, 0);
	mtx_unlock(&hibernate_owner.lock);
}

void
hibernate_probe_begin(void)
{
	atomic_store_rel_int(&hibernate_probe_pending, 1);
}

void
hibernate_probe_complete(void)
{
	atomic_store_rel_int(&hibernate_probe_pending, 0);
}

bool
hibernate_probe_active(void)
{
	return (atomic_load_acq_int(&hibernate_probe_pending) != 0 ||
	    (atomic_load_acq_int(&hibernate_owner.published) != 0 &&
		atomic_load_acq_int(&hibernate_owner.active) != 0));
}

bool
hibernate_provider_conflicts(const struct hibernate_provider_id *id)
{
	if (!hibernate_provider_id_valid(id) ||
	    atomic_load_acq_int(&hibernate_owner.published) == 0 ||
	    atomic_load_acq_int(&hibernate_owner.active) == 0)
		return (false);
	return (hibernate_provider_id_equal(&hibernate_owner.id, id));
}

int
hibernate_extent_hold(const struct hibernate_provider_id *id, uint64_t offset,
    uint64_t length)
{
	uint64_t end;
	int error;

	if (!hibernate_provider_conflicts(id))
		return (ENOENT);
	if (length == 0)
		return (EINVAL);
	if (__builtin_add_overflow(offset, length, &end))
		return (EOVERFLOW);
	if (end > id->media_size)
		return (EINVAL);

	error = 0;
	mtx_lock(&hibernate_owner.lock);
	if (!hibernate_provider_id_equal(&hibernate_owner.id, id))
		error = ENOENT;
	else if (hibernate_owner.extent_held)
		error = EBUSY;
	else {
		hibernate_owner.extent_offset = offset;
		hibernate_owner.extent_length = length;
		hibernate_owner.extent_held = true;
	}
	mtx_unlock(&hibernate_owner.lock);
	return (error);
}

void
hibernate_extent_release(const struct hibernate_provider_id *id)
{
	bool match;

	if (!hibernate_provider_id_valid(id))
		return;
	mtx_lock(&hibernate_owner.lock);
	match = hibernate_provider_id_equal(&hibernate_owner.id, id) &&
	    hibernate_owner.extent_held;
	KASSERT(match, ("hibernate extent release mismatch"));
	if (match) {
		hibernate_owner.extent_held = false;
		hibernate_owner.extent_offset = 0;
		hibernate_owner.extent_length = 0;
		wakeup(&hibernate_owner);
	}
	mtx_unlock(&hibernate_owner.lock);
}


/*
 * Marker I/O through the bound GEOM consumer and the boot-time
 * probe that classifies an existing marker.
 */

struct hibernate_marker_binding {
	off_t io_offset;
	uint64_t media_base;
	uint64_t media_size;
};


/*
 * Validate the consumer marker binding and derive its provider-relative I/O
 * and disk-absolute media coordinates.
 */
static int
hibernate_marker_binding(struct hibernate_attempt *ha, bool need_read,
    bool need_write, struct hibernate_marker_binding *binding)
{
	off_t marker_end, offset;

	(void)need_read;
	(void)need_write;
	if (ha == NULL || binding == NULL || ha->ha_cp == NULL)
		return (EINVAL);
	memset(binding, 0, sizeof(*binding));
	if (ha->ha_cp_base < 0 || ha->ha_provider_size < DEV_BSIZE)
		return (EINVAL);
	if (__builtin_sub_overflow(ha->ha_marker_offset, ha->ha_cp_base,
		&offset))
		return (EOVERFLOW);
	if (offset < 0 || offset % DEV_BSIZE != 0)
		return (EINVAL);
	if (__builtin_add_overflow(offset, (off_t)DEV_BSIZE, &marker_end))
		return (EOVERFLOW);
	if ((uint64_t)marker_end > ha->ha_provider_size)
		return (EINVAL);
	binding->io_offset = offset;
	binding->media_base = (uint64_t)ha->ha_cp_base;
	binding->media_size = ha->ha_provider_size;
	return (0);
}

/*
 * Read one marker sector through the bound GEOM consumer.  The consumer
 * buffer returned by GEOM is copied and freed here.
 */
static int
hibernate_marker_backend_read(struct hibernate_attempt *ha,
    const struct hibernate_marker_binding *binding, void *buf, size_t length)
{
	void *data;
	int error;

	data = g_read_data(ha->ha_cp, binding->io_offset, length, &error);
	if (data == NULL)
		return (error != 0 ? error : EIO);
	memcpy(buf, data, length);
	g_free(data);
	return (0);
}

struct hibernate_raw_marker {
	uint8_t sector[DEV_BSIZE];
	size_t transferred;
	int error;
};

static void
hibernate_marker_read_raw(struct hibernate_attempt *ha,
    struct hibernate_raw_marker *raw)
{
	struct hibernate_marker_binding binding;
	int error;

	memset(raw, 0, sizeof(*raw));
	error = hibernate_marker_binding(ha, true, false, &binding);
	if (error != 0) {
		raw->error = error;
		return;
	}
	error = hibernate_marker_backend_read(ha, &binding, raw->sector,
	    sizeof(raw->sector));
	if (error != 0) {
		raw->error = error;
		return;
	}
	raw->transferred = sizeof(raw->sector);
	if (raw->transferred != sizeof(raw->sector))
		raw->error = EIO;
}

int
hibernate_probe(struct hibernate_attempt *ha)
{
	struct hibernate_raw_marker raw;
	int error;

	if (ha == NULL)
		return (EINVAL);

	if (ha->ha_cp == NULL) {
		error = hibernate_marker_result_from_transfer(ENXIO, 0, NULL,
		    ha->ha_marker_offset, ha->ha_provider_size,
		    &ha->ha_marker_result);
		return (error);
	}
	hibernate_marker_read_raw(ha, &raw);
	error = hibernate_marker_result_from_transfer(raw.error,
	    raw.transferred, raw.sector, ha->ha_marker_offset,
	    ha->ha_provider_size, &ha->ha_marker_result);
	return (error);
}

enum hibernate_resume_stage {
	HIB_RESUME_PROBE = 0,
	HIB_RESUME_READ_METADATA,
	HIB_RESUME_VALIDATE,
	HIB_RESUME_ALLOCATE,
	HIB_RESUME_READ_PAYLOAD,
	HIB_RESUME_VERIFY,
	HIB_RESUME_MD_PREPARE,
	HIB_RESUME_CONSUMING,
	HIB_RESUME_QUIESCE,
	HIB_RESUME_STOP_CPUS,
	HIB_RESUME_RESTORE,
	HIB_RESUME_ENTER_SAVED,
	HIB_RESUME_STAGE_COUNT
};

/*
 * Return the externally visible stage spelling used by restore
 * refusals. The formatter is shared with pre-coordinator failures.
 */
static const char *
hibernate_resume_stage_name(enum hibernate_resume_stage stage)
{
	static const char *const names[HIB_RESUME_STAGE_COUNT] = {
		[HIB_RESUME_PROBE] = "PROBE",
		[HIB_RESUME_READ_METADATA] = "READ_METADATA",
		[HIB_RESUME_VALIDATE] = "VALIDATE",
		[HIB_RESUME_ALLOCATE] = "ALLOCATE",
		[HIB_RESUME_READ_PAYLOAD] = "READ_PAYLOAD",
		[HIB_RESUME_VERIFY] = "VERIFY",
		[HIB_RESUME_MD_PREPARE] = "MD_PREPARE",
		[HIB_RESUME_CONSUMING] = "CONSUMING",
		[HIB_RESUME_QUIESCE] = "QUIESCE",
		[HIB_RESUME_STOP_CPUS] = "STOP_CPUS",
		[HIB_RESUME_RESTORE] = "RESTORE",
		[HIB_RESUME_ENTER_SAVED] = "ENTER_SAVED",
	};

	if (stage < 0 || stage >= HIB_RESUME_STAGE_COUNT)
		return ("UNKNOWN");
	return (names[stage]);
}

/*
 * Print the one standard pre-RESTORE refusal line.  Its only callers
 * are the coordinator return path and the worker's pre-coordinator
 * path.
 */
void
hibernate_refusal_print(int stage, int error, const char *reason)
{
	if (reason != NULL)
		printf("hibernate: resume: refused at %s: error %d: %s\n",
		    hibernate_resume_stage_name(stage), error, reason);
	else
		printf("hibernate: resume: refused at %s: error %d\n",
		    hibernate_resume_stage_name(stage), error);
}
