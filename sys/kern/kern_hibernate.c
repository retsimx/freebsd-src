/*
 * Copyright (c) 2026 Lewis Lakerink <lewis@retsim.com>
 * Copyright (c) 2026 Swinburne University of Technology
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/param.h>
#include "opt_vm.h"
#include <sys/elf_common.h>
#include <sys/bus.h>
#include <sys/proc.h>
#include <sys/sched.h>
#include <sys/systm.h>
#include <sys/smp.h>
#include <sys/hibernate.h>
#include <sys/kernel.h>
#include <sys/fail.h>
#include <sys/libkern.h>
#include <sys/mount.h>
#include <sys/mutex.h>
#include <sys/endian.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/vmmeter.h>
#include <sys/vnode.h>

#include <vm/uma.h>
#include <vm/vm.h>
#include <vm/vm_param.h>
#include <vm/vm_dumpset.h>
#include <vm/vm_object.h>
#include <vm/vm_page.h>
#include <vm/vm_pagequeue.h>
#include <vm/vm_phys.h>
#include <vm/vm_reserv.h>
#include <vm/pmap.h>

#include <machine/fpu.h>
#include <machine/md_var.h>
#include <machine/pcb.h>
#include <machine/psl.h>
#include <machine/pmap.h>
#include <machine/hibernate.h>

#include <machine/atomic.h>

#include <sys/malloc.h>

#include <dev/pci/pcivar.h>

#include <geom/geom.h>
#include <cam/cam.h>
#include <cam/cam_periph.h>

#include <x86/apicreg.h>
#include <x86/apicvar.h>
#include <x86/x86_smp.h>
#include <x86/x86_var.h>

/*
 * Kernel-side ACPI S4 hibernate support (amd64).  The pure image
 * codec lives in subr_hibernate.c; this file owns the kernel-only
 * state: boot configuration, provider ownership, the save/restore
 * coordinator and the snapshot machinery.  It is compiled only with
 * options HIBERNATE.
 *
 * Boot-time configuration and restore-footprint derivation: the
 * kern.hibernate.* tunables are read once, the
 * minimum restore footprint is derived from system constants at
 * boot, and derivation failures are recorded for the save path to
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

/*
 * Fixed saved-kernel destination for the scalar handoff record.  The
 * terminal assembly copies the encoded record here by value before entering
 * hibernate_restore_kernel.
 */
struct hibernate_handoff_record hibernate_saved_handoff;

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
    "Restore-kernel footprint floor in pages (default 0, max 16777216)");

/*
 * Derived footprint in pages, set by hibernate_boot_occupancy_sample().
 * Exposed read-only for diagnostics.
 */
static u_long hibernate_restore_footprint_derived;
SYSCTL_ULONG(_kern_hibernate, OID_AUTO, restore_footprint_derived, CTLFLAG_RD,
    &hibernate_restore_footprint_derived, 0,
    "Derived minimum restore-kernel footprint in pages "
    "(0 until sampled in the provider-discovery worker)");

/*
 * Effective footprint budget (max of configured floor and derived minimum).
 */
static u_long hibernate_restore_footprint_effective;
SYSCTL_ULONG(_kern_hibernate, OID_AUTO, restore_footprint_effective, CTLFLAG_RD,
    &hibernate_restore_footprint_effective, 0,
    "Effective restore-kernel footprint budget in pages "
    "(0 until sampled in the provider-discovery worker)");

/*
 * Footprint derivation status, set by hibernate_boot_occupancy_sample().
 * Zero means hibernate_restore_footprint_effective is usable.  EOVERFLOW
 * means occupancy or footprint arithmetic overflowed; ENOMEM means the
 * derived minimum exceeded HIB_FOOTPRINT_MAX.  EINVAL means no sample has
 * completed yet, or the configured floor was out of range and is latched
 * invalid by hibernate_footprint_invalid below.
 */
static int hibernate_footprint_status = EINVAL;

/*
 * Latched by hibernate_footprint_sysinit() when the configured floor is
 * out of range.  Sampling still derives and reports the derived and
 * effective values for diagnostics, but preserves this latch in the
 * status so an invalid tunable is not silently accepted.
 */
static bool hibernate_footprint_invalid;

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
 * kernel footprint in pages from system constants.  Called once before any
 * hibernate freeze.
 *
 * Components (all rounded up to whole pages):
 *   1. Fresh-kernel occupancy pages.
 *   2. Metadata prefix storage (at most HIB_METADATA_MAX_BYTES).
 *   3. Per-page workspace: destination_union_pages * 72, checked.
 *   4. One maximum BIO/backend transfer buffer (MAXPHYS bytes).
 *   5. Arena-external MD workspace (HIBERNATE_SCRATCH_STACK_SIZE bytes).
 *   6. One fixed page for record allocation/alignment overhead.
 *   7. 25% fragmentation margin (checked ceiling division).
 *   8. Free-page target.
 *
 * Returns 0 on success and writes *derived_pages_out.
 * Returns EOVERFLOW on any arithmetic overflow.
 * Returns ENOMEM when the derived minimum exceeds HIB_FOOTPRINT_MAX.
 *
 * destination_union_pages is the number of destination pages the caller
 * has computed; it is used only for the source-vector size estimate.
 * Callers that do not yet know the exact count should pass a conservative
 * upper bound (e.g. physmem).
 */
int
hibernate_restore_footprint_derive(uint64_t destination_union_pages,
    uint64_t occupancy_pages, uint64_t *derived_pages_out)
{
	/*
	 * Delegate to hibernate_restore_footprint_compute() so the pure
	 * arithmetic is testable from userland.  The kernel wrapper
	 * supplies the live free-page target.
	 */
	return (hibernate_restore_footprint_compute(destination_union_pages,
	    occupancy_pages, (uint64_t)vm_cnt.v_free_target,
	    derived_pages_out));
}

/*
 * hibernate_footprint_sysinit: validate the configured floor.
 *
 * Reads hibernate_restore_footprint_pages (the RDTUN sysctl/tunable) and
 * clamps an out-of-range value to the default, latching the invalid
 * configuration so sampling cannot silently accept it.  Boot occupancy
 * sampling owns the derived and effective values and the derivation
 * status.
 */
static void
hibernate_footprint_sysinit(void *unused __unused)
{
	u_long configured;

	/*
	 * Fetch the tunable value (CTLFLAG_RDTUN copies it into the static
	 * at early boot; we read it directly).
	 */
	configured = hibernate_restore_footprint_pages;
	if (configured > HIB_FOOTPRINT_MAX) {
		printf("hibernate: restore_footprint_pages %lu invalid "
		       "(range 0..%lu); using default %lu\n",
		    configured, HIB_FOOTPRINT_MAX, HIB_FOOTPRINT_DEFAULT);
		hibernate_restore_footprint_pages = HIB_FOOTPRINT_DEFAULT;
		hibernate_footprint_invalid = true;
	}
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


/*
 * Marker write paths, the pending-marker transaction, and the
 * save-side image writer: the forward stream that writes the
 * assembled metadata and retained changed pages through the
 * exclusive consumer, then publishes PENDING.
 */
/*
 * Write one marker sector through the bound GEOM consumer while keeping the
 * caller's read-modify-write logic common.
 */
static int
hibernate_marker_backend_write(struct hibernate_attempt *ha,
    const struct hibernate_marker_binding *binding, void *buf, size_t length)
{
	return (g_write_data(ha->ha_cp, binding->io_offset,
	    __DECONST(void *, buf), length));
}

/*
 * Flush marker I/O through the bound GEOM consumer.  A consumer flush that
 * returns EOPNOTSUPP is accepted as a successful no-op.
 */
static int
hibernate_marker_backend_flush(struct hibernate_attempt *ha,
    const struct hibernate_marker_binding *binding)
{
	int error;

	error = g_io_flush(ha->ha_cp);
	return (error == EOPNOTSUPP ? 0 : error);
}

static int
hibernate_marker_write(struct hibernate_attempt *ha,
    const struct hibernate_marker *m)
{
	struct hibernate_marker_binding binding;
	struct hibernate_marker current;
	uint8_t sector[DEV_BSIZE];
	uint64_t image_offset;
	int error;

	if (m == NULL)
		return (EINVAL);
	error = hibernate_marker_binding(ha, true, true, &binding);
	if (error != 0)
		return (error);

	switch (m->hm_state) {
	case HIBERNATE_MARKER_STATE_PENDING:
		if (m->hm_magic == 0 ||
		    m->hm_version != HIBERNATE_MARKER_VERSION)
			return (EINVAL);
		if (__builtin_add_overflow(binding.media_base,
			HIBERNATE_METADATA_SIZE, &image_offset))
			return (EOVERFLOW);
		if (m->hm_image_offset != image_offset)
			return (EINVAL);
		error = hibernate_marker_image_valid(binding.media_base,
		    binding.media_size, m);
		if (error != 0)
			return (error);
		break;
	case HIBERNATE_MARKER_STATE_CONSUMING:
	case HIBERNATE_MARKER_STATE_CONSUMED:
		break;
	default:
		return (EINVAL);
	}

	error = hibernate_marker_backend_read(ha, &binding, sector,
	    sizeof(sector));
	if (error != 0)
		return (error);

	if (m->hm_state == HIBERNATE_MARKER_STATE_PENDING) {
		hibernate_marker_encode(sector, m);
	} else {
		error = hibernate_marker_decode(binding.media_base,
		    binding.media_size, sector, &current);
		if (error != 0)
			return (error);
		if (!hibernate_marker_immutable_equal(&current, m))
			return (EINVAL);
		if ((m->hm_state == HIBERNATE_MARKER_STATE_CONSUMING &&
			current.hm_state != HIBERNATE_MARKER_STATE_PENDING) ||
		    (m->hm_state == HIBERNATE_MARKER_STATE_CONSUMED &&
			current.hm_state != HIBERNATE_MARKER_STATE_CONSUMING))
			return (EINVAL);
		le32enc(sector + HIBERNATE_MARKER_OFF_STATE, m->hm_state);
	}

	return (hibernate_marker_backend_write(ha, &binding, sector,
	    sizeof(sector)));
}

static int
hibernate_marker_read(struct hibernate_attempt *ha,
    struct hibernate_marker *out)
{
	struct hibernate_marker_binding binding;
	struct hibernate_marker m;
	uint8_t sector[DEV_BSIZE];
	int error;

	if (out == NULL)
		return (EINVAL);
	error = hibernate_marker_binding(ha, true, false, &binding);
	if (error != 0)
		return (error);
	error = hibernate_marker_backend_read(ha, &binding, sector,
	    sizeof(sector));
	if (error != 0)
		return (error);
	error = hibernate_marker_decode(binding.media_base, binding.media_size,
	    sector, &m);
	if (error != 0)
		return (error);
	*out = m;
	return (0);
}

static int hibernate_marker_flush(struct hibernate_attempt *ha);

int
hibernate_resume_complete(struct hibernate_attempt *ha)
{
	struct hibernate_marker consumed;
	int error;

	if (ha == NULL)
		return (EINVAL);
	error = 0;
	KFAIL_POINT_ERROR(DEBUG_FP, hibernate_consumed_write, error);
	if (error == 0)
		error = hibernate_marker_read(ha, &consumed);
	if (error == 0 && consumed.hm_state != HIBERNATE_MARKER_STATE_CONSUMING)
		error = EINVAL;
	if (error == 0) {
		consumed.hm_state = HIBERNATE_MARKER_STATE_CONSUMED;
		error = hibernate_marker_write(ha, &consumed);
	}
	if (error == 0)
		error = hibernate_marker_flush(ha);
	hibernate_save_consumer_complete(ha, error == 0);
	if (error != 0)
		printf("hibernate: resume: CONSUMED write failed: error %d\n",
		    error);
	return (error);
}

static int
hibernate_marker_clear(struct hibernate_attempt *ha)
{
	struct hibernate_marker_binding binding;
	uint8_t sector[DEV_BSIZE];
	int error;

	error = hibernate_marker_binding(ha, true, true, &binding);
	if (error != 0)
		return (error);
	error = hibernate_marker_backend_read(ha, &binding, sector,
	    sizeof(sector));
	if (error != 0)
		return (error);
	__builtin_memset(sector, 0, HIBERNATE_MARKER_ENCODED_SIZE);
	return (hibernate_marker_backend_write(ha, &binding, sector,
	    sizeof(sector)));
}

static int
hibernate_marker_flush(struct hibernate_attempt *ha)
{
	struct hibernate_marker_binding binding;
	int error;

	error = hibernate_marker_binding(ha, false, false, &binding);
	if (error != 0)
		return (error);
	return (hibernate_marker_backend_flush(ha, &binding));
}

/*
 * Clear any resumable marker and make that absence durable before accepting
 * provisional image bytes.
 */
int
hibernate_marker_clear_flush(struct hibernate_attempt *ha)
{
	int error;

	if (ha == NULL)
		return (EINVAL);
	error = hibernate_marker_clear(ha);
	if (error != 0)
		return (error);
	return (hibernate_marker_flush(ha));
}

/*
 * Make a complete image durable, publish PENDING, and make PENDING durable.
 * image_committed remains false until the final flush succeeds.
 */
static int
hibernate_pending_publish(struct hibernate_attempt *ha,
    const struct hibernate_marker *pending, bool *image_committed)
{
	int error;

	if (image_committed == NULL)
		return (EINVAL);
	*image_committed = false;
	if (ha == NULL || pending == NULL)
		return (EINVAL);
	if (pending->hm_magic != HIBERNATE_MARKER_MAGIC ||
	    pending->hm_version != HIBERNATE_MARKER_VERSION ||
	    pending->hm_state != HIBERNATE_MARKER_STATE_PENDING)
		return (EINVAL);

	error = hibernate_marker_flush(ha);
	if (error != 0)
		return (error);
	error = hibernate_marker_write(ha, pending);
	if (error != 0)
		return (error);
	error = hibernate_marker_flush(ha);
	if (error != 0)
		return (error);
	*image_committed = true;
	return (0);
}

/*
 * Published snapshot context for the in-flight save.  The save path
 * publishes it at preflight; the image writer consumes it.  It is
 * not defined until the snapshot machinery lands; the pointer stays
 * NULL until then and the writer refuses.
 */

struct hibernate_snapshot_ctx {
	struct hibernate_attempt *hsc_ha;
	struct vm_phys_reservation *hsc_res;
	struct hibernate_writer_workspace *hsc_ws;
	struct hibernate_save_cb *hsc_hcb;
	struct hibernate_save_pcb *hsc_hpcb;
	struct hibernate_snapshot_stats hsc_stats;
	uint32_t hsc_pci_function_count;
	uint32_t hsc_pci_inventory_crc32c;
	bool hsc_attempted;
};

static struct hibernate_snapshot_ctx *hibernate_snapshot_current;

/*
 * GEOM image writer.  The stream stages bytes in the workspace I/O
 * buffer and writes each full block as it fills.  The control block
 * CRC is stamped into the prefix by
 * hibernate_snapshot_write_metadata() before the metadata block is
 * streamed.
 */
struct hibernate_snapshot_stream {
	struct hibernate_attempt *hws_ha;
	struct hibernate_snapshot_ctx *hws_ctx;
	struct hibernate_writer_workspace *hws_ws;
	struct hibernate_marker *hws_pending;
	uint8_t *hws_block;
	size_t hws_block_size;
	size_t hws_block_used;
	size_t hws_sectorsize;
	uint64_t hws_cursor;
	uint64_t hws_block_file_offset;
	bool hws_first_done;
};

/* Image-relative range to a checked consumer-relative offset. */
static int
hibernate_snapshot_io_offset(const struct hibernate_snapshot_stream *s,
    uint64_t rel, uint64_t length, off_t *offp)
{
	const struct hibernate_attempt *ha;
	uint64_t end, off, off_end;

	ha = s->hws_ha;
	if (ha->ha_cp == NULL || ha->ha_cp_base < 0)
		return (EINVAL);
	if (__builtin_add_overflow(rel, length, &end) ||
	    end > s->hws_ws->hww_plan.hwp_image.hi_image_length)
		return (EINVAL);
	if (__builtin_add_overflow(HIBERNATE_METADATA_SIZE, rel, &off) ||
	    __builtin_add_overflow(off, length, &off_end))
		return (EOVERFLOW);
	if (off_end > ha->ha_provider_size || off_end > (uint64_t)OFF_MAX)
		return (ENOSPC);
	*offp = (off_t)off;
	return (0);
}

static int
hibernate_snapshot_write_block(struct hibernate_snapshot_stream *s)
{
	size_t len;
	off_t off;
	int error;

	len = s->hws_block_used;
	error = hibernate_snapshot_io_offset(s, s->hws_block_file_offset, len,
	    &off);
	if (error != 0)
		return (error);
	error = g_write_data(s->hws_ha->ha_cp, off, s->hws_block, len);
	if (error != 0)
		return (error);

	s->hws_block_file_offset += len;
	s->hws_block_used = 0;

	if (!s->hws_first_done) {
		s->hws_first_done = true;
		KFAIL_POINT_ERROR(DEBUG_FP, hibernate_save_write, error);
		if (error != 0)
			return (error);
	}
	return (0);
}

/* Write the single trailing partial block, if any. */
static int
hibernate_snapshot_flush_final(struct hibernate_snapshot_stream *s)
{
	if (s->hws_block_used == 0)
		return (0);
	if (s->hws_block_used % s->hws_sectorsize != 0)
		return (EINVAL);
	return (hibernate_snapshot_write_block(s));
}

static int
hibernate_snapshot_append(struct hibernate_snapshot_stream *s,
    const void *source, uint64_t length, bool zero, uint32_t *crc)
{
	const uint8_t *bytes;
	uint32_t next_crc;
	size_t amount;
	int error;

	if (length == 0)
		return (EINVAL);
	if (!zero && source == NULL)
		return (EINVAL);
	bytes = source;
	next_crc = *crc;
	while (length != 0) {
		amount = (size_t)MIN((uint64_t)(s->hws_block_size -
					 s->hws_block_used),
		    length);
		if (zero)
			bzero(s->hws_block + s->hws_block_used, amount);
		else {
			memcpy(s->hws_block + s->hws_block_used, bytes, amount);
			bytes += amount;
		}
		next_crc = hibernate_crc32c_update(next_crc,
		    s->hws_block + s->hws_block_used, amount);
		s->hws_block_used += amount;
		s->hws_cursor += amount;
		length -= amount;
		if (s->hws_block_used == s->hws_block_size) {
			error = hibernate_snapshot_write_block(s);
			if (error != 0)
				return (error);
		}
	}
	*crc = next_crc;
	return (0);
}

/*
 * Stream payload bytes [off, off + length) of the run whose first copy
 * record is k0.  The retained pages are not physically contiguous.
 */
static int
hibernate_snapshot_append_pages(struct hibernate_snapshot_stream *s,
    uint64_t k0, uint64_t off, uint64_t length, uint32_t *crc)
{
	const struct vm_phys_reservation *res;
	const uint8_t *page;
	uint64_t pg, within, amount;
	int error;

	res = s->hws_ctx->hsc_res;
	while (length != 0) {
		pg = k0 + (off >> PAGE_SHIFT);
		within = off & PAGE_MASK;
		amount = MIN(length, (uint64_t)PAGE_SIZE - within);
		if (pg >= res->vr_count)
			return (EINVAL);
		page = (const uint8_t *)PHYS_TO_DMAP(
		    VM_PAGE_TO_PHYS(res->vr_pages[pg].vrp_page));
		error = hibernate_snapshot_append(s, page + within, amount,
		    false, crc);
		if (error != 0)
			return (error);
		off += amount;
		length -= amount;
	}
	return (0);
}

static int
hibernate_snapshot_write_stored(void *arg, uint64_t file_offset,
    uint64_t length, uint32_t *crc)
{
	struct hibernate_snapshot_stream *s;
	struct hibernate_writer_workspace *ws;
	uint8_t encoded[256];
	uint64_t end, object_end, page, record, within;
	size_t amount, i;
	int error;

	s = arg;
	ws = s->hws_ws;
	if (file_offset != s->hws_cursor ||
	    __builtin_add_overflow(file_offset, length, &end))
		return (EINVAL);
	if (file_offset < ws->hww_plan.hwp_prefix_length) {
		if (end > ws->hww_plan.hwp_prefix_length)
			return (EINVAL);
		return (hibernate_snapshot_append(s,
		    ws->hww_prefix + file_offset, length, false, crc));
	}
	if (file_offset == ws->hww_plan.hwp_image.hi_xsave_offset) {
		if (__builtin_add_overflow(file_offset,
			ws->hww_plan.hwp_image.hi_xsave_length, &object_end) ||
		    end != object_end)
			return (EINVAL);
		return (hibernate_snapshot_append(s, ws->hww_xsave, length,
		    false, crc));
	}

	if (file_offset == ws->hww_plan.hwp_image.hi_runs_offset) {
		if (length != ws->hww_plan.hwp_image.hi_runs_length)
			return (EINVAL);
		record = 0;
		while (record < ws->hww_plan.hwp_destination_count) {
			amount = MIN(sizeof(encoded),
			    (ws->hww_plan.hwp_destination_count - record) * 16);
			for (i = 0; i < amount / 16; i++) {
				le64enc(encoded + i * 16,
				    ws->hww_destination_intervals[
					record * 2 + i * 2]);
				le64enc(encoded + i * 16 + 8,
				    ws->hww_destination_intervals[
					record * 2 + i * 2 + 1]);
			}
			error = hibernate_snapshot_append(s, encoded, amount,
			    false, crc);
			if (error != 0)
				return (error);
			record += amount / 16;
		}
		return (0);
	}
	if (file_offset == ws->hww_plan.hwp_image.hi_pages_offset) {
		if (__builtin_add_overflow(file_offset,
			ws->hww_plan.hwp_image.hi_pages_length, &object_end) ||
		    end != object_end)
			return (EINVAL);
		within = file_offset - ws->hww_plan.hwp_image.hi_pages_offset;
		page = within / HIB_PAGE_SIZE;
		return (hibernate_snapshot_append_pages(s, page,
		    within % HIB_PAGE_SIZE, length, crc));
	}

	return (EINVAL);
}

static int
hibernate_snapshot_write_zero(void *arg, uint64_t file_offset, uint64_t length,
    uint32_t *crc)
{
	struct hibernate_snapshot_stream *s;

	s = arg;
	if (file_offset != s->hws_cursor)
		return (EINVAL);
	return (hibernate_snapshot_append(s, NULL, length, true, crc));
}

static int
hibernate_snapshot_write_metadata(struct hibernate_snapshot_stream *s)
{
	struct hibernate_image_interval iv;
	struct hibernate_writer_workspace *ws;
	uint32_t unused_crc;
	uint64_t end;
	int error;

	ws = s->hws_ws;
	le64enc(ws->hww_prefix + ws->hww_plan.hwp_image.hi_crc_zero_offset,
	    (uint64_t)ws->hww_crc32c);
	bzero(&ws->hww_plan.hwp_iterator,
	    sizeof(ws->hww_plan.hwp_iterator));
	ws->hww_plan.hwp_iterator.hii_image = &ws->hww_plan.hwp_image;
	ws->hww_plan.hwp_iterator.hii_phase = HIIP_METADATA;
	unused_crc = UINT32_MAX;
	for (;;) {
		error = hibernate_writer_plan_interval_next(&ws->hww_plan, &iv);
		if (error != 0)
			return (error == ENOENT ? EINVAL : error);
		if (__builtin_add_overflow(iv.hii_offset, iv.hii_length, &end))
			return (EOVERFLOW);
		if (iv.hii_offset ==
		    ws->hww_plan.hwp_image.hi_pages_offset) {
			if (iv.hii_class != HIIC_STORED ||
			    iv.hii_length !=
			    ws->hww_plan.hwp_image.hi_pages_length)
				return (EINVAL);
			break;
		}
		if (end > ws->hww_plan.hwp_image.hi_pages_offset)
			return (EINVAL);
		if (iv.hii_class == HIIC_STORED)
			error = hibernate_snapshot_write_stored(s,
			    iv.hii_offset, iv.hii_length, &unused_crc);
		else
			error = hibernate_snapshot_write_zero(s,
			    iv.hii_offset, iv.hii_length, &unused_crc);
		if (error != 0)
			return (error);
	}
	error = hibernate_snapshot_flush_final(s);
	if (error != 0)
		return (error);
	if (s->hws_block_used != 0 ||
	    s->hws_cursor != ws->hww_plan.hwp_image.hi_pages_offset)
		return (EINVAL);
	return (0);
}

static int
hibernate_snapshot_write_changed(struct hibernate_snapshot_stream *s)
{
	struct hibernate_writer_workspace *ws;
	struct vm_phys_reservation *res;
	uint8_t *block;
	uint64_t first_slot, j, next_slot, rel;
	size_t block_pages, max_pages;
	off_t off;
	int error;

	ws = s->hws_ws;
	res = s->hws_ctx->hsc_res;
	block = s->hws_block;
	max_pages = s->hws_block_size / PAGE_SIZE;
	if (max_pages == 0 || ws->hww_changed_count != res->vr_count)
		return (EINVAL);

	j = 0;
	while (j < ws->hww_changed_count) {
		first_slot = ws->hww_changed_slot[j];
		if (first_slot >=
		    ws->hww_plan.hwp_image.hi_destination_pages)
			return (EINVAL);
		block_pages = 0;
		do {
			memcpy(block + block_pages * PAGE_SIZE,
			    PHYS_TO_DMAP(VM_PAGE_TO_PHYS(
				res->vr_pages[j].vrp_page)), PAGE_SIZE);
			block_pages++;
			j++;
			if (j == ws->hww_changed_count ||
			    block_pages == max_pages)
				break;
			next_slot = ws->hww_changed_slot[j];
			if (next_slot != first_slot + block_pages)
				break;
		} while (true);

		if (__builtin_mul_overflow(first_slot,
			(uint64_t)PAGE_SIZE, &rel) ||
		    __builtin_add_overflow(
			ws->hww_plan.hwp_image.hi_pages_offset, rel, &rel))
			return (EOVERFLOW);
		error = hibernate_snapshot_io_offset(s, rel,
		    block_pages * PAGE_SIZE, &off);
		if (error != 0)
			return (error);
		error = g_write_data(s->hws_ha->ha_cp, off, block,
		    block_pages * PAGE_SIZE);
		if (error != 0)
			return (error);
	}
	return (0);
}

static int
hibernate_snapshot_finalize_image(struct hibernate_snapshot_stream *s)
{
	int error;

	error = hibernate_snapshot_write_metadata(s);
	if (error != 0)
		return (error);
	return (hibernate_snapshot_write_changed(s));
}

/*
 * Write final metadata and retained changed pages through the exclusive
 * consumer after the thaw and before the final suspend.
 * The durability order is owned by hibernate_pending_publish().
 * The retained pages
 * are released on every path once streaming starts; exclusive access is left
 * to the caller.
 */
int
hibernate_image_write(struct hibernate_attempt *ha)
{
	struct hibernate_snapshot_stream stream;
	struct hibernate_marker pending;
	struct hibernate_snapshot_ctx *c;
	struct hibernate_writer_workspace *ws;
	sbintime_t t0;
	uint64_t image_length, image_offset, chunk, ms;
	bool committed;
	int error;

	c = hibernate_snapshot_current;
	if (ha == NULL || c == NULL || c->hsc_ha != ha)
		return (EINVAL);
	ws = c->hsc_ws;
	if (ws == NULL || c->hsc_res == NULL || ha->ha_cp == NULL ||
	    ha->ha_cp->ace < 1 || ha->ha_cp->provider == NULL ||
	    !ha->ha_dst_valid)
		return (EINVAL);
	if (!c->hsc_attempted || c->hsc_stats.hss_error != 0)
		return (EINVAL);
	image_length = ws->hww_plan.hwp_image.hi_image_length;
	if (image_length == 0 ||
	    ws->hww_plan.hwp_image.hi_destination_pages !=
		c->hsc_stats.hss_destination ||
	    ws->hww_io_capacity < 2 * DEV_BSIZE || ha->ha_cp_base < 0 ||
	    __builtin_add_overflow((uint64_t)ha->ha_cp_base,
		HIBERNATE_METADATA_SIZE, &image_offset))
		return (EINVAL);

	chunk = MIN((uint64_t)HIBERNATE_WRITE_CHUNK_MAX,
	    (uint64_t)ws->hww_io_capacity / 2);
	while ((chunk & (chunk - 1)) != 0)
		chunk &= chunk - 1;
	bzero(&stream, sizeof(stream));
	stream.hws_sectorsize = ha->ha_cp->provider->sectorsize;
	if (stream.hws_sectorsize == 0 || chunk < stream.hws_sectorsize ||
	    image_length % stream.hws_sectorsize != 0)
		return (EINVAL);
	stream.hws_ha = ha;
	stream.hws_ctx = c;
	stream.hws_ws = ws;
	stream.hws_pending = &pending;
	stream.hws_block = ws->hww_io_buffer;
	stream.hws_block_size = (size_t)chunk;

	bzero(&pending, sizeof(pending));
	pending.hm_magic = HIBERNATE_MARKER_MAGIC;
	pending.hm_version = HIBERNATE_MARKER_VERSION;
	pending.hm_state = HIBERNATE_MARKER_STATE_PENDING;
	pending.hm_image_offset = image_offset;
	pending.hm_image_length = image_length;
	pending.hm_crc32c = ws->hww_crc32c;

	t0 = sbinuptime();
	committed = false;
	error = hibernate_snapshot_finalize_image(&stream);
	if (error == 0)
		error = hibernate_pending_publish(ha, &pending, &committed);
	if (error == 0 && !committed)
		error = EIO;
	if (error != 0) {
		/* Leave no PENDING marker durable. */
		(void)hibernate_marker_clear(ha);
		(void)hibernate_marker_flush(ha);
		vm_phys_hibernate_release(c->hsc_res);
		return (error);
	}
	ws->hww_image_committed = true;
	ms = (uint64_t)((sbinuptime() - t0) / SBT_1MS);
	printf("hibernate: save: image written %ju bytes crc32c=0x%08x "
	       "in %ju ms\n",
	    (uintmax_t)image_length, ws->hww_crc32c, (uintmax_t)ms);
	printf("hibernate: save: PENDING\n");
	vm_phys_hibernate_release(c->hsc_res);
	return (0);
}

/*
 * Early arena derivation: normalize the firmware memory map,
 * exclude live ranges, and select the arena inside the eligible
 * runs below 4 GiB.
 */
/*
 * Early arena derivation state.  Early boot selects the transition
 * arena once, before the VM starts; the capacity record above is
 * filled by the selection and survives reset, so later refusals can
 * name the measured demand.  The scratch buffers are used only by
 * the serial early-boot derivation path; each active range is fully
 * written before it is read.
 */
static const char *g_hibernate_arena_refusal;
static char g_hibernate_arena_refusal_buf[160];

static vm_paddr_t hibernate_arena_endpoints[HIBERNATE_ARENA_INTERVAL_MAX * 2];
static struct hibernate_arena_interval
    hibernate_arena_sorted[HIBERNATE_ARENA_INTERVAL_MAX];
static struct hibernate_arena_interval
    hibernate_arena_excluded[HIBERNATE_ARENA_INTERVAL_MAX];

static int
hibernate_arena_interval_cmp(const struct hibernate_arena_interval *a,
    const struct hibernate_arena_interval *b)
{
	if (a->hai_start < b->hai_start)
		return (-1);
	if (a->hai_start > b->hai_start)
		return (1);
	if (a->hai_end < b->hai_end)
		return (-1);
	if (a->hai_end > b->hai_end)
		return (1);
	if (a->hai_class < b->hai_class)
		return (-1);
	if (a->hai_class > b->hai_class)
		return (1);
	return (0);
}

static enum hibernate_arena_interval_class
hibernate_arena_restrictive_class(enum hibernate_arena_interval_class left,
    enum hibernate_arena_interval_class right)
{
	return (left > right ? left : right);
}

int
hibernate_arena_normalize(const struct hibernate_arena_interval *input,
    size_t input_count, struct hibernate_arena_interval *output,
    size_t output_capacity, size_t *output_count)
{
	enum hibernate_arena_interval_class class;
	vm_paddr_t *endpoints;
	struct hibernate_arena_interval *sorted;
	size_t endpoint_count, i, j, n;
	bool covered;

	endpoints = hibernate_arena_endpoints;
	sorted = hibernate_arena_sorted;
	if (output_count == NULL)
		return (EINVAL);
	*output_count = 0;
	if (input == NULL || output == NULL || input_count == 0 ||
	    input_count > HIBERNATE_ARENA_INTERVAL_MAX)
		return (EINVAL);

	endpoint_count = input_count * 2;
	for (i = 0; i < input_count; i++) {
		if (input[i].hai_start >= input[i].hai_end ||
		    input[i].hai_class < HAIC_ELIGIBLE ||
		    input[i].hai_class > HAIC_INELIGIBLE_LIVE)
			return (EINVAL);
		sorted[i] = input[i];
		endpoints[i * 2] = input[i].hai_start;
		endpoints[i * 2 + 1] = input[i].hai_end;
	}
	for (i = 1; i < input_count; i++) {
		struct hibernate_arena_interval value;

		value = sorted[i];
		for (j = i; j > 0 &&
		    hibernate_arena_interval_cmp(&value, &sorted[j - 1]) < 0;
		    j--)
			sorted[j] = sorted[j - 1];
		sorted[j] = value;
	}
	for (i = 1; i < endpoint_count; i++) {
		vm_paddr_t value;

		value = endpoints[i];
		for (j = i; j > 0 && value < endpoints[j - 1]; j--)
			endpoints[j] = endpoints[j - 1];
		endpoints[j] = value;
	}
	for (i = 0, j = 0; i < endpoint_count; i++) {
		if (j == 0 || endpoints[i] != endpoints[j - 1])
			endpoints[j++] = endpoints[i];
	}
	endpoint_count = j;

	n = 0;
	for (i = 0; i + 1 < endpoint_count; i++) {
		if (endpoints[i] == endpoints[i + 1])
			continue;
		covered = false;
		class = HAIC_ELIGIBLE;
		for (j = 0; j < input_count; j++) {
			if (sorted[j].hai_start > endpoints[i] ||
			    sorted[j].hai_end < endpoints[i + 1])
				continue;
			if (!covered) {
				class = sorted[j].hai_class;
				covered = true;
			} else {
				class = hibernate_arena_restrictive_class(class,
				    sorted[j].hai_class);
			}
		}
		if (!covered)
			continue;
		if (n != 0 && output[n - 1].hai_end == endpoints[i] &&
		    output[n - 1].hai_class == class) {
			output[n - 1].hai_end = endpoints[i + 1];
			continue;
		}
		if (n == output_capacity)
			return (EOVERFLOW);
		output[n].hai_start = endpoints[i];
		output[n].hai_end = endpoints[i + 1];
		output[n].hai_class = class;
		n++;
	}
	*output_count = n;
	return (n == 0 ? EINVAL : 0);
}

int
hibernate_arena_exclude_live(struct hibernate_arena_interval *intervals,
    size_t *count, size_t capacity, vm_paddr_t start, vm_paddr_t end)
{
	struct hibernate_arena_interval *output;
	size_t i, n;

	output = hibernate_arena_excluded;
	if (intervals == NULL || count == NULL || start >= end ||
	    *count > capacity || capacity > HIBERNATE_ARENA_INTERVAL_MAX)
		return (EINVAL);
	n = 0;
	for (i = 0; i < *count; i++) {
		struct hibernate_arena_interval current;

		current = intervals[i];
		if (current.hai_start >= current.hai_end)
			return (EINVAL);
		if (current.hai_class != HAIC_ELIGIBLE ||
		    end <= current.hai_start || start >= current.hai_end) {
			if (n == capacity)
				return (EOVERFLOW);
			output[n++] = current;
			continue;
		}
		if (current.hai_start < start) {
			if (n == capacity)
				return (EOVERFLOW);
			output[n] = current;
			output[n++].hai_end = start;
		}
		if (end < current.hai_end) {
			if (n == capacity)
				return (EOVERFLOW);
			output[n] = current;
			output[n].hai_start = end;
			n++;
		}
	}
	__builtin_memcpy(intervals, output, n * sizeof(output[0]));
	*count = n;
	return (0);
}

/*
 * Select the arena for memory_bytes of dumpable memory.  The arena is one
 * run inside an eligible interval, clipped to
 * HIBERNATE_ARENA_PHYS_LIMIT, so the amount of memory a boot can hibernate
 * is bounded by its largest such run and by nothing else: ENOMEM reports
 * that no run holds the required arena, and E2BIG that a run does but
 * the policy bound forbids it.
 */
int
hibernate_arena_select(const struct hibernate_arena_interval *intervals,
    size_t count, uint64_t policy_bound, uint64_t memory_bytes, vm_paddr_t *pa,
    vm_size_t *size)
{
	struct hibernate_arena_sizing sizing;
	vm_paddr_t best_start, best_end, candidate, candidate_end, end;
	size_t i;
	int error;

	__builtin_memset(&g_hibernate_arena_capacity, 0,
	    sizeof(g_hibernate_arena_capacity));
	if (intervals == NULL || count == 0 || pa == NULL || size == NULL)
		return (EINVAL);
	*pa = 0;
	*size = 0;
	if (policy_bound == 0 ||
	    (policy_bound & (HIBERNATE_ARENA_ALIGNMENT - 1)) != 0 ||
	    policy_bound > HIBERNATE_ARENA_PHYS_LIMIT)
		return (EINVAL);
	error = hibernate_arena_required(memory_bytes, &sizing);
	if (error != 0)
		return (error);
	g_hibernate_arena_capacity.hac_required = sizing.has_required;
	g_hibernate_arena_capacity.hac_policy = policy_bound;
	g_hibernate_arena_capacity.hac_memory = memory_bytes;

	best_start = 0;
	best_end = 0;
	for (i = 0; i < count; i++) {
		if (intervals[i].hai_start >= intervals[i].hai_end)
			return (EINVAL);
		if (intervals[i].hai_class != HAIC_ELIGIBLE)
			continue;
		end = intervals[i].hai_end;
		if (end > HIBERNATE_ARENA_PHYS_LIMIT)
			end = HIBERNATE_ARENA_PHYS_LIMIT;
		/*
		 * Anchor to the low aligned edge, not the boot-variable high
		 * edge.  EFI loader allocations can move an interval's upper
		 * endpoint between otherwise identical boots; the low edge is
		 * the stable platform boundary.  Select the lowest valid
		 * candidate, with the interval end as a deterministic
		 * tie-break.
		 */
		if (__builtin_add_overflow(intervals[i].hai_start,
			HIBERNATE_ARENA_ALIGNMENT - 1, &candidate))
			continue;
		candidate &= ~(HIBERNATE_ARENA_ALIGNMENT - 1);
		if (candidate < intervals[i].hai_start ||
		    candidate >= end)
			continue;
		if (end - candidate >
		    g_hibernate_arena_capacity.hac_largest_run)
			g_hibernate_arena_capacity.hac_largest_run =
			    end - candidate;
		if (__builtin_add_overflow(candidate, sizing.has_required,
			&candidate_end) ||
		    candidate_end > end)
			continue;
		if (best_end == 0 || candidate < best_start ||
		    (candidate == best_start &&
			end > best_end)) {
			best_start = candidate;
			best_end = end;
		}
	}
	if (best_end == 0)
		return (ENOMEM);
	if (sizing.has_required > policy_bound)
		return (E2BIG);
	*pa = best_start;
	*size = (vm_size_t)sizing.has_required;
	return (0);
}

/*
 * Record why early derivation produced no arena, from the error of
 * hibernate_arena_select() and the capacity it measured, so that later
 * save and resume refusals name the cause and its arithmetic.  The
 * capacity record belongs to the selection and survives
 * hibernate_arena_reset().
 */
void
hibernate_arena_unavailable(int error)
{
	const struct hibernate_arena_capacity *hac;

	hac = &g_hibernate_arena_capacity;
	g_hibernate_arena_refusal = NULL;
	if (hac->hac_required == 0)
		return;
	if (error == ENOMEM)
		snprintf(g_hibernate_arena_refusal_buf,
		    sizeof(g_hibernate_arena_refusal_buf),
		    "transition arena capacity exceeded (required %ju bytes, "
		    "largest eligible run %ju bytes, ram %ju)",
		    (uintmax_t)hac->hac_required,
		    (uintmax_t)hac->hac_largest_run,
		    (uintmax_t)hac->hac_memory);
	else if (error == E2BIG)
		snprintf(g_hibernate_arena_refusal_buf,
		    sizeof(g_hibernate_arena_refusal_buf),
		    "transition arena policy exceeded (required %ju bytes, "
		    "debug.hibernate.arena_size %ju bytes, ram %ju)",
		    (uintmax_t)hac->hac_required, (uintmax_t)hac->hac_policy,
		    (uintmax_t)hac->hac_memory);
	else
		return;
	g_hibernate_arena_refusal = g_hibernate_arena_refusal_buf;
}

const char *
hibernate_arena_refusal(void)
{
	if (g_hibernate_arena_refusal != NULL)
		return (g_hibernate_arena_refusal);
	return ("transition arena unavailable");
}

/*
 * Arena reservation and claiming: the selected arena is
 * reserved out of the published memory maps at early boot and
 * claimed for an attempt by the save/restore paths.
 */

static struct hibernate_early_arena g_hibernate_early_arena;
static struct hibernate_attempt *g_hibernate_arena_owner;

void
hibernate_arena_reset(void)
{
	__builtin_memset(&g_hibernate_early_arena, 0,
	    sizeof(g_hibernate_early_arena));
	g_hibernate_arena_owner = NULL;
	g_hibernate_arena_refusal = NULL;
}

int
hibernate_arena_reserve(vm_paddr_t pa, vm_size_t size)
{
	vm_paddr_t end;

	if (size == 0 || (pa & (HIBERNATE_ARENA_ALIGNMENT - 1)) != 0 ||
	    ((uint64_t)size & (HIBERNATE_ARENA_ALIGNMENT - 1)) != 0)
		return (EINVAL);
	if (__builtin_add_overflow(pa, size, &end))
		return (EOVERFLOW);
	if (end > HIBERNATE_ARENA_PHYS_LIMIT)
		return (EINVAL);
	if (g_hibernate_early_arena.hea_valid) {
		if (!g_hibernate_early_arena.hea_claimed &&
		    g_hibernate_early_arena.hea_start == pa &&
		    g_hibernate_early_arena.hea_size == size)
			return (0);
		return (EBUSY);
	}
	g_hibernate_early_arena.hea_start = pa;
	g_hibernate_early_arena.hea_size = size;
	g_hibernate_early_arena.hea_claimed = false;
	g_hibernate_early_arena.hea_valid = true;
	return (0);
}

/*
 * int hibernate_arena_sample_pages: sample the published early arena size
 * before any resume attempt claims it.
 */
int
hibernate_arena_sample_pages(uint64_t *pages_out)
{
	if (pages_out == NULL || !g_hibernate_early_arena.hea_valid ||
	    g_hibernate_early_arena.hea_size == 0)
		return (EINVAL);
	*pages_out = (uint64_t)g_hibernate_early_arena.hea_size / HIB_PAGE_SIZE;
	return (0);
}

int
hibernate_arena_claim(struct hibernate_attempt *ha)
{
	if (ha == NULL)
		return (EINVAL);
	if (!g_hibernate_early_arena.hea_valid)
		return (EINVAL);
	if (ha->ha_arena_start != 0 || ha->ha_arena_size != 0) {
		if (g_hibernate_early_arena.hea_claimed &&
		    g_hibernate_arena_owner == ha &&
		    ha->ha_arena_start == g_hibernate_early_arena.hea_start &&
		    ha->ha_arena_size == g_hibernate_early_arena.hea_size)
			return (0);
		return (EINVAL);
	}
	if (g_hibernate_early_arena.hea_claimed)
		return (EBUSY);
	ha->ha_arena_start = g_hibernate_early_arena.hea_start;
	ha->ha_arena_size = g_hibernate_early_arena.hea_size;
	g_hibernate_arena_owner = ha;
	g_hibernate_early_arena.hea_claimed = true;
	return (0);
}

void
hibernate_arena_release(struct hibernate_attempt *ha)
{
	if (ha == NULL || !g_hibernate_early_arena.hea_valid ||
	    !g_hibernate_early_arena.hea_claimed)
		return;
	if (g_hibernate_arena_owner != ha ||
	    ha->ha_arena_start != g_hibernate_early_arena.hea_start ||
	    ha->ha_arena_size != g_hibernate_early_arena.hea_size)
		return;
	ha->ha_arena_start = 0;
	ha->ha_arena_size = 0;
	g_hibernate_arena_owner = NULL;
	g_hibernate_early_arena.hea_claimed = false;
}

/*
 * Snapshot planning: fix the destination run table from the
 * live memory state, verify it against the published predicate
 * view, and check that restore staging fits alongside it.
 */
/*
 * hibernate_footprint_effective: return the effective restore-kernel
 * footprint budget in pages.  Valid only when hibernate_footprint_check()
 * returns 0.
 */
static u_long
hibernate_footprint_effective(void)
{
	return (hibernate_restore_footprint_effective);
}

static int
hib_vm_paddr_cmp(const void *a, const void *b)
{
	vm_paddr_t pa, pb;

	pa = *(const vm_paddr_t *)a;
	pb = *(const vm_paddr_t *)b;
	if (pa < pb)
		return (-1);
	if (pa > pb)
		return (1);
	return (0);
}
static bool
hib_live_segments_contained(struct hibernate_attempt *ha,
    const vm_paddr_t *pairs, size_t pair_entries)
{
	vm_paddr_t last_end, seg_end, seg_start;
	int segind;

	last_end = 0;
	for (segind = 0; segind < vm_phys_nsegs; segind++) {
		seg_start = vm_phys_segs[segind].start;
		seg_end = vm_phys_segs[segind].end;
		if (seg_start >= seg_end ||
		    (segind != 0 && seg_start < last_end))
			return (false);
		if (!hibernate_pa_pairs_contains(pairs, pair_entries, seg_start,
			seg_end)) {
			ha->ha_dump_subset_refused = true;
			ha->ha_dump_subset_start = seg_start;
			ha->ha_dump_subset_end = seg_end;
			return (false);
		}
		last_end = seg_end;
	}
	return (true);
}

/*
 * hibernate_writer_runs_build: construct the destination run table.
 *
 * Single forward merge pass: dump_avail[] pairs are walked in increasing
 * physical-address order; the locked FREE reservation is pre-sorted into
 * free_scratch and consumed with one monotonic cursor.  A destination page
 * continues the open run only when it is exactly one page above the previous
 * destination page, so a run closes at every FREE/arena exclusion and every
 * true gap, but spans adjacent dump_avail[] pairs transparently.
 */
static int
hibernate_writer_runs_build(struct hibernate_attempt *ha,
    const struct vm_phys_reservation *res, vm_paddr_t *free_scratch,
    size_t free_scratch_capacity, vm_paddr_t *intervals,
    size_t intervals_capacity,
    size_t *run_count_out)
{
	vm_paddr_t arena_end, pa;
	vm_paddr_t run_start, prev_dest_pa;
	uint64_t run_pages, run_bytes;
	size_t free_idx, count, i, pair_idx;
	bool run_open;

	if (ha != NULL) {
		ha->ha_dump_subset_refused = false;
		ha->ha_dump_subset_start = 0;
		ha->ha_dump_subset_end = 0;
	}
	if (run_count_out == NULL)
		return (EINVAL);
	*run_count_out = 0;

	if (ha == NULL || res == NULL || intervals == NULL ||
	    intervals_capacity == 0)
		return (EINVAL);
	if (res->vr_count != 0 && free_scratch == NULL)
		return (EINVAL);
	if (res->vr_count > free_scratch_capacity)
		return (EINVAL);
	if (ha->ha_arena_size != 0 &&
	    __builtin_add_overflow(ha->ha_arena_start, ha->ha_arena_size,
		&arena_end))
		return (EOVERFLOW);
	if (ha->ha_arena_size == 0)
		arena_end = 0;
	if (!hibernate_pa_pairs_valid(dump_avail, PHYS_AVAIL_COUNT))
		return (EINVAL);

	if (!hib_live_segments_contained(ha, dump_avail, PHYS_AVAIL_COUNT))
		return (EINVAL);

	for (i = 0; i < res->vr_count; i++)
		free_scratch[i] = VM_PAGE_TO_PHYS(res->vr_pages[i].vrp_page);
	if (res->vr_count > 1)
		qsort(free_scratch, res->vr_count, sizeof(free_scratch[0]),
		    hib_vm_paddr_cmp);

	count = 0;
	free_idx = 0;
	run_open = false;
	run_start = 0;
	run_pages = 0;
	prev_dest_pa = 0;

#define HIB_RUN_CLOSE()							\
	do {								\
		if (__builtin_mul_overflow(run_pages,			\
			(uint64_t)HIB_PAGE_SIZE, &run_bytes))		\
			return (EOVERFLOW);				\
		if (count >= intervals_capacity)			\
			return (E2BIG);					\
		intervals[count * 2] = run_start;			\
		if (__builtin_add_overflow(run_start, run_bytes,	\
		    &intervals[count * 2 + 1]))				\
			return (EOVERFLOW);				\
		count++;						\
	} while (0)

	for (pair_idx = 0; dump_avail[pair_idx + 1] != 0; pair_idx += 2) {
		for (pa = dump_avail[pair_idx]; pa < dump_avail[pair_idx + 1];
		    pa += HIB_PAGE_SIZE) {
			bool excluded;

			while (free_idx < res->vr_count &&
			    free_scratch[free_idx] < pa)
				free_idx++;
			excluded = (free_idx < res->vr_count &&
			    free_scratch[free_idx] == pa);
			if (excluded)
				free_idx++;
			if (!excluded && arena_end != 0 &&
			    pa >= ha->ha_arena_start && pa < arena_end)
				excluded = true;

			if (excluded) {
				if (run_open) {
					HIB_RUN_CLOSE();
					run_open = false;
				}
				continue;
			}

			if (run_open && pa == prev_dest_pa + HIB_PAGE_SIZE) {
				run_pages++;
			} else {
				if (run_open)
					HIB_RUN_CLOSE();
				run_open = true;
				run_start = pa;
				run_pages = 1;
			}
			prev_dest_pa = pa;
		}
	}

	if (run_open)
		HIB_RUN_CLOSE();

#undef HIB_RUN_CLOSE

	*run_count_out = count;
	return (0);
}

/*
 * hibernate_writer_runs_verify: publish-then-verify gate.
 *
 * The caller publishes the just-built run-derived destination view first.
 * This function then walks every published page in dump_avail[] exactly once
 * and requires hibernate_dst_page_agrees() to match the independently
 * recomputed FREE/arena classification.  Malformed pairs or any disagreement
 * invalidate the published view and refuse the image.
 */
static int
hibernate_writer_runs_verify(struct hibernate_attempt *ha,
    const struct vm_phys_reservation *res, vm_paddr_t *free_scratch,
    size_t free_scratch_capacity)
{
	vm_paddr_t arena_end, pa;
	size_t free_idx, i, pair_idx;

	if (ha == NULL)
		return (EINVAL);
	if (res == NULL || !ha->ha_dst_valid ||
	    (res->vr_count != 0 && free_scratch == NULL) ||
	    res->vr_count > free_scratch_capacity) {
		ha->ha_dst_valid = false;
		return (EINVAL);
	}
	if (ha->ha_arena_size != 0 &&
	    __builtin_add_overflow(ha->ha_arena_start, ha->ha_arena_size,
		&arena_end)) {
		ha->ha_dst_valid = false;
		return (EOVERFLOW);
	}
	if (ha->ha_arena_size == 0)
		arena_end = 0;
	if (!hibernate_pa_pairs_valid(dump_avail, PHYS_AVAIL_COUNT)) {
		ha->ha_dst_valid = false;
		return (EINVAL);
	}

	/*
	 * Re-sort a fresh copy of the FREE set into the caller-owned scratch
	 * buffer so verification does not rely on contents left by the builder.
	 */
	for (i = 0; i < res->vr_count; i++)
		free_scratch[i] = VM_PAGE_TO_PHYS(res->vr_pages[i].vrp_page);
	if (res->vr_count > 1)
		qsort(free_scratch, res->vr_count, sizeof(free_scratch[0]),
		    hib_vm_paddr_cmp);

	free_idx = 0;
	for (pair_idx = 0; dump_avail[pair_idx + 1] != 0; pair_idx += 2) {
		for (pa = dump_avail[pair_idx]; pa < dump_avail[pair_idx + 1];
		    pa += HIB_PAGE_SIZE) {
			if (!hibernate_dst_page_agrees(ha->ha_dst_intervals,
		    ha->ha_dst_count, free_scratch,
				res->vr_count, &free_idx, ha->ha_arena_start,
				arena_end, pa)) {
				ha->ha_dst_valid = false;
				return (EINVAL);
			}
		}
	}

	return (0);
}

static int
hibernate_snapshot_plan(struct hibernate_snapshot_ctx *c, uint64_t *dp)
{
	struct hibernate_xsave_terminal terminal;
	struct hibernate_writer_workspace *ws;
	struct hibernate_attempt *ha;
	struct vm_phys_reservation *res;
	struct hibernate_writer_plan *plan;
	uint64_t destination_bytes, destination_pages, image_length;
	uint64_t payload_start, physmem_bytes, runs_bytes, runs_end;
	uint64_t runs_offset, pages_offset, xsave_end;
	size_t run_count, i;
	register_t cr0;
	int error;

	ha = c->hsc_ha;
	res = c->hsc_res;
	ws = c->hsc_ws;

	cr0 = rcr0();
	fpu_enable();
	error = hibernate_amd64_xsave_collect(ws->hww_xsave,
	    ws->hww_xsave_capacity, &terminal);
	load_cr0(cr0);
	if (error != 0)
		return (error);
	*ws->hww_xsave_terminal = terminal;

	error = hibernate_writer_runs_build(ha, res, ws->hww_free_scratch,
	    ws->hww_free_scratch_capacity, ws->hww_destination_intervals,
	    ws->hww_destination_capacity, &run_count);
	if (error != 0)
		return (error);
	if (run_count == 0 || run_count > ws->hww_destination_capacity)
		return (E2BIG);

	payload_start = 3 * HIB_PAGE_SIZE;
	if (__builtin_add_overflow(payload_start, terminal.hxt_length,
		&xsave_end))
		return (EOVERFLOW);
	error = hibernate_align_up_checked(xsave_end, HIB_PAGE_SIZE, &runs_offset);
	if (error != 0)
		return (error);
	if (__builtin_mul_overflow((uint64_t)run_count, UINT64_C(16),
		&runs_bytes) ||
	    __builtin_add_overflow(runs_offset, runs_bytes, &runs_end))
		return (EOVERFLOW);
	error = hibernate_align_up_checked(runs_end, HIB_PAGE_SIZE, &pages_offset);
	if (error != 0)
		return (error);

	destination_pages = 0;
	for (i = 0; i < run_count; i++) {
		if (__builtin_add_overflow(destination_pages,
			(ws->hww_destination_intervals[i * 2 + 1] -
			ws->hww_destination_intervals[i * 2]) /
			HIB_PAGE_SIZE, &destination_pages))
			return (EOVERFLOW);
	}
	if (__builtin_mul_overflow(destination_pages,
		(uint64_t)HIB_PAGE_SIZE, &destination_bytes) ||
	    __builtin_add_overflow(pages_offset, destination_bytes,
		&image_length))
		return (EOVERFLOW);

	bzero(&ws->hww_cb, sizeof(ws->hww_cb));
	ws->hww_cb.hc_magic = HIBERNATE_MARKER_MAGIC;
	ws->hww_cb.hc_version = HCB_VERSION;
	ws->hww_cb.hc_encoded_size = HIBERNATE_CB_ENCODED_SIZE;
	ws->hww_cb.hc_page_size = HIB_PAGE_SIZE;
	error = hibernate_pa_pairs_bytes(dump_avail, PHYS_AVAIL_COUNT,
	    &physmem_bytes);
	if (error != 0)
		return (error);
	ws->hww_cb.hc_physmem_bytes = physmem_bytes;
	ws->hww_cb.hc_image_length = image_length;
	ws->hww_cb.hc_source_vector_bytes = destination_pages *
	    sizeof(uint64_t);
	ws->hww_cb.hc_arena_start = ha->ha_arena_start;
	ws->hww_cb.hc_arena_size = ha->ha_arena_size;
	ws->hww_cb.hc_facs_hardware_signature =
	    c->hsc_hcb->hc_hardware_signature;
	ws->hww_cb.hc_restore_footprint_pages = hibernate_footprint_effective();
	ws->hww_cb.hc_copy_list_bound = destination_pages;
	ws->hww_cb.hc_landing_va = (uint64_t)(uintptr_t)
	    hibernate_restore_kernel;
	ws->hww_cb.hc_landing_pa = (vm_paddr_t)pmap_kextract(
	    (vm_offset_t)hibernate_restore_kernel);
	if (ws->hww_cb.hc_landing_va == 0 || ws->hww_cb.hc_landing_pa == 0 ||
	    (ws->hww_cb.hc_landing_va & (HIB_PAGE_SIZE - 1)) != 0 ||
	    (ws->hww_cb.hc_landing_pa & (HIB_PAGE_SIZE - 1)) != 0)
		return (EINVAL);
	ws->hww_cb.hc_pci_function_count = c->hsc_pci_function_count;
	ws->hww_cb.hc_pci_inventory_crc32c = c->hsc_pci_inventory_crc32c;

	plan = &ws->hww_plan;
	bzero(plan, sizeof(*plan));
	plan->hwp_prefix = ws->hww_prefix;
	plan->hwp_prefix_capacity = ws->hww_prefix_capacity;
	plan->hwp_destination_intervals = ws->hww_destination_intervals;
	plan->hwp_destination_count = run_count;
	plan->hwp_image.hi_destination_pages = destination_pages;
	plan->hwp_image.hi_destination_bytes = destination_bytes;
	plan->hwp_image.hi_xsave_offset = payload_start;
	plan->hwp_image.hi_xsave_length = terminal.hxt_length;
	plan->hwp_image.hi_runs_offset = runs_offset;
	plan->hwp_image.hi_runs_length = runs_bytes;
	plan->hwp_image.hi_pages_offset = pages_offset;
	plan->hwp_image.hi_pages_length = destination_bytes;
	plan->hwp_image.hi_image_length = image_length;

	ha->ha_dst_intervals = ws->hww_destination_intervals;
	ha->ha_dst_count = run_count;
	atomic_thread_fence_rel();
	ha->ha_dst_valid = true;
	error = hibernate_writer_runs_verify(ha, res, ws->hww_free_scratch,
	    ws->hww_free_scratch_capacity);
	if (error != 0)
		return (error);

	*dp = destination_pages;
	return (0);
}

/*
 * Capacity inputs: D is the assembled plan's exact destination page count;
 * arena_pages is the real published arena, page aligned and checked.
 * Changed-page staging is bounded later by the S3 compare-and-retain pass.
 */
static int
hibernate_snapshot_capacity(struct hibernate_snapshot_ctx *c, uint64_t d)
{
	struct hibernate_capacity_budget budget;
	struct hibernate_capacity_result result;
	vm_paddr_t maxpa;
	uint64_t arena_bytes, dumpable_bytes, table_pages;
	size_t i;
	int error;

	arena_bytes = c->hsc_ha->ha_arena_size;
	if (arena_bytes == 0 || (arena_bytes & PAGE_MASK) != 0)
		return (EINVAL);
	error = hibernate_pa_pairs_bytes(dump_avail, PHYS_AVAIL_COUNT,
	    &dumpable_bytes);
	if (error != 0)
		return (error);
	maxpa = 0;
	for (i = 0; i < PHYS_AVAIL_COUNT && dump_avail[i + 1] != 0; i += 2)
		if (dump_avail[i + 1] > maxpa)
			maxpa = dump_avail[i + 1];
	error = hibernate_table_page_bound(dumpable_bytes, maxpa, d,
	    c->hsc_ws->hww_plan.hwp_destination_count, &table_pages);
	if (error != 0)
		return (error);

	budget.physmem_pages = (uint64_t)physmem;
	budget.arena_pages = arena_bytes >> PAGE_SHIFT;
	budget.destination_union_pages = d;
	budget.restore_kernel_footprint_budget = (uint64_t)
	    hibernate_footprint_effective();
	budget.transition_table_pages = table_pages;
	c->hsc_stats.hss_footprint = budget.restore_kernel_footprint_budget;
	c->hsc_stats.hss_tables = table_pages;
	c->hsc_stats.hss_physmem = budget.physmem_pages;
	error = hibernate_capacity_check(&budget, &result);
	KFAIL_POINT_ERROR(DEBUG_FP, hibernate_save_capacity, error);
	if (error != 0) {
		if (error == ENOMEM) {
			c->hsc_stats.hss_shortfall = result.shortfall_pages;
			c->hsc_stats.hss_refusal =
			    HIB_SNAPSHOT_REFUSAL_RESTORE_STAGING;
		}
		return (error);
	}
	return (0);
}

/*
 * Write-ahead: publish the attempt, reserve the FREE set
 * above the domain margins, fix and verify the plan, admit it
 * against capacity, clear any stale marker durably, and stream
 * every destination page to its image offset, digesting it for
 * the changed-page comparison at the sleep point.
 */
/*
 * Build the vm_phys reservation view from the attempt's validated
 * destination intervals and arena tuple.  vm_phys reads only these
 * fields; the view keeps the VM layer free of hibernate types.
 */
static void
hibernate_vm_view_build(struct hibernate_attempt *ha,
    struct vm_phys_hibernate_view *view)
{

	view->arena_start = ha->ha_arena_start;
	view->arena_size = ha->ha_arena_size;
	view->dst_intervals = ha->ha_dst_intervals;
	view->dst_count = ha->ha_dst_count;
	view->dst_valid = ha->ha_dst_valid;
}

static int
hibernate_snapshot_write_ahead(struct hibernate_snapshot_ctx *c, uint64_t d)
{
	struct hibernate_writer_workspace *ws;
	struct hibernate_attempt *ha;
	const uint8_t *page;
	uint8_t *block;
	sbintime_t t0;
	uint64_t block_first, j, k, ms, npages, pages_offset, rel;
	size_t block_pages, i, max_pages;
	off_t off;
	int error, force_changed;

	ha = c->hsc_ha;
	ws = c->hsc_ws;
	force_changed = 0;
	KFAIL_POINT_ERROR(DEBUG_FP, hibernate_digest_force_changed,
	    force_changed);
	ws->hww_digest_force_changed = force_changed != 0;
	if (ha->ha_cp == NULL || ha->ha_cp->provider == NULL ||
	    ha->ha_cp->ace < 1 || ha->ha_cp_base < 0 ||
	    ws->hww_io_buffer == NULL || ws->hww_io_capacity < PAGE_SIZE)
		return (EINVAL);
	max_pages = MIN((size_t)(HIBERNATE_WRITE_CHUNK_MAX / PAGE_SIZE),
	    ws->hww_io_capacity / PAGE_SIZE);
	if (max_pages == 0)
		return (EINVAL);

	block = ws->hww_io_buffer;
	pages_offset = ws->hww_plan.hwp_image.hi_pages_offset;
	k = 0;
	block_first = 0;
	block_pages = 0;
	t0 = sbinuptime();
	for (i = 0; i < ws->hww_plan.hwp_destination_count; i++) {
		npages = (ws->hww_destination_intervals[i * 2 + 1] -
		    ws->hww_destination_intervals[i * 2]) >> PAGE_SHIFT;
		for (j = 0; j < npages; j++, k++) {
			page = PHYS_TO_DMAP(
			    ws->hww_destination_intervals[i * 2] +
			    (j << PAGE_SHIFT));
			memcpy(block + block_pages * PAGE_SIZE, page, PAGE_SIZE);
			ws->hww_digest[k] = hibernate_snapshot_digest(
			    block + block_pages * PAGE_SIZE, ws->hww_seed0,
			    ws->hww_seed1);
			block_pages++;
			if (block_pages != max_pages && k + 1 != d)
				continue;
			if (__builtin_mul_overflow(block_first,
				(uint64_t)PAGE_SIZE, &rel) ||
			    __builtin_add_overflow(pages_offset, rel, &rel) ||
			    __builtin_add_overflow(HIBERNATE_METADATA_SIZE,
				rel, &rel) ||
			    rel > (uint64_t)OFF_MAX)
				return (EOVERFLOW);
			if (rel > ha->ha_provider_size ||
			    block_pages * PAGE_SIZE >
				ha->ha_provider_size - rel)
				return (ENOSPC);
			off = (off_t)rel;
			error = 0;
			KFAIL_POINT_ERROR(DEBUG_FP, hibernate_write_ahead,
			    error);
			if (error == 0)
				error = g_write_data(ha->ha_cp, off, block,
				    block_pages * PAGE_SIZE);
			if (error != 0)
				return (error);
			block_first = k + 1;
			block_pages = 0;
		}
	}
	if (k != d || block_pages != 0)
		return (EINVAL);
	ws->hww_wrote_ahead_pages = k;
	ms = (uint64_t)((sbinuptime() - t0) / SBT_1MS);
	printf("hibernate: save: wrote ahead %ju pages in %ju ms, "
	    "reserved %lu, free %lu\n", (uintmax_t)k, (uintmax_t)ms,
	    c->hsc_res->vr_count, (u_long)vm_free_count());
	return (0);
}

/*
 * Project the destination and transition-table budget using the same buddy
 * capture law as vm_phys_hibernate_reserve_all().  *gap is the number of
 * pages the domains still need before capture starts counting new ones.
 * Actual capture, D construction, and capacity admission remain
 * authoritative.
 */
static int
hibernate_snapshot_reclaim_budget(struct hibernate_snapshot_ctx *c,
    struct hibernate_capacity_budget *budget, uint64_t *gap)
{
	u_long domain_pages[MAXMEMDOM], free_pages;
	vm_paddr_t maxpa;
	uint64_t arena, captured, dumpable, runs, tables;
	size_t i;
	int domain, error;

	error = hibernate_pa_pairs_bytes(dump_avail, PHYS_AVAIL_COUNT, &dumpable);
	if (error != 0)
		return (error);
	error = vm_phys_hibernate_free_pages(domain_pages, nitems(domain_pages),
	    &free_pages);
	if (error != 0)
		return (error);
	arena = c->hsc_ha->ha_arena_size;
	if (arena == 0 || (arena & PAGE_MASK) != 0)
		return (EINVAL);
	captured = 0;
	*gap = 0;
	for (domain = 0; domain < vm_ndomains; domain++) {
		uint64_t count, margin;

		count = MIN((uint64_t)VM_DOMAIN(domain)->vmd_free_count,
		    (uint64_t)domain_pages[domain]);
		if (__builtin_mul_overflow((uint64_t)
			VM_DOMAIN(domain)->vmd_free_target, 2, &margin) ||
		    __builtin_add_overflow(captured,
			count > margin ? count - margin : 0, &captured) ||
		    __builtin_add_overflow(*gap,
			margin > count ? margin - count : 0, gap))
			return (EOVERFLOW);
	}
	dumpable >>= PAGE_SHIFT;
	arena >>= PAGE_SHIFT;
	if (__builtin_add_overflow(arena, captured, &runs))
		return (EOVERFLOW);
	if (runs > dumpable)
		return (ENOSPC);
	budget->destination_union_pages = dumpable - runs;
	if (__builtin_add_overflow(captured, PHYS_AVAIL_COUNT / 2, &runs) ||
	    __builtin_add_overflow(runs, 1, &runs))
		return (EOVERFLOW);
	runs = MIN(runs,
	    (uint64_t)c->hsc_ws->hww_destination_capacity);
	maxpa = 0;
	for (i = 0; i < PHYS_AVAIL_COUNT && dump_avail[i + 1] != 0; i += 2)
		maxpa = MAX(maxpa, dump_avail[i + 1]);
	error = hibernate_table_page_bound(dumpable << PAGE_SHIFT, maxpa,
	    budget->destination_union_pages, runs, &tables);
	if (error != 0)
		return (error);
	budget->physmem_pages = physmem;
	budget->arena_pages = arena;
	budget->restore_kernel_footprint_budget =
	    hibernate_footprint_effective();
	budget->transition_table_pages = tables;
	return (0);
}

/*
 * Publish and prepare the fixed destination plan before device suspend.
 *
 * The caller holds bus_topo_lock() (Giant), but this path invokes no device
 * method.  Reservation, VM scan, arithmetic admission and marker I/O have no
 * device-tree interaction; no additional mutex is held across GEOM I/O or
 * sleep, and no lock is carried across a device method.
 */
int
hibernate_snapshot_prepare_write_ahead(void)
{
	struct hibernate_capacity_budget budget;
#if VM_NRESERVLEVEL > 0
	struct vm_reserv_reclaim_result rr;
#endif
	struct hibernate_snapshot_ctx *c;
	struct hibernate_writer_workspace *ws;
	struct vm_phys_hibernate_shortfall shortfall;
	struct vm_phys_hibernate_view view;
	struct vm_phys_reservation *res;
	sbintime_t reclaim_start;
	uint64_t d, gap, image_end, margin, rshort, target;
	uint64_t broken, exposed, scanned, skipped;
	int error;

	c = hibernate_snapshot_current;
	if (c == NULL)
		return (ENXIO);
	res = c->hsc_res;
	ws = c->hsc_ws;
	d = 0;
	bzero(&shortfall, sizeof(shortfall));

	c->hsc_stats.hss_prepare_stage = HIB_SNAPSHOT_PREPARE_PUBLISH;
	c->hsc_stats.hss_prepare_stage = HIB_SNAPSHOT_PREPARE_RECLAIM;
	reclaim_start = sbinuptime();
	margin = rshort = target = 0;
	broken = exposed = scanned = skipped = 0;
	error = hibernate_snapshot_reclaim_budget(c, &budget, &gap);
	if (error == 0)
		error = hibernate_reclaim_target(&budget,
		    UINT64_C(1) << VM_LEVEL_0_ORDER, gap, &rshort, &target);
	if (error == 0 && target > ULONG_MAX)
		error = EOVERFLOW;
	if (error == 0 && target != 0)
		margin = target - rshort;
#if VM_NRESERVLEVEL > 0
	if (error == 0) {
		error = vm_reserv_reclaim_partial((u_long)target, &rr);
		broken = rr.broken;
		exposed = rr.exposed;
		scanned = rr.scanned;
		skipped = rr.skipped;
	}
#endif
	printf("hibernate: reserv reclaim: requested %ju, exposed %ju, "
	    "scanned %ju, broken %ju, skipped %ju, short %ju, margin %ju, "
	    "elapsed %ju ms\n", (uintmax_t)target, (uintmax_t)exposed,
	    (uintmax_t)scanned, (uintmax_t)broken, (uintmax_t)skipped,
	    (uintmax_t)rshort, (uintmax_t)margin,
	    (uintmax_t)((sbinuptime() - reclaim_start) / SBT_1MS));
	if (error != 0)
		goto done;
	c->hsc_stats.hss_prepare_stage = HIB_SNAPSHOT_PREPARE_RESERVE;
	hibernate_vm_view_build(c->hsc_ha, &view);
	error = vm_phys_hibernate_reserve_all(&view, res, &shortfall);
	if (error != 0) {
		if (error == ENOSPC && shortfall.vhs_want != 0) {
			c->hsc_stats.hss_refusal =
			    HIB_SNAPSHOT_REFUSAL_RESERVATION_SHORT;
			c->hsc_stats.hss_reservation_domain =
			    shortfall.vhs_domain;
			c->hsc_stats.hss_reservation_free = shortfall.vhs_free;
			c->hsc_stats.hss_reservation_margin =
			    shortfall.vhs_margin;
			c->hsc_stats.hss_reservation_want = shortfall.vhs_want;
			c->hsc_stats.hss_reservation_captured =
			    shortfall.vhs_captured;
		}
		goto done;
	}
	c->hsc_stats.hss_prepare_stage = HIB_SNAPSHOT_PREPARE_PLAN;
	error = hibernate_snapshot_plan(c, &d);
	if (error != 0)
		goto done;
	c->hsc_stats.hss_prepare_stage = HIB_SNAPSHOT_PREPARE_ADMISSION;
	error = hibernate_snapshot_capacity(c, d);
	if (error != 0)
		goto done;
	c->hsc_stats.hss_prepare_stage = HIB_SNAPSHOT_PREPARE_PROVIDER;
	if (__builtin_add_overflow(HIBERNATE_METADATA_SIZE,
		ws->hww_cb.hc_image_length, &image_end))
		error = EOVERFLOW;
	else if (image_end > c->hsc_ha->ha_provider_size) {
		c->hsc_stats.hss_refusal =
		    HIB_SNAPSHOT_REFUSAL_PROVIDER_CAPACITY;
		error = ENOSPC;
	}
	if (error != 0)
		goto done;
	ws->hww_pdwakeups_baseline = counter_u64_fetch(vm_cnt.v_pdwakeups);
	c->hsc_stats.hss_prepare_stage = HIB_SNAPSHOT_PREPARE_MARKER_CLEAR;
	error = hibernate_marker_clear_flush(c->hsc_ha);
	if (error != 0)
		goto done;
	c->hsc_stats.hss_prepare_stage = HIB_SNAPSHOT_PREPARE_WRITE_AHEAD;
	error = hibernate_snapshot_write_ahead(c, d);

done:
	c->hsc_stats.hss_reserved = res->vr_count;
	c->hsc_stats.hss_destination = d;
	c->hsc_stats.hss_image_length = ws->hww_cb.hc_image_length;
	c->hsc_stats.hss_runs = ws->hww_plan.hwp_destination_count;
	c->hsc_stats.hss_error = error;
	return (error);
}

/*
 * Changed-page pass at the sleep point: assemble the final
 * plan from the captured PCB/XSAVE, fold the metadata prefix
 * into the image CRC, and retain only pages whose contents
 * changed since the write-ahead digests were taken.
 */
/*
 * Per-CPU suspend PCB pointers, owned by acpi_wakeup.c.  The save
 * path reads CPU 0's saved PCB at the sleep point rather than
 * capturing live registers from the interrupted context.
 */
extern struct susppcb **susppcbs;

struct hibernate_stop_cpus_state {
	cpuset_t target, acknowledged;
};
static struct hibernate_stop_cpus_state hibernate_stop_cpus_state;
/* The coordinator serialises resume; these proofs belong to one attempt. */
static struct hibernate_attempt *hibernate_quiesce_attempt;

/*
 * Capture the saved PCB and XSAVE bytes and assemble the admitted plan.
 * The S3-point values may fill the prefix but may not alter any layout scalar.
 */
static int
hibernate_snapshot_plan_assemble(struct hibernate_snapshot_ctx *c)
{
	struct hibernate_xsave_terminal terminal;
	struct hibernate_writer_workspace *ws;
	struct hibernate_writer_plan *plan;
	struct hibernate_save_pcb *hpcb;
	struct hibernate_pcb *p;
	struct pcb *pcb;
	uint64_t destination_pages, image_length, pages_offset, runs_offset;
	uint64_t xsave_length;
	register_t cr0;
	int error;

	ws = c->hsc_ws;
	plan = &ws->hww_plan;
	hpcb = c->hsc_hpcb;
	destination_pages = plan->hwp_image.hi_destination_pages;
	xsave_length = plan->hwp_image.hi_xsave_length;
	runs_offset = plan->hwp_image.hi_runs_offset;
	pages_offset = plan->hwp_image.hi_pages_offset;
	image_length = plan->hwp_image.hi_image_length;

	if (susppcbs == NULL || susppcbs[0] == NULL ||
	    susppcbs[0]->sp_fpususpend == NULL)
		return (ENXIO);
	pcb = &susppcbs[0]->sp_pcb;
	hpcb->cr0 = pcb->pcb_cr0;
	hpcb->cr3 = pcb->pcb_cr3;
	hpcb->cr4 = pcb->pcb_cr4;
	hpcb->rsp = pcb->pcb_rsp;
	hpcb->rip = pcb->pcb_rip;
	hpcb->r12 = (uint64_t)(uintptr_t)pcb;

	cr0 = rcr0();
	fpu_enable();
	error = hibernate_amd64_xsave_collect(ws->hww_xsave,
	    ws->hww_xsave_capacity, &terminal);
	load_cr0(cr0);
	if (error != 0)
		return (error);
	if (terminal.hxt_length != xsave_length)
		return (EINVAL);
	memcpy(ws->hww_xsave, susppcbs[0]->sp_fpususpend, terminal.hxt_length);
	*ws->hww_xsave_terminal = terminal;

	error = hibernate_amd64_pcb_populate(hpcb, &terminal, &ws->hww_pcb);
	if (error != 0)
		return (error);
	p = &ws->hww_pcb;
	p->hp_efer = pcb->pcb_efer;
	p->hp_gdtr_limit = (uint16_t)pcb->pcb_gdt.rd_limit;
	p->hp_gdtr_base = (uint64_t)pcb->pcb_gdt.rd_base;
	p->hp_idtr_limit = (uint16_t)pcb->pcb_idt.rd_limit;
	p->hp_idtr_base = (uint64_t)pcb->pcb_idt.rd_base;
	p->hp_fsbase = pcb->pcb_fsbase;
	p->hp_gsbase = pcb->pcb_gsbase;
	p->hp_kgsbase = pcb->pcb_kgsbase;
	p->hp_kernel_gsbase = pcb->pcb_kgsbase;
	p->hp_star = pcb->pcb_star;
	p->hp_lstar = pcb->pcb_lstar;
	p->hp_cstar = pcb->pcb_cstar;
	p->hp_sfmask = pcb->pcb_sfmask;
	p->hp_xsave_offset = 3 * HIB_PAGE_SIZE;

	error = hibernate_writer_plan_assemble(plan, &ws->hww_cb, p);
	if (error != 0)
		return (error);
	if (plan->hwp_image.hi_destination_pages != destination_pages ||
	    plan->hwp_image.hi_xsave_length != xsave_length ||
	    plan->hwp_image.hi_runs_offset != runs_offset ||
	    plan->hwp_image.hi_pages_offset != pages_offset ||
	    plan->hwp_image.hi_image_length != image_length)
		return (EINVAL);
	return (0);
}

/*
 * Fold the final metadata, XSAVE, RUNS and encoded zero gaps through the
 * canonical image iterator, stopping exactly at the PAGES payload.
 */
static int
hibernate_snapshot_crc_prefix(struct hibernate_snapshot_ctx *c, uint32_t *crcp)
{
	struct hibernate_image_iterator it;
	struct hibernate_image_interval iv;
	struct hibernate_writer_workspace *ws;
	uint8_t encoded[256];
	uint8_t zeros[HIB_PAGE_SIZE];
	uint64_t cursor, end, record;
	uint32_t crc;
	size_t amount, i;
	int error;

	ws = c->hsc_ws;
	bzero(&it, sizeof(it));
	it.hii_image = &ws->hww_plan.hwp_image;
	it.hii_phase = HIIP_METADATA;
	bzero(zeros, sizeof(zeros));
	crc = UINT32_MAX;
	cursor = 0;
	for (;;) {
		error = hibernate_image_interval_next(&it, &iv);
		if (error != 0)
			return (error == ENOENT ? EINVAL : error);
		if (iv.hii_offset != cursor ||
		    __builtin_add_overflow(iv.hii_offset, iv.hii_length, &end))
			return (EINVAL);
		if (iv.hii_offset ==
		    ws->hww_plan.hwp_image.hi_pages_offset) {
			if (iv.hii_class != HIIC_STORED ||
			    iv.hii_length !=
			    ws->hww_plan.hwp_image.hi_pages_length)
				return (EINVAL);
			break;
		}
		if (end > ws->hww_plan.hwp_image.hi_pages_offset)
			return (EINVAL);
		if (iv.hii_class == HIIC_ZERO_GAP) {
			while (iv.hii_length != 0) {
				amount = MIN(sizeof(zeros), iv.hii_length);
				crc = hibernate_crc32c_update(crc, zeros, amount);
				iv.hii_length -= amount;
			}
		} else if (iv.hii_offset <
		    ws->hww_plan.hwp_prefix_length) {
			if (end > ws->hww_plan.hwp_prefix_length)
				return (EINVAL);
			crc = hibernate_crc32c_update(crc,
			    ws->hww_prefix + iv.hii_offset, iv.hii_length);
		} else if (iv.hii_offset ==
		    ws->hww_plan.hwp_image.hi_xsave_offset) {
			if (iv.hii_length !=
			    ws->hww_plan.hwp_image.hi_xsave_length)
				return (EINVAL);
			crc = hibernate_crc32c_update(crc, ws->hww_xsave,
			    iv.hii_length);
		} else if (iv.hii_offset ==
		    ws->hww_plan.hwp_image.hi_runs_offset) {
			if (iv.hii_length !=
			    ws->hww_plan.hwp_image.hi_runs_length)
				return (EINVAL);
			record = 0;
			while (record <
			    ws->hww_plan.hwp_destination_count) {
				amount = MIN(sizeof(encoded),
				    (ws->hww_plan.hwp_destination_count -
					record) * 16);
				for (i = 0; i < amount / 16; i++) {
					le64enc(encoded + i * 16,
					    ws->hww_destination_intervals[
						record * 2 + i * 2]);
					le64enc(encoded + i * 16 + 8,
					    ws->hww_destination_intervals[
						record * 2 + i * 2 + 1]);
				}
				crc = hibernate_crc32c_update(crc, encoded,
				    amount);
				record += amount / 16;
			}
		} else
			return (EINVAL);
		cursor = end;
	}
	if (cursor != ws->hww_plan.hwp_image.hi_pages_offset)
		return (EINVAL);
	*crcp = crc;
	return (0);
}

/*
 * Snapshot at the S3 sleep point: CPU 0, interrupts off, APs suspended.
 *
 * Snapshot preparation has already fixed the destination set, written
 * its page rows ahead, and recorded the digest of each exact I/O copy.
 * This pass assembles final metadata, folds final logical bytes into
 * CRC32C, and retains only pages changed since write-ahead.  It
 * allocates nothing, prints nothing, performs no I/O, takes no lock
 * and evaluates no fail point.
 */
int
hibernate_snapshot_copy(void)
{
	struct hibernate_snapshot_ctx *c;
	struct hibernate_writer_workspace *ws;
	struct vm_phys_reservation *res;
	const void *source;
	void *record;
	uint64_t changed, d, j, k, npages;
	uint32_t crc;
	size_t i;
	int error;

	c = hibernate_snapshot_current;
	if (c == NULL)
		return (ENXIO);
#ifdef INVARIANTS
	{
		int cpu;

		KASSERT(PCPU_GET(cpuid) == 0, ("%s: not on the BSP", __func__));
		KASSERT((read_rflags() & PSL_I) == 0,
		    ("%s: interrupts enabled", __func__));
		CPU_FOREACH(cpu) {
			if (cpu == 0 || !CPU_ISSET(cpu, &all_cpus))
				continue;
			KASSERT(CPU_ISSET(cpu, &suspended_cpus),
			    ("%s: cpu %d not suspended", __func__, cpu));
		}
	}
#endif
	KASSERT(!c->hsc_attempted,
	    ("%s: snapshot already attempted", __func__));
	if (c->hsc_attempted)
		return (EALREADY);

	c->hsc_attempted = true;
	res = c->hsc_res;
	ws = c->hsc_ws;
	if (res == NULL || c->hsc_ha == NULL)
		return (EINVAL);
	d = c->hsc_stats.hss_destination;
	k = 0;
	changed = 0;
	error = c->hsc_stats.hss_error;
	if (error == 0 && (d == 0 || !c->hsc_ha->ha_dst_valid))
		error = EINVAL;
	if (error != 0)
		goto done;
	error = hibernate_snapshot_plan_assemble(c);
	if (error != 0)
		goto done;
	error = hibernate_snapshot_crc_prefix(c, &crc);
	if (error != 0)
		goto done;

	for (i = 0; i < ws->hww_plan.hwp_destination_count; i++) {
		npages = (ws->hww_destination_intervals[i * 2 + 1] -
		    ws->hww_destination_intervals[i * 2]) >> PAGE_SHIFT;
		for (j = 0; j < npages; j++, k++) {
			if (changed == res->vr_count) {
				c->hsc_stats.hss_refusal =
				    HIB_SNAPSHOT_REFUSAL_CHANGED_STAGING;
				error = ENOMEM;
				goto done;
			}
			record = PHYS_TO_DMAP(VM_PAGE_TO_PHYS(
			    res->vr_pages[changed].vrp_page));
			source = PHYS_TO_DMAP(
			    ws->hww_destination_intervals[i * 2] +
			    (j << PAGE_SHIFT));
			memcpy(record, source, PAGE_SIZE);
			crc = hibernate_crc32c_update(crc, record, PAGE_SIZE);
			if (ws->hww_digest_force_changed ||
			    hibernate_snapshot_digest_changed(record,
				ws->hww_digest[k], ws->hww_seed0,
				ws->hww_seed1))
				ws->hww_changed_slot[changed++] = k;
		}
	}
	if (k != d) {
		error = EINVAL;
		goto done;
	}
	ws->hww_crc32c = crc ^ UINT32_MAX;
	ws->hww_changed_count = changed;

done:
	/* Results go to the save state only now, so they are not imaged. */
	c->hsc_stats.hss_reserved = res->vr_count;
	c->hsc_stats.hss_changed = (error == 0) ? changed : 0;
	c->hsc_stats.hss_error = error;
	return (error);
}

/*
 * hibernate_footprint_check: enforce the footprint status recorded at boot.
 *
 * Returns 0 when the footprint configuration and derivation are valid.
 * Returns EINVAL when the configured floor was invalid.
 * Returns EOVERFLOW when derivation overflowed.
 * Returns ENOMEM when the derived minimum exceeds HIB_FOOTPRINT_MAX.
 *
 * Must be called before the freeze (before AP stop) so refusal is clean.
 */
int
hibernate_footprint_check(void)
{
	return (hibernate_footprint_status);
}

/*
 * Drop clean page-cache pages from the filesystems suspend_all_fs()
 * suspended and drain the free UMA caches, so that the save destination
 * set is limited to memory that cannot be re-read from backing store.
 *
 * Only mounts that suspend_all_fs() write-suspended are walked
 * (MNTK_SUSPEND_ALL).  That write suspension is what makes dropping
 * pages behind a filesystem's back safe: no new dirty page can be
 * produced while we run.  vm_object_page_remove() is called with
 * OBJPR_CLEANONLY, which never discards a dirty or wired page; such a
 * page is left resident and becomes part of the image, so this cannot
 * lose data.
 *
 * Only OBJT_VNODE objects are reclaimed.  A vnode may front an OBJT_SWAP
 * object (tmpfs, or a swap-backed vnode) whose pages hold anonymous data
 * that exists nowhere else; those must reach the image.  OBJ_UNMANAGED
 * objects have no managed page cache and OBJ_DEAD objects are being torn
 * down.
 *
 * The vnode is pinned with vholdl(), never vget()/vput(): the
 * filesystems are suspended, so vnode operations that would take the
 * vnode lock must not be entered, and a doomed vnode would make vget()
 * fail.  v_object is read under the vnode interlock and is only a
 * filter: a concurrent vgone() may terminate the object once the
 * interlock is dropped.  That remains readable because vm_object memory
 * comes from obj_zone, created with UMA_ZONE_NOFREE (sys/vm/vm_object.c),
 * so type and flags stay valid; the authoritative test is the recheck of
 * vp->v_object and the object type/flags under VM_OBJECT_WLOCK before
 * any page is removed.
 *
 * uma_reclaim() with UMA_RECLAIM_DRAIN_CPU binds the current thread to
 * every CPU in turn to drain the per-CPU caches and ends with
 * sched_unbind().  The save path has already bound us to CPU 0 and the
 * backout path unbinds unconditionally, so restore the previous binding
 * here to leave the caller's state exactly as it was found.
 */
int
hibernate_reclaim_clean(void)
{
	struct mount *mp, *nmp;
	struct vnode *mvp, *vp;
	vm_object_t obj;
	u_int before, after;
	int error, old_cpu, was_bound;

	before = vm_free_count();

	/*
	 * Canonical mountlist walk: vfs_busy() with MBF_MNTLSTLOCK drops
	 * mountlist_mtx on success, so the next mount is read after the
	 * lock is re-acquired and before the busy reference is released.
	 */
	mtx_lock(&mountlist_mtx);
	for (mp = TAILQ_FIRST(&mountlist); mp != NULL; mp = nmp) {
		error = vfs_busy(mp, MBF_NOWAIT | MBF_MNTLSTLOCK);
		if (error != 0) {
			nmp = TAILQ_NEXT(mp, mnt_list);
			continue;
		}
		if ((mp->mnt_kern_flag & MNTK_SUSPEND_ALL) != 0) {
			mvp = NULL;
			MNT_VNODE_FOREACH_ALL(vp, mp, mvp) {
				obj = vp->v_object;
				if (obj == NULL) {
					VI_UNLOCK(vp);
					continue;
				}
				vholdl(vp);
				VI_UNLOCK(vp);
				if (obj->type != OBJT_VNODE ||
				    (obj->flags & OBJ_UNMANAGED) != 0 ||
				    (obj->flags & OBJ_DEAD) != 0) {
					vdrop(vp);
					continue;
				}
				VM_OBJECT_WLOCK(obj);
				if (vp->v_object == obj &&
				    obj->type == OBJT_VNODE &&
				    (obj->flags & OBJ_UNMANAGED) == 0 &&
				    (obj->flags & OBJ_DEAD) == 0)
					vm_object_page_remove(obj, 0, 0,
					    OBJPR_CLEANONLY);
				VM_OBJECT_WUNLOCK(obj);
				vdrop(vp);
			}
		}
		mtx_lock(&mountlist_mtx);
		nmp = TAILQ_NEXT(mp, mnt_list);
		vfs_unbusy(mp);
	}
	mtx_unlock(&mountlist_mtx);

	/*
	 * Drain the free items held in the per-CPU UMA caches; the drain
	 * rebinds this thread to every CPU and leaves it unbound.
	 */
	thread_lock(curthread);
	was_bound = sched_is_bound(curthread);
	old_cpu = PCPU_GET(cpuid);
	thread_unlock(curthread);
	uma_reclaim(UMA_RECLAIM_DRAIN_CPU);
	if (was_bound != 0) {
		thread_lock(curthread);
		sched_bind(curthread, old_cpu);
		thread_unlock(curthread);
#ifdef INVARIANTS
		KASSERT(PCPU_GET(cpuid) == old_cpu,
		    ("%s: not on CPU %d", __func__, old_cpu));
#endif
	}

	after = vm_free_count();
	printf("hibernate: reclaim: vm_free=%ld pages\n",
	    (long)after - (long)before);

	error = 0;
	KFAIL_POINT_ERROR(DEBUG_FP, hibernate_reclaim_clean, error);
	return (error);
}

/*
 * Snapshot publication: the save-side context created at
 * preflight, the PCI inventory snapshot, and the native save
 * control block allocation.
 */

int
hibernate_snapshot_prepare(struct hibernate_attempt *ha,
    struct vm_phys_reservation *res, struct hibernate_writer_workspace *ws,
    struct hibernate_save_cb *hcb, struct hibernate_save_pcb *hpcb)
{
	struct hibernate_snapshot_ctx *c;

	if (ha == NULL || res == NULL || ws == NULL || hcb == NULL ||
	    hpcb == NULL)
		return (EINVAL);
	if (hibernate_snapshot_current != NULL)
		return (EBUSY);
	/* Exclusive access to the image partition is already held. */
	if (ha->ha_cp == NULL || ha->ha_cp->ace < 1)
		return (EINVAL);
	/* The caller must have claimed the real transition arena. */
	if (ha->ha_arena_size == 0 || !g_hibernate_early_arena.hea_claimed ||
	    g_hibernate_arena_owner != ha)
		return (EINVAL);
	if (res->vr_pages == NULL || res->vr_capacity == 0 ||
	    res->vr_count != 0)
		return (EINVAL);
	if (ws->hww_prefix == NULL || ws->hww_xsave == NULL ||
	    ws->hww_free_scratch == NULL ||
	    ws->hww_destination_intervals == NULL || ws->hww_digest == NULL ||
	    ws->hww_changed_slot == NULL || ws->hww_xsave_terminal == NULL ||
	    ws->hww_io_buffer == NULL)
		return (EINVAL);

	c = malloc(sizeof(*c), M_TEMP, M_WAITOK | M_ZERO);
	c->hsc_ha = ha;
	c->hsc_res = res;
	c->hsc_ws = ws;
	c->hsc_hcb = hcb;
	c->hsc_hpcb = hpcb;
	hibernate_snapshot_current = c;
	return (0);
}

int
hibernate_snapshot_pci_inventory_collect(void)
{
	struct hibernate_snapshot_ctx *c;
	uint32_t count, crc;
	int error;

	c = hibernate_snapshot_current;
	if (c == NULL)
		return (EINVAL);
	error = pci_inventory_digest(&count, &crc);
	if (error != 0)
		return (error);
	c->hsc_pci_function_count = count;
	c->hsc_pci_inventory_crc32c = crc;
	c->hsc_ws->hww_cb.hc_pci_function_count = count;
	c->hsc_ws->hww_cb.hc_pci_inventory_crc32c = crc;
	return (0);
}

void
hibernate_snapshot_reset(void)
{
	struct hibernate_snapshot_ctx *c;

	c = hibernate_snapshot_current;
	if (c == NULL)
		return;
	if (c->hsc_res->vr_count != 0)
		vm_phys_hibernate_release(c->hsc_res);
	/*
	 * Return arena ownership on a before-PENDING failure, so a later
	 * retry's hibernate_arena_claim() on the same static attempt
	 * succeeds instead of finding it still held.  Idempotent: a no-op
	 * if c->hsc_ha never claimed the arena or already released it.
	 */
	hibernate_arena_release(c->hsc_ha);
	hibernate_snapshot_current = NULL;
	free(c, M_TEMP);
}

void
hibernate_snapshot_stats_get(struct hibernate_snapshot_stats *stats)
{
	struct hibernate_snapshot_ctx *c;

	if (stats == NULL)
		return;
	c = hibernate_snapshot_current;
	if (c == NULL)
		bzero(stats, sizeof(*stats));
	else
		*stats = c->hsc_stats;
}

int
hibernate_save_hcb_create(uint64_t hardware_signature,
    struct hibernate_save_cb **out)
{
	struct hibernate_save_cb *hcb;

	if (out == NULL)
		return (EINVAL);
	hcb = malloc(sizeof(struct hibernate_save_cb), M_TEMP,
	    M_WAITOK | M_ZERO);
	hcb->hc_version = HCB_VERSION;
	hcb->hc_hardware_signature = hardware_signature;
	*out = hcb;
	return (0);
}

void
hibernate_save_hcb_free(struct hibernate_save_cb *hcb)
{
	free(hcb, M_TEMP);
}

/*
 * Release the snapshot reservation after the sleep point.
 * On the save side only the changed tail is retained; on every
 * other path the whole reservation goes back.
 */
int
hibernate_snapshot_release(int sleep_result)
{
	struct hibernate_snapshot_ctx *c;
	struct vm_phys_reservation *res;

	c = hibernate_snapshot_current;
	if (c == NULL)
		return (ENXIO);
	res = c->hsc_res;
	if (sleep_result == 1) {
		vm_phys_hibernate_release(res);
		return (0);
	}
	if (sleep_result != 0)
		return (EINVAL);
	if (!c->hsc_attempted) {
		/* The sleep point was never reached; nothing is recorded. */
		vm_phys_hibernate_release(res);
		return (ENXIO);
	}
	if (c->hsc_stats.hss_error == 0 &&
	    c->hsc_stats.hss_changed <= res->vr_count) {
		c->hsc_stats.hss_released =
		    res->vr_count - c->hsc_stats.hss_changed;
		vm_phys_hibernate_release_tail(res, c->hsc_stats.hss_changed);
		c->hsc_stats.hss_free = vm_free_count();
		c->hsc_stats.hss_pdwakeups =
		    counter_u64_fetch(vm_cnt.v_pdwakeups) -
		    c->hsc_ws->hww_pdwakeups_baseline;
		return (0);
	}
	vm_phys_hibernate_release(res);
	return (c->hsc_stats.hss_error != 0 ? c->hsc_stats.hss_error : EIO);
}

static void
hibernate_handoff_consume(void)
{
	uintmax_t value;

	if (hibernate_saved_handoff.hhr_magic != HIBERNATE_HANDOFF_MAGIC) {
		value = hibernate_saved_handoff.hhr_magic;
		panic("hibernate_handoff_consume: bad magic %#jx", value);
	}
	if (hibernate_saved_handoff.hhr_version != HIBERNATE_HANDOFF_VERSION) {
		value = hibernate_saved_handoff.hhr_version;
		panic("hibernate_handoff_consume: bad version %#jx", value);
	}
	if (hibernate_saved_handoff.hhr_encoded_size !=
	    HIBERNATE_HANDOFF_ENCODED_SIZE) {
		value = hibernate_saved_handoff.hhr_encoded_size;
		panic("hibernate_handoff_consume: bad encoded_size %#jx",
		    value);
	}
}

int
hibernate_handoff_pull(struct hibernate_attempt *ha)
{
	const struct hibernate_arena_header *hah;
	const void *record;
	uint64_t arena_end, record_end;
	vm_paddr_t record_pa;

	if (ha == NULL || ha->ha_arena_start == 0 || ha->ha_arena_size == 0)
		return (EINVAL);
	hah = (const struct hibernate_arena_header *)
	    PHYS_TO_DMAP(ha->ha_arena_start);
	if (hah->hah_magic != HIBERNATE_ARENA_HEADER_MAGIC)
		return (EINVAL);
	if (hah->hah_version != HIBERNATE_ARENA_HEADER_VERSION)
		return (EINVAL);
	if (hah->hah_header_size != HIBERNATE_ARENA_HEADER_ENCODED_SIZE)
		return (EINVAL);
	if (hah->hah_handoff_length != HIBERNATE_HANDOFF_ENCODED_SIZE)
		return (EINVAL);
	record_pa = hah->hah_handoff_record_pa;
	if (record_pa < ha->ha_arena_start)
		return (EINVAL);
	if (__builtin_add_overflow((uint64_t)record_pa,
	    (uint64_t)hah->hah_handoff_length, &record_end))
		return (EOVERFLOW);
	if (__builtin_add_overflow((uint64_t)ha->ha_arena_start,
	    ha->ha_arena_size, &arena_end))
		return (EOVERFLOW);
	if (record_end > arena_end)
		return (EINVAL);
	record = PHYS_TO_DMAP(record_pa);
	__builtin_memcpy(&hibernate_saved_handoff, record,
	    hah->hah_handoff_length);
	hibernate_handoff_consume();
	return (0);
}

static int
hibernate_coordinator_probe(struct hibernate_attempt *ha)
{
	return (hibernate_probe(ha));
}

static void
hibernate_coordinator_provider_release(struct hibernate_attempt *ha)
{
	hibernate_provider_release(ha);
}

static void
hibernate_attempt_cleanup_marker(struct hibernate_attempt *ha)
{
	int error;

	if (ha->ha_marker_owned == HM_OWNED_NONE)
		return;
	error = hibernate_marker_clear(ha);
	if (error == 0)
		error = hibernate_marker_flush(ha);
	if (error == 0)
		ha->ha_marker_owned = HM_OWNED_NONE;
#ifdef _KERNEL
	else {
		printf("hibernate: marker cleanup failed: %d\n", error);
	}
#endif
}

/*
 * ELF header and program header field byte offsets, needed by the
 * metadata reader below.  The codec in subr_hibernate.c carries its
 * own copy for the image decoder.
 */
#define ELFMAG0 0x7f
#define ELFMAG1 'E'
#define ELFMAG2 'L'
#define ELFMAG3 'F'

#define EHDR_OFF_EI_MAG0     0
#define EHDR_OFF_EI_MAG1     1
#define EHDR_OFF_EI_MAG2     2
#define EHDR_OFF_EI_MAG3     3
#define EHDR_OFF_EI_CLASS    4
#define EHDR_OFF_EI_DATA     5
#define EHDR_OFF_EI_VERSION  6
#define EHDR_OFF_E_TYPE	     16
#define EHDR_OFF_E_MACHINE   18
#define EHDR_OFF_E_VERSION   20
#define EHDR_OFF_E_PHOFF     32
#define EHDR_OFF_E_EHSIZE    52
#define EHDR_OFF_E_PHENTSIZE 54
#define EHDR_OFF_E_PHNUM     56

#define PHDR_OFF_P_TYPE	  0
#define PHDR_OFF_P_OFFSET 8
#define PHDR_OFF_P_FILESZ 32
#define PHDR_OFF_P_MEMSZ  40
#define PHDR_OFF_P_PADDR  24

#define EHDR_SIZE	  64
#define PHDR_SIZE	  56

/* Live FACS HardwareSignature; defined in sys/dev/acpica/acpi.c. */
uint64_t acpi_hibernate_facs_signature(void);

static int hibernate_meta_read(struct hibernate_attempt *, void *,
    size_t, size_t *);

/*
 * Metadata read and validation: the bounded two-step read of
 * the metadata prefix through the provider, the destination
 * view built from its RUNS object, and the cross-checks of the
 * decoded image against this boot (arena tuple, live memory map,
 * FACS signature, PCI inventory and live CPU state).
 */
/*
 * The single allocation wrapper for coordinator-owned blocks.
 * M_TEMP is already declared elsewhere in the tree; no new malloc
 * type is introduced.
 */
static void *
hib_malloc(size_t size)
{
	return (malloc(size, M_TEMP, M_NOWAIT | M_ZERO));
}

static void
hib_free(void *p)
{
	free(p, M_TEMP);
}

/*
 * hibernate_image_rel_offset: translate an image-relative range
 * [rel, rel+length) into a checked provider-relative byte offset.
 *
 * Image offsets are disk-absolute while GEOM consumer offsets are relative
 * to ha_cp_base.  A base is usable only with its bound consumer.
 */
static int
hibernate_image_rel_offset(struct hibernate_attempt *ha, uint64_t rel,
    uint64_t length, uint64_t *prov_off)
{
	uint64_t hm_offset, hm_length, off, provider_end, rel_end;

	if (ha == NULL || prov_off == NULL || ha->ha_cp == NULL ||
	    ha->ha_cp_base < 0)
		return (EINVAL);
	hm_offset = ha->ha_marker_result.marker.hm_image_offset;
	hm_length = ha->ha_marker_result.marker.hm_image_length;
	if (__builtin_add_overflow(rel, length, &rel_end))
		return (EOVERFLOW);
	if (rel_end > hm_length)
		return (EINVAL);
	if (__builtin_sub_overflow(hm_offset, (uint64_t)ha->ha_cp_base, &off))
		return (EOVERFLOW);
	if (__builtin_add_overflow(off, rel, &off))
		return (EOVERFLOW);
	if (__builtin_add_overflow(off, length, &provider_end))
		return (EOVERFLOW);
	if (provider_end > ha->ha_provider_size)
		return (EINVAL);
	*prov_off = off;
	return (0);
}


/*
 * hibernate_stage_read: the sole read primitive used by
 * hibernate_meta_read().  Translates an image-relative range to a
 * provider offset through hibernate_image_rel_offset() and issues exactly
 * one logical read through the dual-build backend: hibernate_provider_
 * read() (geom_hibernate.c) in the kernel, the injectable TEST-ONLY seam
 * in userland.
 */
static int
hibernate_stage_read(struct hibernate_attempt *ha, uint64_t rel, void *buf,
    size_t length)
{
	uint64_t prov_off;
	int error;

	error = hibernate_image_rel_offset(ha, rel, length, &prov_off);
	if (error != 0)
		return (error);
	return (hibernate_provider_read(ha, prov_off, buf, length));
}

/*
 * hibernate_dst_view_build: read, decode and validate the RUNS object.
 *
 * The provider range is read exactly once into an owned raw buffer.  A
 * separate decoded array is published only after every canonical-run and
 * page-count check has passed.  The raw bytes remain immutable for CRC.
 */
static int
hibernate_dst_view_build(struct hibernate_attempt *ha)
{
	uint8_t *raw;
	vm_paddr_t *intervals;
	uint64_t count, bytes, total_pages, previous_end, i;
	size_t allocation;
	int error;

	if (ha == NULL || ha->ha_image.hi_prefix == NULL ||
	    ha->ha_runs_raw != NULL || ha->ha_dst_intervals != NULL)
		return (EINVAL);

	bytes = ha->ha_image.hi_runs_length;
	count = bytes / 16;
	if (count == 0 || count > SIZE_MAX / (2 * sizeof(*intervals)))
		return (EINVAL);
	allocation = (size_t)count * 2 * sizeof(*intervals);
	raw = hib_malloc((size_t)bytes);
	intervals = hib_malloc(allocation);
	if (raw == NULL || intervals == NULL) {
		hib_free(intervals);
		hib_free(raw);
		return (ENOMEM);
	}

	error = hibernate_stage_read(ha, ha->ha_image.hi_runs_offset, raw,
	    (size_t)bytes);
	if (error != 0)
		goto fail;

	total_pages = 0;
	previous_end = 0;
	for (i = 0; i < count; i++) {
		uint64_t start, end, pages;

		start = le64dec(raw + i * 16);
		end = le64dec(raw + i * 16 + 8);
		if ((start & (HIB_PAGE_SIZE - 1)) != 0 ||
		    (end & (HIB_PAGE_SIZE - 1)) != 0 || start >= end ||
		    (i != 0 && start <= previous_end)) {
			error = EINVAL;
			goto fail;
		}
		pages = (end - start) / HIB_PAGE_SIZE;
		if (__builtin_add_overflow(total_pages, pages, &total_pages)) {
			error = EOVERFLOW;
			goto fail;
		}
		intervals[i * 2] = start;
		intervals[i * 2 + 1] = end;
		previous_end = end;
	}
	if (total_pages != ha->ha_image.hi_destination_pages) {
		error = EINVAL;
		goto fail;
	}

	ha->ha_runs_raw = raw;
	ha->ha_runs_raw_length = bytes;
	ha->ha_dst_intervals = intervals;
	ha->ha_dst_count = count;
	ha->ha_dst_valid = true;
	return (0);

fail:
	hib_free(intervals);
	hib_free(raw);
	return (error);
}

/*
 * hibernate_resume_meta_acquire: allocate the one metadata block
 * (the HIBERNATE_META_BUF_MAX prefix plus its destination-interval tail)
 * and populate it via hibernate_meta_read().  On any failure the block
 * is freed locally and ha_has_metadata stays false; on success ownership
 * transfers to the attempt.
 */

/*
 * hib_pa_in_dst: binary search over the sorted, strictly increasing,
 * non-adjacent ha_dst_intervals pairs.  False when no view is
 * published (mirrors vm_phys.c's hib_page_is_destination()).
 */
static bool
hib_pa_in_dst(const struct hibernate_attempt *ha, vm_paddr_t pa)
{
	uint64_t lo, hi, mid, start, end;

	if (!ha->ha_dst_valid || ha->ha_dst_intervals == NULL ||
	    ha->ha_dst_count == 0)
		return (false);

	lo = 0;
	hi = ha->ha_dst_count;
	while (lo < hi) {
		mid = lo + (hi - lo) / 2;
		start = ha->ha_dst_intervals[mid * 2];
		end = ha->ha_dst_intervals[mid * 2 + 1];
		if (pa < start)
			hi = mid;
		else if (pa >= end)
			lo = mid + 1;
		else
			return (true);
	}
	return (false);
}

/*
 * Arena membership against the validated transition arena.
 */
static bool
hib_pa_in_arena(const struct hibernate_attempt *ha, vm_paddr_t pa)
{
	vm_paddr_t end;

	if (ha->ha_arena_size == 0 || pa < ha->ha_arena_start)
		return (false);
	end = ha->ha_arena_start + ha->ha_arena_size;
	if (end < ha->ha_arena_start)
		return (true);
	return (pa < end);
}

static uint64_t
hibernate_facs_signature(void)
{
	return (acpi_hibernate_facs_signature());
}

static int
hibernate_resume_meta_acquire(struct hibernate_attempt *ha,
    size_t *meta_len_out)
{
	void *blk;
	size_t blk_size, meta_len;
	int error;

	if (ha == NULL || meta_len_out == NULL)
		return (EINVAL);
	*meta_len_out = 0;

	blk_size = HIBERNATE_META_BUF_MAX;
	blk = hib_malloc(blk_size);
	if (blk == NULL)
		return (ENOMEM);

	meta_len = 0;
	error = hibernate_meta_read(ha, blk, HIBERNATE_META_BUF_MAX, &meta_len);
	if (error != 0) {
		hib_free(blk);
		return (error);
	}

	ha->ha_meta_buf = blk;
	ha->ha_meta_len = meta_len;
	ha->ha_has_metadata = true;
	*meta_len_out = meta_len;
	return (0);
}

/*
 * hibernate_meta_read: the bounded two-step metadata read.
 *
 * First read exactly 64 bytes at image-relative 0 and validate just
 * enough (ELF identity/class/endianness/header sizes, checked e_phnum)
 * to size the program-header table.  Then derive the page-aligned
 * CB/PCB/payload_start chain and bound it with the exported predicates.
 * Read [64, payload_start) in one I/O, ending exactly at
 * payload_start; no payload byte is ever requested.  Hand the
 * complete prefix to hibernate_image_decode(), the single authority for
 * padding, CB/PCB cross-checks and destination counts.
 */
int
hibernate_meta_read(struct hibernate_attempt *ha, void *meta_buf,
    size_t meta_buf_max, size_t *meta_len_out)
{
	uint8_t *mb;
	struct hibernate_image scratch;
	uint64_t hm_length, phdr_end, tmp;
	uint64_t cb_offset, cb_end, pcb_offset, pcb_end, payload_start;
	size_t limit;
	uint16_t phnum;
	int error;

	if (ha == NULL || meta_buf == NULL || meta_len_out == NULL)
		return (EINVAL);
	*meta_len_out = 0;
	if (!ha->ha_has_provider)
		return (EINVAL);
	if (ha->ha_marker_result.class != HMC_PENDING)
		return (EINVAL);

	hm_length = ha->ha_marker_result.marker.hm_image_length;
	if (hm_length < DEV_BSIZE)
		return (EINVAL);
	limit = (meta_buf_max < (size_t)HIBERNATE_META_BUF_MAX) ?
	    meta_buf_max :
	    (size_t)HIBERNATE_META_BUF_MAX;

	mb = meta_buf;

	/* Exactly 64 bytes at image-relative 0. */
	error = hibernate_stage_read(ha, 0, mb, EHDR_SIZE);
	if (error != 0)
		return (error);

	/* Minimal identity/size validation to size the phdr table. */
	if (mb[EHDR_OFF_EI_MAG0] != ELFMAG0 ||
	    mb[EHDR_OFF_EI_MAG1] != ELFMAG1 ||
	    mb[EHDR_OFF_EI_MAG2] != ELFMAG2 || mb[EHDR_OFF_EI_MAG3] != ELFMAG3)
		return (EINVAL);
	if (mb[EHDR_OFF_EI_CLASS] != ELFCLASS64)
		return (EINVAL);
	if (mb[EHDR_OFF_EI_DATA] != ELFDATA2LSB)
		return (EINVAL);
	if (mb[EHDR_OFF_EI_VERSION] != EV_CURRENT)
		return (EINVAL);
	if (le16dec(mb + EHDR_OFF_E_EHSIZE) != EHDR_SIZE)
		return (EINVAL);
	if (le16dec(mb + EHDR_OFF_E_PHENTSIZE) != PHDR_SIZE)
		return (EINVAL);
	if (le64dec(mb + EHDR_OFF_E_PHOFF) != EHDR_SIZE)
		return (EINVAL);

	phnum = le16dec(mb + EHDR_OFF_E_PHNUM);
	if (phnum != 5)
		return (EINVAL);

	if (__builtin_mul_overflow((uint64_t)phnum, (uint64_t)PHDR_SIZE, &tmp))
		return (EOVERFLOW);
	if (__builtin_add_overflow((uint64_t)EHDR_SIZE, tmp, &phdr_end))
		return (EOVERFLOW);
	error = hibernate_meta_check_phdr_end(phdr_end);
	if (error != 0)
		return (error);

	/* Derive the page-aligned CB/PCB/payload_start chain. */
	error = hibernate_align_up_checked(phdr_end, HIB_PAGE_SIZE, &cb_offset);
	if (error != 0)
		return (error);
	if (__builtin_add_overflow(cb_offset,
		(uint64_t)HIBERNATE_CB_ENCODED_SIZE, &cb_end))
		return (EOVERFLOW);
	error = hibernate_align_up_checked(cb_end, HIB_PAGE_SIZE, &pcb_offset);
	if (error != 0)
		return (error);
	if (__builtin_add_overflow(pcb_offset,
		(uint64_t)HIBERNATE_PCB_ENCODED_SIZE, &pcb_end))
		return (EOVERFLOW);
	error = hibernate_align_up_checked(pcb_end, HIB_PAGE_SIZE, &payload_start);
	if (error != 0)
		return (error);

	error = hibernate_meta_check_total(payload_start, limit, hm_length);
	if (error != 0)
		return (error);

	/* [I+64, I+payload_start) in one I/O; never beyond it. */
	error = hibernate_stage_read(ha, EHDR_SIZE, mb + EHDR_SIZE,
	    (size_t)(payload_start - EHDR_SIZE));
	if (error != 0)
		return (error);

	/* The single decode authority for the whole prefix. */
	__builtin_memset(&scratch, 0, sizeof(scratch));
	error = hibernate_image_decode(mb, (size_t)payload_start, &scratch);
	if (error != 0)
		return (error);

	/*
	 * The marker's hm_image_length is a separate scalar, never inferred
	 * from the buffer; cross-check it against the CB's own encoded
	 * image length here so any disagreement refuses READ_METADATA
	 * directly rather than being deferred to VALIDATE.
	 */
	if (scratch.hi_image_length != hm_length)
		return (EINVAL);

	*meta_len_out = (size_t)payload_start;
	return (0);
}

/*
 * hibernate_metadata_free: static, idempotent.  Invalidates the
 * decoded image, frees the separately allocated destination
 * intervals, then frees the metadata block.
 */
static void
hibernate_metadata_free(struct hibernate_attempt *ha)
{
	__builtin_memset(&ha->ha_image, 0, sizeof(ha->ha_image));
	ha->ha_dst_valid = false;
	hib_free(ha->ha_dst_intervals);
	ha->ha_dst_intervals = NULL;
	ha->ha_dst_count = 0;
	hib_free(ha->ha_runs_raw);
	ha->ha_runs_raw = NULL;
	ha->ha_runs_raw_length = 0;
	hib_free(ha->ha_meta_buf);
	ha->ha_meta_buf = NULL;
	ha->ha_meta_len = 0;
	ha->ha_has_metadata = false;
}

static int
hibernate_image_validate(struct hibernate_attempt *ha)
{
	const struct hibernate_image *image;
	const struct hibernate_cb *cb;
	vm_paddr_t arena_start, arena_end, start, end;
	const char *reason;
	bool refuse_la57, refuse_mtrr;
	uint64_t i, count, live_physmem_bytes;
#ifdef _KERNEL
	uint32_t pci_count, pci_crc;
#endif
	int error;

	if (ha == NULL)
		return (EINVAL);
	image = &ha->ha_image;
	cb = &image->hi_cb;

	/* 1. FACS hardware signature. */
	if (hibernate_facs_signature() != cb->hc_facs_hardware_signature) {
		ha->ha_refusal_reason = "FACS hardware signature changed";
		return (EINVAL);
	}

	/* 1b. PCI inventory identity, the hardware-identity second clause. */
#ifdef _KERNEL
	bus_topo_lock();
	error = pci_inventory_digest(&pci_count, &pci_crc);
	bus_topo_unlock();
	if (error != 0) {
		snprintf(ha->ha_refusal_reason_buf,
		    sizeof(ha->ha_refusal_reason_buf),
		    "PCI inventory unavailable: error %d", error);
		ha->ha_refusal_reason = ha->ha_refusal_reason_buf;
		return (error);
	}
	error = hibernate_pci_inventory_validate(cb->hc_pci_function_count,
	    cb->hc_pci_inventory_crc32c, pci_count, pci_crc,
	    ha->ha_refusal_reason_buf, sizeof(ha->ha_refusal_reason_buf));
	if (error != 0) {
		ha->ha_refusal_reason = ha->ha_refusal_reason_buf;
		return (error);
	}
	printf("hibernate: resume: PCI inventory matches (%u functions)\n",
	    pci_count);
#endif

	/* 2. Live platform and unsupported memory writers. */
	reason = NULL;
	error = hibernate_md_platform_check(&reason);
	if (error != 0) {
		ha->ha_refusal_reason = reason;
		return (EINVAL);
	}

	/* 3. Saved physical-memory size. */
	error = hibernate_pa_pairs_bytes(dump_avail, PHYS_AVAIL_COUNT,
	    &live_physmem_bytes);
	if (error != 0) {
		ha->ha_refusal_reason = "live memory map invalid";
		return (error);
	}
	if (cb->hc_physmem_bytes != live_physmem_bytes) {
		snprintf(ha->ha_refusal_reason_buf,
		    sizeof(ha->ha_refusal_reason_buf),
		    "memory size changed (image %ju bytes, this boot %ju bytes)",
		    (uintmax_t)cb->hc_physmem_bytes,
		    (uintmax_t)live_physmem_bytes);
		ha->ha_refusal_reason = ha->ha_refusal_reason_buf;
		return (EINVAL);
	}

	/* 4. Arena tuple agreement. */
	if (cb->hc_arena_start != ha->ha_arena_start ||
	    cb->hc_arena_size != ha->ha_arena_size) {
		ha->ha_refusal_reason = "transition arena changed";
		return (EINVAL);
	}

	/*
	 * 5. Destination union: published view, checked arithmetic,
	 * strictly increasing non-overlapping, disjoint from the arena.
	 */
	if (!ha->ha_dst_valid || ha->ha_dst_intervals == NULL ||
	    ha->ha_dst_count == 0) {
		ha->ha_refusal_reason = "image destination view unavailable";
		return (EINVAL);
	}
	arena_start = ha->ha_arena_start;
	if (__builtin_add_overflow((uint64_t)arena_start, ha->ha_arena_size,
		&end)) {
		ha->ha_refusal_reason = "transition arena range overflows";
		return (EOVERFLOW);
	}
	arena_end = end;
	if (!hibernate_pa_pairs_valid(dump_avail, PHYS_AVAIL_COUNT)) {
		ha->ha_refusal_reason = "live memory map invalid";
		return (EINVAL);
	}
	count = ha->ha_dst_count;
	for (i = 0; i < count; i++) {
		start = ha->ha_dst_intervals[i * 2];
		end = ha->ha_dst_intervals[i * 2 + 1];
		if (end <= start) {
			ha->ha_refusal_reason =
			    "image destination range invalid";
			return (EINVAL);
		}
		if (i > 0 && start <= ha->ha_dst_intervals[(i - 1) * 2 + 1]) {
			ha->ha_refusal_reason =
			    "image destination ranges overlap";
			return (EINVAL);
		}
		if (start < arena_end && end > arena_start) {
			ha->ha_refusal_reason =
			    "image destination range overlaps transition arena";
			return (EINVAL);
		}
		if (!hibernate_pa_pairs_contains(dump_avail, PHYS_AVAIL_COUNT, start,
			end)) {
			ha->ha_refusal_reason =
			    "image destination range outside live memory map";
			return (EINVAL);
		}
	}

	/*
	 * The landing page and image page-table root must be restored by this
	 * image.  CR3 bit 63 is not an image value, and low bits are a PCID
	 * only when the saved CR4 enables PCIDE.
	 */
	if (!hib_pa_in_dst(ha, cb->hc_landing_pa) ||
	    !hib_pa_in_dst(ha,
		image->hi_pcb.hp_cr3 & UINT64_C(0x000ffffffffff000)) ||
	    (image->hi_pcb.hp_cr3 & (UINT64_C(1) << 63)) != 0 ||
	    ((image->hi_pcb.hp_cr4 & CR4_PCIDE) == 0 &&
		(image->hi_pcb.hp_cr3 & (HIB_PAGE_SIZE - 1)) != 0)) {
		snprintf(ha->ha_refusal_reason_buf,
		    sizeof(ha->ha_refusal_reason_buf),
		    "invalid landing page or image CR3");
		ha->ha_refusal_reason = ha->ha_refusal_reason_buf;
		return (EINVAL);
	}

	/* 6-8. Live CPU/paging + LA57/MTRR refusal via the MD helper. */
	refuse_la57 = false;
	refuse_mtrr = false;
	error = hibernate_amd64_cpu_validate(&image->hi_pcb, &refuse_la57,
	    &refuse_mtrr);
	if (refuse_la57)
		ha->ha_refusal_reason = "5-level paging is not supported";
	else if (refuse_mtrr)
		ha->ha_refusal_reason = "MTRR transition is not supported";
	else if (error != 0)
		ha->ha_refusal_reason = "CPU or paging state changed";
	if (error != 0)
		return (error);
	if (refuse_la57 || refuse_mtrr)
		return (EINVAL);

	return (0);
}

/*
 * Staging allocation: reserve destination-disjoint pages in
 * place, verify the merged destination set, and wire the
 * transition tables.
 */
static int hib_destination_at(const struct hibernate_attempt *, uint64_t,
    uint64_t *, uint64_t *, vm_paddr_t *);


static int
hib_pages_reserve(struct hibernate_attempt *ha, size_t count,
    struct hib_page_set *set)
{
	struct vm_phys_hibernate_view view;
	uint64_t vecbytes;
	u_long i, want;
	int error;

	if (ha == NULL || set == NULL || count == 0)
		return (EINVAL);
	if (count > (size_t)(u_long)-1)
		return (EOVERFLOW);
	want = (u_long)count;
	if (__builtin_mul_overflow((uint64_t)count,
		(uint64_t)sizeof(vm_paddr_t), &vecbytes))
		return (EOVERFLOW);

	set->hp_res.vr_capacity = want;
	set->hp_res.vr_count = 0;
	hibernate_vm_view_build(ha, &view);
	error = vm_phys_hibernate_reserve_count(&view, count,
	    &set->hp_res);
	if (error != 0)
		return (error);
	/* Literal success predicate: 0 && vr_count == count. */
	if (set->hp_res.vr_count != want) {
		vm_phys_hibernate_release(&set->hp_res);
		return (EINVAL);
	}

	if (set->hp_pa == NULL) {
		set->hp_pa = hib_malloc((size_t)vecbytes);
		if (set->hp_pa == NULL) {
			vm_phys_hibernate_release(&set->hp_res);
			return (ENOMEM);
		}
	}

	set->hp_count = 0;
	set->hp_wired = 0;
	for (i = 0; i < want; i++) {
		vm_page_t m;

		m = set->hp_res.vr_pages[i].vrp_page;
		set->hp_pa[i] = VM_PAGE_TO_PHYS(m);
		vm_page_wire(m);
		set->hp_wired++;
	}
	set->hp_count = want;
	return (0);
}

static void *
hib_pages_map(vm_paddr_t pa)
{
	return (PHYS_TO_DMAP(pa));
}

static void
hib_pages_release(struct hib_page_set *set)
{
	u_long i;

	if (set == NULL)
		return;
	for (i = 0; i < set->hp_count; i++)
		pagezero(PHYS_TO_DMAP(set->hp_pa[i]));
	for (i = 0; i < set->hp_wired; i++)
		vm_page_unwire_noq(PHYS_TO_VM_PAGE(set->hp_pa[i]));
	vm_phys_hibernate_release(&set->hp_res);
	set->hp_count = 0;
	set->hp_wired = 0;
}

/*
 * struct hibernate_staging: ALLOCATE's private ownership record.  hs_src
 * owns the S staged records and the sole merged P-entry PA vector.
 * hs_inplace owns the I destination records.  hs_aux owns transition pages.
 */

static int
hib_staging_pa_cmp(const void *a, const void *b)
{
	vm_paddr_t pa, pb;

	pa = *(const vm_paddr_t *)a;
	pb = *(const vm_paddr_t *)b;
	if (pa < pb)
		return (-1);
	if (pa > pb)
		return (1);
	return (0);
}

static vm_paddr_t
hib_inplace_pa(const struct vm_phys_reservation *res, u_long i)
{
	return (VM_PAGE_TO_PHYS(res->vr_pages[i].vrp_page));
}

struct hib_owned_pa {
	vm_paddr_t hop_pa;
	bool hop_vector;
};

static int
hib_owned_pa_cmp(const void *a, const void *b)
{
	const struct hib_owned_pa *left, *right;

	left = a;
	right = b;
	if (left->hop_pa < right->hop_pa)
		return (-1);
	if (left->hop_pa > right->hop_pa)
		return (1);
	return (left->hop_vector == right->hop_vector ? 0 :
		left->hop_vector		      ? -1 :
							1);
}

static int
hib_merged_verify(const struct hibernate_attempt *ha,
    const struct hibernate_staging *st, uint64_t p)
{
	struct hib_owned_pa *owned;
	vm_paddr_t dst, pa;
	uint64_t dst_first, dst_run, i, n, total;

	if (st->hs_src.hp_count != p ||
	    st->hs_inplace.vr_count + st->hs_src.hp_res.vr_count != p ||
	    st->hs_src.hp_wired != st->hs_src.hp_res.vr_count ||
	    st->hs_inplace_wired != st->hs_inplace.vr_count ||
	    __builtin_mul_overflow(p, (uint64_t)2, &total) ||
	    total > SIZE_MAX / sizeof(*owned))
		return (EINVAL);
	owned = hib_malloc((size_t)total * sizeof(*owned));
	if (owned == NULL)
		return (ENOMEM);
	n = 0;
	dst_run = 0;
	dst_first = 0;
	for (i = 0; i < p; i++) {
		if (hib_destination_at(ha, i, &dst_run, &dst_first, &dst) !=
		    0) {
			hib_free(owned);
			return (EINVAL);
		}
		pa = st->hs_src.hp_pa[i];
		if ((pa & (HIB_PAGE_SIZE - 1)) != 0 ||
		    hib_pa_in_arena(ha, pa) ||
		    (hib_pa_in_dst(ha, pa) && pa != dst)) {
			hib_free(owned);
			return (EINVAL);
		}
		owned[n++] = (struct hib_owned_pa) {
			.hop_pa = pa,
			.hop_vector = true,
		};
	}
	for (i = 0; i < st->hs_inplace.vr_count; i++) {
		pa = hib_inplace_pa(&st->hs_inplace, i);
		if ((pa & (HIB_PAGE_SIZE - 1)) != 0 || !hib_pa_in_dst(ha, pa) ||
		    hib_pa_in_arena(ha, pa)) {
			hib_free(owned);
			return (EINVAL);
		}
		if (PHYS_TO_VM_PAGE(pa) !=
		    st->hs_inplace.vr_pages[i].vrp_page) {
			hib_free(owned);
			return (EINVAL);
		}
		owned[n++] = (struct hib_owned_pa) {
			.hop_pa = pa,
			.hop_vector = false,
		};
	}
	for (i = 0; i < st->hs_src.hp_res.vr_count; i++) {
		pa = hib_inplace_pa(&st->hs_src.hp_res, i);
		if ((pa & (HIB_PAGE_SIZE - 1)) != 0 || hib_pa_in_dst(ha, pa) ||
		    hib_pa_in_arena(ha, pa)) {
			hib_free(owned);
			return (EINVAL);
		}
		if (PHYS_TO_VM_PAGE(pa) !=
		    st->hs_src.hp_res.vr_pages[i].vrp_page) {
			hib_free(owned);
			return (EINVAL);
		}
		owned[n++] = (struct hib_owned_pa) {
			.hop_pa = pa,
			.hop_vector = false,
		};
	}
	if (n != total) {
		hib_free(owned);
		return (EINVAL);
	}
	qsort(owned, (size_t)total, sizeof(*owned), hib_owned_pa_cmp);
	for (i = 0; i < total; i += 2) {
		if (owned[i].hop_pa != owned[i + 1].hop_pa ||
		    owned[i].hop_vector == owned[i + 1].hop_vector ||
		    (i != 0 && owned[i - 1].hop_pa == owned[i].hop_pa)) {
			hib_free(owned);
			return (EINVAL);
		}
	}
	hib_free(owned);
	return (0);
}

static int
hib_aux_verify(const struct hibernate_attempt *ha,
    const struct hib_page_set *aux, const vm_paddr_t *vector, uint64_t p,
    uint64_t expect)
{
	vm_paddr_t *sorted;
	uint64_t i, total;

	if (aux->hp_count != expect)
		return (EINVAL);
	total = expect + p;
	sorted = hib_malloc((size_t)total * sizeof(*sorted));
	if (sorted == NULL)
		return (ENOMEM);
	for (i = 0; i < expect; i++) {
		if ((aux->hp_pa[i] & (HIB_PAGE_SIZE - 1)) != 0 ||
		    hib_pa_in_dst(ha, aux->hp_pa[i]) ||
		    hib_pa_in_arena(ha, aux->hp_pa[i])) {
			hib_free(sorted);
			return (EINVAL);
		}
		if (PHYS_TO_VM_PAGE(aux->hp_pa[i]) !=
		    aux->hp_res.vr_pages[i].vrp_page) {
			hib_free(sorted);
			return (EINVAL);
		}
		sorted[i] = aux->hp_pa[i];
	}
	for (i = 0; i < p; i++)
		sorted[expect + i] = vector[i];
	qsort(sorted, (size_t)total, sizeof(*sorted), hib_staging_pa_cmp);
	for (i = 1; i < total; i++) {
		if (sorted[i - 1] == sorted[i]) {
			hib_free(sorted);
			return (EINVAL);
	}
	}
	hib_free(sorted);
		return (0);
}

/*
 * Destination address of destination index 'index'.  (*run, *first) is a
 * caller-owned cursor: a run index and the destination index of that
 * run's first page.  The caller initialises both to zero and passes the
 * same pair on every call.  The cursor affects only speed: any index may
 * be requested in any order, and a caller whose indices only increase or
 * only decrease pays O(P + R) in total.
 */
static int
hib_destination_at(const struct hibernate_attempt *ha, uint64_t index,
    uint64_t *run, uint64_t *first, vm_paddr_t *pa)
{
	uint64_t pages;

	if (*run >= ha->ha_dst_count)
		return (EINVAL);
	/* Step back while the index lies before the cursor's run. */
	while (index < *first) {
		if (*run == 0)
			return (EINVAL);
		(*run)--;
		pages = (ha->ha_dst_intervals[*run * 2 + 1] -
			    ha->ha_dst_intervals[*run * 2]) /
		    HIB_PAGE_SIZE;
		*first -= pages;
	}
	/* Step forward while the index lies after the cursor's run. */
	for (;;) {
		pages = (ha->ha_dst_intervals[*run * 2 + 1] -
			    ha->ha_dst_intervals[*run * 2]) /
		    HIB_PAGE_SIZE;
		if (index - *first < pages)
			break;
		if (*run + 1 >= ha->ha_dst_count)
			return (EINVAL);
		*first += pages;
		(*run)++;
	}
	*pa = ha->ha_dst_intervals[*run * 2] + (index - *first) * HIB_PAGE_SIZE;
	return (0);
}

static int
hib_inplace_reserve(struct hibernate_attempt *ha,
    struct vm_phys_reservation *res)
{
	struct vm_phys_hibernate_view view;

	hibernate_vm_view_build(ha, &view);
	return (vm_phys_hibernate_reserve_destinations(&view,
	    ha->ha_image.hi_destination_pages, res));
}

static int
hib_headroom(u_long *domain_pages, size_t capacity, u_long *total)
{
	return (vm_phys_hibernate_free_pages(domain_pages, capacity, total));
}

void
hibernate_boot_occupancy_sample(void)
{
	u_long domain_pages[MAXMEMDOM], free_queue_pages;
	uint64_t arena_pages, bytes, derived, dumpable_pages, effective;
	uint64_t occupancy;
	int error;

	error = hibernate_pa_pairs_bytes(dump_avail, PHYS_AVAIL_COUNT, &bytes);
	if (error != 0) {
		printf("hibernate: boot occupancy dumpable memory error %d; "
		       "save attempts will be refused\n",
		    error);
		hibernate_footprint_status = error;
		return;
	}
	dumpable_pages = bytes / HIB_PAGE_SIZE;

	error = hibernate_arena_sample_pages(&arena_pages);
	if (error != 0)
		arena_pages = 0;

	error = hib_headroom(domain_pages, nitems(domain_pages),
	    &free_queue_pages);
	if (error != 0) {
		printf("hibernate: boot occupancy free-page error %d; "
		       "save attempts will be refused\n",
		    error);
		hibernate_footprint_status = error;
		return;
	}

	error = hibernate_boot_occupancy_compute(dumpable_pages, arena_pages,
	    (uint64_t)free_queue_pages, &occupancy);
	if (error != 0) {
		printf("hibernate: boot occupancy overflow; "
		       "save attempts will be refused\n");
		hibernate_footprint_status = EOVERFLOW;
		return;
	}

	error = hibernate_restore_footprint_derive((uint64_t)physmem, occupancy,
	    &derived);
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
	effective = MAX((uint64_t)hibernate_restore_footprint_pages, derived);
	effective = MIN(effective, (uint64_t)HIB_FOOTPRINT_MAX);
	hibernate_restore_footprint_effective = (u_long)effective;
	hibernate_footprint_status = hibernate_footprint_invalid ? EINVAL : 0;
	printf(
	    "hibernate: boot occupancy %ju pages, restore footprint %ju pages\n",
	    (uintmax_t)occupancy,
	    (uintmax_t)hibernate_restore_footprint_effective);
}

static int
hibernate_safe_pages_alloc(struct hibernate_attempt *ha)
{
	struct hibernate_staging *st;
	vm_paddr_t *inplace;
	uint64_t P, R, S, arena_pages, bytes, dst_first, dst_run;
	uint64_t dumpable_pages, occupancy, pbytes, rbytes, src16, aux16;
	uint64_t v_aligned, V;
	uint64_t rt_aligned, Rt, x_aligned, X, T, A, window_pages;
	u_long domain_pages[MAXMEMDOM], free_queue_pages, headroom;
	size_t i;
	uint64_t ii, si;
	int error;

	printf("hibernate: resume: free pages %u\n", vm_free_count());
	if (ha == NULL || !ha->ha_has_metadata || !ha->ha_dst_valid ||
	    ha->ha_image.hi_prefix == NULL || ha->ha_has_safe_pages ||
	    ha->ha_staging != NULL || ha->ha_image.hi_destination_pages == 0)
		return (EINVAL);
	error = hibernate_pa_pairs_bytes(dump_avail, PHYS_AVAIL_COUNT, &bytes);
	if (error == 0) {
		dumpable_pages = bytes / HIB_PAGE_SIZE;
		arena_pages = ha->ha_arena_size >> PAGE_SHIFT;
		error = hib_headroom(domain_pages, nitems(domain_pages),
		    &free_queue_pages);
	}
	if (error == 0)
		error = hibernate_boot_occupancy_compute(dumpable_pages,
		    arena_pages, (uint64_t)free_queue_pages, &occupancy);
	if (error == 0)
		printf(
		    "hibernate: resume: occupancy %ju pages, image footprint %ju pages\n",
		    (uintmax_t)occupancy,
		    (uintmax_t)ha->ha_image.hi_cb.hc_restore_footprint_pages);
	P = ha->ha_image.hi_destination_pages;
	R = ha->ha_dst_count;
	if (P > ULONG_MAX || __builtin_mul_overflow(P, (uint64_t)8, &pbytes) ||
	    __builtin_mul_overflow(R, HIBERNATE_ARENA_COPY_RUN_BYTES,
		&rbytes) ||
	    __builtin_mul_overflow(P, (uint64_t)HIB_RESERVATION_RECORD_BYTES,
		&src16))
		return (EOVERFLOW);

	error = hibernate_align_up_checked(pbytes, HIB_PAGE_SIZE, &v_aligned);
	if (error != 0)
		return (error);
	V = v_aligned / HIB_PAGE_SIZE;
	error = hibernate_align_up_checked(rbytes, HIB_PAGE_SIZE, &rt_aligned);
	if (error != 0)
		return (error);
	Rt = rt_aligned / HIB_PAGE_SIZE;
	if (Rt == 0)
		return (EINVAL);

	error = hibernate_align_up_checked(ha->ha_image.hi_xsave_length, HIB_PAGE_SIZE,
	    &x_aligned);
	if (error != 0)
		return (error);
	X = x_aligned / HIB_PAGE_SIZE;
	if (X > 1)
		return (E2BIG);

	st = hib_malloc(sizeof(*st));
	if (st == NULL)
		return (ENOMEM);
	ha->ha_staging = st;
	ha->ha_has_safe_pages = true;
	st->hs_vector_pages = V;
	st->hs_xsave_pages = X;
	st->hs_run_pages = Rt;

	st->hs_inplace.vr_pages = hib_malloc((size_t)src16);
	st->hs_src.hp_res.vr_pages = hib_malloc((size_t)src16);
	if (st->hs_inplace.vr_pages == NULL ||
	    st->hs_src.hp_res.vr_pages == NULL)
		return (ENOMEM);
	st->hs_inplace.vr_capacity = (u_long)P;
	error = hib_inplace_reserve(ha, &st->hs_inplace);
	if (error != 0)
		return (error);
	for (i = 0; i < st->hs_inplace.vr_count; i++) {
		vm_page_wire(st->hs_inplace.vr_pages[i].vrp_page);
		st->hs_inplace_wired++;
	}
	S = P - st->hs_inplace.vr_count;
	st->hs_src.hp_pa = hib_malloc((size_t)pbytes);
	if (st->hs_src.hp_pa == NULL)
		return (ENOMEM);
	if (S != 0) {
		error = hib_pages_reserve(ha, (size_t)S, &st->hs_src);
		if (error != 0)
			return (error);
	} else {
		st->hs_src.hp_res.vr_capacity = 0;
	}
	inplace = NULL;
	if (st->hs_inplace.vr_count != 0) {
		inplace = hib_malloc(
		    st->hs_inplace.vr_count * sizeof(*inplace));
		if (inplace == NULL)
			return (ENOMEM);
		for (i = 0; i < st->hs_inplace.vr_count; i++)
			inplace[i] = hib_inplace_pa(&st->hs_inplace, i);
		qsort(inplace, st->hs_inplace.vr_count, sizeof(*inplace),
		    hib_staging_pa_cmp);
	}
	ii = st->hs_inplace.vr_count;
	si = S;
	dst_run = 0;
	dst_first = 0;
	for (i = (size_t)P; i-- > 0;) {
		vm_paddr_t dst;

		error = hib_destination_at(ha, i, &dst_run, &dst_first, &dst);
		if (error != 0) {
			hib_free(inplace);
			return (error);
		}
		if (ii != 0 && inplace[ii - 1] == dst)
			st->hs_src.hp_pa[i] = inplace[--ii];
		else if (si != 0)
			st->hs_src.hp_pa[i] = hib_inplace_pa(&st->hs_src.hp_res,
			    --si);
		else {
			hib_free(inplace);
			return (EINVAL);
		}
	}
	hib_free(inplace);
	if (ii != 0 || si != 0)
		return (EINVAL);
	st->hs_src.hp_count = (u_long)P;
	error = hib_merged_verify(ha, st, P);
	if (error != 0)
		return (error);

	if (__builtin_add_overflow(V, Rt, &window_pages))
		return (EOVERFLOW);
	error = hibernate_md_table_pages(ha, st->hs_src.hp_pa, P, window_pages,
	    &T);
	if (error != 0)
		return (error);
	if (T > ULONG_MAX || __builtin_add_overflow(V, X, &A) ||
	    __builtin_add_overflow(A, (uint64_t)1, &A) ||
	    __builtin_add_overflow(A, Rt, &A) ||
	    __builtin_add_overflow(A, T, &A) ||
	    __builtin_mul_overflow(A, (uint64_t)HIB_RESERVATION_RECORD_BYTES,
		&aux16))
		return (EOVERFLOW);
	st->hs_table_pages = (u_long)T;
	st->hs_aux.hp_res.vr_pages = hib_malloc((size_t)aux16);
	if (st->hs_aux.hp_res.vr_pages == NULL)
		return (ENOMEM);
	error = hib_pages_reserve(ha, (size_t)A, &st->hs_aux);
	if (error != 0)
		return (error);
	error = hib_aux_verify(ha, &st->hs_aux, st->hs_src.hp_pa, P, A);
	if (error != 0)
		return (error);
	error = hib_headroom(domain_pages, nitems(domain_pages), &headroom);
	if (error != 0)
		return (error);
	for (i = 0; i < vm_ndomains; i++)
		if (domain_pages[i] < VM_DOMAIN(i)->vmd_free_target)
			return (ENOMEM);
	for (i = 0; i < (size_t)A; i++) {
		void *va;

		va = hib_pages_map(st->hs_aux.hp_pa[i]);
		if (va == NULL)
			return (EINVAL);
		__builtin_memset(va, 0, HIB_PAGE_SIZE);
	}
	for (i = 0; i < (size_t)P; i++) {
		size_t per_page, page_idx, off;
		vm_paddr_t *vec;

		per_page = HIB_PAGE_SIZE / sizeof(vm_paddr_t);
		page_idx = i / per_page;
		off = i % per_page;
		vec = hib_pages_map(st->hs_aux.hp_pa[page_idx]);
		if (vec == NULL)
			return (EINVAL);
		vec[off] = st->hs_src.hp_pa[i];
	}
	printf("hibernate: resume: staging: %ju in place, %ju staged, "
	       "headroom %ju\n",
	    (uintmax_t)st->hs_inplace.vr_count, (uintmax_t)S,
	    (uintmax_t)headroom);
	return (0);
}

static void
hibernate_safe_pages_free(struct hibernate_attempt *ha)
{
	struct hibernate_staging *st;

	if (ha == NULL)
		return;

	st = ha->ha_staging;
	if (st == NULL) {
		ha->ha_has_safe_pages = false;
		return;
	}

	hib_pages_release(&st->hs_aux);
	for (u_long i = 0; i < st->hs_src.hp_res.vr_count; i++)
		pagezero(PHYS_TO_DMAP(
		    VM_PAGE_TO_PHYS(st->hs_src.hp_res.vr_pages[i].vrp_page)));
	for (u_long i = 0; i < st->hs_src.hp_wired; i++)
		vm_page_unwire_noq(st->hs_src.hp_res.vr_pages[i].vrp_page);
	vm_phys_hibernate_release(&st->hs_src.hp_res);
	for (u_long i = 0; i < st->hs_inplace.vr_count; i++)
		pagezero(PHYS_TO_DMAP(
		    VM_PAGE_TO_PHYS(st->hs_inplace.vr_pages[i].vrp_page)));
	for (u_long i = 0; i < st->hs_inplace_wired; i++)
		vm_page_unwire_noq(st->hs_inplace.vr_pages[i].vrp_page);
	vm_phys_hibernate_release(&st->hs_inplace);
	st->hs_src.hp_count = 0;
	st->hs_src.hp_wired = 0;
	st->hs_inplace_wired = 0;

	hib_free(st->hs_aux.hp_res.vr_pages);
	hib_free(st->hs_src.hp_res.vr_pages);
	hib_free(st->hs_inplace.vr_pages);
	hib_free(st->hs_aux.hp_pa);
	hib_free(st->hs_src.hp_pa);
	hib_free(st);

	ha->ha_staging = NULL;
	ha->ha_has_safe_pages = false;
}

/*
 * Payload streaming: walk the decoded image in file order,
 * virtualizing the zero gaps and the CRC-field bytes, reading
 * stored pages through the provider into their staging slots, and
 * folding every byte into the running CRC32C.  One page at a time.
 */
static int
hib_image_interval_next(struct hibernate_image_iterator *it,
    struct hibernate_image_interval *out)
{
	return (hibernate_image_interval_next(it, out));
}

static const uint8_t hib_zero_page[HIB_PAGE_SIZE];

/*
 * hib_crc_feed: fold [off, off+len) into *crc, splitting any piece
 * that overlaps the one 8-byte virtual-zero range [zo, zo+zl) into up
 * to three updates: before, a zero run supplied from hib_zero_page
 * rather than buf, after.  Only the CB interval can ever overlap;
 * every other call degenerates to a single plain update.
 */
static void
hib_crc_feed(uint32_t *crc, uint64_t off, const uint8_t *buf, uint64_t len,
    uint64_t zo, uint64_t zl)
{
	uint64_t piece_end, zend, ov_start, ov_end, pre_len, post_off, post_len;

	piece_end = off + len;
	if (zl == 0 || piece_end <= zo || off >= zo + zl) {
		*crc = hibernate_crc32c_update(*crc, buf, (size_t)len);
		return;
	}

	zend = zo + zl;

	pre_len = (off < zo) ? zo - off : 0;
	if (pre_len != 0)
		*crc = hibernate_crc32c_update(*crc, buf, (size_t)pre_len);

	ov_start = (off > zo) ? off : zo;
	ov_end = (piece_end < zend) ? piece_end : zend;
	*crc = hibernate_crc32c_update(*crc, hib_zero_page,
	    (size_t)(ov_end - ov_start));

	if (piece_end > zend) {
		post_off = zend - off;
		post_len = piece_end - zend;
		*crc = hibernate_crc32c_update(*crc, buf + post_off,
		    (size_t)post_len);
	}
}

/*
 * hibernate_image_walk: the sole caller of
 * hibernate_image_interval_next() (and therefore, in the production kernel
 * body, of hibernate_image_interval_next() itself).  Drives one
 * forward pass over [0, hi_image_length) and folds every covered byte
 * into a running CRC32C with the one 8-byte hc_crc32c field virtually
 * zeroed.  do_read selects READ_PAYLOAD (true: each payload byte is
 * fetched through hibernate_stage_read() before being CRC'd) or VERIFY
 * (false: every payload byte is read from the already-staged source/XSAVE
 * pages, zero provider reads).  read_buf is caller-owned scratch required
 * for read-enabled PAGES batches and must be NULL for VERIFY.  PAGES reads
 * are bounded by HIBERNATE_READ_BATCH_PAGES and never cross the current
 * iterator interval.  Never reparses a program header; file ranges and
 * classes come exclusively from the iterator and from ha_image scalars.
 *
 * *crc_out is zeroed on entry and is written only on success.
 */
static int
hibernate_image_walk(struct hibernate_attempt *ha, bool do_read,
    uint8_t *read_buf, uint32_t *crc_out)
{
	struct hibernate_image_iterator it;
	struct hibernate_image_interval iv;
	struct hibernate_image *img;
	struct hibernate_staging *st;
	uint64_t cursor, end, vec, P;
	uint32_t crc;
	int error;

	if (crc_out != NULL)
		*crc_out = 0;
	if (ha == NULL || crc_out == NULL || ha->ha_meta_buf == NULL ||
	    ha->ha_staging == NULL) {
		return (EINVAL);
	}

	img = &ha->ha_image;
	st = ha->ha_staging;
	P = img->hi_destination_pages;

	__builtin_memset(&it, 0, sizeof(it));
	it.hii_image = img;
	it.hii_phase = HIIP_METADATA;

	crc = 0xffffffffU;
	cursor = 0;
	vec = 0;

	for (;;) {
		error = hib_image_interval_next(&it, &iv);
		if (error == ENOENT)
			break;
		if (error != 0) {
			return (EINVAL);
		}
		if (iv.hii_length == 0 || iv.hii_offset != cursor) {
			return (EINVAL);
		}
		if (__builtin_add_overflow(cursor, iv.hii_length, &end) ||
		    end > img->hi_image_length) {
			return (EINVAL);
		}

		if (end <= img->hi_payload_start) {
			/*
			 * Metadata: STORED or ZERO_GAP bytes from ha_meta_buf.
			 */
			hib_crc_feed(&crc, cursor,
			    (const uint8_t *)ha->ha_meta_buf + cursor,
			    iv.hii_length, img->hi_crc_zero_offset,
			    img->hi_crc_zero_length);
		} else if (iv.hii_class == HIIC_STORED &&
		    iv.hii_offset == img->hi_xsave_offset) {
			/*
			 * Route the sole XSAVE object to its auxiliary page.
			 */
			void *xva;

			if (iv.hii_length > HIB_PAGE_SIZE) {
				return (EINVAL);
			}
			xva = hib_pages_map(
			    st->hs_aux.hp_pa[st->hs_vector_pages]);
			if (xva == NULL) {
				return (EINVAL);
			}
			if (do_read) {
				error = hibernate_stage_read(ha, cursor, xva,
				    (size_t)iv.hii_length);
				if (error != 0) {
					return (error);
				}
			}
			hib_crc_feed(&crc, cursor, xva, iv.hii_length,
			    img->hi_crc_zero_offset, img->hi_crc_zero_length);
		} else if (iv.hii_class == HIIC_STORED &&
		    iv.hii_offset == img->hi_runs_offset) {
			/*
			 * RUNS was read exactly once while building the
			 * destination view.  Feed those same immutable
			 * bytes to CRC.
			 */
			if (ha->ha_runs_raw == NULL ||
			    ha->ha_runs_raw_length != iv.hii_length)
				return (EINVAL);
			hib_crc_feed(&crc, cursor, ha->ha_runs_raw,
			    iv.hii_length, img->hi_crc_zero_offset,
			    img->hi_crc_zero_length);
		} else if (iv.hii_class == HIIC_STORED &&
		    iv.hii_offset == img->hi_pages_offset) {
			/*
			 * PAGES: bounded reads, then ordered scatter and CRC.
			 */
			uint64_t batch, pages, pg, run_pg;

			if ((iv.hii_length & (HIB_PAGE_SIZE - 1)) != 0)
				return (EINVAL);
			pages = iv.hii_length / HIB_PAGE_SIZE;
			for (pg = 0; pg < pages; pg += batch) {
				uint64_t poff;

				batch = pages - pg;
				if (batch > HIBERNATE_READ_BATCH_PAGES)
					batch = HIBERNATE_READ_BATCH_PAGES;
				if (batch == 0 || batch > P || vec > P - batch)
					return (EINVAL);
				poff = cursor + pg * HIB_PAGE_SIZE;
				if (do_read) {
					if (read_buf == NULL)
						return (EINVAL);
					error = hibernate_stage_read(ha, poff,
					    read_buf,
					    (size_t)(batch * HIB_PAGE_SIZE));
					if (error != 0)
						return (error);
				}
				for (run_pg = 0; run_pg < batch; run_pg++) {
					void *pva;

					pva = hib_pages_map(
					    st->hs_src.hp_pa[vec]);
					if (pva == NULL)
						return (EINVAL);
					if (do_read)
						__builtin_memcpy(pva,
						    read_buf +
							run_pg * HIB_PAGE_SIZE,
						    HIB_PAGE_SIZE);
					hib_crc_feed(&crc,
					    poff + run_pg * HIB_PAGE_SIZE, pva,
					    HIB_PAGE_SIZE,
					    img->hi_crc_zero_offset,
					    img->hi_crc_zero_length);
					vec++;
				}
			}
		} else if (iv.hii_class == HIIC_STORED) {
			return (EINVAL);
		} else {
			/*
			 * Payload ZERO_GAP: routed through the bounce
			 * page.  In VERIFY the gap is fed from
			 * hib_zero_page without a provider re-read:
			 * gaps are implicit zeros that are never
			 * stored, so this is correct by format,
			 * though not an independent read of provider
			 * bytes.
			 */
			uint64_t remaining, coff, bidx;
			void *bva;

			bidx = st->hs_vector_pages + st->hs_xsave_pages;
			bva = hib_pages_map(st->hs_aux.hp_pa[bidx]);
			if (bva == NULL)
				return (EINVAL);
			remaining = iv.hii_length;
			coff = 0;
			while (remaining > 0) {
				uint64_t chunk;

				chunk = (remaining < HIB_PAGE_SIZE) ?
				    remaining :
				    HIB_PAGE_SIZE;
				if (do_read) {
					error = hibernate_stage_read(ha,
					    cursor + coff, bva, (size_t)chunk);
					if (error != 0) {
						return (error);
					}
					if (!hibernate_is_all_zero(bva, (size_t)chunk)) {
						return (EINVAL);
					}
				}
				hib_crc_feed(&crc, cursor + coff, hib_zero_page,
				    chunk, img->hi_crc_zero_offset,
				    img->hi_crc_zero_length);
				coff += chunk;
				remaining -= chunk;
			}
		}

		cursor = end;
	}

	if (cursor != img->hi_image_length || vec != P) {
		return (EINVAL);
	}

	*crc_out = crc ^ 0xffffffffU;
	return (0);
}
/*
 * hibernate_payload_read: preconditions, then one forward
 * hibernate_image_walk() pass that streams every payload byte into its
 * accepted source/XSAVE page through hibernate_stage_read().  A bounded
 * 1 MiB scratch buffer is allocated for PAGES batching after all existing
 * preconditions pass, freed immediately after the walk on success or error,
 * and an allocation failure returns ENOMEM before any payload provider read.
 * The XSAVE bound is re-checked here, before any provider read, independent
 * of whether ALLOCATE published a staging record.
 */
int
hibernate_payload_read(struct hibernate_attempt *ha, uint32_t *crc_out)
{
	uint8_t *read_buf;
	uint64_t x_aligned;
	int error;

	if (crc_out != NULL)
		*crc_out = 0;
	if (ha == NULL || crc_out == NULL)
		return (EINVAL);

	error = hibernate_align_up_checked(ha->ha_image.hi_xsave_length, HIB_PAGE_SIZE,
	    &x_aligned);
	if (error != 0) {
		*crc_out = 0;
		return (error);
	}
	if (x_aligned / HIB_PAGE_SIZE > 1) {
		*crc_out = 0;
		return (E2BIG);
	}

	if (!ha->ha_has_safe_pages || ha->ha_staging == NULL) {
		*crc_out = 0;
		return (EINVAL);
	}

	read_buf = hib_malloc(HIBERNATE_READ_BATCH_PAGES * HIB_PAGE_SIZE);
	if (read_buf == NULL)
		return (ENOMEM);
	error = hibernate_image_walk(ha, true, read_buf, crc_out);
	hib_free(read_buf);
	if (error != 0)
		*crc_out = 0;
	return (error);
}
/*
 * hibernate_image_crc32c_verify: a recomputation of the whole-image
 * CRC32C from staged memory (zero provider reads; ZERO_GAP bytes come
 * from hib_zero_page, which is correct by format since gaps are never
 * stored), compared against both the decoded CB hc_crc32c and the
 * streamed crc argument.  No state is changed on any path.
 */
int
hibernate_image_crc32c_verify(struct hibernate_attempt *ha, uint32_t crc)
{
	uint32_t recomputed;
	int error;

	if (ha == NULL)
		return (EINVAL);

	error = hibernate_image_walk(ha, false, NULL, &recomputed);
	if (error != 0)
		return (error);

	if (recomputed != ha->ha_image.hi_cb.hc_crc32c)
		return (EINVAL);
	if (recomputed != crc)
		return (EINVAL);

	return (0);
}

/*
 * Quiesce and CPU stop: fence PCI bus mastering, stop every AP
 * with a bounded deadline, and keep the exact acknowledged set
 * for the rollback path.  init_aps() sends the INIT sequence the
 * RESTORE stage depends on.
 */
int
hibernate_quiesce(struct hibernate_attempt *ha)
{
	uint32_t failed_dbsf;
	u_int n_off, n_unreachable, n_tolerated;
	int error;

	if (ha == NULL)
		return (EINVAL);

	hibernate_quiesce_attempt = ha;
	memset(&hibernate_stop_cpus_state, 0,
	    sizeof(hibernate_stop_cpus_state));

	bus_topo_lock();
	/*
	 * The saved kernel resumes devices with PCI power handling frozen.
	 * The boot kernel must suspend them the same way, or it leaves
	 * functions in D3 that the saved kernel then never brings back.
	 */
	pci_set_hibernate_freeze(true);
	error = DEVICE_SUSPEND(root_bus);
	if (error != 0) {
		pci_set_hibernate_freeze(false);
		bus_topo_unlock();
		ha->ha_refusal_reason = "DEVICE_SUSPEND failed";
		return (error);
	}
	ha->ha_has_quiesce = true;
	printf("hibernate: quiesce: devices suspended\n");

	error = pci_disable_busmaster_all(&n_off, &n_unreachable,
	    &n_tolerated, &failed_dbsf);
	if (error != 0) {
		if (error == EBUSY)
			snprintf(ha->ha_refusal_reason_buf,
			    sizeof(ha->ha_refusal_reason_buf),
			    "bus master still enabled on %u:%u:%u.%u",
			    failed_dbsf >> 16, (failed_dbsf >> 8) & 0xff,
			    (failed_dbsf >> 3) & 0x1f, failed_dbsf & 0x7);
		else
			snprintf(ha->ha_refusal_reason_buf,
			    sizeof(ha->ha_refusal_reason_buf),
			    "bus-master fence failed with error %d", error);
		ha->ha_refusal_reason = ha->ha_refusal_reason_buf;
		bus_topo_unlock();
		return (error);
	}
	printf("hibernate: quiesce: bus mastering off on %u PCI functions "
	    "(%u unreachable, %u non-clearable ISA bridges tolerated)\n",
	    n_off, n_unreachable, n_tolerated);
	bus_topo_unlock();
	return (0);
}


int
hibernate_quiesce_rollback(struct hibernate_attempt *ha)
{
	int error;

	if (ha == NULL)
		return (EINVAL);
	bus_topo_lock();
	error = DEVICE_RESUME(root_bus);
	pci_set_hibernate_freeze(false);
	bus_topo_unlock();
	return (error);
}

int
hibernate_stop_cpus(cpuset_t target, cpuset_t *acknowledged)
{
	int error;

	if (acknowledged == NULL)
		return (EINVAL);
	CPU_ZERO(acknowledged);
	hibernate_stop_cpus_state.target = target;
	CPU_ZERO(&hibernate_stop_cpus_state.acknowledged);
	if (CPU_EMPTY(&target))
		return (0);
	error = stop_cpus_deadline(target, acknowledged);
	hibernate_stop_cpus_state.acknowledged = *acknowledged;
	return (error);
}


int
hibernate_restart_cpus(cpuset_t acknowledged)
{
	int error;

	error = restart_cpus_deadline(acknowledged);
	return (error);
}

int
hibernate_init_aps(cpuset_t acknowledged)
{
	int cpu;

	CPU_FOREACH_ISSET(cpu, &acknowledged) {
		lapic_ipi_raw(APIC_DEST_DESTFLD | APIC_TRIGMOD_LEVEL |
			APIC_LEVEL_ASSERT | APIC_DESTMODE_PHY |
			APIC_DELMODE_INIT,
		    cpu_apic_ids[cpu]);
		if (!lapic_ipi_wait(100))
			return (ETIMEDOUT);
		lapic_ipi_raw(APIC_DEST_DESTFLD | APIC_TRIGMOD_LEVEL |
			APIC_LEVEL_DEASSERT | APIC_DESTMODE_PHY |
			APIC_DELMODE_INIT,
		    cpu_apic_ids[cpu]);
		if (!lapic_ipi_wait(100))
			return (ETIMEDOUT);
		DELAY(10000);
	}
	return (0);
}

/*
 * Release whatever this attempt acquired, in reverse order.
 */
static void
hibernate_cleanup_terminal(const char *reason)
{
	panic("hibernate cleanup failed: %s", reason);
}

void
hibernate_attempt_cleanup(struct hibernate_attempt *ha)
{
	int error;
	bool quiesce_active;

	if (ha == NULL)
		return;
	quiesce_active = hibernate_quiesce_attempt != NULL;

	/* Step 1: admission remains closed if this attempt acquired it. */

	/* Step 2: restart exactly the APs which acknowledged STOP_CPUS. */
	/*
	 * The record is installed only when quiesce starts.  Pre-quiesce
	 * refusals have no quiesce identity or CPU acknowledgement to consume.
	 */
	if (quiesce_active && hibernate_quiesce_attempt != ha)
		hibernate_cleanup_terminal("attempt identity");
	if (quiesce_active &&
	    !CPU_EMPTY(&hibernate_stop_cpus_state.acknowledged)) {
		error = hibernate_restart_cpus(
		    hibernate_stop_cpus_state.acknowledged);
		if (error != 0)
			hibernate_cleanup_terminal("AP restart");
	}

	/* Step 3: roll back the coordinator while admission remains closed. */
	if (ha->ha_has_quiesce) {
		error = hibernate_quiesce_rollback(ha);
		if (error != 0)
			hibernate_cleanup_terminal("coordinator rollback");
		ha->ha_has_quiesce = false;
	}

	/*
	 * Step 4: restore and verify the BSP IF state captured by quiesce,
	 * then release its scheduler binding.
	 */
	if (ha->ha_q.qs_bsp_valid &&
	    (ha->ha_q.qs_stages & HIBERNATE_QS_BSP) != 0) {
		bool if_mismatch;

		intr_restore(ha->ha_q.qs_rflags);
		if_mismatch = (read_rflags() & PSL_I) !=
		    (ha->ha_q.qs_rflags & PSL_I);
		if (if_mismatch)
			hibernate_cleanup_terminal("BSP IF restore");
		thread_lock(curthread);
		sched_unbind(curthread);
		thread_unlock(curthread);
		ha->ha_q.qs_bsp_valid = false;
		ha->ha_q.qs_stages &= ~HIBERNATE_QS_BSP;
	}

	/* Step 5: the sole owned-marker clear and flush action. */
	hibernate_attempt_cleanup_marker(ha);

	/* Step 6: release resources in reverse acquisition order. */
	if (ha->ha_has_arena) {
		hibernate_arena_release(ha);
		ha->ha_has_arena = false;
	}
	if (ha->ha_has_safe_pages)
		hibernate_safe_pages_free(ha);
	if (ha->ha_has_metadata)
		hibernate_metadata_free(ha);
	if (ha->ha_has_provider || ha->ha_has_extent || ha->ha_has_root_hold)
		hibernate_coordinator_provider_release(ha);

	memset(&hibernate_stop_cpus_state, 0,
	    sizeof(hibernate_stop_cpus_state));
	hibernate_quiesce_attempt = NULL;
}

/*
 * Kernel-side resume coordinator.  The probe classifies the marker;
 * a stale-consuming, consumed or malformed marker is cleared under
 * the provider the attempt already holds, an absent marker simply
 * proceeds with the cold boot, and a pending image enters the
 * stage machine.  A refusal before the RESTORE commitment point
 * unwinds through attempt cleanup, which clears and flushes the
 * owned marker (pending or consuming), and cold-boots: the image
 * is intentionally discarded.
 */
int
hibernate_resume_attempt(struct hibernate_attempt *ha)
{
	const void *meta;
	size_t meta_len;
	uint32_t crc;
	struct hibernate_marker consuming_marker;
	cpuset_t acknowledged, target;
	enum hibernate_resume_stage stage;
	int error;

	if (ha == NULL)
		return (EINVAL);

	crc = 0;
	ha->ha_refusal_reason = NULL;

	stage = HIB_RESUME_PROBE;
	error = hibernate_coordinator_probe(ha);
	if (error != 0 || ha->ha_marker_result.class != HMC_PENDING)
		goto classify_non_pending;
	ha->ha_marker_owned = HM_OWNED_PENDING;

	stage = HIB_RESUME_READ_METADATA;
	error = hibernate_resume_meta_acquire(ha, &meta_len);
	if (error != 0)
		goto cleanup;
	meta = ha->ha_meta_buf;

	stage = HIB_RESUME_VALIDATE;
	error = hibernate_image_decode(meta, meta_len, &ha->ha_image);
	if (error != 0)
		ha->ha_refusal_reason = "image metadata malformed";
	if (error == 0) {
		error = hibernate_dst_view_build(ha);
		if (error != 0)
			ha->ha_refusal_reason =
			    "image destination view invalid";
	}
	if (error == 0) {
		/*
		 * Claim the transition arena before tuple validation
		 * so ha_arena_start/size hold the restore boot's
		 * immutable range, which hibernate_image_validate()
		 * cross-checks against the decoded CB fields.
		 * Cleanup releases the claim on any failure.
		 */
		error = hibernate_arena_claim(ha);
		if (error == 0)
			ha->ha_has_arena = true;
		else
			ha->ha_refusal_reason = hibernate_arena_refusal();
	}
	if (error == 0)
		error = hibernate_image_validate(ha);
	if (error != 0)
		goto cleanup;

	stage = HIB_RESUME_ALLOCATE;
	error = hibernate_safe_pages_alloc(ha);
	if (error != 0)
		goto cleanup;

	stage = HIB_RESUME_READ_PAYLOAD;
	error = hibernate_payload_read(ha, &crc);
	if (error != 0)
		goto cleanup;

	stage = HIB_RESUME_VERIFY;
	error = hibernate_image_crc32c_verify(ha, crc);
	if (error != 0)
		goto cleanup;
	printf("hibernate: resume: verified %ju bytes crc32c=0x%08x\n",
	    (uintmax_t)ha->ha_image.hi_cb.hc_image_length, crc);

	stage = HIB_RESUME_MD_PREPARE;
	error = hibernate_machdep_prepare(ha);
	if (error != 0)
		goto cleanup;

	thread_lock(curthread);
	sched_bind(curthread, 0);
	thread_unlock(curthread);

	ha->ha_q.qs_rflags = read_rflags();
	ha->ha_q.qs_bsp_valid = true;
	ha->ha_q.qs_stages |= HIBERNATE_QS_BSP;

	consuming_marker = ha->ha_marker_result.marker;
	consuming_marker.hm_state = HIBERNATE_MARKER_STATE_CONSUMING;
	stage = HIB_RESUME_CONSUMING;
	error = hibernate_marker_write(ha, &consuming_marker);
	if (error == 0)
		error = hibernate_marker_flush(ha);
	if (error != 0)
		goto cleanup;
	ha->ha_marker_owned = HM_OWNED_CONSUMING;

	stage = HIB_RESUME_QUIESCE;
	error = hibernate_quiesce(ha);
	if (error == 0)
		ha->ha_has_quiesce = true;
	if (error != 0)
		goto cleanup;

	stage = HIB_RESUME_STOP_CPUS;
	CPU_ZERO(&acknowledged);
	target = all_cpus;
	CPU_CLR(0, &target);
	error = hibernate_stop_cpus(target, &acknowledged);
	if (error != 0)
		goto cleanup;
	(void)intr_disable();
	printf("hibernate: stop: %u APs stopped\n", CPU_COUNT(&acknowledged));

	stage = HIB_RESUME_RESTORE;
	printf("hibernate: restore: sending INIT to %u APs\n",
	    CPU_COUNT(&acknowledged));
	error = hibernate_init_aps(acknowledged);
	if (error != 0) {
		printf("hibernate: restore: terminal fail %d\n", error);
		panic("hibernate: restore: terminal failure");
	}
	hibernate_machdep_enter();

classify_non_pending:
	switch (ha->ha_marker_result.class) {
	case HMC_STALE_CONSUMING:
	case HMC_CONSUMED:
	case HMC_MALFORMED:
		/*
		 * This narrow classification clear is gated on
		 * having acquired the exact safely writable provider, not on
		 * an image extent (a malformed marker has no known extent).
		 */
		if (ha->ha_has_provider) {
			error = hibernate_marker_clear(ha);
			if (error == 0)
				error = hibernate_marker_flush(ha);
			if (error == 0) {
				const char *state;

				state = ha->ha_marker_result.class ==
					HMC_STALE_CONSUMING ?
				    "consuming" :
				    ha->ha_marker_result.class == HMC_CONSUMED ?
				    "consumed" :
				    "malformed";
				printf(
				    "hibernate: probe: %s: cleared %s marker\n",
				    ha->ha_cp->provider->name, state);
			}
		}
		if (error != 0)
			goto cleanup;
		error = ENOENT;
		goto cleanup_no_refusal;
	case HMC_ABSENT:
		error = ENOENT;
		goto cleanup_no_refusal;
	case HMC_IO_ERROR:
		if (error == 0)
			error = ha->ha_marker_result.error != 0 ?
			    ha->ha_marker_result.error :
			    EIO;
		break;
	case HMC_PENDING:
		if (error == 0)
			error = EINVAL;
		break;
	}

cleanup:
	hibernate_refusal_print(stage, error, ha->ha_refusal_reason);
cleanup_no_refusal:
	hibernate_attempt_cleanup(ha);
	return (error);
}
