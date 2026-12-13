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
#include <sys/sysctl.h>
#include <sys/vmmeter.h>

#include <machine/atomic.h>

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
