/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Lewis Lakerink
 */

/*
 * Hibernate image decoder and interval iterator.
 *
 * hibernate_image_decode() accepts an immutable image-relative metadata
 * prefix [0, payload_start) and performs fully checked ABI 1 structural
 * validation.  It is allocation-free, performs no I/O, reads no kernel
 * globals, and executes no CPUID or XGETBV.  The result is identical
 * in the kernel and offline tool for identical bytes.
 *
 * hibernate_image_interval_next() lazily walks the decoded image,
 * returning strictly increasing non-overlapping image-relative intervals
 * covering [0, image_length) exactly once.
 */

#ifdef _HIBERNATE_USERLAND_BUILD
/*
 * Narrow portability seam: substitute kernel-only headers with
 * userland equivalents.  No layout or validation policy here.
 * sys/param.h, sys/types.h, sys/endian.h, sys/elf64.h, and
 * sys/elf_common.h are all safe in userland; only sys/systm.h
 * is kernel-only and is omitted.  bool/size_t/errno come from
 * the standard headers pulled in by hibernate_compat.h (via
 * -include in the Makefile).
 */
#include <sys/param.h>
#include <sys/elf64.h>
#include <sys/elf_common.h>
#include <sys/endian.h>
#include <sys/errno.h>
#include <sys/hibernate.h>
#else
#include "opt_acpi.h"
#include "opt_vm.h"

#ifndef DEV_ACPI
#error "options HIBERNATE requires device acpi"
#endif

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/_maxphys.h>
#include <sys/bus.h>
#include <sys/callout.h>
#include <sys/conf.h>
#include <sys/cpuset.h>
#include <sys/elf64.h>
#include <sys/elf_common.h>
#include <sys/endian.h>
#include <sys/errno.h>
#include <sys/fail.h>
#include <sys/gsb_crc32.h>
#include <sys/hash.h>
#include <sys/hibernate.h>
#include <sys/kernel.h>
#include <sys/kerneldump.h>
#include <sys/libkern.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mount.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/rman.h>
#include <sys/sched.h>
#include <sys/smp.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/vmmeter.h>
#include <sys/vnode.h>

#include <machine/atomic.h>
#include <machine/bus.h>
#include <machine/cpu.h>
#include <machine/cpufunc.h>
#include <machine/fpu.h>
#include <machine/hibernate.h>
#include <machine/md_var.h>
#include <machine/pcb.h>
#include <machine/psl.h>
#include <machine/resource.h>
#include <machine/smp.h>
#include <machine/vmparam.h>

#include <x86/apicreg.h>
#include <x86/apicvar.h>

#include <dev/pci/pcivar.h>

#include <cam/cam.h>
#include <cam/cam_periph.h>
#include <geom/geom.h>
#include <geom/geom_disk.h>

struct hibernate_stop_cpus_state {
	cpuset_t target, acknowledged, restarted, missing;
};
static struct hibernate_stop_cpus_state hibernate_stop_cpus_state;
/* The coordinator serialises resume; these proofs belong to one attempt. */
static struct hibernate_attempt *hibernate_quiesce_attempt;

/*
 * vm_dumpset.h requires PHYS_AVAIL_COUNT from vm_param.h.
 */
/* clang-format off */
#include <vm/uma.h>
#include <vm/vm.h>
#include <vm/vm_page.h>
#include <vm/vm_object.h>
#include <vm/vm_param.h>
#include <vm/vm_pagequeue.h>
#include <vm/vm_phys.h>
#include <vm/vm_reserv.h>
#include <vm/vm_dumpset.h>
/* clang-format on */
#endif /* _HIBERNATE_USERLAND_BUILD */

#ifdef _HIBERNATE_USERLAND_BUILD
/*
 * Test-only storage for the VM segment and dump-map fixtures declared by
 * hibernate_compat.h.  Every host binary compiles this translation unit,
 * giving it exactly one definition of each symbol.
 */
struct vm_phys_seg vm_phys_segs[64];
int vm_phys_nsegs;
vm_paddr_t dump_avail[PHYS_AVAIL_COUNT];
#endif

/* ELF magic bytes. */
#define ELFMAG0 0x7f
#define ELFMAG1 'E'
#define ELFMAG2 'L'
#define ELFMAG3 'F'

/*
 * ELF header field byte offsets.  We load all fields explicitly with
 * le16dec/le32dec/le64dec rather than casting the buffer to a struct.
 */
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

/* ELF program header field byte offsets within each 56-byte entry. */
#define PHDR_OFF_P_TYPE	  0
#define PHDR_OFF_P_OFFSET 8
#define PHDR_OFF_P_FILESZ 32
#define PHDR_OFF_P_MEMSZ  40
#define PHDR_OFF_P_PADDR  24

#define EHDR_SIZE	  64
#define PHDR_SIZE	  56

/* HIB_PAGE_SIZE (4096) is defined in sys/sys/hibernate.h. */

/*
 * align_up_checked: compute align_up(v, align) into *out.
 * align must be a power of two.  Returns EOVERFLOW on overflow.
 */
static int
align_up_checked(uint64_t v, uint64_t align, uint64_t *out)
{
	uint64_t mask, result;

	mask = align - 1;
	if (__builtin_add_overflow(v, mask, &result))
		return (EOVERFLOW);
	result &= ~mask;
	*out = result;
	return (0);
}

static struct hibernate_early_arena g_hibernate_early_arena;
static struct hibernate_attempt *g_hibernate_arena_owner;

/*
 * What the last hibernate_arena_select() needed and what the memory map
 * offered.  Early boot selects once; the record names the refusal when no
 * arena could be placed.
 */
static struct hibernate_arena_capacity {
	uint64_t hac_required;	  /* Arena bytes the rule needs. */
	uint64_t hac_largest_run; /* Largest eligible run below 4 GiB. */
	uint64_t hac_policy;	  /* Policy bound in bytes. */
	uint64_t hac_memory;	  /* Dumpable memory sized for. */
} g_hibernate_arena_capacity;
static const char *g_hibernate_arena_refusal;
static char g_hibernate_arena_refusal_buf[160];

/*
 * Fixed saved-kernel destination for the scalar handoff record.  The
 * terminal assembly copies the encoded record here by value before entering
 * hibernate_restore_kernel.
 */
struct hibernate_handoff_record hibernate_saved_handoff;

#ifdef _HIBERNATE_USERLAND_BUILD
/*
 * TEST-ONLY fatal handoff-validation seam.  A test callback must not return;
 * NULL preserves fatal behaviour.
 */
void (*hibernate_test_handoff_failure_fn)(const char *, uintmax_t);
int hibernate_test_consumed_write_error;
void (*hibernate_test_save_consumer_complete_fn)(struct hibernate_attempt *,
    bool);

int
hibernate_machdep_prepare(struct hibernate_attempt *ha)
{
	(void)ha;
	return (0);
}

void
hibernate_machdep_enter(void)
{
	abort();
}
#endif

/*
 * These buffers are used only by serial early-boot arena derivation.
 * Each active range is fully written before it is read.
 */
static vm_paddr_t hibernate_arena_endpoints[HIBERNATE_ARENA_INTERVAL_MAX * 2];
static struct hibernate_arena_interval
    hibernate_arena_sorted[HIBERNATE_ARENA_INTERVAL_MAX];
static struct hibernate_arena_interval
    hibernate_arena_excluded[HIBERNATE_ARENA_INTERVAL_MAX];

static int
hibernate_arena_add(uint64_t a, uint64_t b, uint64_t *result)
{
	if (__builtin_add_overflow(a, b, result))
		return (EOVERFLOW);
	return (0);
}

static int
hibernate_arena_mul(uint64_t a, uint64_t b, uint64_t *result)
{
	if (__builtin_mul_overflow(a, b, result))
		return (EOVERFLOW);
	return (0);
}

/*
 * Rule 9 has one arena size for every non-empty physical-memory size.  Keep
 * memory_bytes in the interface because early arena selection already has it,
 * but no component scales with that value.
 */
int
hibernate_arena_required(uint64_t memory_bytes,
    struct hibernate_arena_sizing *sizing)
{
	struct hibernate_arena_sizing local;
	uint64_t descriptor_unaligned, raw;
	int error;

	if (sizing == NULL)
		return (EINVAL);
	__builtin_memset(&local, 0, sizeof(local));
	if (memory_bytes == 0) {
		error = EINVAL;
		goto out;
	}

	local.has_private_page_tables =
	    HIBERNATE_ARENA_PT_PML4_PAGES * HIBERNATE_ARENA_ALIGNMENT;
	local.has_identity_map_pages =
	    HIBERNATE_ARENA_IDENTITY_MAP_PAGES * HIBERNATE_ARENA_ALIGNMENT;
	local.has_aux_descriptor_storage =
	    HIBERNATE_ARENA_AUX_DESCRIPTOR_MAX *
	    HIBERNATE_ARENA_AUX_DESCRIPTOR_BYTES;
	error = align_up_checked(local.has_aux_descriptor_storage,
	    HIBERNATE_ARENA_ALIGNMENT, &local.has_descriptor_storage);
	if (error != 0)
		goto out;
	error = hibernate_arena_mul(HIBERNATE_ARENA_OBJECT_ALIGNMENTS,
	    HIBERNATE_ARENA_ALIGNMENT - 1, &local.has_alignment_allowance);
	if (error != 0)
		goto out;

	descriptor_unaligned = local.has_aux_descriptor_storage;
	(void)descriptor_unaligned;
	raw = 0;
#define HIBERNATE_ARENA_ADD_COMPONENT(component)                     \
	do {                                                         \
		error = hibernate_arena_add(raw, (component), &raw); \
		if (error != 0)                                      \
			goto out;                                    \
	} while (0)
	HIBERNATE_ARENA_ADD_COMPONENT(HIBERNATE_ARENA_HEADER_BYTES);
	HIBERNATE_ARENA_ADD_COMPONENT(HIBERNATE_ARENA_TRAMPOLINE_BYTES);
	HIBERNATE_ARENA_ADD_COMPONENT(HIBERNATE_ARENA_STACK_BYTES);
	HIBERNATE_ARENA_ADD_COMPONENT(local.has_private_page_tables);
	HIBERNATE_ARENA_ADD_COMPONENT(local.has_identity_map_pages);
	HIBERNATE_ARENA_ADD_COMPONENT(HIBERNATE_ARENA_HANDOFF_BYTES);
	HIBERNATE_ARENA_ADD_COMPONENT(local.has_descriptor_storage);
	HIBERNATE_ARENA_ADD_COMPONENT(local.has_alignment_allowance);
	HIBERNATE_ARENA_ADD_COMPONENT(HIBERNATE_ARENA_BOUNDED_SLACK_BYTES);
#undef HIBERNATE_ARENA_ADD_COMPONENT

	local.has_raw_required = raw;
	error = align_up_checked(raw, HIBERNATE_ARENA_ALIGNMENT,
	    &local.has_required);
	if (error == 0 &&
	    local.has_required != HIBERNATE_ARENA_REQUIRED_BYTES)
		error = EINVAL;
out:
	if (error != 0)
		__builtin_memset(&local, 0, sizeof(local));
	*sizing = local;
	return (error);
}

int
hibernate_arena_layout_sizing(uint64_t arena_size,
    struct hibernate_arena_sizing *sizing)
{
	struct hibernate_arena_sizing local;
	int error;

	if (sizing == NULL)
		return (EINVAL);
	__builtin_memset(sizing, 0, sizeof(*sizing));
	if (arena_size != HIBERNATE_ARENA_REQUIRED_BYTES)
		return (EINVAL);
	error = hibernate_arena_required(1, &local);
	if (error != 0)
		return (error);
	*sizing = local;
	return (0);
}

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
 * run inside an eligible interval that ends at or below
 * HIBERNATE_ARENA_PHYS_LIMIT, so the amount of memory a boot can hibernate
 * is bounded by its largest such run and by nothing else: ENOMEM reports
 * that no run holds the arena the rule requires, and E2BIG that a run
 * does but the policy bound forbids it.
 */
int
hibernate_arena_select(const struct hibernate_arena_interval *intervals,
    size_t count, uint64_t policy_bound, uint64_t memory_bytes, vm_paddr_t *pa,
    vm_size_t *size)
{
	struct hibernate_arena_sizing sizing;
	vm_paddr_t best_start, best_end, candidate, candidate_end;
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
		if (intervals[i].hai_class != HAIC_ELIGIBLE ||
		    intervals[i].hai_end > HIBERNATE_ARENA_PHYS_LIMIT)
			continue;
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
		    candidate >= intervals[i].hai_end)
			continue;
		if (intervals[i].hai_end - candidate >
		    g_hibernate_arena_capacity.hac_largest_run)
			g_hibernate_arena_capacity.hac_largest_run =
			    intervals[i].hai_end - candidate;
		if (__builtin_add_overflow(candidate, sizing.has_required,
			&candidate_end) ||
		    candidate_end > intervals[i].hai_end ||
		    candidate_end > HIBERNATE_ARENA_PHYS_LIMIT)
			continue;
		if (best_end == 0 || candidate < best_start ||
		    (candidate == best_start &&
			intervals[i].hai_end > best_end)) {
			best_start = candidate;
			best_end = intervals[i].hai_end;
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

int
hibernate_arena_split_pairs(const vm_paddr_t *input, size_t input_count,
    vm_paddr_t arena_start, vm_paddr_t arena_end, vm_paddr_t *output,
    size_t output_capacity, size_t *output_count)
{
	vm_paddr_t start, end;
	size_t i, n;

	if (output_count == NULL)
		return (EINVAL);
	*output_count = 0;
	if (input == NULL || output == NULL || input_count % 2 != 0 ||
	    arena_start >= arena_end)
		return (EINVAL);
	n = 0;
	for (i = 0; i < input_count; i += 2) {
		start = input[i];
		end = input[i + 1];
		if (start >= end || (i != 0 && input[i - 1] > start))
			return (EINVAL);
#define HIBERNATE_ARENA_EMIT(pair_start, pair_end)                  \
	do {                                                        \
		if (n > output_capacity || output_capacity - n < 2) \
			return (EOVERFLOW);                         \
		output[n++] = (pair_start);                         \
		output[n++] = (pair_end);                           \
	} while (0)
		if (end <= arena_start || start >= arena_end) {
			HIBERNATE_ARENA_EMIT(start, end);
		} else {
			if (start < arena_start)
				HIBERNATE_ARENA_EMIT(start, arena_start);
			if (end > arena_end)
				HIBERNATE_ARENA_EMIT(arena_end, end);
		}
#undef HIBERNATE_ARENA_EMIT
	}
	*output_count = n;
	return (0);
}

void
hibernate_arena_reset(void)
{
	__builtin_memset(&g_hibernate_early_arena, 0,
	    sizeof(g_hibernate_early_arena));
	g_hibernate_arena_owner = NULL;
	g_hibernate_arena_refusal = NULL;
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
		    g_hibernate_early_arena.hea_size == size &&
		    g_hibernate_early_arena.hea_rule_version ==
			HIBERNATE_ARENA_RULE_VERSION)
			return (0);
		return (EBUSY);
	}
	g_hibernate_early_arena.hea_start = pa;
	g_hibernate_early_arena.hea_size = size;
	g_hibernate_early_arena.hea_rule_version = HIBERNATE_ARENA_RULE_VERSION;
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
	if (!g_hibernate_early_arena.hea_valid ||
	    g_hibernate_early_arena.hea_rule_version !=
		HIBERNATE_ARENA_RULE_VERSION)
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
 * is_all_zero: return true iff every byte in buf[0..len) is zero.
 */
static bool
is_all_zero(const uint8_t *buf, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++) {
		if (buf[i] != 0)
			return (false);
	}
	return (true);
}

struct hibernate_marker_binding {
	off_t io_offset;
	uint64_t media_base;
	uint64_t media_size;
};

#ifdef _HIBERNATE_USERLAND_BUILD
/*
 * Test-only consumer seams let host tests exercise the production marker
 * algorithm without emulating GEOM.
 */
int (*hibernate_test_consumer_read_fn)(struct hibernate_attempt *, off_t,
    void *, size_t);
int (*hibernate_test_consumer_write_fn)(struct hibernate_attempt *, off_t,
    void *, size_t);
int (*hibernate_test_consumer_flush_fn)(struct hibernate_attempt *);
#endif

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
#ifdef _KERNEL
	void *data;
	int error;

	data = g_read_data(ha->ha_cp, binding->io_offset, length, &error);
	if (data == NULL)
		return (error != 0 ? error : EIO);
	memcpy(buf, data, length);
	g_free(data);
	return (0);
#else
	if (hibernate_test_consumer_read_fn == NULL)
		return (EOPNOTSUPP);
	return (hibernate_test_consumer_read_fn(ha, binding->io_offset, buf,
	    length));
#endif
}

/*
 * Write one marker sector through the bound GEOM consumer while keeping the
 * caller's read-modify-write logic common.
 */
static int
hibernate_marker_backend_write(struct hibernate_attempt *ha,
    const struct hibernate_marker_binding *binding, void *buf, size_t length)
{
#ifdef _KERNEL
	return (g_write_data(ha->ha_cp, binding->io_offset,
	    __DECONST(void *, buf), length));
#else
	if (hibernate_test_consumer_write_fn == NULL)
		return (EOPNOTSUPP);
	return (hibernate_test_consumer_write_fn(ha, binding->io_offset, buf,
	    length));
#endif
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

#ifdef _KERNEL
	error = g_io_flush(ha->ha_cp);
#else
	if (hibernate_test_consumer_flush_fn == NULL)
		return (EOPNOTSUPP);
	error = hibernate_test_consumer_flush_fn(ha);
#endif
	return (error == EOPNOTSUPP ? 0 : error);
}

static int
hibernate_marker_image_valid(uint64_t media_base, uint64_t media_size,
    const struct hibernate_marker *m)
{
	uint64_t image_end, media_end;

	if (media_size == 0 ||
	    __builtin_add_overflow(media_base, media_size, &media_end))
		return (EOVERFLOW);
	if (m->hm_image_length == 0 ||
	    __builtin_add_overflow(m->hm_image_offset, m->hm_image_length,
		&image_end))
		return (EINVAL);
	if (m->hm_image_offset < media_base || image_end > media_end)
		return (EINVAL);
	return (0);
}

static int
hibernate_marker_decode(uint64_t media_base, uint64_t media_size,
    const uint8_t *buf, struct hibernate_marker *out)
{
	struct hibernate_marker m;
	uint32_t reserved;
	int error;

	m.hm_magic = le64dec(buf + HIBERNATE_MARKER_OFF_MAGIC);
	m.hm_version = le32dec(buf + HIBERNATE_MARKER_OFF_VERSION);
	m.hm_state = le32dec(buf + HIBERNATE_MARKER_OFF_STATE);
	m.hm_image_offset = le64dec(buf + HIBERNATE_MARKER_OFF_IMAGE_OFFSET);
	m.hm_image_length = le64dec(buf + HIBERNATE_MARKER_OFF_IMAGE_LENGTH);
	m.hm_crc32c = le32dec(buf + HIBERNATE_MARKER_OFF_CRC32C);
	reserved = le32dec(buf + HIBERNATE_MARKER_OFF_RESERVED_024);

	if (m.hm_magic == 0) {
		if (m.hm_version != 0 || m.hm_state != 0 ||
		    m.hm_image_offset != 0 || m.hm_image_length != 0 ||
		    m.hm_crc32c != 0 || reserved != 0)
			return (EINVAL);
		*out = m;
		return (0);
	}
	if (m.hm_version != HIBERNATE_MARKER_VERSION || reserved != 0)
		return (EINVAL);
	switch (m.hm_state) {
	case HIBERNATE_MARKER_STATE_PENDING:
	case HIBERNATE_MARKER_STATE_CONSUMING:
	case HIBERNATE_MARKER_STATE_CONSUMED:
		break;
	default:
		return (EINVAL);
	}
	error = hibernate_marker_image_valid(media_base, media_size, &m);
	if (error != 0)
		return (error);
	*out = m;
	return (0);
}

static void
hibernate_marker_encode(uint8_t *buf, const struct hibernate_marker *m)
{
	le64enc(buf + HIBERNATE_MARKER_OFF_MAGIC, m->hm_magic);
	le32enc(buf + HIBERNATE_MARKER_OFF_VERSION, m->hm_version);
	le32enc(buf + HIBERNATE_MARKER_OFF_STATE, m->hm_state);
	le64enc(buf + HIBERNATE_MARKER_OFF_IMAGE_OFFSET, m->hm_image_offset);
	le64enc(buf + HIBERNATE_MARKER_OFF_IMAGE_LENGTH, m->hm_image_length);
	le32enc(buf + HIBERNATE_MARKER_OFF_CRC32C, m->hm_crc32c);
	le32enc(buf + HIBERNATE_MARKER_OFF_RESERVED_024, 0);
}

static bool
hibernate_marker_immutable_equal(const struct hibernate_marker *a,
    const struct hibernate_marker *b)
{
	return (a->hm_magic == b->hm_magic && a->hm_version == b->hm_version &&
	    a->hm_image_offset == b->hm_image_offset &&
	    a->hm_image_length == b->hm_image_length &&
	    a->hm_crc32c == b->hm_crc32c);
}

int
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

int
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

int
hibernate_resume_complete(struct hibernate_attempt *ha)
{
	struct hibernate_marker consumed;
	int error;

	if (ha == NULL)
		return (EINVAL);
	error = 0;
#ifdef _KERNEL
	KFAIL_POINT_ERROR(DEBUG_FP, hibernate_consumed_write, error);
#else
	error = hibernate_test_consumed_write_error;
#endif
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
#ifdef _KERNEL
	hibernate_save_consumer_complete(ha, error == 0);
	if (error != 0)
		printf("hibernate: resume: CONSUMED write failed: error %d\n",
		    error);
#else
	if (hibernate_test_save_consumer_complete_fn != NULL)
		hibernate_test_save_consumer_complete_fn(ha, error == 0);
#endif
	return (error);
}

int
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

int
hibernate_marker_flush(struct hibernate_attempt *ha)
{
	struct hibernate_marker_binding binding;
	int error;

	error = hibernate_marker_binding(ha, false, false, &binding);
	if (error != 0)
		return (error);
	return (hibernate_marker_backend_flush(ha, &binding));
}

void
hibernate_marker_decode_complete(const uint8_t *buf,
    struct hibernate_marker *marker, uint32_t *reserved)
{
	memset(marker, 0, sizeof(*marker));
	marker->hm_magic = le64dec(buf + HIBERNATE_MARKER_OFF_MAGIC);
	marker->hm_version = le32dec(buf + HIBERNATE_MARKER_OFF_VERSION);
	marker->hm_state = le32dec(buf + HIBERNATE_MARKER_OFF_STATE);
	marker->hm_image_offset = le64dec(
	    buf + HIBERNATE_MARKER_OFF_IMAGE_OFFSET);
	marker->hm_image_length = le64dec(
	    buf + HIBERNATE_MARKER_OFF_IMAGE_LENGTH);
	marker->hm_crc32c = le32dec(buf + HIBERNATE_MARKER_OFF_CRC32C);
	*reserved = le32dec(buf + HIBERNATE_MARKER_OFF_RESERVED_024);
}

enum hibernate_marker_class
hibernate_marker_classify(uint64_t marker_offset, uint64_t media_size,
    const struct hibernate_marker *marker, uint32_t reserved)
{
	uint64_t expected, image_end, media_end;

	if (marker->hm_magic == 0)
		return (HMC_ABSENT);
	if (marker->hm_magic != HIBERNATE_MARKER_MAGIC ||
	    marker->hm_version != HIBERNATE_MARKER_VERSION || reserved != 0)
		return (HMC_MALFORMED);
	if (media_size == 0 ||
	    __builtin_add_overflow(marker_offset, media_size, &media_end) ||
	    __builtin_add_overflow(marker_offset, HIBERNATE_METADATA_SIZE,
		&expected) ||
	    marker->hm_image_offset != expected ||
	    marker->hm_image_length == 0 ||
	    __builtin_add_overflow(marker->hm_image_offset,
		marker->hm_image_length, &image_end) ||
	    image_end > media_end)
		return (HMC_MALFORMED);

	switch (marker->hm_state) {
	case HIBERNATE_MARKER_STATE_PENDING:
		return (HMC_PENDING);
	case HIBERNATE_MARKER_STATE_CONSUMING:
		return (HMC_STALE_CONSUMING);
	case HIBERNATE_MARKER_STATE_CONSUMED:
		return (HMC_CONSUMED);
	default:
		return (HMC_MALFORMED);
	}
}

/*
 * Map a raw transfer outcome to a complete typed result.  This is shared so
 * the probe and userland tests use one authoritative path.
 */
int
hibernate_marker_result_from_transfer(int error, size_t transferred,
    const uint8_t *sector, uint64_t marker_offset, uint64_t provider_size,
    struct hibernate_marker_result *out)
{
	uint32_t reserved;

	memset(out, 0, sizeof(*out));
	if (error != 0 || transferred != DEV_BSIZE) {
		out->class = HMC_IO_ERROR;
		out->error = error != 0 ? error : EIO;
		return (out->error);
	}

	hibernate_marker_decode_complete(sector, &out->marker, &reserved);
	out->class = hibernate_marker_classify(marker_offset, provider_size,
	    &out->marker, reserved);
	return (0);
}

#ifdef _HIBERNATE_USERLAND_BUILD
/*
 * Host builds omit the kernel discovery/ownership block that contains the
 * restore probe.  This narrow arm exercises the same marker backend and typed
 * transfer classifier for fake-consumer regressions.
 */
int
hibernate_probe(struct hibernate_attempt *ha)
{
	struct hibernate_marker_binding binding;
	uint8_t sector[DEV_BSIZE];
	int error;

	if (ha == NULL)
		return (EINVAL);
	if (ha->ha_cp == NULL)
		return (hibernate_marker_result_from_transfer(ENXIO, 0, NULL,
		    ha->ha_marker_offset, ha->ha_provider_size,
		    &ha->ha_marker_result));

	error = hibernate_marker_binding(ha, true, false, &binding);
	if (error == 0)
		error = hibernate_marker_backend_read(ha, &binding, sector,
		    sizeof(sector));
	return (hibernate_marker_result_from_transfer(error,
	    error == 0 ? sizeof(sector) : 0, error == 0 ? sector : NULL,
	    ha->ha_marker_offset, ha->ha_provider_size,
	    &ha->ha_marker_result));
}
#endif

/*
 * int hibernate_boot_occupancy_compute: pure arithmetic core of boot-occupancy
 * sampling.  Subtract the arena and free queues from dumpable memory in that
 * order, refusing an underflow rather than accepting a wrapped occupancy.
 */
int
hibernate_boot_occupancy_compute(uint64_t dumpable_pages, uint64_t arena_pages,
    uint64_t free_queue_pages, uint64_t *occupancy_pages_out)
{
	uint64_t occupancy_pages;

	if (occupancy_pages_out == NULL)
		return (EINVAL);
	if (__builtin_sub_overflow(dumpable_pages, arena_pages,
		&occupancy_pages))
		return (EOVERFLOW);
	if (__builtin_sub_overflow(occupancy_pages, free_queue_pages,
		&occupancy_pages))
		return (EOVERFLOW);
	*occupancy_pages_out = occupancy_pages;
	return (0);
}

/*
 * hibernate_restore_footprint_compute: pure arithmetic core of footprint
 * derivation.  Takes destination_union_pages, measured occupancy_pages, and
 * free_target_pages explicitly so host-runnable tests can exercise the
 * production formula without kernel dependencies.
 *
 * This function is compiled in both kernel and userland modes
 * (_HIBERNATE_USERLAND_BUILD) and contains no kernel-only calls.
 *
 * Components (all rounded up to whole pages):
 *   1. Fresh-kernel occupancy pages.
 *   2. Metadata prefix storage: HIB_METADATA_MAX_BYTES.
 *   3. Per-page workspace: destination_union_pages * 72 bytes.
 *   4. One maximum BIO/backend transfer buffer: HIB_MAXPHYS_BYTES.
 *   5. Arena-external MD workspace: HIB_SCRATCH_STACK_BYTES.
 *   6. One fixed page for record allocation/alignment overhead.
 *   7. 25% fragmentation margin (checked ceiling division).
 *   8. Caller-supplied free-page target.
 *
 * Returns 0 with *derived_pages_out set on success, EOVERFLOW on
 * arithmetic overflow, or ENOMEM if the result exceeds HIB_FOOTPRINT_MAX.
 */
/*
 * hib_compute_pages_roundup: inline page-size roundup for use in the
 * userland-buildable footprint computation.
 * Returns EOVERFLOW when the rounded result would overflow uint64_t.
 */
static inline int
hib_compute_pages_roundup(uint64_t bytes, uint64_t *pages_out)
{
	uint64_t rounded;

	if (bytes == 0) {
		*pages_out = 0;
		return (0);
	}
	if (__builtin_add_overflow(bytes, HIB_PAGE_SIZE - 1, &rounded))
		return (EOVERFLOW);
	*pages_out = rounded / HIB_PAGE_SIZE;
	return (0);
}

int
hibernate_restore_footprint_compute(uint64_t destination_union_pages,
    uint64_t occupancy_pages, uint64_t free_target_pages,
    uint64_t *derived_pages_out)
{
	uint64_t total, pg, bytes, margin, margin_ceil;

	if (derived_pages_out == NULL)
		return (EINVAL);

	total = 0;

	/* 1. Measured fresh-kernel boot occupancy. */
	if (__builtin_add_overflow(total, occupancy_pages, &total))
		return (EOVERFLOW);

	/* 2. Metadata prefix (at most HIB_METADATA_MAX_BYTES). */
	if (hib_compute_pages_roundup(HIB_METADATA_MAX_BYTES, &pg) != 0)
		return (EOVERFLOW);
	if (__builtin_add_overflow(total, pg, &total))
		return (EOVERFLOW);

	/* 3. Per-page workspace: destination_union_pages * 72 bytes. */
	if (__builtin_mul_overflow(destination_union_pages, (uint64_t)72,
		&bytes))
		return (EOVERFLOW);
	if (hib_compute_pages_roundup(bytes, &pg) != 0)
		return (EOVERFLOW);
	if (__builtin_add_overflow(total, pg, &total))
		return (EOVERFLOW);

	/*
	 * 4. One maximum BIO/backend transfer buffer.
	 * Use HIB_MAXPHYS_BYTES (defined in hibernate.h) to avoid
	 * depending on MAXPHYS (kernel-only via sys/_maxphys.h).
	 */
	if (hib_compute_pages_roundup(HIB_MAXPHYS_BYTES, &pg) != 0)
		return (EOVERFLOW);
	if (__builtin_add_overflow(total, pg, &total))
		return (EOVERFLOW);

	/*
	 * 5. Arena-external MD workspace.
	 * Use HIB_SCRATCH_STACK_BYTES (defined in hibernate.h) to avoid
	 * depending on HIBERNATE_SCRATCH_STACK_SIZE (machine-dependent).
	 */
	if (hib_compute_pages_roundup(HIB_SCRATCH_STACK_BYTES, &pg) != 0)
		return (EOVERFLOW);
	if (__builtin_add_overflow(total, pg, &total))
		return (EOVERFLOW);

	/* 6. Fixed record allocation/alignment overhead. */
	if (__builtin_add_overflow(total, (uint64_t)1, &total))
		return (EOVERFLOW);

	/*
	 * 7. 25% fragmentation margin: ceil(total * 25 / 100).
	 * Computed as checked ceiling division: (total * 25 + 99) / 100.
	 */
	if (__builtin_mul_overflow(total, HIB_FRAG_PCT, &margin))
		return (EOVERFLOW);
	if (__builtin_add_overflow(margin, HIB_FRAG_DIV - 1, &margin_ceil))
		return (EOVERFLOW);
	margin_ceil /= HIB_FRAG_DIV;
	if (__builtin_add_overflow(total, margin_ceil, &total))
		return (EOVERFLOW);

	/* 8. Preserve the allocator's free-page target after the margin. */
	if (__builtin_add_overflow(total, free_target_pages, &total))
		return (EOVERFLOW);

	if (total > HIB_FOOTPRINT_MAX)
		return (ENOMEM);

	*derived_pages_out = total;
	return (0);
}

/*
 * hibernate_dst_interval_contains: test whether physical address pa falls
 * within ha's published [start, end) destination-interval view.
 *
 * This is the pure, dual-build-compiled core shared by
 * hibernate_page_is_destination() (the kernel-only vm_page_t-based public
 * predicate, below) and the production publish-then-verify gate in
 * hibernate_writer_runs_verify().  Factoring the interval scan out of
 * hibernate_page_is_destination() lets the identical logic run in
 * userland tests, which cannot construct a real vm_page_t.
 *
 * Returns false when ha is NULL, no view has been published
 * (ha_dst_valid == false), or the interval array/count is empty.
 */
bool
hibernate_dst_interval_contains(const struct hibernate_attempt *ha,
    vm_paddr_t pa)
{
	vm_paddr_t start, end;
	uint64_t hi, lo, mid;

	if (ha == NULL || !ha->ha_dst_valid || ha->ha_dst_intervals == NULL ||
	    ha->ha_dst_count == 0)
		return (false);

	/*
	 * Intervals are sorted and non-overlapping; locate the last interval
	 * whose start is not greater than pa in logarithmic time.
	 */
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
 * hibernate_dst_page_agrees: compare two independently derived
 * classifications for the single physical page at pa and report whether
 * they agree.
 *
 *   1. "expected": FREE-set/arena exclusion, recomputed from sorted_free
 *      and [arena_start, arena_end) using the identical merge-scan rule
 *      hibernate_writer_runs_build() applies while constructing runs.
 *   2. "predicate": hibernate_dst_interval_contains(ha, pa) -- the exact
 *      logic hibernate_page_is_destination() evaluates against the
 *      *published* view (ha->ha_dst_intervals / ha->ha_dst_valid).
 *
 * This is the pure, dual-build-compiled comparator shared by the
 * production hibernate_writer_runs_verify() gate and host-runnable tests,
 * which cannot walk vm_phys_segs[] directly.
 *
 * *free_idx is a monotonic merge-scan cursor the caller must carry across
 * strictly ascending pa values drawn from one sorted_free array; sorted_free
 * must already be sorted ascending (the same array hibernate_writer_runs_
 * build() produces via qsort(free_scratch, ...)).  arena_end == 0 means no
 * arena is in effect.
 *
 * Returns true when the expected classification and the predicate verdict
 * agree, false on any disagreement.
 */
bool
hibernate_dst_page_agrees(const struct hibernate_attempt *ha,
    const vm_paddr_t *sorted_free, size_t free_count, size_t *free_idx,
    vm_paddr_t arena_start, vm_paddr_t arena_end, vm_paddr_t pa)
{
	bool excluded, expected_dst, predicate_dst;

	while (*free_idx < free_count && sorted_free[*free_idx] < pa)
		(*free_idx)++;
	excluded = (*free_idx < free_count && sorted_free[*free_idx] == pa);
	if (excluded)
		(*free_idx)++;
	if (!excluded && arena_end != 0 && pa >= arena_start && pa < arena_end)
		excluded = true;

	expected_dst = !excluded;
	predicate_dst = hibernate_dst_interval_contains(ha, pa);
	return (expected_dst == predicate_dst);
}

/*
 * hibernate_capacity_check: checked restore-staging capacity test.
 *
 * Inputs (all in pages):
 *   b->physmem_pages                  Total physical pages.
 *   b->arena_pages                    Transition-arena pages (disjoint).
 *   b->destination_union_pages        Union of all RUNS destination pages.
 *   b->restore_kernel_footprint_budget Conservative restore footprint.
 *   b->transition_table_pages          Rule-9 staging and run-buffer pages.
 *
 * Outputs:
 *   r->eligible_source_pages   Residual after arena + dst + footprint.
 *   r->required_source_pages   Transition-table pages.
 *   r->shortfall_pages         max(total - physmem, 0).
 *
 * Return codes:
 *   0         Sufficient, including equality.
 *   EINVAL    Null pointer, zero required cardinality, or impossible sizes.
 *   EOVERFLOW Checked arithmetic failure.
 *   ENOMEM    Valid cardinalities but insufficient restore staging.
 */
int
hibernate_capacity_check(const struct hibernate_capacity_budget *b,
    struct hibernate_capacity_result *r)
{
	uint64_t eligible, total;

	if (r != NULL)
		memset(r, 0, sizeof(*r));
	if (b == NULL || r == NULL)
		return (EINVAL);
	if (b->physmem_pages == 0 || b->destination_union_pages == 0)
		return (EINVAL);
	if (b->arena_pages > b->physmem_pages ||
	    b->destination_union_pages > b->physmem_pages)
		return (EINVAL);

	r->required_source_pages = b->transition_table_pages;
	total = b->destination_union_pages;
	if (__builtin_add_overflow(total, b->arena_pages, &total) ||
	    __builtin_add_overflow(total, b->restore_kernel_footprint_budget,
		&total) ||
	    __builtin_add_overflow(total, b->transition_table_pages, &total)) {
		memset(r, 0, sizeof(*r));
		return (EOVERFLOW);
	}

	eligible = b->physmem_pages - b->destination_union_pages;
	if (b->arena_pages >= eligible)
		eligible = 0;
	else
		eligible -= b->arena_pages;
	if (b->restore_kernel_footprint_budget >= eligible)
		eligible = 0;
	else
		eligible -= b->restore_kernel_footprint_budget;
	r->eligible_source_pages = eligible;

	if (total > b->physmem_pages) {
		r->shortfall_pages = total - b->physmem_pages;
		return (ENOMEM);
	}
	return (0);
}

/*
 * Derive the reservation reclaim target from the projected restore-staging
 * budget.  The shortfall is the summed budget less physmem; unlike
 * hibernate_capacity_check() it does not refuse a projected D above physmem,
 * because that is the state reclaim can repair.  A projection with no
 * shortfall requests nothing; otherwise the target adds margin and gap, the
 * pages exposed before capture starts counting them.  Projection never grants
 * admission.
 */
int
hibernate_reclaim_target(const struct hibernate_capacity_budget *b,
    uint64_t margin, uint64_t gap, uint64_t *shortfall, uint64_t *target)
{
	uint64_t total, t;

	if (shortfall != NULL)
		*shortfall = 0;
	if (target != NULL)
		*target = 0;
	if (b == NULL || shortfall == NULL || target == NULL ||
	    b->physmem_pages == 0)
		return (EINVAL);
	if (__builtin_add_overflow(b->destination_union_pages, b->arena_pages,
		&total) ||
	    __builtin_add_overflow(total, b->restore_kernel_footprint_budget,
		&total) ||
	    __builtin_add_overflow(total, b->transition_table_pages, &total))
		return (EOVERFLOW);
	if (total <= b->physmem_pages)
		return (0);
	if (__builtin_add_overflow(total - b->physmem_pages, margin, &t) ||
	    __builtin_add_overflow(t, gap, &t))
		return (EOVERFLOW);
	*shortfall = total - b->physmem_pages;
	*target = t;
	return (0);
}

/*
 * Conservative rule-9 bound for staging tables and run buffers:
 *
 *   leaf: 2048 + 512 * ceil(dumpable GiB)
 *   PD:    128 +       ceil(dumpable GiB)
 *   PDPT:  ceil(maxpa / 2^39)
 *   extra: one page reserved by the transition-table contract
 *
 * D and S can touch no more 2 MiB and 1 GiB regions than the dumpable-byte
 * step terms plus the VM_PHYSSEG_MAX-derived base margins.  maxpa, rather
 * than the byte total, bounds distinct 512 GiB identity regions.  The
 * landing terms are covered by the fixed margins.  Add the window's PDPT,
 * PD, and leaf terms plus pages(64*R).  Therefore this is at least the exact
 * staging requirement measured by
 * hibernate_md_table_pages() for every map admitted by capacity.
 */
int
hibernate_table_page_bound(uint64_t dumpable_bytes, vm_paddr_t maxpa,
    uint64_t destination_pages, uint64_t run_count, uint64_t *pages_out)
{
	uint64_t leaf, pd, pdpt, pages, steps;
	uint64_t run_bytes, run_pages, vector_pages, window_pages;
	uint64_t window_pd, window_leaf;

	if (pages_out == NULL)
		return (EINVAL);
	*pages_out = 0;
	if (dumpable_bytes == 0 || maxpa == 0 || destination_pages == 0 ||
	    run_count == 0)
		return (EINVAL);
	steps = dumpable_bytes /
	    HIBERNATE_ARENA_SOURCE_VECTOR_MEMORY_STEP;
	if (dumpable_bytes % HIBERNATE_ARENA_SOURCE_VECTOR_MEMORY_STEP != 0)
		steps++;
	if (__builtin_mul_overflow(steps,
		HIBERNATE_ARENA_PT_LEAF_STEP_PAGES, &leaf) ||
	    __builtin_add_overflow(leaf,
		HIBERNATE_ARENA_PT_LEAF_BASE_PAGES, &leaf) ||
	    __builtin_mul_overflow(steps,
		HIBERNATE_ARENA_PT_PD_STEP_PAGES, &pd) ||
	    __builtin_add_overflow(pd,
		HIBERNATE_ARENA_PT_PD_BASE_PAGES, &pd))
		return (EOVERFLOW);
	pdpt = (uint64_t)maxpa / (UINT64_C(1) << 39);
	if ((uint64_t)maxpa % (UINT64_C(1) << 39) != 0)
		pdpt++;
	if (__builtin_mul_overflow(run_count, (uint64_t)64, &run_bytes))
		return (EOVERFLOW);
	run_pages = run_bytes / HIB_PAGE_SIZE;
	if (run_bytes % HIB_PAGE_SIZE != 0)
		run_pages++;
	if (__builtin_mul_overflow(destination_pages,
		(uint64_t)sizeof(vm_paddr_t), &vector_pages))
		return (EOVERFLOW);
	if (vector_pages % HIB_PAGE_SIZE != 0)
		vector_pages = vector_pages / HIB_PAGE_SIZE + 1;
	else
		vector_pages /= HIB_PAGE_SIZE;
	if (__builtin_mul_overflow(run_count,
		HIBERNATE_ARENA_COPY_RUN_BYTES, &window_pages))
		return (EOVERFLOW);
	if (window_pages % HIB_PAGE_SIZE != 0)
		window_pages = window_pages / HIB_PAGE_SIZE + 1;
	else
		window_pages /= HIB_PAGE_SIZE;
	if (__builtin_add_overflow(vector_pages, window_pages, &window_pages))
		return (EOVERFLOW);
	window_pd = window_pages / UINT64_C(262144);
	if (window_pages % UINT64_C(262144) != 0)
		window_pd++;
	window_leaf = window_pages / UINT64_C(512);
	if (window_pages % UINT64_C(512) != 0)
		window_leaf++;
	if (__builtin_add_overflow(leaf, pd, &pages) ||
	    __builtin_add_overflow(pages, pdpt, &pages) ||
	    __builtin_add_overflow(pages, (uint64_t)1, &pages) ||
	    __builtin_add_overflow(pages, window_pd, &pages) ||
	    __builtin_add_overflow(pages, window_leaf, &pages) ||
	    __builtin_add_overflow(pages, run_pages, &pages))
		return (EOVERFLOW);
	*pages_out = pages;
	return (0);
}

/*
 * Footprint derivation status, set by hibernate_boot_occupancy_sample().
 * Zero means hibernate_restore_footprint_effective is usable.  EOVERFLOW
 * means occupancy or footprint arithmetic overflowed; ENOMEM means the
 * derived minimum exceeded HIB_FOOTPRINT_MAX.  EINVAL means no sample has
 * completed yet.
 */
static int hibernate_footprint_status = EINVAL;

/*
 * hibernate_footprint_check: enforce the footprint status recorded at boot.
 *
 * Returns 0 when the footprint configuration and derivation are valid.
 * Returns EINVAL before boot occupancy has been sampled.
 * Returns EOVERFLOW when occupancy or derivation arithmetic overflowed.
 * Returns ENOMEM when the derived minimum exceeds HIB_FOOTPRINT_MAX.
 *
 * Must be called before the freeze (before AP stop) so refusal is clean.
 */
int
hibernate_footprint_check(void)
{
	return (hibernate_footprint_status);
}

#ifndef _HIBERNATE_USERLAND_BUILD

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

static struct hibernate_config hibernate_config;
static volatile u_int hibernate_config_state;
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
hibernate_config_get(struct hibernate_config *config)
{
	char *dev, *resume, *wait;
	unsigned long value;
	bool resume_enabled;
	char *end;
	size_t length;
	int error;

	if (config == NULL)
		return (EINVAL);
	if (atomic_load_acq_int(&hibernate_config_state) == 0) {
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
				hibernate_config.hc_wait_ms = (unsigned int)
				    value;
			freeenv(wait);
		}
		if (error != 0) {
			hibernate_config.hc_enabled = true;
			hibernate_config.hc_wait_ms = 0;
		}
		atomic_store_rel_int(&hibernate_config_state,
		    error == 0 ? 1 : (u_int)error + 1);
	}
	error = atomic_load_acq_int(&hibernate_config_state);
	*config = hibernate_config;
	return (error == 1 ? 0 : error - 1);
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

/*
 * Capacity check and restore-footprint derivation.
 *
 * hibernate_capacity_check() performs sequential checked subtraction of
 * arena, destination-union, and restore-footprint budget from physmem.
 * It returns 0 when eligible >= required (including equality), ENOMEM on
 * a valid shortfall, EOVERFLOW on arithmetic overflow, and EINVAL on
 * null pointers, zero required cardinalities, or impossible set sizes.
 * The result struct is zeroed before any validation so no failing return
 * leaks partial output.
 *
 * hibernate_page_is_destination() tests whether the physical address of
 * page m falls within the validated destination-interval view stored in
 * the current hibernate attempt.  It reads only attempt-owned, pre-
 * validated state; it does not reparse ELF headers or inspect page queues.
 *
 * hibernate_restore_footprint_derive() computes the checked minimum
 * restore-kernel footprint in pages from the sampled boot occupancy and
 * system constants.
 *
 * kern.hibernate.restore_footprint_pages is a boot-time configured floor.
 * The effective budget is max(configured_floor, derived_minimum).
 * The default is zero pages (no operator floor).
 * The maximum is 16777216 pages (64 GiB at 4 KiB/page).
 */

/*
 * HIB_FOOTPRINT_*, HIB_METADATA_MAX_BYTES, HIB_FRAG_*,
 * HIB_MAXPHYS_BYTES, HIB_SCRATCH_STACK_BYTES,
 * HIB_RESERVATION_RECORD_BYTES, and HIB_PAGE_SIZE are defined in
 * sys/sys/hibernate.h for dual-build use by the kernel and userland.
 */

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
    "Derived minimum restore-kernel footprint in pages (computed at boot)");

/*
 * Effective footprint budget (max of configured floor and derived minimum).
 */
static u_long hibernate_restore_footprint_effective;
SYSCTL_ULONG(_kern_hibernate, OID_AUTO, restore_footprint_effective, CTLFLAG_RD,
    &hibernate_restore_footprint_effective, 0,
    "Effective restore-kernel footprint budget in pages");

/*
 * hibernate_page_is_destination: test whether page m's physical address
 * falls within the validated destination-interval view of the current
 * hibernate attempt.
 *
 * The attempt pointer is obtained from the global hibernate_current_attempt,
 * set only while a save attempt is active.  If no attempt is active or the
 * destination view has not been published, the function returns false.
 *
 * ha_dst_intervals holds ha_dst_count sorted, strictly increasing
 * [start, end) physical-address pairs.  Membership is tested with a
 * binary search over the decoded RUNS interval count.
 *
 * This function does not reparse ELF headers and does not inspect page
 * queues or page flags.
 */

/* Pointer to the active hibernate attempt, set/cleared by the coordinator. */
static struct hibernate_attempt *hibernate_current_attempt;

bool
hibernate_page_is_destination(vm_page_t m)
{
	const struct hibernate_attempt *ha;

	/*
	 * H-1 fix: delegate to the shared dual-build predicate core
	 * (hibernate_dst_interval_contains()) instead of duplicating the
	 * interval scan here.  This is the SAME function the production
	 * publish-then-verify gate (hibernate_writer_runs_verify(), via
	 * hibernate_dst_page_agrees()) calls once per ingested physical
	 * page, so this public entry point and the construction-time
	 * verification path are now provably evaluating identical logic.
	 */
	ha = atomic_load_ptr(&hibernate_current_attempt);
	return (hibernate_dst_interval_contains(ha, VM_PAGE_TO_PHYS(m)));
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
	 * N7: delegate to hibernate_restore_footprint_compute() so the
	 * pure arithmetic is testable from userland.  The kernel wrapper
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
 * clamps an out-of-range value to the default.  Boot occupancy sampling
 * owns the derived and effective values and the derivation status.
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
	}
}
SYSINIT(hibernate_footprint, SI_SUB_KMEM, SI_ORDER_ANY,
    hibernate_footprint_sysinit, NULL);

/*
 * hibernate_attempt_publish / hibernate_attempt_retract:
 * expose or withdraw the active hibernate attempt for
 * hibernate_page_is_destination().
 *
 * hibernate_current_attempt is declared static above; these two functions
 * are the only write paths.  Reads use atomic_load_ptr() so no lock is
 * required on the read side.
 */
void
hibernate_attempt_publish(struct hibernate_attempt *ha)
{
	KASSERT(ha != NULL, ("%s: null attempt", __func__));
	atomic_store_ptr(&hibernate_current_attempt, ha);
}

void
hibernate_attempt_retract(void)
{
	atomic_store_ptr(&hibernate_current_attempt, NULL);
}

/*
 * hibernate_footprint_effective: return the effective restore-kernel
 * footprint budget in pages.  Valid only when hibernate_footprint_check()
 * returns 0.
 */
u_long
hibernate_footprint_effective(void)
{
	return (hibernate_restore_footprint_effective);
}

#endif /* !_HIBERNATE_USERLAND_BUILD */

/*
 * hib_vm_paddr_cmp: ascending vm_paddr_t comparator for qsort().
 */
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

/*
 * Validate a fixed-size dump_avail[]-shaped array of half-open pairs.
 * Adjacent pairs are valid, but overlaps and a missing terminator are not.
 */
static bool
hib_pa_pairs_valid(const vm_paddr_t *pairs, size_t pair_entries)
{
	vm_paddr_t end, last_end, start;
	size_t i;

	if (pairs == NULL || pair_entries < 2 || (pair_entries & 1) != 0)
		return (false);
	last_end = 0;
	for (i = 0; i < pair_entries; i += 2) {
		start = pairs[i];
		end = pairs[i + 1];
		if (end == 0)
			return (start == 0);
		if (start >= end || (start & (HIB_PAGE_SIZE - 1)) != 0 ||
		    (end & (HIB_PAGE_SIZE - 1)) != 0)
			return (false);
		if (i != 0 && start < last_end)
			return (false);
		last_end = end;
	}
	return (false);
}

/*
 * Return the checked byte total of a normalized dump_avail[] pair array.
 */
static int
hib_pa_pairs_bytes(const vm_paddr_t *pairs, size_t pair_entries,
    uint64_t *bytes)
{
	uint64_t total;
	size_t i;

	if (bytes == NULL || !hib_pa_pairs_valid(pairs, pair_entries))
		return (EINVAL);
	total = 0;
	for (i = 0; i < pair_entries && pairs[i + 1] != 0; i += 2) {
		if (__builtin_add_overflow(total,
			(uint64_t)(pairs[i + 1] - pairs[i]), &total))
			return (EOVERFLOW);
	}
	*bytes = total;
	return (0);
}

/*
 * Return true when checked [start, end) is contained in the pair union.
 * Validation guarantees that continuation across pairs can only be adjacency.
 */
static bool
hib_pa_pairs_contains(const vm_paddr_t *pairs, size_t pair_entries,
    vm_paddr_t start, vm_paddr_t end)
{
	vm_paddr_t covered_end;
	size_t i;

	if (pairs == NULL || end <= start)
		return (false);
	for (i = 0; i < pair_entries; i += 2) {
		if (pairs[i + 1] == 0)
			return (false);
		if (pairs[i + 1] <= start)
			continue;
		if (pairs[i] > start)
			return (false);
		covered_end = pairs[i + 1];
		while (covered_end < end) {
			i += 2;
			if (i >= pair_entries || pairs[i + 1] == 0 ||
			    pairs[i] > covered_end)
				return (false);
			covered_end = pairs[i + 1];
		}
		return (true);
	}
	return (false);
}

/*
 * Validate the live VM segment list and prove it is a subset of pairs.
 * Record the first well-formed segment that is not contained in the union.
 */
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
		if (!hib_pa_pairs_contains(pairs, pair_entries, seg_start,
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
 * hibernate_writer_runs_build: see declaration in sys/sys/hibernate.h.
 *
 * Single forward merge pass: dump_avail[] pairs are walked in increasing
 * physical-address order; the locked FREE reservation is pre-sorted into
 * free_scratch and consumed with one monotonic cursor.  A destination page
 * continues the open run only when it is exactly one page above the previous
 * destination page, so a run closes at every FREE/arena exclusion and every
 * true gap, but spans adjacent dump_avail[] pairs transparently.
 */
int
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
	if (!hib_pa_pairs_valid(dump_avail, PHYS_AVAIL_COUNT))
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
 * hibernate_writer_runs_verify: H-1 fix -- publish-then-verify gate.
 *
 * The caller publishes the just-built run-derived destination view first.
 * This function then walks every published page in dump_avail[] exactly once
 * and requires hibernate_dst_page_agrees() to match the independently
 * recomputed FREE/arena classification.  Malformed pairs or any disagreement
 * invalidate the published view and refuse the image.
 */
int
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
		&arena_end))
		return (EOVERFLOW);
	if (ha->ha_arena_size == 0)
		arena_end = 0;
	if (!hib_pa_pairs_valid(dump_avail, PHYS_AVAIL_COUNT)) {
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
			if (!hibernate_dst_page_agrees(ha, free_scratch,
				res->vr_count, &free_idx, ha->ha_arena_start,
				arena_end, pa)) {
				ha->ha_dst_valid = false;
				return (EINVAL);
			}
		}
	}

	return (0);
}

/*
 * Encode the fixed ABI 1 control block into its canonical little-endian wire
 * representation.  The complete destination is cleared first, so every
 * reserved byte and the high half of hc_crc32c remain zero.
 *
 * The image stream initially carries eight zero CRC bytes.  It rewrites
 * only the low four bytes after completing whole-image CRC calculation.
 */
int
hibernate_cb_encode(uint8_t *buf, size_t len, const struct hibernate_cb *cb)
{
	if (buf == NULL || cb == NULL || len != HIBERNATE_CB_ENCODED_SIZE)
		return (EINVAL);
	if (cb->hc_version != HCB_VERSION ||
	    cb->hc_encoded_size != HIBERNATE_CB_ENCODED_SIZE ||
	    cb->hc_page_size != HIB_PAGE_SIZE || cb->hc_machine_flags != 0 ||
	    cb->hc_saved_pcb_size != HIBERNATE_PCB_ENCODED_SIZE ||
	    cb->hc_payload_start == 0 || cb->hc_payload_start > 64029 ||
	    cb->hc_payload_start > HIBERNATE_META_BUF_MAX ||
	    cb->hc_metadata_length != cb->hc_payload_start ||
	    cb->hc_payload_start > cb->hc_image_length)
		return (EINVAL);

	__builtin_memset(buf, 0, HIBERNATE_CB_ENCODED_SIZE);
	le64enc(buf + HIBERNATE_CB_OFF_MAGIC, cb->hc_magic);
	le32enc(buf + HIBERNATE_CB_OFF_VERSION, cb->hc_version);
	le32enc(buf + HIBERNATE_CB_OFF_ENCODED_SIZE, cb->hc_encoded_size);
	le64enc(buf + HIBERNATE_CB_OFF_PAGE_SIZE, cb->hc_page_size);
	le64enc(buf + HIBERNATE_CB_OFF_PHYSMEM_BYTES, cb->hc_physmem_bytes);
	le64enc(buf + HIBERNATE_CB_OFF_IMAGE_LENGTH, cb->hc_image_length);
	le64enc(buf + HIBERNATE_CB_OFF_PAYLOAD_START, cb->hc_payload_start);
	le64enc(buf + HIBERNATE_CB_OFF_DESTINATION_PAGES,
	    cb->hc_destination_pages);
	le64enc(buf + HIBERNATE_CB_OFF_SOURCE_VECTOR_BYTES,
	    cb->hc_source_vector_bytes);
	le64enc(buf + HIBERNATE_CB_OFF_ARENA_START, cb->hc_arena_start);
	le64enc(buf + HIBERNATE_CB_OFF_ARENA_SIZE, cb->hc_arena_size);
	le64enc(buf + HIBERNATE_CB_OFF_FACS_HARDWARE_SIGNATURE,
	    cb->hc_facs_hardware_signature);
	le64enc(buf + HIBERNATE_CB_OFF_SAVED_PCB_OFFSET,
	    cb->hc_saved_pcb_offset);
	le64enc(buf + HIBERNATE_CB_OFF_SAVED_PCB_SIZE, cb->hc_saved_pcb_size);
	le64enc(buf + HIBERNATE_CB_OFF_ELF_PHNUM, cb->hc_elf_phnum);
	le64enc(buf + HIBERNATE_CB_OFF_METADATA_LENGTH, cb->hc_metadata_length);
	/*
	 * HIBERNATE_CB_WIDTH_CRC32C is eight bytes.  Both halves stay zero
	 * during the forward stream, irrespective of the host-order field.
	 */
	le64enc(buf + HIBERNATE_CB_OFF_RESTORE_FOOTPRINT_PAGES,
	    cb->hc_restore_footprint_pages);
	le64enc(buf + HIBERNATE_CB_OFF_MACHINE_FLAGS, cb->hc_machine_flags);
	le64enc(buf + HIBERNATE_CB_OFF_DESTINATION_BYTES,
	    cb->hc_destination_bytes);
	le64enc(buf + HIBERNATE_CB_OFF_COPY_LIST_BOUND, cb->hc_copy_list_bound);
	le64enc(buf + HIBERNATE_CB_OFF_LANDING_VA, cb->hc_landing_va);
	le64enc(buf + HIBERNATE_CB_OFF_LANDING_PA, cb->hc_landing_pa);
	le32enc(buf + HIBERNATE_CB_OFF_PCI_FUNCTION_COUNT,
	    cb->hc_pci_function_count);
	le32enc(buf + HIBERNATE_CB_OFF_PCI_INVENTORY_CRC32C,
	    cb->hc_pci_inventory_crc32c);
	return (0);
}

/*
 * Encode and decode the transition-arena header.  The native structure
 * is only a host-order staging object; every wire field is accessed
 * explicitly so the representation is independent of native padding.
 */
int
hibernate_arena_header_encode(uint8_t *buf, size_t len,
    const struct hibernate_arena_header *hah)
{
	uint8_t *gdtr, *idtr;

	if (buf == NULL || hah == NULL ||
	    len != HIBERNATE_ARENA_HEADER_ENCODED_SIZE)
		return (EINVAL);
	if (hah->hah_magic != HIBERNATE_ARENA_HEADER_MAGIC ||
	    hah->hah_version != HIBERNATE_ARENA_HEADER_VERSION ||
	    hah->hah_header_size != HIBERNATE_ARENA_HEADER_ENCODED_SIZE)
		return (EINVAL);
	if ((hah->hah_terminal_flags &
		~HIBERNATE_ARENA_HEADER_TERMINAL_FLAGS_DEFINED) != 0)
		return (EINVAL);

	__builtin_memset(buf, 0, HIBERNATE_ARENA_HEADER_ENCODED_SIZE);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_MAGIC, hah->hah_magic);
	le32enc(buf + HIBERNATE_ARENA_HEADER_OFF_VERSION, hah->hah_version);
	le32enc(buf + HIBERNATE_ARENA_HEADER_OFF_HEADER_SIZE,
	    hah->hah_header_size);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_ARENA_PA, hah->hah_arena_pa);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_ARENA_SIZE,
	    hah->hah_arena_size);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_PRIVATE_CR3_PA,
	    hah->hah_private_cr3_pa);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_SAVED_CR3_PA,
	    hah->hah_saved_cr3_pa);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_TRAMPOLINE_PA,
	    hah->hah_trampoline_pa);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_TRAMPOLINE_IDENTITY_VA,
	    hah->hah_trampoline_identity_va);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_ARENA_STACK_PA,
	    hah->hah_arena_stack_pa);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_ARENA_STACK_SIZE,
	    hah->hah_arena_stack_size);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_SOURCE_VECTOR_PA,
	    hah->hah_source_vector_pa);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_FIRST_DESTINATION_PA,
	    hah->hah_first_destination_pa);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_DESTINATION_PAGE_COUNT,
	    hah->hah_destination_page_count);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_ITERATOR_PA,
	    hah->hah_iterator_pa);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_HANDOFF_RECORD_PA,
	    hah->hah_handoff_record_pa);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_RESTORE_KERNEL_VA,
	    hah->hah_restore_kernel_va);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_SAVED_CR0, hah->hah_saved_cr0);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_SAVED_CR4, hah->hah_saved_cr4);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_SAVED_EFER,
	    hah->hah_saved_efer);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_SAVED_PAT, hah->hah_saved_pat);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_SAVED_XCR0,
	    hah->hah_saved_xcr0);
	gdtr = buf + HIBERNATE_ARENA_HEADER_OFF_GDTR;
	le16enc(gdtr, hah->hah_gdtr.hap_limit);
	le64enc(gdtr + 2, hah->hah_gdtr.hap_base);
	idtr = buf + HIBERNATE_ARENA_HEADER_OFF_IDTR;
	le16enc(idtr, hah->hah_idtr.hap_limit);
	le64enc(idtr + 2, hah->hah_idtr.hap_base);
	le32enc(buf + HIBERNATE_ARENA_HEADER_OFF_HANDOFF_LENGTH,
	    hah->hah_handoff_length);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_TERMINAL_FLAGS,
	    hah->hah_terminal_flags);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_SAVED_ENTRY_RSP,
	    hah->hah_saved_entry_rsp);
	return (0);
}

int
hibernate_arena_header_decode(const uint8_t *buf, size_t len,
    struct hibernate_arena_header *hah)
{
	const uint8_t *gdtr, *idtr;
	size_t i;

	if (buf == NULL || hah == NULL ||
	    len != HIBERNATE_ARENA_HEADER_ENCODED_SIZE)
		return (EINVAL);
	if (le64dec(buf + HIBERNATE_ARENA_HEADER_OFF_RESERVED_040) != 0 ||
	    le64dec(buf + HIBERNATE_ARENA_HEADER_OFF_RESERVED_080) != 0 ||
	    le64dec(buf + HIBERNATE_ARENA_HEADER_OFF_RESERVED_088) != 0 ||
	    le64dec(buf + HIBERNATE_ARENA_HEADER_OFF_RESERVED_0D8) != 0)
		return (EINVAL);
	for (i = 0; i < HIBERNATE_ARENA_HEADER_WIDTH_RESERVED_0F0; i++) {
		if (buf[HIBERNATE_ARENA_HEADER_OFF_RESERVED_0F0 + i] != 0)
			return (EINVAL);
	}

	__builtin_memset(hah, 0, sizeof(*hah));
	hah->hah_magic = le64dec(buf + HIBERNATE_ARENA_HEADER_OFF_MAGIC);
	hah->hah_version = le32dec(buf + HIBERNATE_ARENA_HEADER_OFF_VERSION);
	hah->hah_header_size = le32dec(
	    buf + HIBERNATE_ARENA_HEADER_OFF_HEADER_SIZE);
	if (hah->hah_magic != HIBERNATE_ARENA_HEADER_MAGIC ||
	    hah->hah_version != HIBERNATE_ARENA_HEADER_VERSION ||
	    hah->hah_header_size != HIBERNATE_ARENA_HEADER_ENCODED_SIZE)
		return (EINVAL);
	hah->hah_arena_pa = le64dec(buf + HIBERNATE_ARENA_HEADER_OFF_ARENA_PA);
	hah->hah_arena_size = le64dec(
	    buf + HIBERNATE_ARENA_HEADER_OFF_ARENA_SIZE);
	hah->hah_private_cr3_pa = le64dec(
	    buf + HIBERNATE_ARENA_HEADER_OFF_PRIVATE_CR3_PA);
	hah->hah_saved_cr3_pa = le64dec(
	    buf + HIBERNATE_ARENA_HEADER_OFF_SAVED_CR3_PA);
	hah->hah_trampoline_pa = le64dec(
	    buf + HIBERNATE_ARENA_HEADER_OFF_TRAMPOLINE_PA);
	hah->hah_trampoline_identity_va = le64dec(
	    buf + HIBERNATE_ARENA_HEADER_OFF_TRAMPOLINE_IDENTITY_VA);
	hah->hah_arena_stack_pa = le64dec(
	    buf + HIBERNATE_ARENA_HEADER_OFF_ARENA_STACK_PA);
	hah->hah_arena_stack_size = le64dec(
	    buf + HIBERNATE_ARENA_HEADER_OFF_ARENA_STACK_SIZE);
	hah->hah_source_vector_pa = le64dec(
	    buf + HIBERNATE_ARENA_HEADER_OFF_SOURCE_VECTOR_PA);
	hah->hah_first_destination_pa = le64dec(
	    buf + HIBERNATE_ARENA_HEADER_OFF_FIRST_DESTINATION_PA);
	hah->hah_destination_page_count = le64dec(
	    buf + HIBERNATE_ARENA_HEADER_OFF_DESTINATION_PAGE_COUNT);
	hah->hah_iterator_pa = le64dec(
	    buf + HIBERNATE_ARENA_HEADER_OFF_ITERATOR_PA);
	hah->hah_handoff_record_pa = le64dec(
	    buf + HIBERNATE_ARENA_HEADER_OFF_HANDOFF_RECORD_PA);
	hah->hah_restore_kernel_va = le64dec(
	    buf + HIBERNATE_ARENA_HEADER_OFF_RESTORE_KERNEL_VA);
	hah->hah_saved_cr0 = le64dec(
	    buf + HIBERNATE_ARENA_HEADER_OFF_SAVED_CR0);
	hah->hah_saved_cr4 = le64dec(
	    buf + HIBERNATE_ARENA_HEADER_OFF_SAVED_CR4);
	hah->hah_saved_efer = le64dec(
	    buf + HIBERNATE_ARENA_HEADER_OFF_SAVED_EFER);
	hah->hah_saved_pat = le64dec(
	    buf + HIBERNATE_ARENA_HEADER_OFF_SAVED_PAT);
	hah->hah_saved_xcr0 = le64dec(
	    buf + HIBERNATE_ARENA_HEADER_OFF_SAVED_XCR0);
	gdtr = buf + HIBERNATE_ARENA_HEADER_OFF_GDTR;
	hah->hah_gdtr.hap_limit = le16dec(gdtr);
	hah->hah_gdtr.hap_base = le64dec(gdtr + 2);
	idtr = buf + HIBERNATE_ARENA_HEADER_OFF_IDTR;
	hah->hah_idtr.hap_limit = le16dec(idtr);
	hah->hah_idtr.hap_base = le64dec(idtr + 2);
	hah->hah_handoff_length = le32dec(
	    buf + HIBERNATE_ARENA_HEADER_OFF_HANDOFF_LENGTH);
	hah->hah_terminal_flags = le64dec(
	    buf + HIBERNATE_ARENA_HEADER_OFF_TERMINAL_FLAGS);
	if ((hah->hah_terminal_flags &
		~HIBERNATE_ARENA_HEADER_TERMINAL_FLAGS_DEFINED) != 0)
		return (EINVAL);
	hah->hah_saved_entry_rsp = le64dec(
	    buf + HIBERNATE_ARENA_HEADER_OFF_SAVED_ENTRY_RSP);
	return (0);
}

/*
 * The handoff wire form is packed field-by-field.  Keep these offsets local
 * because the record is an internal cross-kernel transition object, not an
 * image ABI object.
 */
#define HANDOFF_OFF_MAGIC	  0
#define HANDOFF_OFF_VERSION	  8
#define HANDOFF_OFF_ENCODED_SIZE  12
#define HANDOFF_OFF_PROVIDER_NAME 16
#define HANDOFF_OFF_PROVIDER_MEDIA_SIZE \
	(HANDOFF_OFF_PROVIDER_NAME + SPECNAMELEN)
#define HANDOFF_OFF_PROVIDER_WRITABLE (HANDOFF_OFF_PROVIDER_MEDIA_SIZE + 8)
#define HANDOFF_OFF_MARKER_OFFSET     (HANDOFF_OFF_PROVIDER_WRITABLE + 1)
#define HANDOFF_OFF_IMAGE_OFFSET      (HANDOFF_OFF_MARKER_OFFSET + 8)
#define HANDOFF_OFF_IMAGE_LENGTH      (HANDOFF_OFF_IMAGE_OFFSET + 8)
#define HANDOFF_OFF_MARKER_SEQUENCE   (HANDOFF_OFF_IMAGE_LENGTH + 8)
#define HANDOFF_OFF_MARKER_STATE      (HANDOFF_OFF_MARKER_SEQUENCE + 4)
#define HANDOFF_OFF_PROVIDER_ACQUIRED (HANDOFF_OFF_MARKER_STATE + 4)
#define HANDOFF_OFF_CONSUMER_ATTACHED (HANDOFF_OFF_PROVIDER_ACQUIRED + 1)
#define HANDOFF_OFF_RESERVED	      (HANDOFF_OFF_CONSUMER_ATTACHED + 1)
#define HANDOFF_RESERVED_SIZE	      6
#define HANDOFF_ENCODED_SIZE (HANDOFF_OFF_RESERVED + HANDOFF_RESERVED_SIZE)
_Static_assert(HANDOFF_ENCODED_SIZE == HIBERNATE_HANDOFF_ENCODED_SIZE,
    "HANDOFF_ENCODED_SIZE must match the public HIBERNATE_HANDOFF_ENCODED_SIZE "
    "(sys/sys/hibernate.h), which hibernate_machdep_prepare() uses to size "
    "its encode buffer without re-deriving this private wire layout");

int
hibernate_handoff_record_encode(uint8_t *buf, size_t len,
    const struct hibernate_handoff_record *hhr)
{
	if (buf == NULL || hhr == NULL || len != HANDOFF_ENCODED_SIZE)
		return (EINVAL);
	if (hhr->hhr_magic != HIBERNATE_HANDOFF_MAGIC ||
	    hhr->hhr_version != HIBERNATE_HANDOFF_VERSION ||
	    hhr->hhr_encoded_size != HANDOFF_ENCODED_SIZE)
		return (EINVAL);

	__builtin_memset(buf, 0, HANDOFF_ENCODED_SIZE);
	le64enc(buf + HANDOFF_OFF_MAGIC, hhr->hhr_magic);
	le32enc(buf + HANDOFF_OFF_VERSION, hhr->hhr_version);
	le32enc(buf + HANDOFF_OFF_ENCODED_SIZE, hhr->hhr_encoded_size);
	__builtin_memcpy(buf + HANDOFF_OFF_PROVIDER_NAME,
	    hhr->hhr_provider_name, SPECNAMELEN);
	le64enc(buf + HANDOFF_OFF_PROVIDER_MEDIA_SIZE,
	    hhr->hhr_provider_media_size);
	buf[HANDOFF_OFF_PROVIDER_WRITABLE] = hhr->hhr_provider_writable;
	le64enc(buf + HANDOFF_OFF_MARKER_OFFSET, hhr->hhr_marker_offset);
	le64enc(buf + HANDOFF_OFF_IMAGE_OFFSET, hhr->hhr_image_offset);
	le64enc(buf + HANDOFF_OFF_IMAGE_LENGTH, hhr->hhr_image_length);
	le32enc(buf + HANDOFF_OFF_MARKER_SEQUENCE, hhr->hhr_marker_sequence);
	le32enc(buf + HANDOFF_OFF_MARKER_STATE, hhr->hhr_marker_state);
	buf[HANDOFF_OFF_PROVIDER_ACQUIRED] =
	    hhr->hhr_completion_provider_acquired;
	buf[HANDOFF_OFF_CONSUMER_ATTACHED] =
	    hhr->hhr_completion_consumer_attached;
	return (0);
}

void
hibernate_handoff_consume(void)
{
	uintmax_t value;

	if (hibernate_saved_handoff.hhr_magic != HIBERNATE_HANDOFF_MAGIC) {
		value = hibernate_saved_handoff.hhr_magic;
#ifdef _KERNEL
		panic("hibernate_handoff_consume: bad magic %#jx", value);
#else
		if (hibernate_test_handoff_failure_fn != NULL)
			hibernate_test_handoff_failure_fn("magic", value);
		abort();
#endif
	}
	if (hibernate_saved_handoff.hhr_version != HIBERNATE_HANDOFF_VERSION) {
		value = hibernate_saved_handoff.hhr_version;
#ifdef _KERNEL
		panic("hibernate_handoff_consume: bad version %#jx", value);
#else
		if (hibernate_test_handoff_failure_fn != NULL)
			hibernate_test_handoff_failure_fn("version", value);
		abort();
#endif
	}
	if (hibernate_saved_handoff.hhr_encoded_size !=
	    HIBERNATE_HANDOFF_ENCODED_SIZE) {
		value = hibernate_saved_handoff.hhr_encoded_size;
#ifdef _KERNEL
		panic("hibernate_handoff_consume: bad encoded_size %#jx",
		    value);
#else
		if (hibernate_test_handoff_failure_fn != NULL)
			hibernate_test_handoff_failure_fn("encoded_size",
			    value);
		abort();
#endif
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
#ifdef _KERNEL
	hah = (const struct hibernate_arena_header *)
	    PHYS_TO_DMAP(ha->ha_arena_start);
#else
	hah = (const struct hibernate_arena_header *)(uintptr_t)
	    ha->ha_arena_start;
#endif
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
#ifdef _KERNEL
	record = PHYS_TO_DMAP(record_pa);
#else
	record = (const void *)(uintptr_t)record_pa;
#endif
	__builtin_memcpy(&hibernate_saved_handoff, record,
	    hah->hah_handoff_length);
	hibernate_handoff_consume();
	return (0);
}

int
hibernate_handoff_record_decode(const uint8_t *buf, size_t len,
    struct hibernate_handoff_record *hhr)
{
	size_t i;

	if (buf == NULL || hhr == NULL || len != HANDOFF_ENCODED_SIZE)
		return (EINVAL);
	for (i = 0; i < HANDOFF_RESERVED_SIZE; i++) {
		if (buf[HANDOFF_OFF_RESERVED + i] != 0)
			return (EINVAL);
	}

	__builtin_memset(hhr, 0, sizeof(*hhr));
	hhr->hhr_magic = le64dec(buf + HANDOFF_OFF_MAGIC);
	hhr->hhr_version = le32dec(buf + HANDOFF_OFF_VERSION);
	hhr->hhr_encoded_size = le32dec(buf + HANDOFF_OFF_ENCODED_SIZE);
	if (hhr->hhr_magic != HIBERNATE_HANDOFF_MAGIC ||
	    hhr->hhr_version != HIBERNATE_HANDOFF_VERSION ||
	    hhr->hhr_encoded_size != HANDOFF_ENCODED_SIZE)
		return (EINVAL);
	__builtin_memcpy(hhr->hhr_provider_name,
	    buf + HANDOFF_OFF_PROVIDER_NAME, SPECNAMELEN);
	hhr->hhr_provider_media_size = le64dec(
	    buf + HANDOFF_OFF_PROVIDER_MEDIA_SIZE);
	hhr->hhr_provider_writable = buf[HANDOFF_OFF_PROVIDER_WRITABLE];
	hhr->hhr_marker_offset = le64dec(buf + HANDOFF_OFF_MARKER_OFFSET);
	hhr->hhr_image_offset = le64dec(buf + HANDOFF_OFF_IMAGE_OFFSET);
	hhr->hhr_image_length = le64dec(buf + HANDOFF_OFF_IMAGE_LENGTH);
	hhr->hhr_marker_sequence = le32dec(buf + HANDOFF_OFF_MARKER_SEQUENCE);
	hhr->hhr_marker_state = le32dec(buf + HANDOFF_OFF_MARKER_STATE);
	hhr->hhr_completion_provider_acquired =
	    buf[HANDOFF_OFF_PROVIDER_ACQUIRED];
	hhr->hhr_completion_consumer_attached =
	    buf[HANDOFF_OFF_CONSUMER_ATTACHED];
	return (0);
}

#undef HANDOFF_OFF_MAGIC
#undef HANDOFF_OFF_VERSION
#undef HANDOFF_OFF_ENCODED_SIZE
#undef HANDOFF_OFF_PROVIDER_NAME
#undef HANDOFF_OFF_PROVIDER_MEDIA_SIZE
#undef HANDOFF_OFF_PROVIDER_WRITABLE
#undef HANDOFF_OFF_MARKER_OFFSET
#undef HANDOFF_OFF_IMAGE_OFFSET
#undef HANDOFF_OFF_IMAGE_LENGTH
#undef HANDOFF_OFF_MARKER_SEQUENCE
#undef HANDOFF_OFF_MARKER_STATE
#undef HANDOFF_OFF_PROVIDER_ACQUIRED
#undef HANDOFF_OFF_CONSUMER_ATTACHED
#undef HANDOFF_OFF_RESERVED
#undef HANDOFF_RESERVED_SIZE
#undef HANDOFF_ENCODED_SIZE

/*
 * Derive the exact standard-format XSAVE extent from an enabled XCR0 mask and
 * synthetic CPUID leaf 0xD component facts.
 *
 * The architectural legacy region and XSAVE header occupy the first 576
 * bytes.  Each enabled component numbered 2 or above must have exactly one
 * nonempty fact.  Disabled, duplicate, legacy-region, out-of-mask and
 * unrepresentable facts are rejected rather than ignored.
 */
int
hibernate_xsave_extent(uint64_t enabled_mask,
    const struct hibernate_xsave_component_fact *facts, size_t fact_count,
    uint32_t *extentp)
{
	const struct hibernate_xsave_component_fact *fact;
	uint64_t bit, seen;
	uint32_t end, extent;
	size_t i;

	if (extentp == NULL)
		return (EINVAL);
	*extentp = 0;

	if ((enabled_mask & HIBERNATE_XCR0_REQUIRED_MASK) !=
	    HIBERNATE_XCR0_REQUIRED_MASK ||
	    (enabled_mask & ~HIBERNATE_XCR0_SUPPORTED_MASK) != 0)
		return (EINVAL);
	if (fact_count != 0 && facts == NULL)
		return (EINVAL);

	extent = HIBERNATE_PCB_XSAVE_MIN;
	seen = 0;
	for (i = 0; i < fact_count; i++) {
		fact = &facts[i];
		if (fact->hxcf_component < 2 || fact->hxcf_component >= 64 ||
		    fact->hxcf_size == 0)
			return (EINVAL);

		bit = UINT64_C(1) << fact->hxcf_component;
		if ((enabled_mask & bit) == 0 || (seen & bit) != 0)
			return (EINVAL);
		if (fact->hxcf_offset < HIBERNATE_PCB_XSAVE_MIN)
			return (EINVAL);
		if (__builtin_add_overflow(fact->hxcf_offset, fact->hxcf_size,
			&end))
			return (EOVERFLOW);

		seen |= bit;
		if (end > extent)
			extent = end;
	}

	/*
	 * Components 0 and 1 are represented by the fixed legacy region.
	 * Every other enabled component must have exactly one supplied fact.
	 */
	if (seen != (enabled_mask & ~HIBERNATE_XCR0_REQUIRED_MASK))
		return (EINVAL);

	*extentp = extent;
	return (0);
}

/*
 * Encode the fixed ABI 1 amd64 PCB descriptor.  XSAVE bytes are not inline:
 * one standard-format, 64-byte-aligned payload object is described here and
 * emitted separately by the portable writer.
 */
int
hibernate_pcb_encode(uint8_t *buf, size_t len, const struct hibernate_pcb *pcb)
{
	uint64_t required;

	if (buf == NULL || pcb == NULL || len != HIBERNATE_PCB_ENCODED_SIZE)
		return (EINVAL);
	if (pcb->hp_version != 1 ||
	    pcb->hp_encoded_size != HIBERNATE_PCB_ENCODED_SIZE)
		return (EINVAL);
	if ((pcb->hp_xcr0 & ~HIBERNATE_XCR0_SUPPORTED_MASK) != 0)
		return (EINVAL);
	required = HIBERNATE_XCR0_REQUIRED_MASK;
	if ((pcb->hp_xcr0 & required) != required ||
	    pcb->hp_xsave_enabled_mask != pcb->hp_xcr0)
		return (EINVAL);
	if (pcb->hp_xsave_format != HIBERNATE_XSAVE_FORMAT ||
	    pcb->hp_xsave_length < HIBERNATE_PCB_XSAVE_MIN ||
	    pcb->hp_xsave_offset == 0 ||
	    (pcb->hp_xsave_offset & (HIBERNATE_PCB_ALIGNMENT - 1)) != 0)
		return (EINVAL);

	__builtin_memset(buf, 0, HIBERNATE_PCB_ENCODED_SIZE);
	le32enc(buf + HIBERNATE_PCB_OFF_VERSION, pcb->hp_version);
	le32enc(buf + HIBERNATE_PCB_OFF_ENCODED_SIZE, pcb->hp_encoded_size);
	le64enc(buf + HIBERNATE_PCB_OFF_CR0, pcb->hp_cr0);
	le64enc(buf + HIBERNATE_PCB_OFF_CR3, pcb->hp_cr3);
	le64enc(buf + HIBERNATE_PCB_OFF_CR4, pcb->hp_cr4);
	le64enc(buf + HIBERNATE_PCB_OFF_EFER, pcb->hp_efer);
	le64enc(buf + HIBERNATE_PCB_OFF_PAT, pcb->hp_pat);
	le64enc(buf + HIBERNATE_PCB_OFF_XCR0, pcb->hp_xcr0);
	le64enc(buf + HIBERNATE_PCB_OFF_RFLAGS, pcb->hp_rflags);
	le64enc(buf + HIBERNATE_PCB_OFF_RSP, pcb->hp_rsp);
	le64enc(buf + HIBERNATE_PCB_OFF_RIP, pcb->hp_rip);
	le64enc(buf + HIBERNATE_PCB_OFF_R12_PCB_PA, pcb->hp_r12_pcb_pa);
	le16enc(buf + HIBERNATE_PCB_OFF_GDTR_LIMIT, pcb->hp_gdtr_limit);
	le64enc(buf + HIBERNATE_PCB_OFF_GDTR_BASE, pcb->hp_gdtr_base);
	le16enc(buf + HIBERNATE_PCB_OFF_IDTR_LIMIT, pcb->hp_idtr_limit);
	le64enc(buf + HIBERNATE_PCB_OFF_IDTR_BASE, pcb->hp_idtr_base);
	le64enc(buf + HIBERNATE_PCB_OFF_FSBASE, pcb->hp_fsbase);
	le64enc(buf + HIBERNATE_PCB_OFF_GSBASE, pcb->hp_gsbase);
	le64enc(buf + HIBERNATE_PCB_OFF_KGSBASE, pcb->hp_kgsbase);
	le64enc(buf + HIBERNATE_PCB_OFF_STAR, pcb->hp_star);
	le64enc(buf + HIBERNATE_PCB_OFF_LSTAR, pcb->hp_lstar);
	le64enc(buf + HIBERNATE_PCB_OFF_CSTAR, pcb->hp_cstar);
	le64enc(buf + HIBERNATE_PCB_OFF_SFMASK, pcb->hp_sfmask);
	le64enc(buf + HIBERNATE_PCB_OFF_KERNEL_GSBASE, pcb->hp_kernel_gsbase);
	le32enc(buf + HIBERNATE_PCB_OFF_XSAVE_LENGTH, pcb->hp_xsave_length);
	le32enc(buf + HIBERNATE_PCB_OFF_XSAVE_FORMAT, pcb->hp_xsave_format);
	le64enc(buf + HIBERNATE_PCB_OFF_XSAVE_OFFSET, pcb->hp_xsave_offset);
	le64enc(buf + HIBERNATE_PCB_OFF_XSAVE_ENABLED_MASK,
	    pcb->hp_xsave_enabled_mask);
	return (0);
}

/*
 * Encode one ELF64 program header without relying on a native ELF layout.
 */
static void
hibernate_writer_phdr_encode(uint8_t *ph, uint32_t type, uint64_t offset,
    uint64_t filesz, uint64_t paddr, uint64_t alignment)
{
	__builtin_memset(ph, 0, PHDR_SIZE);
	le32enc(ph + PHDR_OFF_P_TYPE, type);
	le64enc(ph + PHDR_OFF_P_OFFSET, offset);
	le64enc(ph + PHDR_OFF_P_PADDR, paddr);
	le64enc(ph + PHDR_OFF_P_FILESZ, filesz);
	le64enc(ph + PHDR_OFF_P_MEMSZ, filesz);
	le64enc(ph + 48, alignment);
}

/*
 * Assemble and self-decode the immutable ABI 1 writer plan.
 *
 * The image has five program headers: CB, PCB, XSAVE, RUNS and PAGES.
 * Destination intervals are encoded later by the streaming writer; this
 * routine fixes their exact file range and validates the source array.
 */
int
hibernate_writer_plan_assemble(struct hibernate_writer_plan *plan,
    const struct hibernate_cb *input_cb, const struct hibernate_pcb *input_pcb)
{
	struct hibernate_cb cb;
	struct hibernate_pcb pcb;
	struct hibernate_image image;
	const vm_paddr_t *intervals;
	uint8_t *prefix, *ph;
	uint64_t phdr_end, cb_offset, cb_end, pcb_offset, pcb_end;
	uint64_t payload_start, runs_offset, runs_bytes, runs_end;
	uint64_t pages_offset, image_length, destination_bytes;
	uint64_t destination_pages, destination_end, arena_end, xsave_end;
	size_t i;
	int error;

	if (plan == NULL || input_cb == NULL || input_pcb == NULL)
		return (EINVAL);
	plan->hwp_prefix_length = 0;
	__builtin_memset(&plan->hwp_image, 0, sizeof(plan->hwp_image));
	__builtin_memset(&plan->hwp_iterator, 0, sizeof(plan->hwp_iterator));
	if (plan->hwp_prefix == NULL ||
	    plan->hwp_destination_intervals == NULL ||
	    plan->hwp_destination_count == 0)
		return (EINVAL);

	phdr_end = EHDR_SIZE + UINT64_C(5) * PHDR_SIZE;
	error = align_up_checked(phdr_end, HIB_PAGE_SIZE, &cb_offset);
	if (error != 0)
		return (error);
	if (__builtin_add_overflow(cb_offset,
		(uint64_t)HIBERNATE_CB_ENCODED_SIZE, &cb_end))
		return (EOVERFLOW);
	error = align_up_checked(cb_end, HIB_PAGE_SIZE, &pcb_offset);
	if (error != 0)
		return (error);
	if (__builtin_add_overflow(pcb_offset,
		(uint64_t)HIBERNATE_PCB_ENCODED_SIZE, &pcb_end))
		return (EOVERFLOW);
	error = align_up_checked(pcb_end, HIB_PAGE_SIZE, &payload_start);
	if (error != 0)
		return (error);
	if (payload_start > plan->hwp_prefix_capacity)
		return (E2BIG);

	cb = *input_cb;
	pcb = *input_pcb;
	if (pcb.hp_xsave_length < HIBERNATE_PCB_XSAVE_MIN ||
	    pcb.hp_xsave_offset != payload_start ||
	    (pcb.hp_xsave_offset & (HIBERNATE_PCB_ALIGNMENT - 1)) != 0)
		return (EINVAL);
	if (__builtin_add_overflow(payload_start, pcb.hp_xsave_length,
		&xsave_end))
		return (EOVERFLOW);
	error = align_up_checked(xsave_end, HIB_PAGE_SIZE, &runs_offset);
	if (error != 0)
		return (error);
	if (__builtin_mul_overflow((uint64_t)plan->hwp_destination_count,
		UINT64_C(16), &runs_bytes) ||
	    __builtin_add_overflow(runs_offset, runs_bytes, &runs_end))
		return (EOVERFLOW);
	error = align_up_checked(runs_end, HIB_PAGE_SIZE, &pages_offset);
	if (error != 0)
		return (error);

	if (__builtin_add_overflow(cb.hc_arena_start, cb.hc_arena_size,
		&arena_end))
		return (EOVERFLOW);
	intervals = plan->hwp_destination_intervals;
	destination_bytes = 0;
	destination_pages = 0;
	destination_end = 0;
	for (i = 0; i < plan->hwp_destination_count; i++) {
		if (intervals[i * 2] >= intervals[i * 2 + 1] ||
		    (intervals[i * 2] & (HIB_PAGE_SIZE - 1)) != 0 ||
		    (intervals[i * 2 + 1] & (HIB_PAGE_SIZE - 1)) != 0 ||
		    (i != 0 && intervals[i * 2] <= destination_end))
			return (EINVAL);
		destination_end = intervals[i * 2 + 1];
		if (cb.hc_arena_size != 0 && intervals[i * 2] < arena_end &&
		    destination_end > cb.hc_arena_start)
			return (EINVAL);
		if (__builtin_add_overflow(destination_bytes,
			destination_end - intervals[i * 2],
			&destination_bytes) ||
		    __builtin_add_overflow(destination_pages,
			(destination_end - intervals[i * 2]) / HIB_PAGE_SIZE,
			&destination_pages))
			return (EOVERFLOW);
	}
	if (__builtin_add_overflow(pages_offset, destination_bytes,
		&image_length))
		return (EOVERFLOW);
	if (input_cb->hc_image_length != image_length)
		return (EINVAL);

	cb.hc_payload_start = payload_start;
	cb.hc_metadata_length = payload_start;
	cb.hc_saved_pcb_offset = pcb_offset;
	cb.hc_saved_pcb_size = HIBERNATE_PCB_ENCODED_SIZE;
	cb.hc_elf_phnum = 5;
	cb.hc_destination_pages = destination_pages;
	cb.hc_destination_bytes = destination_bytes;
	cb.hc_crc32c = 0;

	prefix = plan->hwp_prefix;
	__builtin_memset(prefix, 0, payload_start);
	prefix[EHDR_OFF_EI_MAG0] = ELFMAG0;
	prefix[EHDR_OFF_EI_MAG1] = ELFMAG1;
	prefix[EHDR_OFF_EI_MAG2] = ELFMAG2;
	prefix[EHDR_OFF_EI_MAG3] = ELFMAG3;
	prefix[EHDR_OFF_EI_CLASS] = ELFCLASS64;
	prefix[EHDR_OFF_EI_DATA] = ELFDATA2LSB;
	prefix[EHDR_OFF_EI_VERSION] = EV_CURRENT;
	le16enc(prefix + EHDR_OFF_E_TYPE, ET_FREEBSD_HIBERNATE_IMAGE);
	le16enc(prefix + EHDR_OFF_E_MACHINE, EM_X86_64);
	le32enc(prefix + EHDR_OFF_E_VERSION, EV_CURRENT);
	le64enc(prefix + EHDR_OFF_E_PHOFF, EHDR_SIZE);
	le16enc(prefix + EHDR_OFF_E_EHSIZE, EHDR_SIZE);
	le16enc(prefix + EHDR_OFF_E_PHENTSIZE, PHDR_SIZE);
	le16enc(prefix + EHDR_OFF_E_PHNUM, 5);

	ph = prefix + EHDR_SIZE;
	hibernate_writer_phdr_encode(ph, PT_FREEBSD_HIBERNATE_CB, cb_offset,
	    HIBERNATE_CB_ENCODED_SIZE, 0, HIBERNATE_CB_ALIGNMENT);
	ph += PHDR_SIZE;
	hibernate_writer_phdr_encode(ph, PT_FREEBSD_HIBERNATE_PCB, pcb_offset,
	    HIBERNATE_PCB_ENCODED_SIZE, 0, HIBERNATE_PCB_ALIGNMENT);
	ph += PHDR_SIZE;
	hibernate_writer_phdr_encode(ph, PT_FREEBSD_HIBERNATE_XSAVE,
	    payload_start, pcb.hp_xsave_length, 0, HIBERNATE_PCB_ALIGNMENT);
	ph += PHDR_SIZE;
	hibernate_writer_phdr_encode(ph, PT_FREEBSD_HIBERNATE_RUNS,
	    runs_offset, runs_bytes, 0, sizeof(uint64_t));
	ph += PHDR_SIZE;
	hibernate_writer_phdr_encode(ph, PT_FREEBSD_HIBERNATE_PAGES,
	    pages_offset, destination_bytes, 0, HIB_PAGE_SIZE);

	error = hibernate_cb_encode(prefix + cb_offset,
	    HIBERNATE_CB_ENCODED_SIZE, &cb);
	if (error != 0)
		return (error);
	error = hibernate_pcb_encode(prefix + pcb_offset,
	    HIBERNATE_PCB_ENCODED_SIZE, &pcb);
	if (error != 0)
		return (error);
	error = hibernate_image_decode(prefix, (size_t)payload_start, &image);
	if (error != 0)
		return (error);
	if (image.hi_phnum != 5 ||
	    image.hi_payload_start != payload_start ||
	    image.hi_image_length != image_length ||
	    image.hi_destination_bytes != destination_bytes ||
	    image.hi_destination_pages != destination_pages ||
	    image.hi_xsave_offset != payload_start ||
	    image.hi_runs_offset != runs_offset ||
	    image.hi_runs_length != runs_bytes ||
	    image.hi_pages_offset != pages_offset ||
	    image.hi_pages_length != destination_bytes)
		return (EINVAL);

	plan->hwp_prefix_length = (size_t)payload_start;
	plan->hwp_image = image;
	plan->hwp_iterator.hii_image = &plan->hwp_image;
	plan->hwp_iterator.hii_phase = HIIP_METADATA;
	return (0);
}

/*
 * Forward-only seam for the later provider-streaming chunk.
 */
int
hibernate_writer_plan_interval_next(struct hibernate_writer_plan *plan,
    struct hibernate_image_interval *interval)
{
	if (plan == NULL || interval == NULL || plan->hwp_prefix_length == 0 ||
	    plan->hwp_iterator.hii_image != &plan->hwp_image)
		return (EINVAL);
	return (hibernate_image_interval_next(&plan->hwp_iterator, interval));
}

/*
 * hibernate_writer_plan_stream: forward-stream driver.
 *
 * hibernate_writer_plan_interval_next() is the sole source of coverage
 * intervals; this function performs no phdr reparse and builds no second
 * interval plan.  Each interval is dispatched to exactly one of
 * write_stored/write_zero in strictly increasing file-offset order (the
 * iterator itself already enforces forward-only, non-overlapping,
 * gap-complete coverage).  The running CRC is threaded through *crc by
 * value across calls: each callback receives the CRC accumulated so far,
 * folds in its own logical bytes only after they are confirmed complete,
 * and returns the updated value through the same pointer.  A callback
 * that fails leaves the CRC and the iterator cursor exactly as they were
 * before the call, so no partial interval can be double-counted on a
 * caller-level retry of the whole stream (there is none: a single failed
 * interval aborts the entire stream, per the transaction contract).
 *
 * After the iterator reports ENOENT, the cursor must equal
 * hi_image_length exactly; any other cursor value is an uncovered or
 * over-covered image and is refused.  The CRC is then finalized with the
 * closing XOR 0xffffffff and passed, together with the image-relative
 * offset of the low half of hc_crc32c (hi_crc_zero_offset), to exactly
 * one call to rewrite().  No byte outside that bounded four-byte field is
 * touched by this function.
 */
int
hibernate_save_workspace_size(size_t pages, size_t *table_bytes,
    size_t *total_bytes)
{
	size_t bytes;

	if (table_bytes == NULL || total_bytes == NULL)
		return (EINVAL);
	*table_bytes = 0;
	*total_bytes = 0;
	if (__builtin_mul_overflow(pages, sizeof(uint64_t), &bytes) ||
	    __builtin_add_overflow(bytes, bytes, total_bytes))
		return (EOVERFLOW);
	*table_bytes = bytes;
	return (0);
}

int
hibernate_writer_plan_stream(struct hibernate_writer_plan *plan,
    hibernate_writer_write_t *write_stored, hibernate_writer_zero_t *write_zero,
    hibernate_writer_rewrite_t *rewrite, void *arg)
{
	struct hibernate_image_interval interval;
	uint32_t crc;
	int error;

	if (plan == NULL || write_stored == NULL || write_zero == NULL ||
	    rewrite == NULL)
		return (EINVAL);

	crc = 0xffffffffU;
	for (;;) {
		struct hibernate_image_iterator checkpoint;
		uint32_t checkpoint_crc;

		/*
		 * interval_next() advances before the logical callback runs.
		 * Snapshot the complete iterator and CRC so a failed logical
		 * write remains retryable from the last completed boundary.
		 */
		checkpoint = plan->hwp_iterator;
		checkpoint_crc = crc;
		error = hibernate_writer_plan_interval_next(plan, &interval);
		if (error == ENOENT)
			break;
		if (error != 0)
			return (error);
		if (interval.hii_length == 0) {
			plan->hwp_iterator = checkpoint;
			return (EINVAL);
		}

		if (interval.hii_class == HIIC_STORED)
			error = write_stored(arg, interval.hii_offset,
			    interval.hii_length, &crc);
		else
			error = write_zero(arg, interval.hii_offset,
			    interval.hii_length, &crc);
		if (error != 0) {
			plan->hwp_iterator = checkpoint;
			crc = checkpoint_crc;
			return (error);
		}
	}

	if (plan->hwp_iterator.hii_cursor != plan->hwp_image.hi_image_length)
		return (EINVAL);

	crc ^= 0xffffffffU;
	return (rewrite(arg, plan->hwp_image.hi_crc_zero_offset, crc));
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
int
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
 * Compatibility wrapper for the existing one-shot transaction.  Its durable
 * order remains:
 *
 *   clear, clear flush, image operation, image flush,
 *   PENDING write, PENDING flush.
 */
int
hibernate_commit_pending(struct hibernate_attempt *ha,
    hibernate_image_write_t *write_image, void *write_arg,
    const struct hibernate_marker *pending, bool *image_committed)
{
	int error;

	if (image_committed == NULL)
		return (EINVAL);
	*image_committed = false;
	if (ha == NULL || write_image == NULL || pending == NULL)
		return (EINVAL);

	error = hibernate_marker_clear_flush(ha);
	if (error != 0)
		return (error);
	error = write_image(write_arg);
	if (error != 0)
		return (error);
	return (hibernate_pending_publish(ha, pending, image_committed));
}

/*
 * Resume landmarks.  The append-only trace is reset for each
 * serial resume attempt and records every stage as it is entered.
 */
#ifndef _HIBERNATE_USERLAND_BUILD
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
#endif

#ifdef _HIBERNATE_USERLAND_BUILD
/*
 * TEST-ONLY stage trace seam.  External linkage lets the production-source
 * host test verify coordinator ordering without changing the kernel ABI.
 */
volatile enum hibernate_resume_stage
    hibernate_resume_stage_log[HIB_RESUME_STAGE_COUNT];
volatile size_t hibernate_resume_stage_log_length;
#else
static volatile enum hibernate_resume_stage
    hibernate_resume_stage_log[HIB_RESUME_STAGE_COUNT];
static volatile size_t hibernate_resume_stage_log_length;
#endif

/*
 * STOP_CPUS changes only the BSP interrupt-enable state.  Its saved value is
 * coordinator-local because cleanup's public interface is fixed.  This path
 * does not change APIC TPR state.
 */

static void
hibernate_resume_stage_record(enum hibernate_resume_stage stage)
{
	if (hibernate_resume_stage_log_length < HIB_RESUME_STAGE_COUNT) {
		hibernate_resume_stage_log
		    [hibernate_resume_stage_log_length++] = stage;
	}
}

#ifdef _KERNEL
/*
 * Return the externally visible stage spelling used by restore refusals.
 * The formatter is shared with pre-coordinator failures.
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
 * Print the one standard pre-RESTORE refusal line.  Its only callers are the
 * coordinator return path and the worker's pre-coordinator path.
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
#endif

#ifdef _HIBERNATE_USERLAND_BUILD
/*
 * TEST-ONLY allocation-failure injection for hib_malloc().  Zero (the
 * default) never fails.  A positive value counts down on every call and
 * forces exactly one NULL return when it reaches zero; it then stays at
 * zero (disabled) until a test resets it.
 */
unsigned int hibernate_test_alloc_fail_after;
#endif

/*
 * hib_malloc / hib_free: the single allocation wrapper used for the
 * metadata block (H5).  _KERNEL uses M_TEMP (already MALLOC_DECLARE()d
 * elsewhere in the tree; no new malloc type).  The userland branch uses
 * calloc()/free() with the injectable failure counter above.
 */
static void *
hib_malloc(size_t size)
{
#ifdef _KERNEL
	return (malloc(size, M_TEMP, M_NOWAIT | M_ZERO));
#else
	if (hibernate_test_alloc_fail_after != 0) {
		if (--hibernate_test_alloc_fail_after == 0)
			return (NULL);
	}
	return (calloc(1, size));
#endif
}

static void
hib_free(void *p)
{
#ifdef _KERNEL
	free(p, M_TEMP);
#else
	free(p);
#endif
}

/*
 * hibernate_image_rel_offset: H2 -- translate an image-relative range
 * [rel, rel+length) into a checked provider-relative byte offset.
 *
 * Image offsets are disk-absolute while GEOM consumer offsets are relative
 * to ha_cp_base.  A base is usable only with its bound consumer.  The dumper
 * marker arm does not use this helper and remains until #56.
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

#ifdef _HIBERNATE_USERLAND_BUILD
/*
 * TEST-ONLY provider-read seam.  NULL means "not wired"; the
 * production body below returns ENOTSUP in that case, matching the
 * landed hibernate_test_probe_fn pattern.  The test seam records every
 * (rel_offset, length) pair it is called with.
 */
int (*hibernate_test_provider_read_fn)(struct hibernate_attempt *, uint64_t,
    void *, size_t);
#endif

/*
 * hibernate_stage_read: the sole read primitive used by H6.  Translates
 * an image-relative range to a provider offset (H2) and issues exactly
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
#ifdef _KERNEL
	return (hibernate_provider_read(ha, prov_off, buf, length));
#else
	if (hibernate_test_provider_read_fn == NULL)
		return (ENOTSUP);
	return (hibernate_test_provider_read_fn(ha, prov_off, buf, length));
#endif
}

/*
 * hibernate_meta_check_phdr_end: H3 -- pure bound on the ELF header plus
 * program-header table length.  The 50,464-byte limit applies only to
 * this length, never to total metadata.
 */
int
hibernate_meta_check_phdr_end(uint64_t phdr_end)
{
	if (phdr_end > 50464)
		return (E2BIG);
	return (0);
}

/*
 * hibernate_meta_check_total: H3 -- pure bound on the derived total
 * metadata prefix length (payload_start).  Checks are ordered:
 * reject zero/above the 64029-byte prototype ceiling first, then the
 * buffer-capacity bound, then the image-length bound.
 */
int
hibernate_meta_check_total(uint64_t total, size_t buf_max,
    uint64_t image_length)
{
	if (total == 0 || total > 64029)
		return (EINVAL);
	if (total > HIBERNATE_META_BUF_MAX || total > buf_max)
		return (E2BIG);
	if (total > image_length)
		return (EINVAL);
	return (0);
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
 * hibernate_resume_meta_acquire: H5 -- allocate the one metadata block
 * (the HIBERNATE_META_BUF_MAX prefix plus its destination-interval tail)
 * and populate it via hibernate_meta_read().  On any failure the block
 * is freed locally and ha_has_metadata stays false; on success ownership
 * transfers to the attempt.
 */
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
 * hibernate_meta_read: H6 -- the bounded two-step metadata read.
 *
 * Step 1 reads exactly 64 bytes at image-relative 0 and validates just
 * enough (ELF identity/class/endianness/header sizes, checked e_phnum)
 * to size the program-header table.  Step 2g derives the page-aligned
 * CB/PCB/payload_start chain and bounds it with the exported predicates.
 * Step 2 reads [64, payload_start) in one I/O, ending exactly at
 * payload_start; no payload byte is ever requested.  Step 2v hands the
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

	/* Step 1: exactly 64 bytes at image-relative 0. */
	error = hibernate_stage_read(ha, 0, mb, EHDR_SIZE);
	if (error != 0)
		return (error);

	/* Step 1v: minimal identity/size validation to size the phdr table. */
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

	/* Step 2g: derive the page-aligned CB/PCB/payload_start chain. */
	error = align_up_checked(phdr_end, HIB_PAGE_SIZE, &cb_offset);
	if (error != 0)
		return (error);
	if (__builtin_add_overflow(cb_offset,
		(uint64_t)HIBERNATE_CB_ENCODED_SIZE, &cb_end))
		return (EOVERFLOW);
	error = align_up_checked(cb_end, HIB_PAGE_SIZE, &pcb_offset);
	if (error != 0)
		return (error);
	if (__builtin_add_overflow(pcb_offset,
		(uint64_t)HIBERNATE_PCB_ENCODED_SIZE, &pcb_end))
		return (EOVERFLOW);
	error = align_up_checked(pcb_end, HIB_PAGE_SIZE, &payload_start);
	if (error != 0)
		return (error);

	error = hibernate_meta_check_total(payload_start, limit, hm_length);
	if (error != 0)
		return (error);

	/* Step 2: [I+64, I+payload_start) in one I/O; never beyond it. */
	error = hibernate_stage_read(ha, EHDR_SIZE, mb + EHDR_SIZE,
	    (size_t)(payload_start - EHDR_SIZE));
	if (error != 0)
		return (error);

	/* Step 2v: the single decode authority for the whole prefix. */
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
 * struct hib_page_set: the page-backend record.  It operates on PA
 * lists so the portable ALLOCATE logic (H7) never sees vm_page_t.
 * hp_pa/hp_count/hp_wired are shared by both builds; hp_res (the
 * reservation record proper) is kernel-only.
 *
 * In the userland build, the portable fields (hp_pa/hp_count/hp_wired)
 * are defined once in hibernate_compat.h (force-included before this
 * point) so production-source host tests share the identical layout;
 * only the _KERNEL extension is added here.
 */
#ifdef _KERNEL
struct hib_page_set {
	vm_paddr_t *hp_pa; /* hp_count checked 64-bit PAs (owned). */
	u_long hp_count;   /* Number of PAs recorded. */
	u_long hp_wired;   /* Number of PAs actually wired. */
	struct vm_phys_reservation hp_res;
};
#endif

#ifdef _HIBERNATE_USERLAND_BUILD
/*
 * TEST-ONLY page-backend seams.  NULL means "not wired"; each
 * production body below returns ENOTSUP in that case, matching the
 * landed hibernate_test_probe_fn convention.
 */
int (*hibernate_test_pages_reserve_fn)(struct hibernate_attempt *, size_t,
    struct hib_page_set *);
int (*hibernate_test_destinations_reserve_fn)(struct hibernate_attempt *,
    struct vm_phys_reservation *);
int (*hibernate_test_free_pages_fn)(u_long *, size_t, u_long *);
u_long hibernate_test_free_target;
void *(*hibernate_test_pages_map_fn)(vm_paddr_t);
void (*hibernate_test_pages_release_fn)(struct hib_page_set *);
void (*hibernate_test_reservation_release_fn)(struct vm_phys_reservation *,
    u_long);
#endif

/*
 * hib_pages_reserve: H1 -- reserve exactly count destination- and
 * arena-disjoint pages from the fresh RESTORE boot's vm_phys free pool,
 * wire each one, and collect its PA into set->hp_pa.
 *
 * The caller preallocates set->hp_res.vr_pages (_KERNEL) with capacity
 * count before calling this function; hib_pages_reserve sets
 * vr_capacity/vr_count and performs the literal
 * vm_phys_hibernate_reserve_count(ha, count, &set->hp_res) call.  On
 * any reservation failure the primitive has already rolled back
 * (vr_count == 0); hib_pages_reserve adds no further release.  On a
 * post-reservation hp_pa allocation failure, the already-reserved
 * pages are released here before returning ENOMEM, so no caller ever
 * observes a committed reservation without a matching hp_pa array.
 */
static int
hib_pages_reserve(struct hibernate_attempt *ha, size_t count,
    struct hib_page_set *set)
{
#ifdef _KERNEL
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
	error = vm_phys_hibernate_reserve_count(ha, count, &set->hp_res);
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
#else
	if (hibernate_test_pages_reserve_fn == NULL)
		return (ENOTSUP);
	return (hibernate_test_pages_reserve_fn(ha, count, set));
#endif
}

/*
 * hib_pages_map: H1 -- the one temporary-mapping primitive.  amd64 has
 * a direct map at ALLOCATE time, so no mapping is
 * created and hib_pages_release() removes none.
 */
static void *
hib_pages_map(vm_paddr_t pa)
{
#ifdef _KERNEL
	return (PHYS_TO_DMAP(pa));
#else
	if (hibernate_test_pages_map_fn == NULL)
		return (NULL);
	return (hibernate_test_pages_map_fn(pa));
#endif
}

/*
 * hib_pages_release: H1 -- wipe every recorded page through the direct
 * map, unwire exactly hp_wired of them, then release the reservation.
 * Safe on an all-zero (never-reserved) set.  Does not free hp_pa or
 * hp_res.vr_pages; the owning hibernate_safe_pages_free() does that.
 */
static void
hib_pages_release(struct hib_page_set *set)
{
#ifdef _KERNEL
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
#else
	if (hibernate_test_pages_release_fn != NULL)
		hibernate_test_pages_release_fn(set);
#endif
}

/*
 * struct hibernate_staging: ALLOCATE's private ownership record.  hs_src
 * owns the S staged records and the sole merged P-entry PA vector.
 * hs_inplace owns the I destination records.  hs_aux owns transition pages.
 */
struct hibernate_staging {
	struct hib_page_set hs_src;
	struct vm_phys_reservation hs_inplace;
	u_long hs_inplace_wired;
	struct hib_page_set hs_aux;
	u_long hs_vector_pages; /* V */
	u_long hs_xsave_pages;	/* X (always 1; X > 1 refuses E2BIG). */
	u_long hs_run_pages;	/* Rt */
	u_long hs_table_pages;	/* T */
};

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
 * hib_pa_in_arena: membership test against the validated transition
 * arena.  Wrap-safe, mirroring vm_phys.c's hib_page_in_arena().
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

static int hib_destination_at(const struct hibernate_attempt *, uint64_t,
    uint64_t *, uint64_t *, vm_paddr_t *);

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

/*
 * Prove the merged P-entry source vector against both reservation records.
 * An entry in D must be its own destination; a staged entry must be outside
 * D and the arena.  Every vector PA must match exactly one reservation record
 * and all P entries must be pairwise unique.  Aux verification separately
 * proves that transition pages are disjoint from this merged vector.
 *
 * This replaces the old source-set hib_pages_verify() call because hp_pa now
 * contains both in-place and staged sources, while ownership remains split
 * between hs_inplace and hs_src.hp_res.
 */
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
#ifdef _KERNEL
		if (PHYS_TO_VM_PAGE(pa) !=
		    st->hs_inplace.vr_pages[i].vrp_page) {
			hib_free(owned);
			return (EINVAL);
		}
#endif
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
#ifdef _KERNEL
		if (PHYS_TO_VM_PAGE(pa) !=
		    st->hs_src.hp_res.vr_pages[i].vrp_page) {
			hib_free(owned);
			return (EINVAL);
		}
#endif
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
#ifdef _KERNEL
		if (PHYS_TO_VM_PAGE(aux->hp_pa[i]) !=
		    aux->hp_res.vr_pages[i].vrp_page) {
			hib_free(sorted);
			return (EINVAL);
		}
#endif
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
#ifdef _KERNEL
	return (vm_phys_hibernate_reserve_destinations(ha, res));
#else
	if (hibernate_test_destinations_reserve_fn == NULL)
		return (ENOTSUP);
	return (hibernate_test_destinations_reserve_fn(ha, res));
#endif
}

static int
hib_headroom(u_long *domain_pages, size_t capacity, u_long *total)
{
#ifdef _KERNEL
	return (vm_phys_hibernate_free_pages(domain_pages, capacity, total));
#else
	if (hibernate_test_free_pages_fn == NULL)
		return (ENOTSUP);
	return (hibernate_test_free_pages_fn(domain_pages, capacity, total));
#endif
}

#ifdef _KERNEL
void
hibernate_boot_occupancy_sample(void)
{
	u_long domain_pages[MAXMEMDOM], free_queue_pages;
	uint64_t arena_pages, bytes, derived, dumpable_pages, effective;
	uint64_t occupancy;
	int error;

	error = hib_pa_pairs_bytes(dump_avail, PHYS_AVAIL_COUNT, &bytes);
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
	hibernate_footprint_status = 0;
	printf(
	    "hibernate: boot occupancy %ju pages, restore footprint %ju pages\n",
	    (uintmax_t)occupancy,
	    (uintmax_t)hibernate_restore_footprint_effective);
}
#endif

int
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

#ifdef _KERNEL
	printf("hibernate: resume: free pages %u\n", vm_free_count());
#endif
	if (ha == NULL || !ha->ha_has_metadata || !ha->ha_dst_valid ||
	    ha->ha_image.hi_prefix == NULL || ha->ha_has_safe_pages ||
	    ha->ha_staging != NULL || ha->ha_image.hi_destination_pages == 0)
		return (EINVAL);
#ifdef _KERNEL
	error = hib_pa_pairs_bytes(dump_avail, PHYS_AVAIL_COUNT, &bytes);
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
#endif
	P = ha->ha_image.hi_destination_pages;
	R = ha->ha_dst_count;
	if (P > ULONG_MAX || __builtin_mul_overflow(P, (uint64_t)8, &pbytes) ||
	    __builtin_mul_overflow(R, HIBERNATE_ARENA_COPY_RUN_BYTES,
		&rbytes) ||
	    __builtin_mul_overflow(P, (uint64_t)HIB_RESERVATION_RECORD_BYTES,
		&src16))
		return (EOVERFLOW);

	error = align_up_checked(pbytes, HIB_PAGE_SIZE, &v_aligned);
	if (error != 0)
		return (error);
	V = v_aligned / HIB_PAGE_SIZE;
	error = align_up_checked(rbytes, HIB_PAGE_SIZE, &rt_aligned);
	if (error != 0)
		return (error);
	Rt = rt_aligned / HIB_PAGE_SIZE;
	if (Rt == 0)
		return (EINVAL);

	error = align_up_checked(ha->ha_image.hi_xsave_length, HIB_PAGE_SIZE,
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

#ifdef _KERNEL
	st->hs_inplace.vr_pages = hib_malloc((size_t)src16);
	st->hs_src.hp_res.vr_pages = hib_malloc((size_t)src16);
	if (st->hs_inplace.vr_pages == NULL ||
	    st->hs_src.hp_res.vr_pages == NULL)
		return (ENOMEM);
#endif
	st->hs_inplace.vr_capacity = (u_long)P;
	error = hib_inplace_reserve(ha, &st->hs_inplace);
	if (error != 0)
		return (error);
	for (i = 0; i < st->hs_inplace.vr_count; i++) {
#ifdef _KERNEL
		vm_page_wire(st->hs_inplace.vr_pages[i].vrp_page);
#endif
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
#ifdef _KERNEL
	error = hibernate_md_table_pages(ha, st->hs_src.hp_pa, P, window_pages,
	    &T);
#else
	error = hibernate_test_md_table_pages(ha, st->hs_src.hp_pa, P,
	    window_pages, &T);
#endif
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
#ifdef _KERNEL
	st->hs_aux.hp_res.vr_pages = hib_malloc((size_t)aux16);
	if (st->hs_aux.hp_res.vr_pages == NULL)
		return (ENOMEM);
#endif
	error = hib_pages_reserve(ha, (size_t)A, &st->hs_aux);
	if (error != 0)
		return (error);
	error = hib_aux_verify(ha, &st->hs_aux, st->hs_src.hp_pa, P, A);
	if (error != 0)
		return (error);
	error = hib_headroom(domain_pages, nitems(domain_pages), &headroom);
	if (error != 0)
		return (error);
#ifdef _KERNEL
	for (i = 0; i < vm_ndomains; i++)
		if (domain_pages[i] < VM_DOMAIN(i)->vmd_free_target)
			return (ENOMEM);
#else
	if (domain_pages[0] < hibernate_test_free_target)
		return (ENOMEM);
#endif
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
#ifdef _KERNEL
	printf("hibernate: resume: staging: %ju in place, %ju staged, "
	       "headroom %ju\n",
	    (uintmax_t)st->hs_inplace.vr_count, (uintmax_t)S,
	    (uintmax_t)headroom);
#endif
	return (0);
}

/*
 * hibernate_source_vector_size: byte length of a pages-entry source-PA
 * vector and of its page-rounded storage.  An empty vector is refused with
 * EINVAL and one whose storage exceeds capacity with E2BIG.
 */
int
hibernate_source_vector_size(uint64_t pages, uint64_t capacity, uint64_t *bytes,
    uint64_t *storage)
{
	uint64_t length, rounded;
	int error;

	if (bytes == NULL || storage == NULL)
		return (EINVAL);
	*bytes = 0;
	*storage = 0;
	if (pages == 0)
		return (EINVAL);
	if (__builtin_mul_overflow(pages, (uint64_t)sizeof(vm_paddr_t),
		&length))
		return (EOVERFLOW);
	error = align_up_checked(length, HIB_PAGE_SIZE, &rounded);
	if (error != 0)
		return (error);
	if (rounded > capacity)
		return (E2BIG);
	*bytes = length;
	*storage = rounded;
	return (0);
}

/*
 * Return the verified transition subranges of hs_aux.  Their order is
 * [V vector | X XSAVE | 1 bounce | Rt run table | T private tree].
 */
int
hibernate_staging_transition_pages(struct hibernate_attempt *ha,
    const vm_paddr_t **source_pages, uint64_t *source_count,
    const vm_paddr_t **vector_pages, uint64_t *vector_count,
    const vm_paddr_t **run_pages, uint64_t *run_count,
    const vm_paddr_t **table_pages, uint64_t *table_count)
{
	struct hibernate_staging *st;
	uint64_t run_first, table_first, end;

	if (ha == NULL || source_pages == NULL || source_count == NULL ||
	    vector_pages == NULL || vector_count == NULL || run_pages == NULL ||
	    run_count == NULL || table_pages == NULL || table_count == NULL)
		return (EINVAL);
	*source_pages = NULL;
	*source_count = 0;
	*vector_pages = NULL;
	*vector_count = 0;
	*run_pages = NULL;
	*run_count = 0;
	*table_pages = NULL;
	*table_count = 0;
	st = ha->ha_staging;
	if (st == NULL || st->hs_aux.hp_pa == NULL ||
	    st->hs_vector_pages == 0 || st->hs_xsave_pages != 1 ||
	    st->hs_run_pages == 0 || st->hs_table_pages == 0)
		return (EINVAL);
	if (__builtin_add_overflow((uint64_t)st->hs_vector_pages,
		(uint64_t)st->hs_xsave_pages, &run_first) ||
	    __builtin_add_overflow(run_first, (uint64_t)1, &run_first) ||
	    __builtin_add_overflow(run_first, (uint64_t)st->hs_run_pages,
		&table_first) ||
	    __builtin_add_overflow(table_first, (uint64_t)st->hs_table_pages,
		&end) ||
	    end != st->hs_aux.hp_count)
		return (EINVAL);
	*source_pages = st->hs_src.hp_pa;
	*source_count = st->hs_src.hp_count;
	*vector_pages = st->hs_aux.hp_pa;
	*vector_count = st->hs_vector_pages;
	*run_pages = &st->hs_aux.hp_pa[run_first];
	*run_count = st->hs_run_pages;
	*table_pages = &st->hs_aux.hp_pa[table_first];
	*table_count = st->hs_table_pages;
	return (0);
}

#ifdef _HIBERNATE_USERLAND_BUILD
/*
 * TEST-ONLY coverage-refusal seam.  NULL means "use the real
 * iterator" (hibernate_image_walk() remains the sole production
 * caller of hibernate_image_interval_next()); when set, this seam
 * replaces that one call site so malformed interval sequences
 * (overlapping, backward, gapped, repeated, interleaved, zero-length,
 * overshooting, short-of-end) can be injected directly, since the real
 * iterator cannot produce them.
 */
int (*hibernate_test_interval_next_fn)(struct hibernate_image_iterator *,
    struct hibernate_image_interval *);
#endif

/*
 * hib_image_interval_next: the walker's one call site.  Dual-build:
 * the kernel body always calls the real iterator; the userland
 * body calls the TEST-ONLY seam when installed, else the real
 * iterator, matching every other test seam's NULL convention.
 */
static int
hib_image_interval_next(struct hibernate_image_iterator *it,
    struct hibernate_image_interval *out)
{
#ifdef _HIBERNATE_USERLAND_BUILD
	if (hibernate_test_interval_next_fn != NULL)
		return (hibernate_test_interval_next_fn(it, out));
#endif
	return (hibernate_image_interval_next(it, out));
}

/*
 * hib_zero_page: the static all-zero buffer used both to feed the one
 * 8-byte virtual-zero hc_crc32c run (hib_crc_feed()) and to fold
 * payload ZERO_GAP bytes into the CRC without touching the image
 * File-scope static with no initializer is
 * zero-filled by the C standard.
 */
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
 * hibernate_image_walk: H8 -- the sole caller of
 * hib_image_interval_next() (and therefore, in the production kernel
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
			/* Payload ZERO_GAP: routed through the bounce page. */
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
					if (!is_all_zero(bva, (size_t)chunk)) {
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
 * hibernate_payload_read: H9 -- preconditions, then one forward
 * hibernate_image_walk() pass that streams every payload byte into its
 * accepted source/XSAVE page through hibernate_stage_read().  A bounded
 * 64 KiB scratch buffer is allocated for PAGES batching after all existing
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

	error = align_up_checked(ha->ha_image.hi_xsave_length, HIB_PAGE_SIZE,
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
 * hibernate_image_crc32c_verify: H10 -- an independent recomputation
 * of the whole-image CRC32C from staged memory (zero provider reads),
 * compared against both the decoded CB hc_crc32c and the streamed crc
 * argument.  No state is changed on any path.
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

int
hibernate_quiesce(struct hibernate_attempt *ha)
{
#ifdef _KERNEL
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
	if (error == EBUSY) {
		snprintf(ha->ha_refusal_reason_buf,
		    sizeof(ha->ha_refusal_reason_buf),
		    "bus master still enabled on %u:%u:%u.%u",
		    failed_dbsf >> 16, (failed_dbsf >> 8) & 0xff,
		    (failed_dbsf >> 3) & 0x1f, failed_dbsf & 0x7);
		ha->ha_refusal_reason = ha->ha_refusal_reason_buf;
		bus_topo_unlock();
		return (error);
	}
	printf("hibernate: quiesce: bus mastering off on %u PCI functions "
	    "(%u unreachable, %u non-clearable ISA bridges tolerated)\n",
	    n_off, n_unreachable, n_tolerated);
	bus_topo_unlock();
	return (0);
#else
	(void)ha;
	return (ENOTSUP);
#endif
}

#ifdef _HIBERNATE_USERLAND_BUILD
/* TEST-ONLY cleanup seam; NULL preserves the temporary ENOTSUP body. */
int (*hibernate_test_quiesce_rollback_fn)(struct hibernate_attempt *);
#endif

int
hibernate_quiesce_rollback(struct hibernate_attempt *ha)
{
#ifdef _HIBERNATE_USERLAND_BUILD
	if (hibernate_test_quiesce_rollback_fn != NULL)
		return (hibernate_test_quiesce_rollback_fn(ha));
#endif
#ifdef _KERNEL
	int error;

	if (ha == NULL)
		return (EINVAL);
	bus_topo_lock();
	error = DEVICE_RESUME(root_bus);
	pci_set_hibernate_freeze(false);
	bus_topo_unlock();
	return (error);
#else
	(void)ha;
	return (ENOTSUP);
#endif
}

int
hibernate_stop_cpus(cpuset_t target, cpuset_t *acknowledged)
{
#ifdef _KERNEL
	int error;

	if (acknowledged == NULL)
		return (EINVAL);
	CPU_ZERO(acknowledged);
	hibernate_stop_cpus_state.target = target;
	CPU_ZERO(&hibernate_stop_cpus_state.acknowledged);
	CPU_ZERO(&hibernate_stop_cpus_state.restarted);
	CPU_ZERO(&hibernate_stop_cpus_state.missing);
	if (CPU_EMPTY(&target))
		return (0);
	error = stop_cpus_deadline(target, acknowledged);
	hibernate_stop_cpus_state.acknowledged = *acknowledged;
	if (error != 0) {
		hibernate_stop_cpus_state.missing = target;
		CPU_ANDNOT(&hibernate_stop_cpus_state.missing,
		    &hibernate_stop_cpus_state.missing, acknowledged);
	}
	return (error);
#else
	(void)target;
	(void)acknowledged;
	return (ENOTSUP);
#endif
}

#ifdef _HIBERNATE_USERLAND_BUILD
/* TEST-ONLY AP-restart seam; NULL preserves temporary ENOTSUP. */
int (*hibernate_test_restart_cpus_fn)(cpuset_t);
#endif

int
hibernate_restart_cpus(cpuset_t acknowledged)
{
#ifdef _HIBERNATE_USERLAND_BUILD
	if (hibernate_test_restart_cpus_fn != NULL)
		return (hibernate_test_restart_cpus_fn(acknowledged));
#endif
#ifdef _KERNEL
	int error;

	CPU_ZERO(&hibernate_stop_cpus_state.restarted);
	error = restart_cpus_deadline(acknowledged);
	if (error == 0)
		hibernate_stop_cpus_state.restarted = acknowledged;
	return (error);
#else
	(void)acknowledged;
	return (ENOTSUP);
#endif
}

#ifdef _KERNEL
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
#endif

#ifdef _KERNEL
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
#else
/*
 * TEST-ONLY injectable coordinator seams.  They have external linkage only
 * in the userland build so the host test can drive and observe cleanup.
 */
int (*hibernate_test_probe_fn)(struct hibernate_attempt *) = NULL;
void (*hibernate_test_provider_release_fn)(struct hibernate_attempt *) = NULL;

static int
hibernate_coordinator_probe(struct hibernate_attempt *ha)
{
	if (hibernate_test_probe_fn != NULL)
		return (hibernate_test_probe_fn(ha));
	ha->ha_marker_result.class = HMC_ABSENT;
	ha->ha_marker_result.error = 0;
	return (0);
}

static void
hibernate_coordinator_provider_release(struct hibernate_attempt *ha)
{
	if (hibernate_test_provider_release_fn != NULL)
		hibernate_test_provider_release_fn(ha);
}
#endif

/*
 * hibernate_safe_pages_free: H11 -- owner-local release of ALLOCATE's
 * staging.  External, idempotent, and ha == NULL tolerant.  Releases
 * aux then src (reverse acquisition order): wipe, unwire exactly
 * hp_wired, vm_phys_hibernate_release().  Performs no marker operation,
 * provider release, arena release, or destination write.  Only
 * hibernate_attempt_cleanup() step 8 calls this.
 */
void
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
#ifdef _KERNEL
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
#else
	if (hibernate_test_reservation_release_fn != NULL) {
		hibernate_test_reservation_release_fn(&st->hs_src.hp_res,
		    st->hs_src.hp_wired);
		hibernate_test_reservation_release_fn(&st->hs_inplace,
		    st->hs_inplace_wired);
	}
#endif
	st->hs_src.hp_count = 0;
	st->hs_src.hp_wired = 0;
	st->hs_inplace_wired = 0;

#ifdef _KERNEL
	hib_free(st->hs_aux.hp_res.vr_pages);
	hib_free(st->hs_src.hp_res.vr_pages);
	hib_free(st->hs_inplace.vr_pages);
#endif
	hib_free(st->hs_aux.hp_pa);
	hib_free(st->hs_src.hp_pa);
	hib_free(st);

	ha->ha_staging = NULL;
	ha->ha_has_safe_pages = false;
}

/*
 * hibernate_metadata_free: H11 -- static, idempotent.  Invalidates the
 * decoded image and the destination view it backs (ha_dst_intervals
 * points into the metadata block's tail), then frees the block.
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

static void
hibernate_cleanup_terminal(const char *reason)
{
#ifdef _KERNEL
	panic("hibernate cleanup failed: %s", reason);
#else
	(void)reason;
	__builtin_trap();
#endif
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

void
hibernate_attempt_cleanup(struct hibernate_attempt *ha)
{
	int error;
#ifdef _KERNEL
	bool quiesce_active;
#endif

	if (ha == NULL)
		return;
#ifdef _KERNEL
	quiesce_active = hibernate_quiesce_attempt != NULL;
#endif

	/* Step 1: admission remains closed if this attempt acquired it. */

	/* Step 2: restart exactly the APs which acknowledged STOP_CPUS. */
#ifdef _KERNEL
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
#else
	if (ha->ha_has_stopped_cpus) {
		error = hibernate_restart_cpus(ha->ha_acknowledged_cpus);
		if (error != 0)
			hibernate_cleanup_terminal("AP restart");
		ha->ha_has_stopped_cpus = false;
	}
#endif

	/* Step 4: roll back the coordinator while admission remains closed. */
	if (ha->ha_has_quiesce) {
		error = hibernate_quiesce_rollback(ha);
		if (error != 0)
			hibernate_cleanup_terminal("coordinator rollback");
		ha->ha_has_quiesce = false;
	}

	/*
	 * Step 5: restore and verify the BSP IF state captured by quiesce,
	 * then release its scheduler binding.
	 */
	if (ha->ha_q.qs_bsp_valid &&
	    (ha->ha_q.qs_stages & HIBERNATE_QS_BSP) != 0) {
#ifdef _KERNEL
		bool if_mismatch;

		intr_restore(ha->ha_q.qs_rflags);
		if_mismatch = (read_rflags() & PSL_I) !=
		    (ha->ha_q.qs_rflags & PSL_I);
		if (if_mismatch)
			hibernate_cleanup_terminal("BSP IF restore");
		thread_lock(curthread);
		sched_unbind(curthread);
		thread_unlock(curthread);
#endif
		ha->ha_q.qs_bsp_valid = false;
		ha->ha_q.qs_stages &= ~HIBERNATE_QS_BSP;
	}

	/* Step 7: the sole owned-marker clear and flush action. */
	hibernate_attempt_cleanup_marker(ha);

	/* Step 8: release resources in reverse acquisition order. */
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

	/* Step 9: release the peripheral which owned the admission freeze. */
#ifdef _KERNEL
	if ((ha->ha_q.qs_stages & HIBERNATE_QS_PERIPH) != 0) {
		cam_periph_release(ha->ha_q.qs_periph);
		ha->ha_q.qs_stages &= ~HIBERNATE_QS_PERIPH;
		ha->ha_q.qs_periph = NULL;
	}
	memset(&hibernate_stop_cpus_state, 0,
	    sizeof(hibernate_stop_cpus_state));
	hibernate_quiesce_attempt = NULL;
#endif
}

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

	hibernate_resume_stage_log_length = 0;
	stage = HIB_RESUME_PROBE;
	error = hibernate_coordinator_probe(ha);
	hibernate_resume_stage_record(stage);
	if (error != 0 || ha->ha_marker_result.class != HMC_PENDING)
		goto classify_non_pending;
	ha->ha_marker_owned = HM_OWNED_PENDING;

	stage = HIB_RESUME_READ_METADATA;
	error = hibernate_resume_meta_acquire(ha, &meta_len);
	hibernate_resume_stage_record(stage);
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
		 * so ha_arena_start/size hold the restore boot's immutable
		 * range, which hibernate_image_validate() cross-checks against
		 * the decoded CB fields.  Cleanup step 7 releases the claim on
		 * any failure.
		 */
		error = hibernate_arena_claim(ha);
		if (error == 0)
			ha->ha_has_arena = true;
		else
			ha->ha_refusal_reason = hibernate_arena_refusal();
	}
	if (error == 0)
		error = hibernate_image_validate(ha);
	hibernate_resume_stage_record(stage);
	if (error != 0)
		goto cleanup;

	stage = HIB_RESUME_ALLOCATE;
	error = hibernate_safe_pages_alloc(ha);
	hibernate_resume_stage_record(stage);
	if (error != 0)
		goto cleanup;

	stage = HIB_RESUME_READ_PAYLOAD;
	error = hibernate_payload_read(ha, &crc);
	hibernate_resume_stage_record(stage);
	if (error != 0)
		goto cleanup;

	stage = HIB_RESUME_VERIFY;
	error = hibernate_image_crc32c_verify(ha, crc);
	hibernate_resume_stage_record(stage);
	if (error != 0)
		goto cleanup;
#ifdef _KERNEL
	printf("hibernate: resume: verified %ju bytes crc32c=0x%08x\n",
	    (uintmax_t)ha->ha_image.hi_cb.hc_image_length, crc);
#endif

	/*
	 * MD_PREPARE calls hibernate_machdep_prepare() at this seam.
	 */
	stage = HIB_RESUME_MD_PREPARE;
	hibernate_resume_stage_record(stage);
	error = hibernate_machdep_prepare(ha);
	if (error != 0)
		goto cleanup;

#ifdef _KERNEL
	thread_lock(curthread);
	sched_bind(curthread, 0);
	thread_unlock(curthread);

	ha->ha_q.qs_rflags = read_rflags();
	ha->ha_q.qs_bsp_valid = true;
	ha->ha_q.qs_stages |= HIBERNATE_QS_BSP;
#endif

	consuming_marker = ha->ha_marker_result.marker;
	consuming_marker.hm_state = HIBERNATE_MARKER_STATE_CONSUMING;
	stage = HIB_RESUME_CONSUMING;
	hibernate_resume_stage_record(stage);
	error = hibernate_marker_write(ha, &consuming_marker);
	if (error == 0)
		error = hibernate_marker_flush(ha);
	if (error != 0)
		goto cleanup;
	ha->ha_marker_owned = HM_OWNED_CONSUMING;

	stage = HIB_RESUME_QUIESCE;
	hibernate_resume_stage_record(stage);
	error = hibernate_quiesce(ha);
	if (error == 0)
		ha->ha_has_quiesce = true;
	if (error != 0)
		goto cleanup;

	stage = HIB_RESUME_STOP_CPUS;
	hibernate_resume_stage_record(stage);
#ifdef _KERNEL
	CPU_ZERO(&acknowledged);
	target = all_cpus;
	CPU_CLR(0, &target);
#else
	__builtin_memset(&acknowledged, 0, sizeof(acknowledged));
	__builtin_memset(&target, 0, sizeof(target));
#endif
	error = hibernate_stop_cpus(target, &acknowledged);
	if (error != 0) {
#ifndef _KERNEL
		/*
		 * Host test fixture only: it has no private CPU
		 * record, so the attempt carries the exact subset.  The
		 * kernel path must not touch the attempt after the stop
		 * was issued and consumes hibernate_stop_cpus_state instead.
		 */
		ha->ha_acknowledged_cpus = acknowledged;
		ha->ha_has_stopped_cpus = false;
#endif
		goto cleanup;
	}
#ifdef _KERNEL
	(void)intr_disable();
	printf("hibernate: stop: %u APs stopped\n", CPU_COUNT(&acknowledged));
#endif
	stage = HIB_RESUME_RESTORE;
	hibernate_resume_stage_record(stage);
#ifdef _KERNEL
	printf("hibernate: restore: sending INIT to %u APs\n",
	    CPU_COUNT(&acknowledged));
	error = hibernate_init_aps(acknowledged);
	if (error != 0) {
		printf("hibernate: restore: terminal fail %d\n", error);
		panic("hibernate: restore: terminal failure");
	}
#endif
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
#ifdef _KERNEL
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
#endif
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
#ifdef _KERNEL
	hibernate_refusal_print(stage, error, ha->ha_refusal_reason);
#endif
cleanup_no_refusal:
	hibernate_attempt_cleanup(ha);
#ifdef _KERNEL
	if (stage >= HIB_RESUME_ALLOCATE)
		printf("hibernate: resume: free pages %u\n", vm_free_count());
#endif
	return (error);
}

/*
 * Pure fail-closed predicate shared by the ACPI gate and host fixtures.
 * Only a successfully flushed PENDING marker may supply true.
 */
bool
hibernate_s4_commit_gate(bool image_committed)
{
	return (image_committed);
}

#ifdef _KERNEL
static uint64_t
hibernate_facs_signature(void)
{
	return (acpi_hibernate_facs_signature());
}
#else
/* TEST-ONLY deterministic live-platform value for host validation. */
uint64_t hibernate_test_facs_signature;

static uint64_t
hibernate_facs_signature(void)
{
	return (hibernate_test_facs_signature);
}

static int
hibernate_test_md_platform_check_default(const char **reason)
{
	*reason = NULL;
	return (0);
}

int (*hibernate_test_md_platform_check)(
    const char **) = hibernate_test_md_platform_check_default;

static int
hibernate_test_md_table_pages_default(const struct hibernate_attempt *ha,
    const vm_paddr_t *src_pa, uint64_t src_count, uint64_t window_pages,
    uint64_t *pages_out)
{
	(void)ha;
	(void)src_pa;
	(void)src_count;
	(void)window_pages;
	if (pages_out == NULL)
		return (EINVAL);
	*pages_out = 1;
	return (0);
}

int (*hibernate_test_md_table_pages)(const struct hibernate_attempt *,
    const vm_paddr_t *, uint64_t, uint64_t,
    uint64_t *) = hibernate_test_md_table_pages_default;

static int
hibernate_md_platform_check(const char **reason)
{
	return (hibernate_test_md_platform_check(reason));
}

static int
hibernate_test_amd64_cpu_validate_default(const struct hibernate_pcb *pcb,
    bool *refuse_la57, bool *refuse_mtrr)
{
	(void)pcb;
	*refuse_la57 = false;
	*refuse_mtrr = false;
	return (0);
}

int (*hibernate_test_amd64_cpu_validate)(const struct hibernate_pcb *, bool *,
    bool *) = hibernate_test_amd64_cpu_validate_default;

static int
hibernate_amd64_cpu_validate(const struct hibernate_pcb *pcb, bool *refuse_la57,
    bool *refuse_mtrr)
{
	return (
	    hibernate_test_amd64_cpu_validate(pcb, refuse_la57, refuse_mtrr));
}
#endif

int
hibernate_pci_inventory_validate(uint32_t image_count, uint32_t image_crc,
    uint32_t live_count, uint32_t live_crc, char *reason, size_t reason_size)
{
	if (image_count == live_count && image_crc == live_crc)
		return (0);
	if (reason != NULL && reason_size != 0)
		snprintf(reason, reason_size,
		    "PCI inventory changed (image %u functions crc32c 0x%08x, "
		    "this boot %u functions crc32c 0x%08x)",
		    image_count, image_crc, live_count, live_crc);
	return (EINVAL);
}

int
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
	error = hib_pa_pairs_bytes(dump_avail, PHYS_AVAIL_COUNT,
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
	if (!hib_pa_pairs_valid(dump_avail, PHYS_AVAIL_COUNT)) {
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
		if (!hib_pa_pairs_contains(dump_avail, PHYS_AVAIL_COUNT, start,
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
 * decode_cb: decode and validate the CB from buf at cb_offset.
 * All integer fields are loaded with explicit little-endian helpers.
 */
static int
decode_cb(const uint8_t *buf, uint64_t cb_offset, struct hibernate_cb *cb)
{
	const uint8_t *p;
	uint64_t crc64;

	p = buf + cb_offset;

	cb->hc_magic = le64dec(p + HIBERNATE_CB_OFF_MAGIC);
	cb->hc_version = le32dec(p + HIBERNATE_CB_OFF_VERSION);
	cb->hc_encoded_size = le32dec(p + HIBERNATE_CB_OFF_ENCODED_SIZE);
	cb->hc_page_size = le64dec(p + HIBERNATE_CB_OFF_PAGE_SIZE);
	cb->hc_physmem_bytes = le64dec(p + HIBERNATE_CB_OFF_PHYSMEM_BYTES);
	cb->hc_image_length = le64dec(p + HIBERNATE_CB_OFF_IMAGE_LENGTH);
	cb->hc_payload_start = le64dec(p + HIBERNATE_CB_OFF_PAYLOAD_START);
	cb->hc_destination_pages = le64dec(
	    p + HIBERNATE_CB_OFF_DESTINATION_PAGES);
	cb->hc_source_vector_bytes = le64dec(
	    p + HIBERNATE_CB_OFF_SOURCE_VECTOR_BYTES);
	cb->hc_arena_start = le64dec(p + HIBERNATE_CB_OFF_ARENA_START);
	cb->hc_arena_size = le64dec(p + HIBERNATE_CB_OFF_ARENA_SIZE);
	cb->hc_facs_hardware_signature = le64dec(
	    p + HIBERNATE_CB_OFF_FACS_HARDWARE_SIGNATURE);
	cb->hc_saved_pcb_offset = le64dec(
	    p + HIBERNATE_CB_OFF_SAVED_PCB_OFFSET);
	cb->hc_saved_pcb_size = le64dec(p + HIBERNATE_CB_OFF_SAVED_PCB_SIZE);
	cb->hc_elf_phnum = le64dec(p + HIBERNATE_CB_OFF_ELF_PHNUM);
	cb->hc_metadata_length = le64dec(p + HIBERNATE_CB_OFF_METADATA_LENGTH);

	/* CRC field: low 32 bits = stored CRC; high 32 bits must be zero. */
	crc64 = le64dec(p + HIBERNATE_CB_OFF_CRC32C);
	if ((crc64 >> 32) != 0)
		return (EINVAL);
	cb->hc_crc32c = (uint32_t)crc64;

	cb->hc_restore_footprint_pages = le64dec(
	    p + HIBERNATE_CB_OFF_RESTORE_FOOTPRINT_PAGES);
	cb->hc_machine_flags = le64dec(p + HIBERNATE_CB_OFF_MACHINE_FLAGS);
	cb->hc_destination_bytes = le64dec(
	    p + HIBERNATE_CB_OFF_DESTINATION_BYTES);
	cb->hc_copy_list_bound = le64dec(p + HIBERNATE_CB_OFF_COPY_LIST_BOUND);
	cb->hc_landing_va = le64dec(p + HIBERNATE_CB_OFF_LANDING_VA);
	cb->hc_landing_pa = le64dec(p + HIBERNATE_CB_OFF_LANDING_PA);
	cb->hc_pci_function_count = le32dec(
	    p + HIBERNATE_CB_OFF_PCI_FUNCTION_COUNT);
	cb->hc_pci_inventory_crc32c = le32dec(
	    p + HIBERNATE_CB_OFF_PCI_INVENTORY_CRC32C);

	/* Structural field validation. */
	if (cb->hc_version != HCB_VERSION)
		return (EINVAL);
	if (cb->hc_encoded_size != HIBERNATE_CB_ENCODED_SIZE)
		return (EINVAL);
	if (cb->hc_page_size != HIB_PAGE_SIZE)
		return (EINVAL);
	if (cb->hc_pci_function_count == 0)
		return (EINVAL);
	if (cb->hc_landing_va == 0 || cb->hc_landing_pa == 0 ||
	    (cb->hc_landing_va & (HIB_PAGE_SIZE - 1)) != 0 ||
	    (cb->hc_landing_pa & (HIB_PAGE_SIZE - 1)) != 0 ||
	    (cb->hc_landing_va & (UINT64_C(1) << 63)) == 0 ||
	    (cb->hc_landing_va >> 48) != UINT64_C(0xffff))
		return (EINVAL);

	/* ABI 1 machine_flags mask is 0: no defined bits. */
	if ((cb->hc_machine_flags & ~HIBERNATE_MACHINE_FLAGS_MASK) != 0)
		return (EINVAL);

	/* Reserved ranges must be zero. */
	if (!is_all_zero(p + HIBERNATE_CB_OFF_RESERVED_0B8,
		HIBERNATE_CB_WIDTH_RESERVED_0B8))
		return (EINVAL);
	if (!is_all_zero(p + HIBERNATE_CB_OFF_RESERVED_0C0,
		HIBERNATE_CB_WIDTH_RESERVED_0C0))
		return (EINVAL);

	return (0);
}

/*
 * decode_pcb: decode and validate the PCB from buf at pcb_offset.
 * All integer fields are loaded with explicit little-endian helpers.
 * No CPUID or XGETBV is executed; validation is structural only.
 */
static int
decode_pcb(const uint8_t *buf, uint64_t pcb_offset, struct hibernate_pcb *pcb)
{
	const uint8_t *p;
	uint64_t xcr0;
	uint32_t xsave_len, xsave_fmt;
	uint64_t xsave_off, xsave_mask;

	p = buf + pcb_offset;

	pcb->hp_version = le32dec(p + HIBERNATE_PCB_OFF_VERSION);
	pcb->hp_encoded_size = le32dec(p + HIBERNATE_PCB_OFF_ENCODED_SIZE);

	if (pcb->hp_version != 1)
		return (EINVAL);
	if (pcb->hp_encoded_size != HIBERNATE_PCB_ENCODED_SIZE)
		return (EINVAL);

	pcb->hp_cr0 = le64dec(p + HIBERNATE_PCB_OFF_CR0);
	pcb->hp_cr3 = le64dec(p + HIBERNATE_PCB_OFF_CR3);
	pcb->hp_cr4 = le64dec(p + HIBERNATE_PCB_OFF_CR4);
	pcb->hp_efer = le64dec(p + HIBERNATE_PCB_OFF_EFER);
	pcb->hp_pat = le64dec(p + HIBERNATE_PCB_OFF_PAT);
	xcr0 = le64dec(p + HIBERNATE_PCB_OFF_XCR0);
	pcb->hp_xcr0 = xcr0;
	pcb->hp_rflags = le64dec(p + HIBERNATE_PCB_OFF_RFLAGS);
	pcb->hp_rsp = le64dec(p + HIBERNATE_PCB_OFF_RSP);
	pcb->hp_rip = le64dec(p + HIBERNATE_PCB_OFF_RIP);
	pcb->hp_r12_pcb_pa = le64dec(p + HIBERNATE_PCB_OFF_R12_PCB_PA);
	pcb->hp_gdtr_limit = le16dec(p + HIBERNATE_PCB_OFF_GDTR_LIMIT);
	pcb->hp_gdtr_base = le64dec(p + HIBERNATE_PCB_OFF_GDTR_BASE);
	pcb->hp_idtr_limit = le16dec(p + HIBERNATE_PCB_OFF_IDTR_LIMIT);
	pcb->hp_idtr_base = le64dec(p + HIBERNATE_PCB_OFF_IDTR_BASE);
	pcb->hp_fsbase = le64dec(p + HIBERNATE_PCB_OFF_FSBASE);
	pcb->hp_gsbase = le64dec(p + HIBERNATE_PCB_OFF_GSBASE);
	pcb->hp_kgsbase = le64dec(p + HIBERNATE_PCB_OFF_KGSBASE);
	pcb->hp_star = le64dec(p + HIBERNATE_PCB_OFF_STAR);
	pcb->hp_lstar = le64dec(p + HIBERNATE_PCB_OFF_LSTAR);
	pcb->hp_cstar = le64dec(p + HIBERNATE_PCB_OFF_CSTAR);
	pcb->hp_sfmask = le64dec(p + HIBERNATE_PCB_OFF_SFMASK);
	pcb->hp_kernel_gsbase = le64dec(p + HIBERNATE_PCB_OFF_KERNEL_GSBASE);

	xsave_len = le32dec(p + HIBERNATE_PCB_OFF_XSAVE_LENGTH);
	xsave_fmt = le32dec(p + HIBERNATE_PCB_OFF_XSAVE_FORMAT);
	xsave_off = le64dec(p + HIBERNATE_PCB_OFF_XSAVE_OFFSET);
	xsave_mask = le64dec(p + HIBERNATE_PCB_OFF_XSAVE_ENABLED_MASK);
	pcb->hp_xsave_length = xsave_len;
	pcb->hp_xsave_format = xsave_fmt;
	pcb->hp_xsave_offset = xsave_off;
	pcb->hp_xsave_enabled_mask = xsave_mask;

	/* xcr0 must contain only ABI-supported bits. */
	if ((xcr0 & ~HIBERNATE_XCR0_SUPPORTED_MASK) != 0)
		return (EINVAL);
	/* x87 and SSE are mandatory. */
	if ((xcr0 & HIBERNATE_XCR0_REQUIRED_MASK) !=
	    HIBERNATE_XCR0_REQUIRED_MASK)
		return (EINVAL);
	/* The enabled-component mask must equal xcr0. */
	if (xsave_mask != xcr0)
		return (EINVAL);

	/* XSAVE format must be HIBERNATE_XSAVE_FORMAT. */
	if (xsave_fmt != HIBERNATE_XSAVE_FORMAT)
		return (EINVAL);

	/*
	 * ABI 1 XSAVE length is a variable payload extent with no fixed
	 * maximum.  Only the canonical minimum is structural here; the
	 * exact extent and its file placement are enforced against the
	 * sole PT_FREEBSD_HIBERNATE_XSAVE program header below.
	 */
	if (xsave_len < HIBERNATE_PCB_XSAVE_MIN)
		return (EINVAL);

	/* Reserved ranges must be zero. */
	if (!is_all_zero(p + HIBERNATE_PCB_OFF_RESERVED_05A,
		HIBERNATE_PCB_WIDTH_RESERVED_05A))
		return (EINVAL);
	if (!is_all_zero(p + HIBERNATE_PCB_OFF_RESERVED_06A,
		HIBERNATE_PCB_WIDTH_RESERVED_06A))
		return (EINVAL);
	if (!is_all_zero(p + HIBERNATE_PCB_OFF_RESERVED_0D0,
		HIBERNATE_PCB_WIDTH_RESERVED_0D0))
		return (EINVAL);

	return (0);
}

/*
 * hibernate_image_decode: decode and validate an ABI 1 hibernate image prefix.
 *
 * buf  - image-relative [0, payload_start), exactly len bytes
 * len  - exact byte count supplied (must equal derived payload_start)
 * out  - written only after all checks pass
 *
 * Returns 0 on success, or an errno on any validation failure.
 * On failure *out is not modified.
 */
int
hibernate_image_decode(const void *buf, size_t len, struct hibernate_image *out)
{
	const uint8_t *b, *ph;
	struct hibernate_image img;
	uint64_t phoff, phdr_end, cb_offset, cb_end, pcb_offset, pcb_end;
	uint64_t payload_start, prev_end, seg_end, xsave_end, runs_end;
	uint64_t expected, tmp;
	uint64_t offsets[5], lengths[5], paddrs[5], memszs[5];
	uint32_t types[5];
	uint16_t phnum, i;
	int error;

	if (buf == NULL || out == NULL || len < EHDR_SIZE)
		return (EINVAL);
	b = buf;

	if (b[EHDR_OFF_EI_MAG0] != ELFMAG0 ||
	    b[EHDR_OFF_EI_MAG1] != ELFMAG1 ||
	    b[EHDR_OFF_EI_MAG2] != ELFMAG2 ||
	    b[EHDR_OFF_EI_MAG3] != ELFMAG3 ||
	    b[EHDR_OFF_EI_CLASS] != ELFCLASS64 ||
	    b[EHDR_OFF_EI_DATA] != ELFDATA2LSB ||
	    b[EHDR_OFF_EI_VERSION] != EV_CURRENT)
		return (EINVAL);
	if (le16dec(b + EHDR_OFF_E_TYPE) != ET_FREEBSD_HIBERNATE_IMAGE ||
	    le16dec(b + EHDR_OFF_E_MACHINE) != EM_X86_64 ||
	    le32dec(b + EHDR_OFF_E_VERSION) != EV_CURRENT ||
	    le16dec(b + EHDR_OFF_E_EHSIZE) != EHDR_SIZE ||
	    le16dec(b + EHDR_OFF_E_PHENTSIZE) != PHDR_SIZE)
		return (EINVAL);

	phnum = le16dec(b + EHDR_OFF_E_PHNUM);
	phoff = le64dec(b + EHDR_OFF_E_PHOFF);
	if (phnum != 5 || phoff != EHDR_SIZE)
		return (EINVAL);
	if (__builtin_mul_overflow((uint64_t)phnum, (uint64_t)PHDR_SIZE,
		&tmp) ||
	    __builtin_add_overflow((uint64_t)EHDR_SIZE, tmp, &phdr_end))
		return (EOVERFLOW);
	if (phdr_end > len)
		return (EINVAL);

	prev_end = phdr_end;
	for (i = 0; i < phnum; i++) {
		ph = b + phoff + (uint64_t)i * PHDR_SIZE;
		types[i] = le32dec(ph + PHDR_OFF_P_TYPE);
		offsets[i] = le64dec(ph + PHDR_OFF_P_OFFSET);
		paddrs[i] = le64dec(ph + PHDR_OFF_P_PADDR);
		lengths[i] = le64dec(ph + PHDR_OFF_P_FILESZ);
		memszs[i] = le64dec(ph + PHDR_OFF_P_MEMSZ);
		if (offsets[i] < prev_end ||
		    __builtin_add_overflow(offsets[i], lengths[i], &seg_end))
			return (EINVAL);
		prev_end = seg_end;
	}
	if (types[0] != PT_FREEBSD_HIBERNATE_CB ||
	    types[1] != PT_FREEBSD_HIBERNATE_PCB ||
	    types[2] != PT_FREEBSD_HIBERNATE_XSAVE ||
	    types[3] != PT_FREEBSD_HIBERNATE_RUNS ||
	    types[4] != PT_FREEBSD_HIBERNATE_PAGES)
		return (EINVAL);
	for (i = 0; i < phnum; i++) {
		if (lengths[i] != memszs[i] || paddrs[i] != 0)
			return (EINVAL);
	}

	error = align_up_checked(phdr_end, HIB_PAGE_SIZE, &cb_offset);
	if (error != 0)
		return (error);
	if (offsets[0] != cb_offset ||
	    lengths[0] != HIBERNATE_CB_ENCODED_SIZE)
		return (EINVAL);
	if (__builtin_add_overflow(cb_offset,
		(uint64_t)HIBERNATE_CB_ENCODED_SIZE, &cb_end))
		return (EOVERFLOW);
	error = align_up_checked(cb_end, HIB_PAGE_SIZE, &pcb_offset);
	if (error != 0)
		return (error);
	if (offsets[1] != pcb_offset ||
	    lengths[1] != HIBERNATE_PCB_ENCODED_SIZE)
		return (EINVAL);
	if (__builtin_add_overflow(pcb_offset,
		(uint64_t)HIBERNATE_PCB_ENCODED_SIZE, &pcb_end))
		return (EOVERFLOW);
	error = align_up_checked(pcb_end, HIB_PAGE_SIZE, &payload_start);
	if (error != 0)
		return (error);
	if (len != payload_start || offsets[2] != payload_start ||
	    (offsets[2] & (HIBERNATE_PCB_ALIGNMENT - 1)) != 0 ||
	    lengths[2] < HIBERNATE_PCB_XSAVE_MIN)
		return (EINVAL);

	if (!is_all_zero(b + phdr_end, (size_t)(cb_offset - phdr_end)) ||
	    !is_all_zero(b + cb_end, (size_t)(pcb_offset - cb_end)) ||
	    !is_all_zero(b + pcb_end, (size_t)(payload_start - pcb_end)))
		return (EINVAL);

	__builtin_memset(&img, 0, sizeof(img));
	error = decode_cb(b, cb_offset, &img.hi_cb);
	if (error != 0)
		return (error);
	error = decode_pcb(b, pcb_offset, &img.hi_pcb);
	if (error != 0)
		return (error);

	if (img.hi_cb.hc_payload_start != payload_start ||
	    img.hi_cb.hc_metadata_length != payload_start ||
	    img.hi_cb.hc_elf_phnum != 5 ||
	    img.hi_cb.hc_saved_pcb_offset != pcb_offset ||
	    img.hi_cb.hc_saved_pcb_size != HIBERNATE_PCB_ENCODED_SIZE ||
	    img.hi_cb.hc_image_length < payload_start ||
	    img.hi_pcb.hp_xsave_offset != offsets[2] ||
	    img.hi_pcb.hp_xsave_length != lengths[2] ||
	    img.hi_pcb.hp_xsave_enabled_mask != img.hi_pcb.hp_xcr0)
		return (EINVAL);

	if (__builtin_add_overflow(offsets[2], lengths[2], &xsave_end))
		return (EOVERFLOW);
	error = align_up_checked(xsave_end, HIB_PAGE_SIZE, &expected);
	if (error != 0)
		return (error);
	if (offsets[3] != expected || lengths[3] == 0 ||
	    (lengths[3] % 16) != 0 ||
	    lengths[3] / 16 > img.hi_cb.hc_destination_pages)
		return (EINVAL);
	if (__builtin_add_overflow(offsets[3], lengths[3], &runs_end))
		return (EOVERFLOW);
	error = align_up_checked(runs_end, HIB_PAGE_SIZE, &expected);
	if (error != 0)
		return (error);
	if (offsets[4] != expected ||
	    lengths[4] != img.hi_cb.hc_destination_bytes ||
	    __builtin_add_overflow(offsets[4], lengths[4], &seg_end) ||
	    seg_end != img.hi_cb.hc_image_length)
		return (EINVAL);
	if (__builtin_mul_overflow(img.hi_cb.hc_destination_pages,
		(uint64_t)HIB_PAGE_SIZE, &tmp))
		return (EOVERFLOW);
	if (tmp != img.hi_cb.hc_destination_bytes)
		return (EINVAL);

	img.hi_prefix = b;
	img.hi_prefix_length = len;
	img.hi_phnum = 5;
	img.hi_load_count = 0;
	img.hi_cb_count = 1;
	img.hi_pcb_count = 1;
	img.hi_cb_offset = cb_offset;
	img.hi_pcb_offset = pcb_offset;
	img.hi_payload_start = payload_start;
	img.hi_image_length = img.hi_cb.hc_image_length;
	img.hi_destination_pages = img.hi_cb.hc_destination_pages;
	img.hi_destination_bytes = img.hi_cb.hc_destination_bytes;
	img.hi_source_vector_bytes = img.hi_cb.hc_source_vector_bytes;
	img.hi_crc_zero_offset = cb_offset + HIBERNATE_CB_OFF_CRC32C;
	img.hi_crc_zero_length = HIBERNATE_CB_WIDTH_CRC32C;
	img.hi_xsave_index = 2;
	img.hi_runs_index = 3;
	img.hi_pages_index = 4;
	img.hi_xsave_offset = offsets[2];
	img.hi_xsave_length = lengths[2];
	img.hi_runs_offset = offsets[3];
	img.hi_runs_length = lengths[3];
	img.hi_pages_offset = offsets[4];
	img.hi_pages_length = lengths[4];
	img.hi_xsave_enabled_mask = img.hi_pcb.hp_xsave_enabled_mask;
	img.hi_xsave_format = img.hi_pcb.hp_xsave_format;

	*out = img;
	return (0);
}

/*
 * hibernate_image_interval_next: advance the iterator by one interval.
 *
 * Returns:
 *   0       - *out contains a valid nonempty interval
 *   ENOENT  - complete coverage of [0, image_length) reached
 *   errno   - invariant failure (sticky; all subsequent calls return same)
 */
int
hibernate_image_interval_next(struct hibernate_image_iterator *it,
    struct hibernate_image_interval *out)
{
	const struct hibernate_image *img;
	uint64_t cursor, image_length, payload_start;
	uint64_t phdr_table_end, cb_offset, cb_end, pcb_offset, pcb_end;
	uint32_t idx, phnum;
	uint64_t tmp;

	if (it == NULL || out == NULL)
		return (EINVAL);

	/* Sticky error propagation. */
	if (it->hii_error != 0)
		return (it->hii_error);

	if (it->hii_phase == HIIP_DONE)
		return (ENOENT);

	img = it->hii_image;
	if (img == NULL) {
		it->hii_error = EINVAL;
		return (EINVAL);
	}

	image_length = img->hi_image_length;
	payload_start = img->hi_payload_start;
	cursor = it->hii_cursor;

	if (it->hii_phase == HIIP_METADATA) {
		/*
		 * Metadata phase: emit intervals covering [0, payload_start).
		 * Emit one region per call in this order:
		 *   [0, phdr_table_end)         STORED  (ELF header + phdrs)
		 *   [phdr_table_end, cb_offset) ZERO_GAP (padding)
		 *   [cb_offset, cb_end)         STORED  (encoded CB)
		 *   [cb_end, pcb_offset)        ZERO_GAP (padding)
		 *   [pcb_offset, pcb_end)       STORED  (encoded PCB)
		 *   [pcb_end, payload_start)    ZERO_GAP (padding)
		 *
		 * Zero-length gaps are skipped automatically because cursor
		 * will equal the next region start.
		 */

		/* Compute metadata boundaries from the decoded image. */
		if (__builtin_mul_overflow((uint64_t)img->hi_phnum,
			(uint64_t)PHDR_SIZE, &tmp)) {
			it->hii_error = EOVERFLOW;
			return (EOVERFLOW);
		}
		if (__builtin_add_overflow((uint64_t)EHDR_SIZE, tmp,
			&phdr_table_end)) {
			it->hii_error = EOVERFLOW;
			return (EOVERFLOW);
		}
		cb_offset = img->hi_cb_offset;
		if (__builtin_add_overflow(cb_offset,
			(uint64_t)HIBERNATE_CB_ENCODED_SIZE, &cb_end)) {
			it->hii_error = EOVERFLOW;
			return (EOVERFLOW);
		}
		pcb_offset = img->hi_pcb_offset;
		if (__builtin_add_overflow(pcb_offset,
			(uint64_t)HIBERNATE_PCB_ENCODED_SIZE, &pcb_end)) {
			it->hii_error = EOVERFLOW;
			return (EOVERFLOW);
		}

		/* ELF header + phdr table. */
		if (cursor < phdr_table_end) {
			out->hii_offset = cursor;
			out->hii_length = phdr_table_end - cursor;
			out->hii_class = HIIC_STORED;
			it->hii_cursor = phdr_table_end;
			return (0);
		}
		/* Padding before CB. */
		if (cursor < cb_offset) {
			out->hii_offset = cursor;
			out->hii_length = cb_offset - cursor;
			out->hii_class = HIIC_ZERO_GAP;
			it->hii_cursor = cb_offset;
			return (0);
		}
		/* Encoded CB. */
		if (cursor < cb_end) {
			out->hii_offset = cursor;
			out->hii_length = cb_end - cursor;
			out->hii_class = HIIC_STORED;
			it->hii_cursor = cb_end;
			return (0);
		}
		/* Padding before PCB. */
		if (cursor < pcb_offset) {
			out->hii_offset = cursor;
			out->hii_length = pcb_offset - cursor;
			out->hii_class = HIIC_ZERO_GAP;
			it->hii_cursor = pcb_offset;
			return (0);
		}
		/* Encoded PCB. */
		if (cursor < pcb_end) {
			out->hii_offset = cursor;
			out->hii_length = pcb_end - cursor;
			out->hii_class = HIIC_STORED;
			it->hii_cursor = pcb_end;
			return (0);
		}
		/* Padding before payload. */
		if (cursor < payload_start) {
			out->hii_offset = cursor;
			out->hii_length = payload_start - cursor;
			out->hii_class = HIIC_ZERO_GAP;
			it->hii_cursor = payload_start;
			return (0);
		}

		/* Transition to payload phase. */
		it->hii_phase = HIIP_PAYLOAD;
		it->hii_next_index = 0;
		cursor = it->hii_cursor;
	}

	/* Payload phase: walk stored payload objects in file order. */
	if (it->hii_phase == HIIP_PAYLOAD) {
		const uint8_t *b;
		const uint8_t *ph;
		uint32_t p_type;
		uint64_t p_offset, p_filesz, seg_end;

		b = img->hi_prefix;
		phnum = img->hi_phnum;
		idx = it->hii_next_index;
		cursor = it->hii_cursor;

		/*
		 * Find the next file-backed payload object.  XSAVE, RUNS and
		 * PAGES are emitted as HIIC_STORED in file-offset order; the
		 * metadata CB/PCB objects are covered by the metadata phase.
		 */
		while (idx < phnum) {
			ph = b + EHDR_SIZE + (uint64_t)idx * PHDR_SIZE;
			p_type = le32dec(ph + PHDR_OFF_P_TYPE);
			if ((p_type == PT_FREEBSD_HIBERNATE_XSAVE ||
			    p_type == PT_FREEBSD_HIBERNATE_RUNS ||
			    p_type == PT_FREEBSD_HIBERNATE_PAGES) &&
			    le64dec(ph + PHDR_OFF_P_OFFSET) >= payload_start)
				break;
			idx++;
		}

		if (idx >= phnum) {
			/* No more stored objects; emit trailing gap if any. */
			if (cursor < image_length) {
				out->hii_offset = cursor;
				out->hii_length = image_length - cursor;
				out->hii_class = HIIC_ZERO_GAP;
				it->hii_cursor = image_length;
				it->hii_next_index = idx;
				return (0);
			}
			it->hii_phase = HIIP_DONE;
			return (ENOENT);
		}

		ph = b + EHDR_SIZE + (uint64_t)idx * PHDR_SIZE;
		p_offset = le64dec(ph + PHDR_OFF_P_OFFSET);
		p_filesz = le64dec(ph + PHDR_OFF_P_FILESZ);
		if (__builtin_add_overflow(p_offset, p_filesz, &seg_end)) {
			it->hii_error = EOVERFLOW;
			return (EOVERFLOW);
		}

		/* Gap before this stored object (encoded zero gap). */
		if (cursor < p_offset) {
			out->hii_offset = cursor;
			out->hii_length = p_offset - cursor;
			out->hii_class = HIIC_ZERO_GAP;
			it->hii_cursor = p_offset;
			return (0);
		}

		/* cursor must equal p_offset now. */
		if (cursor != p_offset) {
			it->hii_error = EINVAL;
			return (EINVAL);
		}

		/* Emit the stored payload interval. */
		out->hii_offset = p_offset;
		out->hii_length = p_filesz;
		out->hii_class = HIIC_STORED;
		it->hii_cursor = seg_end;
		it->hii_next_index = idx + 1;
		return (0);
	}

	/* Unreachable; treat as invariant failure. */
	it->hii_error = EINVAL;
	return (EINVAL);
}

/*
 * hibernate_crc32c_update: thin wrapper over the kernel's one CRC32C
 * implementation, calculate_crc32c() (sys/libkern/gsb_crc32.c).  This
 * used to be a second, duplicate CRC32C (a bitwise reflected-Castagnoli
 * loop) kept solely to avoid a dependency; that duplication is removed
 * -- same polynomial (0x82f63b78), same streaming convention (crc =
 * 0xffffffff on first call, caller XORs 0xffffffff on the last
 * returned value), so this is a direct substitution, not a behavior
 * change.  calculate_crc32c()'s amd64/i386 ifunc resolver selects
 * sse42_crc32c() (the hardware `crc32` instruction) when cpu_feature2
 * & CPUID2_SSE42 is set, else table_crc32c().  The chunking loop only
 * matters if len ever exceeds UINT_MAX, which no hib_crc_feed() call
 * in this file does today; it costs nothing to keep the contract safe
 * regardless.
 */
uint32_t
hibernate_crc32c_update(uint32_t crc, const void *buf, size_t len)
{
	const uint8_t *p = buf;
	size_t chunk;

	while (len != 0) {
		chunk = (len > UINT_MAX) ? UINT_MAX : len;
		crc = calculate_crc32c(crc, p, (unsigned int)chunk);
		p += chunk;
		len -= chunk;
	}
	return (crc);
}

#ifdef _HIBERNATE_USERLAND_BUILD
/*
 * Compile the authoritative libkern hash implementations into host tests.
 * The kernel build uses the standard libkern objects instead.
 */
#include "../libkern/murmur3_32.c"
#include "../libkern/jenkins_hash.c"
#endif

uint64_t
hibernate_snapshot_digest(const void *page, uint32_t seed0, uint32_t seed1)
{
	const uint32_t *p;

	p = page;
	return (((uint64_t)murmur3_32_hash32(p, 1024, seed0) << 32) |
	    jenkins_hash32(p, 1024, seed1));
}

bool
hibernate_snapshot_digest_changed(const void *page, uint64_t digest,
    uint32_t seed0, uint32_t seed1)
{

	return (hibernate_snapshot_digest(page, seed0, seed1) != digest);
}

/*
 * Pure compare-and-retain core used by host ATF.  Reservation records are
 * the authoritative stable bounce pages for digest and CRC input.
 */
int
hibernate_snapshot_compare_pages(const void *pages, size_t page_count,
    size_t page_stride, struct vm_phys_reservation *res,
    const uint64_t *digest, uint64_t *changed_slot, uint64_t *changedp,
    uint32_t seed0, uint32_t seed1, uint32_t *crcp)
{
	const uint8_t *source;
	void *record;
	uint64_t changed, k;
	uint32_t crc;

	if (pages == NULL || page_stride < PAGE_SIZE || res == NULL ||
	    res->vr_pages == NULL || digest == NULL || changed_slot == NULL ||
	    changedp == NULL || crcp == NULL)
		return (EINVAL);
	changed = *changedp;
	crc = *crcp;
	for (k = 0; k < page_count; k++) {
		if (changed == res->vr_count)
			return (ENOMEM);
#ifdef _KERNEL
		record = PHYS_TO_DMAP(VM_PAGE_TO_PHYS(
		    res->vr_pages[changed].vrp_page));
#else
		record = (void *)(uintptr_t)VM_PAGE_TO_PHYS(
		    res->vr_pages[changed].vrp_page);
#endif
		source = (const uint8_t *)pages + k * page_stride;
		memcpy(record, source, PAGE_SIZE);
		crc = hibernate_crc32c_update(crc, record, PAGE_SIZE);
		if (hibernate_snapshot_digest_changed(record, digest[k], seed0,
			seed1))
			changed_slot[changed++] = k;
	}
	*changedp = changed;
	*crcp = crc;
	return (0);
}

/*
 * A set of N pages split across S physical-availability endpoints has at
 * most N / 2 + S / 2 nonempty runs.  Return both the interval capacity and
 * the byte size of its [start, end) pair array with checked arithmetic.
 */
int
hibernate_writer_run_capacity(uint64_t dumpable_pages, size_t avail_count,
    size_t *capacity, size_t *bytes)
{
	uint64_t runs;
	size_t run_count;

	if (capacity == NULL || bytes == NULL)
		return (EINVAL);
	if (__builtin_add_overflow(dumpable_pages / 2,
		(uint64_t)(avail_count / 2), &runs) ||
	    runs > SIZE_MAX)
		return (EOVERFLOW);
	run_count = (size_t)runs;
	if (__builtin_mul_overflow(run_count, 2 * sizeof(vm_paddr_t), bytes))
		return (EOVERFLOW);
	*capacity = run_count;
	return (0);
}

#ifdef _KERNEL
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
 * T-5: atomic snapshot at the S3 sleep point, and the GEOM image writer.
 *
 * One core-owned context is published by hibernate_snapshot_prepare() and
 * freed by hibernate_snapshot_reset().  The ACPI save path is serialised by
 * acpi_sleep_disable(), so the single pointer needs no lock.  The context
 * only borrows the attempt, reservation, workspace, control block and PCB
 * that acpi.c preallocated and still owns.
 */
extern struct susppcb **susppcbs;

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
	hibernate_attempt_retract();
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

	c = hibernate_snapshot_current;
	if (c == NULL)
		bzero(stats, sizeof(*stats));
	else
		*stats = c->hsc_stats;
}

/*
 * Build and verify D and compute the admitted image layout.
 *
 * The live XSAVE collect supplies the exact extent.  The saved PCB and XSAVE
 * bytes do not exist until savectx() at the S3 point, so prefix assembly is
 * deliberately deferred while all layout scalars are fixed here.
 */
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
	error = align_up_checked(xsave_end, HIB_PAGE_SIZE, &runs_offset);
	if (error != 0)
		return (error);
	if (__builtin_mul_overflow((uint64_t)run_count, UINT64_C(16),
		&runs_bytes) ||
	    __builtin_add_overflow(runs_offset, runs_bytes, &runs_end))
		return (EOVERFLOW);
	error = align_up_checked(runs_end, HIB_PAGE_SIZE, &pages_offset);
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
	error = hib_pa_pairs_bytes(dump_avail, PHYS_AVAIL_COUNT,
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
	error = hib_pa_pairs_bytes(dump_avail, PHYS_AVAIL_COUNT,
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
	    "reserved %lu, margin %lu\n", (uintmax_t)k, (uintmax_t)ms,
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

	error = hib_pa_pairs_bytes(dump_avail, PHYS_AVAIL_COUNT, &dumpable);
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
	if (__builtin_add_overflow(arena, captured, &runs) ||
	    runs > dumpable)
		return (EOVERFLOW);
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
hibernate_snapshot_step3_prepare(void)
{
	struct hibernate_capacity_budget budget;
#if VM_NRESERVLEVEL > 0
	struct vm_reserv_reclaim_result rr;
#endif
	struct hibernate_snapshot_ctx *c;
	struct hibernate_writer_workspace *ws;
	struct vm_phys_hibernate_shortfall shortfall;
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

	c->hsc_stats.hss_step3_stage = HIB_SNAPSHOT_STEP3_PUBLISH;
	hibernate_attempt_publish(c->hsc_ha);
	c->hsc_stats.hss_step3_stage = HIB_SNAPSHOT_STEP3_RECLAIM;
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
	c->hsc_stats.hss_step3_stage = HIB_SNAPSHOT_STEP3_RESERVE;
	error = vm_phys_hibernate_reserve_all(c->hsc_ha, res, &shortfall);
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
	c->hsc_stats.hss_step3_stage = HIB_SNAPSHOT_STEP3_PLAN;
	error = hibernate_snapshot_plan(c, &d);
	if (error != 0)
		goto done;
	c->hsc_stats.hss_step3_stage = HIB_SNAPSHOT_STEP3_ADMISSION;
	error = hibernate_snapshot_capacity(c, d);
	if (error != 0)
		goto done;
	c->hsc_stats.hss_step3_stage = HIB_SNAPSHOT_STEP3_PROVIDER;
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
	c->hsc_stats.hss_step3_stage = HIB_SNAPSHOT_STEP3_MARKER_CLEAR;
	error = hibernate_marker_clear_flush(c->hsc_ha);
	if (error != 0)
		goto done;
	c->hsc_stats.hss_step3_stage = HIB_SNAPSHOT_STEP3_WRITE_AHEAD;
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
 * Step 3 has already fixed D, written its page rows ahead, and recorded the
 * digest of each exact I/O copy.  This pass assembles final metadata, folds
 * final logical bytes into CRC32C, and retains only pages changed since
 * write-ahead.  It allocates nothing, prints nothing, performs no I/O, takes
 * no lock and evaluates no fail point.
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
	d = c->hsc_stats.hss_destination;
	k = 0;
	changed = 0;
	error = c->hsc_stats.hss_error;
	if (error != 0 || d == 0 || !c->hsc_ha->ha_dst_valid)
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
 * Runs immediately after intr_restore().  No printing, no ACPI, no I/O.
 * sleep_result == 1 is the resumed kernel (#59): release the complete
 * recorded reservation without consulting the imaged finalizer statistics.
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


/*
 * GEOM image writer.  The stream stages bytes in the workspace I/O buffer:
 * the first half is the block being filled, the second half keeps a copy of
 * the block that holds the hc_crc32c field so it can be rewritten.
 */
struct hibernate_snapshot_stream {
	struct hibernate_attempt *hws_ha;
	struct hibernate_snapshot_ctx *hws_ctx;
	struct hibernate_writer_workspace *hws_ws;
	struct hibernate_marker *hws_pending;
	uint8_t *hws_block;
	uint8_t *hws_crc_block;
	size_t hws_block_size;
	size_t hws_block_used;
	size_t hws_crc_block_len;
	size_t hws_sectorsize;
	uint64_t hws_cursor;
	uint64_t hws_block_file_offset;
	uint64_t hws_crc_block_file_offset;
	bool hws_crc_valid;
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
	struct hibernate_writer_workspace *ws;
	size_t len;
	off_t off;
	int error;

	ws = s->hws_ws;
	len = s->hws_block_used;
	error = hibernate_snapshot_io_offset(s, s->hws_block_file_offset, len,
	    &off);
	if (error != 0)
		return (error);
	error = g_write_data(s->hws_ha->ha_cp, off, s->hws_block, len);
	if (error != 0)
		return (error);

	if (ws->hww_plan.hwp_image.hi_crc_zero_offset >=
		s->hws_block_file_offset &&
	    ws->hww_plan.hwp_image.hi_crc_zero_offset <
		s->hws_block_file_offset + len) {
		memcpy(s->hws_crc_block, s->hws_block, len);
		s->hws_crc_block_file_offset = s->hws_block_file_offset;
		s->hws_crc_block_len = len;
		s->hws_crc_valid = true;
	}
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
 * hibernate_commit_pending() owns the durability order.  The retained pages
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
	if (ha->ha_cp == NULL || ha->ha_cp->ace < 1 ||
	    ha->ha_cp->provider == NULL || !ha->ha_dst_valid)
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
	stream.hws_crc_block = ws->hww_io_buffer + chunk;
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
 * No-spare save control block: the bare header, zeroed, with the version and
 * FACS signature.  It allocates no staging pages.
 */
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
#else /* !_KERNEL */
static struct vm_phys_reservation *hibernate_test_snapshot_res;
static bool hibernate_test_snapshot_attempted;
static u_long hibernate_test_snapshot_changed;
static int hibernate_test_snapshot_error;
void (*hibernate_test_snapshot_release_all_fn)(struct vm_phys_reservation *);
void (*hibernate_test_snapshot_release_tail_fn)(struct vm_phys_reservation *,
    u_long);

void
hibernate_test_snapshot_release_setup(struct vm_phys_reservation *res,
    bool attempted, u_long changed, int error)
{
	hibernate_test_snapshot_res = res;
	hibernate_test_snapshot_attempted = attempted;
	hibernate_test_snapshot_changed = changed;
	hibernate_test_snapshot_error = error;
}

int
hibernate_snapshot_release(int sleep_result)
{
	struct vm_phys_reservation *res;

	res = hibernate_test_snapshot_res;
	if (res == NULL || hibernate_test_snapshot_release_all_fn == NULL ||
	    hibernate_test_snapshot_release_tail_fn == NULL)
		return (ENXIO);
	if (sleep_result == 1) {
		hibernate_test_snapshot_release_all_fn(res);
		return (0);
	}
	if (sleep_result != 0)
		return (EINVAL);
	if (!hibernate_test_snapshot_attempted) {
		hibernate_test_snapshot_release_all_fn(res);
		return (ENXIO);
	}
	if (hibernate_test_snapshot_error == 0 &&
	    hibernate_test_snapshot_changed <= res->vr_count) {
		hibernate_test_snapshot_release_tail_fn(res,
		    hibernate_test_snapshot_changed);
		return (0);
	}
	hibernate_test_snapshot_release_all_fn(res);
	return (hibernate_test_snapshot_error != 0 ?
	    hibernate_test_snapshot_error : EIO);
}
#endif /* _KERNEL */
