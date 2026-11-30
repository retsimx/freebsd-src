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
#include <sys/hibernate.h>
#include <sys/kernel.h>
#include <sys/kerneldump.h>
#include <sys/libkern.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/rman.h>
#include <sys/sched.h>
#include <sys/smp.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/vmmeter.h>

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

#include <dev/ahci/ahci.h>
#include <dev/pci/pcireg.h>
#include <dev/pci/pcivar.h>

#include <cam/cam.h>
#include <cam/cam_ccb.h>
#include <cam/cam_periph.h>
#include <cam/cam_queue.h>
#include <cam/cam_sim.h>
#include <cam/cam_xpt.h>
#include <cam/cam_xpt_sim.h>
#include <geom/geom.h>
#include <geom/geom_disk.h>

struct hibernate_k12_cpu_record {
	cpuset_t target, acknowledged, restarted, missing;
};
static struct hibernate_k12_cpu_record hibernate_k12_cpus;
/* The coordinator serialises resume; these proofs belong to one attempt. */
static struct hibernate_attempt *hibernate_k12_attempt;
static struct {
	struct ahci_channel *ch;
	struct ahci_hibernate_owner_snapshot before;
	uint32_t completed_stage_bits;
	sbintime_t drain_deadline;
	bool rollback_valid;
	bool admission_still_closed;
	bool dma_idle;
	bool deferred_work_idle;
	bool interrupt_state_matches;
} hibernate_k12_owner;

/*
 * vm_dumpset.h requires PHYS_AVAIL_COUNT from vm_param.h.
 */
/* clang-format off */
#include <vm/vm.h>
#include <vm/vm_page.h>
#include <vm/vm_param.h>
#include <vm/vm_phys.h>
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

int
hibernate_arena_required(struct hibernate_arena_sizing *sizing)
{
	struct hibernate_arena_sizing local;
	uint64_t descriptor_unaligned, raw;
	int error;

	if (sizing == NULL)
		return (EINVAL);
	__builtin_memset(&local, 0, sizeof(local));

	error = hibernate_arena_mul(HIBERNATE_ARENA_PRIVATE_PT_PAGES,
	    HIBERNATE_ARENA_ALIGNMENT, &local.has_private_page_tables);
	if (error != 0)
		goto out;
	error = hibernate_arena_mul(HIBERNATE_ARENA_IDENTITY_MAP_PAGES,
	    HIBERNATE_ARENA_ALIGNMENT, &local.has_identity_map_pages);
	if (error != 0)
		goto out;
	error = hibernate_arena_mul(HIBERNATE_ARENA_COPY_RUN_MAX,
	    HIBERNATE_ARENA_COPY_RUN_BYTES, &local.has_copy_run_storage);
	if (error != 0)
		goto out;
	error = hibernate_arena_mul(HIBERNATE_ARENA_AUX_DESCRIPTOR_MAX,
	    HIBERNATE_ARENA_AUX_DESCRIPTOR_BYTES,
	    &local.has_aux_descriptor_storage);
	if (error != 0)
		goto out;
	error = hibernate_arena_add(local.has_copy_run_storage,
	    local.has_aux_descriptor_storage, &descriptor_unaligned);
	if (error != 0)
		goto out;
	error = align_up_checked(descriptor_unaligned,
	    HIBERNATE_ARENA_ALIGNMENT, &local.has_descriptor_storage);
	if (error != 0)
		goto out;
	error = hibernate_arena_mul(HIBERNATE_ARENA_OBJECT_ALIGNMENTS,
	    HIBERNATE_ARENA_ALIGNMENT - 1, &local.has_alignment_allowance);
	if (error != 0)
		goto out;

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
	HIBERNATE_ARENA_ADD_COMPONENT(HIBERNATE_ARENA_PARK_STACK_BYTES);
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
	if (error != 0)
		goto out;
	if (local.has_required == 0 ||
	    local.has_required > HIBERNATE_ARENA_PHYS_LIMIT ||
	    (vm_size_t)local.has_required != local.has_required)
		error = EOVERFLOW;
out:
	if (error != 0)
		__builtin_memset(&local, 0, sizeof(local));
	*sizing = local;
	return (error);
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

int
hibernate_arena_select(const struct hibernate_arena_interval *intervals,
    size_t count, uint64_t policy_bound, vm_paddr_t *pa, vm_size_t *size)
{
	struct hibernate_arena_sizing sizing;
	vm_paddr_t best_start, best_end, candidate, candidate_end;
	size_t i;
	int error;

	if (intervals == NULL || count == 0 || pa == NULL || size == NULL)
		return (EINVAL);
	*pa = 0;
	*size = 0;
	if (policy_bound == 0 ||
	    (policy_bound & (HIBERNATE_ARENA_ALIGNMENT - 1)) != 0 ||
	    policy_bound > HIBERNATE_ARENA_PHYS_LIMIT)
		return (EINVAL);
	error = hibernate_arena_required(&sizing);
	if (error != 0)
		return (error);
	if (sizing.has_required > policy_bound)
		return (ENOMEM);

	best_start = 0;
	best_end = 0;
	for (i = 0; i < count; i++) {
		if (intervals[i].hai_start >= intervals[i].hai_end)
			return (EINVAL);
		if (intervals[i].hai_class != HAIC_ELIGIBLE ||
		    intervals[i].hai_end > HIBERNATE_ARENA_PHYS_LIMIT)
			continue;
		if (intervals[i].hai_end - intervals[i].hai_start <
		    sizing.has_required)
			continue;
		candidate = (intervals[i].hai_end - sizing.has_required) &
		    ~(HIBERNATE_ARENA_ALIGNMENT - 1);
		if (candidate < intervals[i].hai_start ||
		    __builtin_add_overflow(candidate, sizing.has_required,
			&candidate_end) ||
		    candidate_end > intervals[i].hai_end ||
		    candidate_end > HIBERNATE_ARENA_PHYS_LIMIT)
			continue;
		if (best_end == 0 || intervals[i].hai_end > best_end ||
		    (intervals[i].hai_end == best_end &&
			candidate > best_start)) {
			best_start = candidate;
			best_end = intervals[i].hai_end;
		}
	}
	if (best_end == 0)
		return (ENOMEM);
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

int
hibernate_park_stub_reserve(vm_paddr_t pa)
{
	vm_paddr_t end;

	if (pa == 0 ||
	    (pa & (HIBERNATE_ARENA_ALIGNMENT - 1)) != 0)
		return (EINVAL);
	if (__builtin_add_overflow(pa, HIBERNATE_PARK_STUB_BYTES, &end))
		return (EOVERFLOW);
	if (end > UINT64_C(0x100000))
		return (EINVAL);
	if (g_hibernate_early_arena.hea_stub_valid) {
		if (g_hibernate_early_arena.hea_stub_start == pa)
			return (0);
		return (EBUSY);
	}
	g_hibernate_early_arena.hea_stub_start = pa;
	g_hibernate_early_arena.hea_stub_valid = true;
	return (0);
}

int
hibernate_park_stub_claim(struct hibernate_attempt *ha)
{
	if (ha == NULL)
		return (EINVAL);
	if (ha->ha_has_park_stub || ha->ha_park_stub_pa != 0) {
		if (ha->ha_has_park_stub &&
		    g_hibernate_early_arena.hea_stub_valid &&
		    ha->ha_park_stub_pa ==
			g_hibernate_early_arena.hea_stub_start)
			return (0);
		return (EINVAL);
	}
	if (!g_hibernate_early_arena.hea_stub_valid)
		return (EINVAL);
	ha->ha_park_stub_pa = g_hibernate_early_arena.hea_stub_start;
	ha->ha_has_park_stub = true;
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

enum hibernate_marker_backend { HMB_DUMPER, HMB_CONSUMER };

struct hibernate_marker_binding {
	struct dumperinfo *dumper;
	enum hibernate_marker_backend backend;
	off_t io_offset;
	uint64_t media_base;
	uint64_t media_size;
};

#ifdef _HIBERNATE_USERLAND_BUILD
/*
 * Test-only consumer seams let host tests exercise the production marker
 * algorithm without emulating GEOM (design section 6.2).
 */
int (*hibernate_test_consumer_read_fn)(struct hibernate_attempt *, off_t,
    void *, size_t);
int (*hibernate_test_consumer_write_fn)(struct hibernate_attempt *, off_t,
    void *, size_t);
int (*hibernate_test_consumer_flush_fn)(struct hibernate_attempt *);
#endif

/*
 * Validate the selected marker backend and derive its I/O and absolute-media
 * coordinates.  This keeps one marker algorithm for both backends (design
 * section 6.1).
 */
static int
hibernate_marker_binding(struct hibernate_attempt *ha, bool need_read,
    bool need_write, struct hibernate_marker_binding *binding)
{
	struct dumperinfo *di;
	off_t media_end, marker_end, offset;

	if (ha == NULL || binding == NULL)
		return (EINVAL);
	memset(binding, 0, sizeof(*binding));

	if (ha->ha_cp != NULL) {
		if (ha->ha_cp_base < 0 || ha->ha_provider_size < DEV_BSIZE)
			return (EINVAL);
		if (__builtin_sub_overflow(ha->ha_marker_offset, ha->ha_cp_base,
			&offset))
			return (EOVERFLOW);
		if (offset < 0 || offset % DEV_BSIZE != 0)
			return (EINVAL);
		if (__builtin_add_overflow(offset, (off_t)DEV_BSIZE,
			&marker_end))
			return (EOVERFLOW);
		if ((uint64_t)marker_end > ha->ha_provider_size)
			return (EINVAL);
		binding->backend = HMB_CONSUMER;
		binding->io_offset = offset;
		binding->media_base = (uint64_t)ha->ha_cp_base;
		binding->media_size = ha->ha_provider_size;
		return (0);
	}

	if (ha->ha_dumper == NULL)
		return (EINVAL);
	di = ha->ha_dumper;
	if ((need_read && di->dumper_read == NULL) ||
	    (need_write && di->dumper == NULL))
		return (EOPNOTSUPP);
	if (di->blocksize != DEV_BSIZE)
		return (EINVAL);
	if (di->mediaoffset < 0 || di->mediasize <= 0)
		return (EINVAL);
	if (__builtin_add_overflow(di->mediaoffset, di->mediasize, &media_end))
		return (EOVERFLOW);

	offset = ha->ha_marker_offset;
	if (offset < di->mediaoffset || offset % DEV_BSIZE != 0)
		return (EINVAL);
	if (__builtin_add_overflow(offset, (off_t)DEV_BSIZE, &marker_end))
		return (EOVERFLOW);
	if (marker_end > media_end)
		return (EINVAL);

	binding->dumper = di;
	binding->backend = HMB_DUMPER;
	binding->io_offset = offset;
	binding->media_base = (uint64_t)di->mediaoffset;
	binding->media_size = (uint64_t)di->mediasize;
	return (0);
}

/*
 * Read one marker sector through the selected backend.  The consumer buffer
 * returned by GEOM is copied and freed here (design section 6.5).
 */
static int
hibernate_marker_backend_read(struct hibernate_attempt *ha,
    const struct hibernate_marker_binding *binding, void *buf, size_t length)
{
#ifdef _KERNEL
	void *data;
	int error;

	if (binding->backend == HMB_CONSUMER) {
		data = g_read_data(ha->ha_cp, binding->io_offset, length,
		    &error);
		if (data == NULL)
			return (error != 0 ? error : EIO);
		memcpy(buf, data, length);
		g_free(data);
		return (0);
	}
#else
	if (binding->backend == HMB_CONSUMER) {
		if (hibernate_test_consumer_read_fn == NULL)
			return (EOPNOTSUPP);
		return (hibernate_test_consumer_read_fn(ha, binding->io_offset,
		    buf, length));
	}
#endif
	return (binding->dumper->dumper_read(binding->dumper->priv, buf,
	    binding->io_offset, length));
}

/*
 * Write one marker sector through the selected backend while keeping the
 * caller's read-modify-write logic common (design section 6.5).
 */
static int
hibernate_marker_backend_write(struct hibernate_attempt *ha,
    const struct hibernate_marker_binding *binding, void *buf, size_t length)
{
#ifdef _KERNEL
	if (binding->backend == HMB_CONSUMER)
		return (g_write_data(ha->ha_cp, binding->io_offset,
		    __DECONST(void *, buf), length));
#else
	if (binding->backend == HMB_CONSUMER) {
		if (hibernate_test_consumer_write_fn == NULL)
			return (EOPNOTSUPP);
		return (hibernate_test_consumer_write_fn(ha, binding->io_offset,
		    buf, length));
	}
#endif
	return (binding->dumper->dumper(binding->dumper->priv, buf,
	    binding->io_offset, length));
}

/*
 * Flush the selected backend.  Consumer EOPNOTSUPP is optional only on the
 * restore arm; dumper callback semantics remain unchanged (design section
 * 6.5).
 */
static int
hibernate_marker_backend_flush(struct hibernate_attempt *ha,
    const struct hibernate_marker_binding *binding)
{
	int error;

	if (binding->backend == HMB_CONSUMER) {
#ifdef _KERNEL
		error = g_io_flush(ha->ha_cp);
#else
		if (hibernate_test_consumer_flush_fn == NULL)
			return (EOPNOTSUPP);
		error = hibernate_test_consumer_flush_fn(ha);
#endif
		return (error == EOPNOTSUPP ? 0 : error);
	}
	if (binding->dumper->dumper_flush == NULL)
		return (EOPNOTSUPP);
	return (binding->dumper->dumper_flush(binding->dumper));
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
    const uint8_t *sector, uint64_t provider_offset, uint64_t provider_size,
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
	out->class = hibernate_marker_classify(provider_offset, provider_size,
	    &out->marker, reserved);
	return (0);
}

#ifdef _HIBERNATE_USERLAND_BUILD
/*
 * Host builds omit the kernel discovery/ownership block that contains the
 * restore probe.  This narrow arm exercises the same marker backend and typed
 * transfer classifier for fake-consumer regressions (design section 6.2).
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
		    ha->ha_provider_offset, ha->ha_provider_size,
		    &ha->ha_marker_result));

	error = hibernate_marker_binding(ha, true, false, &binding);
	if (error == 0)
		error = hibernate_marker_backend_read(ha, &binding, sector,
		    sizeof(sector));
	return (hibernate_marker_result_from_transfer(error,
	    error == 0 ? sizeof(sector) : 0, error == 0 ? sector : NULL,
	    ha->ha_provider_offset, ha->ha_provider_size,
	    &ha->ha_marker_result));
}
#endif

/*
 * hibernate_restore_footprint_compute: pure arithmetic core of footprint
 * derivation.  Takes destination_union_pages and an explicit wired_pages
 * argument (instead of calling vm_wire_count() directly) so that
 * host-runnable tests can exercise the production formula without kernel
 * dependencies (N7: exercise production derivation, not a copy).
 *
 * This function is compiled in both kernel and userland modes
 * (_HIBERNATE_USERLAND_BUILD) and contains no kernel-only calls.
 *
 * Components (all rounded up to whole pages):
 *   1. wired_pages (caller-supplied; kernel passes vm_wire_count()).
 *   2. Metadata prefix storage: HIB_METADATA_MAX_BYTES.
 *   3. Source-vector: destination_union_pages * 8 bytes.
 *   4. One maximum BIO/backend transfer buffer: HIB_MAXPHYS_BYTES.
 *   5. Arena-external MD workspace: HIB_SCRATCH_STACK_BYTES.
 *   6. Reservation-record bytes: destination_union_pages * record_size + 1
 * page.
 *   7. 25% fragmentation margin (checked ceiling division).
 *
 * Returns 0 with *derived_pages_out set on success, EOVERFLOW on
 * arithmetic overflow, or ENOMEM if the result exceeds HIB_FOOTPRINT_MAX.
 */
/*
 * hib_compute_pages_roundup: inline page-size roundup for use in the
 * userland-buildable compute function (avoids dependency on hib_pages_roundup
 * which is defined inside the #ifndef _HIBERNATE_USERLAND_BUILD block).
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
    uint64_t wired_pages, uint64_t *derived_pages_out)
{
	uint64_t total, pg, bytes, margin, margin_ceil;

	if (derived_pages_out == NULL)
		return (EINVAL);

	total = 0;

	/*
	 * 1. Wired kernel pages.  The kernel passes vm_wire_count().
	 */
	if (__builtin_add_overflow(total, wired_pages, &total))
		return (EOVERFLOW);

	/* 2. Metadata prefix (at most HIB_METADATA_MAX_BYTES). */
	if (hib_compute_pages_roundup(HIB_METADATA_MAX_BYTES, &pg) != 0)
		return (EOVERFLOW);
	if (__builtin_add_overflow(total, pg, &total))
		return (EOVERFLOW);

	/* 3. Source-vector: destination_union_pages * 8 bytes, checked. */
	if (__builtin_mul_overflow(destination_union_pages, (uint64_t)8,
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

	/*
	 * 6. Reservation-record bytes + allocation/alignment overhead.
	 * Record size: HIB_RESERVATION_RECORD_BYTES (16 bytes on amd64 LP64).
	 */
	if (__builtin_mul_overflow(destination_union_pages,
	    (uint64_t)HIB_RESERVATION_RECORD_BYTES, &bytes))
		return (EOVERFLOW);
	/* Add one page for alignment/allocation overhead. */
	if (__builtin_add_overflow(bytes, HIB_PAGE_SIZE, &bytes))
		return (EOVERFLOW);
	if (hib_compute_pages_roundup(bytes, &pg) != 0)
		return (EOVERFLOW);
	if (__builtin_add_overflow(total, pg, &total))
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
	uint64_t i;

	if (ha == NULL || !ha->ha_dst_valid || ha->ha_dst_intervals == NULL ||
	    ha->ha_dst_count == 0)
		return (false);

	/*
	 * Linear scan over validated [start, end) pairs.
	 * Intervals are sorted and non-overlapping; we could binary-search
	 * but the count is small and linear scan is simpler and correct.
	 */
	for (i = 0; i < ha->ha_dst_count; i++) {
		vm_paddr_t start, end;

		start = ha->ha_dst_intervals[i * 2];
		end   = ha->ha_dst_intervals[i * 2 + 1];
		if (pa >= start && pa < end)
			return (true);
		/* Intervals are sorted; stop early if past pa. */
		if (start > pa)
			break;
	}
	return (false);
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
 * hibernate_capacity_check: sequential checked subtraction capacity test.
 *
 * Inputs (all in pages):
 *   b->physmem_pages                  Total physical pages.
 *   b->arena_pages                    Transition-arena pages (disjoint).
 *   b->destination_union_pages        Union of all PT_LOAD destination pages.
 *   b->restore_kernel_footprint_budget Conservative restore footprint.
 *
 * Outputs (filled only on success):
 *   r->eligible_source_pages   Residual after arena + dst + footprint.
 *   r->required_source_pages   destination_union_pages (one copy needed).
 *   r->shortfall_pages         max(required - eligible, 0).
 *
 * Return codes:
 *   0         Sufficient (eligible >= required), including equality.
 *   EINVAL    Null pointer, zero required cardinality, or impossible sizes.
 *   EOVERFLOW Checked arithmetic failure.
 *   ENOMEM    Valid cardinalities but insufficient eligible sources.
 */
int
hibernate_capacity_check(const struct hibernate_capacity_budget *b,
    struct hibernate_capacity_result *r)
{
	uint64_t eligible;

	/*
	 * Zero the result struct unconditionally so no failing return
	 * leaks partial output.
	 */
	if (r != NULL)
		memset(r, 0, sizeof(*r));

	if (b == NULL || r == NULL)
		return (EINVAL);

	/* Required cardinalities must be non-zero. */
	if (b->physmem_pages == 0 || b->destination_union_pages == 0)
		return (EINVAL);

	/*
	 * Each individual set size must not exceed physmem; if any single
	 * deduction already exceeds physmem the sets cannot be pairwise
	 * disjoint.
	 */
	if (b->arena_pages > b->physmem_pages ||
	    b->destination_union_pages > b->physmem_pages)
		return (EINVAL);

	/*
	 * The restore footprint is a valid capacity requirement, not a PFN set
	 * whose standalone size must fit physmem for the input to be
	 * meaningful. A representable configured footprint larger than
	 * available physical memory is therefore an ordinary capacity shortage.
	 * Populate the result consistently and return ENOMEM rather than
	 * classifying it as EINVAL.
	 */
	if (b->restore_kernel_footprint_budget > b->physmem_pages) {
		r->eligible_source_pages = 0;
		r->required_source_pages = b->destination_union_pages;
		r->shortfall_pages = b->destination_union_pages;
		return (ENOMEM);
	}

	/*
	 * Sequential checked subtraction.  Each step proves the deduction
	 * does not exceed the current residual; arena overflow is EINVAL
	 * (mathematically impossible disjoint set), destination and
	 * footprint overflow are ENOMEM (valid shortfall).
	 */
	eligible = b->physmem_pages;

	/* Deduct arena. */
	if (b->arena_pages > eligible)
		return (EINVAL);
	eligible -= b->arena_pages;

	/* Deduct destination union. */
	if (b->destination_union_pages > eligible) {
		r->required_source_pages = b->destination_union_pages;
		r->shortfall_pages = b->destination_union_pages - eligible;
		return (ENOMEM);
	}
	eligible -= b->destination_union_pages;

	/* Deduct restore-kernel footprint. */
	if (b->restore_kernel_footprint_budget > eligible) {
		/*
		 * The footprint itself consumes remaining space; no sources
		 * remain.  Eligible is now 0 after footprint deduction would
		 * underflow, so shortfall is required - 0 = required.
		 */
		r->eligible_source_pages = 0;
		r->required_source_pages = b->destination_union_pages;
		r->shortfall_pages = b->destination_union_pages;
		return (ENOMEM);
	}
	eligible -= b->restore_kernel_footprint_budget;

	r->eligible_source_pages = eligible;
	r->required_source_pages = b->destination_union_pages;

	if (eligible < b->destination_union_pages) {
		r->shortfall_pages = b->destination_union_pages - eligible;
		return (ENOMEM);
	}

	r->shortfall_pages = 0;
	return (0);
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

int
hibernate_dumper_lookup(const struct hibernate_provider_id *id,
    struct dumperinfo **dip)
{
	struct dumperinfo *di;
	int error;

	if (!hibernate_provider_id_valid(id) || dip == NULL)
		return (EINVAL);
	*dip = NULL;
	error = ENXIO;
	mtx_lock(&dumpconf_list_lk);
	TAILQ_FOREACH(di, &dumper_configs, di_next) {
		if (!di->provider_valid ||
		    di->provider_media_size != id->media_size ||
		    strncmp(di->provider_name, id->name,
			sizeof(di->provider_name)) != 0)
			continue;
		if (dumper_hold(di)) {
			*dip = di;
			error = 0;
		}
		break;
	}
	mtx_unlock(&dumpconf_list_lk);
	return (error);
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
		    ha->ha_provider_offset, ha->ha_provider_size,
		    &ha->ha_marker_result);
		return (error);
	}
	hibernate_marker_read_raw(ha, &raw);
	error = hibernate_marker_result_from_transfer(raw.error,
	    raw.transferred, raw.sector, ha->ha_provider_offset,
	    ha->ha_provider_size, &ha->ha_marker_result);
	return (error);
}

/*
 * K-5 capacity check and restore-footprint derivation.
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
 * restore-kernel footprint in pages from system constants.  It is called
 * once at the start of a save attempt before any freeze.
 *
 * kern.hibernate.restore_footprint_pages is a boot-time configured floor.
 * The effective budget is max(configured_floor, derived_minimum).
 * The default is 262144 pages (1 GiB at 4 KiB/page).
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

#if defined(_KERNEL) && defined(INVARIANTS)
static SYSCTL_NODE(_debug, OID_AUTO, hibernate, CTLFLAG_RW | CTLFLAG_MPSAFE,
    0, "Hibernate debugging");
static int hibernate_k12_inject;
SYSCTL_INT(_debug_hibernate, OID_AUTO, k12_inject, CTLFLAG_RW,
    &hibernate_k12_inject, 0, "One-shot K-12/K-23 fault injection (1-12)");

static bool
hibernate_k12_inject_once(int value)
{
	if (hibernate_k12_inject != value)
		return (false);
	hibernate_k12_inject = 0;
	return (true);
}
#endif

/*
 * Configured restore-footprint floor.  Read once at boot; protected by
 * CTLFLAG_RDTUN so it cannot be changed at runtime.
 */
static u_long hibernate_restore_footprint_pages = HIB_FOOTPRINT_DEFAULT;
SYSCTL_ULONG(_kern_hibernate, OID_AUTO, restore_footprint_pages, CTLFLAG_RDTUN,
    &hibernate_restore_footprint_pages, 0,
    "Restore-kernel footprint floor in pages (default 262144, max 16777216)");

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
 * hib_pages_roundup: round byte count up to whole pages.
 * Returns EOVERFLOW when the result would overflow uint64_t.
 */
static int
hib_pages_roundup(uint64_t bytes, uint64_t *pages_out)
{
	uint64_t pg, rounded;

	if (bytes == 0) {
		*pages_out = 0;
		return (0);
	}
	/* Round up: (bytes + PAGE_SIZE - 1) / PAGE_SIZE */
	if (__builtin_add_overflow(bytes, (uint64_t)PAGE_SIZE - 1, &rounded))
		return (EOVERFLOW);
	pg = rounded / PAGE_SIZE;
	*pages_out = pg;
	return (0);
}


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
 * linear scan; the interval count is bounded by PT_LOAD count.
 *
 * This function does not reparse ELF headers and does not inspect page
 * queues or page flags.
 */

/*
 * Hibernate coordinator mutex: serialises concurrent save attempts.
 * Acquired before setting HIB_STAGE_COORDINATOR; released during unwind.
 * MTX_DEF is sufficient — the lock is held only in thread context before
 * APs are stopped, never under a spin lock or with interrupts disabled.
 */
static struct mtx hibernate_coordinator_mtx;
MTX_SYSINIT(hibernate_coordinator, &hibernate_coordinator_mtx,
    "hibernate coordinator", MTX_DEF);

/* Pointer to the active hibernate attempt, set/cleared by the coordinator. */
static struct hibernate_attempt *hibernate_current_attempt;

/*
 * Footprint derivation/configuration status, set by
 * hibernate_footprint_sysinit. 0 = valid (hibernate_restore_footprint_effective
 * is usable). EOVERFLOW = arithmetic overflow during derivation. ENOMEM    =
 * derived minimum exceeded HIB_FOOTPRINT_MAX. EINVAL    = configured floor was
 * invalid (already corrected to default, but save attempts must still
 * re-validate).
 */
static int hibernate_footprint_status;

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
 *   1. Page-rounded fresh-kernel wired pages (vm_wire_count()).
 *   2. Metadata prefix storage (at most HIB_METADATA_MAX_BYTES).
 *   3. Source-vector bytes: destination_union_pages * 8, checked.
 *   4. One maximum BIO/backend transfer buffer (MAXPHYS bytes).
 *   5. Arena-external MD workspace (HIBERNATE_SCRATCH_STACK_SIZE bytes).
 *   6. Reservation-record bytes + allocation/alignment overhead.
 *   7. 25% fragmentation margin (checked ceiling division).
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
    uint64_t *derived_pages_out)
{
	/*
	 * N7: delegate to hibernate_restore_footprint_compute() so the
	 * pure arithmetic is testable from userland without vm_wire_count().
	 * The kernel wrapper supplies the live wired-page count.
	 */
	return (hibernate_restore_footprint_compute(destination_union_pages,
	    (uint64_t)vm_wire_count(), derived_pages_out));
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

	if (configured == 0 || configured > HIB_FOOTPRINT_MAX) {
		printf("hibernate: restore_footprint_pages %lu invalid "
		    "(range 1..%lu); using default %lu\n",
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
 * hibernate_barrier_publish_attempt / hibernate_barrier_retract_attempt:
 * expose or withdraw the active hibernate attempt for
 * hibernate_page_is_destination().
 *
 * hibernate_current_attempt is declared static above; these two functions
 * are the only write paths.  Reads use atomic_load_ptr() so no lock is
 * required on the read side.
 */
void
hibernate_barrier_publish_attempt(struct hibernate_attempt *ha)
{
	KASSERT(ha != NULL, ("%s: null attempt", __func__));
	atomic_store_ptr(&hibernate_current_attempt, ha);
}

void
hibernate_barrier_retract_attempt(void)
{
	atomic_store_ptr(&hibernate_current_attempt, NULL);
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
 * hibernate_footprint_effective: return the effective restore-kernel
 * footprint budget in pages.  Valid only when hibernate_footprint_check()
 * returns 0.
 */
u_long
hibernate_footprint_effective(void)
{
	return (hibernate_restore_footprint_effective);
}

/*
 * hibernate_coordinator_acquire: acquire the hibernate coordinator lock,
 * blocking concurrent save attempts.  Must be called before setting
 * HIB_STAGE_COORDINATOR and before any resource preallocation.
 *
 * Returns 0 on success.  Currently always succeeds; the lock is a mutex
 * that serialises attempts without a try-acquire timeout.
 */
int
hibernate_coordinator_acquire(void)
{
	mtx_lock(&hibernate_coordinator_mtx);
	return (0);
}

/*
 * hibernate_coordinator_release: release the hibernate coordinator lock.
 * Called during unwind after all other acquired stages have been released.
 */
void
hibernate_coordinator_release(void)
{
	mtx_unlock(&hibernate_coordinator_mtx);
}

/*
 * hibernate_barrier_unwind: release acquired barrier stages in strict
 * reverse order.  Idempotent for bits that are not set.
 *
 * Full reverse order (descending bit value):
 *   HIB_STAGE_RESERVED    (7) — vm_phys_hibernate_release
 *   HIB_STAGE_CAM         (6) — xpt_release_simq (via ha->ha_cam_sim)
 *   HIB_STAGE_CALLOUTS    (5) — callout_hibernate_exit
 *   HIB_STAGE_BSP_INTRS   (4) — clear bit; caller calls intr_restore()
 *   HIB_STAGE_BSP_PREEMPT (3) — clear bit; caller calls sched_unpin()
 *   HIB_STAGE_APS_STOPPED (2) — clear bit; caller calls resume_other_cpus()
 *   HIB_STAGE_RESOURCES   (1) — clear bit; caller frees preallocated buffers
 *   HIB_STAGE_COORDINATOR (0) — release hibernate_coordinator_mtx
 *
 * Stages 1, 2, 3, and 4 involve caller-owned objects or CPU state; the bit
 * is cleared here so the caller's unwind loop is driven by a single stages
 * variable, but the actual resource free, AP resume, interrupt restore, and
 * preemption restore remain caller-side in strict reverse order:
 *   intr_restore() before sched_unpin() (reverse of sched_pin/intr_disable).
 * After returning, the caller must:
 *   - call intr_restore() if HIB_STAGE_BSP_INTRS was set before the call;
 *   - call sched_unpin() if HIB_STAGE_BSP_PREEMPT was set before the call,
 *     AFTER intr_restore() to avoid mi_switch in a critical section;
 *   - call resume_other_cpus() if HIB_STAGE_APS_STOPPED was set;
 *   - free preallocated buffers if HIB_STAGE_RESOURCES was set.
 */
void
hibernate_barrier_unwind(struct hibernate_attempt *ha,
    struct vm_phys_reservation *res, unsigned int *stages)
{
	unsigned int s;

	s = *stages;

	/* Stage 7: release page reservation. */
	if (s & HIB_STAGE_RESERVED) {
		hibernate_barrier_retract_attempt();
		vm_phys_hibernate_release(res);
		s &= ~HIB_STAGE_RESERVED;
	}

	/*
	 * Stage 6: thaw CAM admission.  xpt_release_simq() is the symmetric
	 * pair to xpt_freeze_simq().  Pass run_queue=0 because interrupts
	 * may still be disabled at this depth.
	 */
	if (s & HIB_STAGE_CAM) {
		if (ha->ha_cam_sim != NULL)
			xpt_release_simq(ha->ha_cam_sim, 0);
		s &= ~HIB_STAGE_CAM;
	}

	/* Stage 5: release callout freeze. */
	if (s & HIB_STAGE_CALLOUTS) {
		callout_hibernate_exit();
		s &= ~HIB_STAGE_CALLOUTS;
	}

	/*
	 * Stage 4a: clear interrupt-state bit.  The caller restores the
	 * interrupt state via intr_restore() after AP resume (if needed),
	 * since re-enabling interrupts before APs are running can deadlock
	 * on SMP systems.
	 */
	if (s & HIB_STAGE_BSP_INTRS)
		s &= ~HIB_STAGE_BSP_INTRS;

	/*
	 * Stage 4b: clear BSP preemption bit.  The caller calls sched_unpin()
	 * AFTER intr_restore() to preserve the strict reverse order of
	 * barrier_prepare: sched_pin() then intr_disable(), reversed as
	 * intr_restore() then sched_unpin().  Calling sched_unpin() here with
	 * interrupts still
	 * disabled would allow a timer interrupt to fire and call mi_switch()
	 * in a critical section immediately after intr_restore().
	 */
	if (s & HIB_STAGE_BSP_PREEMPT)
		s &= ~HIB_STAGE_BSP_PREEMPT;

	/*
	 * Stage 3: clear AP-stopped bit.  The caller performs the actual
	 * resume_other_cpus() because it holds the cpuset.
	 */
	if (s & HIB_STAGE_APS_STOPPED)
		s &= ~HIB_STAGE_APS_STOPPED;

	/*
	 * Stage 2: clear resources bit.  The caller frees preallocated
	 * buffers (hib_res_pages, hpcb, hcb) after this function returns.
	 */
	if (s & HIB_STAGE_RESOURCES)
		s &= ~HIB_STAGE_RESOURCES;

	/*
	 * Stage 1: clear the coordinator bit.  The caller MUST call
	 * hibernate_coordinator_release() after completing all physical
	 * cleanup (AP resume, interrupt restore, resource free) so that
	 * the coordinator lock is released LAST in strict reverse order.
	 * Releasing the coordinator here would allow a new save attempt
	 * to proceed while this attempt's APs are still stopped or its
	 * reservation array is still live.
	 */
	if (s & HIB_STAGE_COORDINATOR)
		s &= ~HIB_STAGE_COORDINATOR;

	/*
	 * K-9 arena ownership is attempt-scoped and independent of the barrier
	 * stage mask.  Keep the tuple valid through reservation unwind, then
	 * release it last.  Release is idempotent for refusal paths that never
	 * acquired ownership and for repeated common-unwind calls.
	 */
	hibernate_arena_release(ha);
	*stages = s;
}

/*
 * hibernate_barrier_prepare: acquire barrier stages 4–7 of the K-5
 * eight-stage SAVE stability barrier.
 *
 * Stages 1 (coordinator lock), 2 (resource preallocation), and 3 (AP
 * stop) are caller-owned and must already be set in *stages before this
 * function is called.  Step 3 (suspend_other_cpus) is static in acpi.c
 * and is invoked by the ACPI caller directly.
 *
 * Steps performed here:
 *   4. BSP preemption disable (sched_pin), then interrupt disable.
 *   5. Callout freeze (callout_hibernate_enter).
 *   6. CAM admission freeze (xpt_freeze_simq) + finite drain
 *      (xpt_sim_poll, bounded by HIB_CAM_POLL_MAX iterations).
 *   7. vm_phys_hibernate_reserve_all — from this point no allocation
 *      may occur.
 *
 * On success returns 0, *stages has all eight bits set, and *intr_statep
 * holds the register_t from intr_disable() for the caller to restore.
 *
 * On failure returns errno; all stages set by this call are released via
 * hibernate_barrier_unwind() before returning, and the caller must still
 * restore interrupt state if HIB_STAGE_BSP_INTRS was set.
 *
 * K-5 performs no marker I/O.
 */
int
hibernate_barrier_prepare(struct hibernate_attempt *ha,
    struct vm_phys_reservation *res, unsigned int *stages,
    register_t *intr_statep)
{
	register_t intr_state;
	int error;

	KASSERT(ha != NULL, ("%s: null attempt", __func__));
	KASSERT(res != NULL, ("%s: null reservation", __func__));
	KASSERT(stages != NULL, ("%s: null stages", __func__));
	KASSERT(intr_statep != NULL, ("%s: null intr_statep", __func__));
	KASSERT((*stages & HIB_STAGE_COORDINATOR) != 0,
	    ("%s: coordinator stage not set", __func__));
	KASSERT((*stages & HIB_STAGE_RESOURCES) != 0,
	    ("%s: resources stage not set", __func__));
	KASSERT((*stages & HIB_STAGE_APS_STOPPED) != 0,
	    ("%s: APs not stopped", __func__));

	/*
	 * Step 4 is acquired by the ACPI worker immediately before this call.
	 * The worker owns the saved interrupt state and performs the physical
	 * intr_restore()/sched_unpin() after logical barrier unwind.
	 */
	KASSERT((*stages & HIB_STAGE_BSP_PREEMPT) != 0,
	    ("%s: BSP preemption stage not set", __func__));
	KASSERT((*stages & HIB_STAGE_BSP_INTRS) != 0,
	    ("%s: BSP interrupt stage not set", __func__));
	(void)intr_state;

	/*
	 * Step 5: freeze callouts.
	 * callout_hibernate_enter() sets hibernate_writing so that
	 * callout_process() diverts handlers through callout_hibernate_block()
	 * rather than executing them.
	 */
	callout_hibernate_enter();
	*stages |= HIB_STAGE_CALLOUTS;

	/*
	 * Step 6: freeze CAM admission and drain in-flight work.
	 *
	 * CAM audit result (approved decision 3 -- audit-first):
	 * Existing seam covers all required K-5 semantics:
	 *   xpt_freeze_simq(): increments devq->send_queue.qfrozen_cnt
	 *   under devq->send_mtx; prevents new CCBs from dispatching.
	 *   xpt_sim_poll(): calls sim->sim_poll() to drain in-flight
	 *   work; during hibernate_writing (set in step 5) it skips
	 *   the sim mutex, making drain progress finite.
	 *   xpt_release_simq(): symmetric unfreeze on unwind.
	 * No new CAM API is needed.  K-5 does not claim xpt_sim_poll()
	 * alone freezes admission.
	 *
	 * N2: ha_cam_sim must be non-NULL.  If no pollable CAM SIM can be
	 * associated with the dump path, K-5 refuses here rather than
	 * silently declaring stage 6 complete without freezing admission.
	 * The caller (acpi.c) must populate ha_cam_sim before calling
	 * hibernate_barrier_prepare(); if no SIM is available it must
	 * refuse before reaching this point.
	 */
	if (ha->ha_cam_sim == NULL) {
		/*
		 * N2: no dump-path CAM SIM associated.  Refuse rather than
		 * declaring CAM admission frozen without actually freezing it.
		 * Unwind stages already acquired (callouts, preempt, intrs)
		 * before returning.
		 */
		hibernate_barrier_unwind(ha, res, stages);
		return (ENXIO);
	}
	xpt_freeze_simq(ha->ha_cam_sim, 1);
	*stages |= HIB_STAGE_CAM;
	/*
	 * H3: drain in-flight CAM work using the real quiescence predicate:
	 * devq->send_active == 0 (no CCBs outstanding on this SIM).
	 *
	 * cam_sim_pollable() is a CAPABILITY flag (SIM supports polling)
	 * that never becomes false after the SIM is frozen — using it as
	 * a loop exit condition causes false timeout on every pollable SIM.
	 *
	 * Correct approach: after xpt_freeze_simq(), new CCBs cannot be
	 * dispatched.  xpt_sim_poll() makes forward progress by completing
	 * in-flight work.  We poll until send_active drops to zero
	 * (genuine quiescence) or HIB_CAM_POLL_MAX iterations (bounded
	 * refusal with EBUSY).
	 *
	 * send_active is read under devq->send_mtx to avoid torn reads.
	 */
#define	HIB_CAM_POLL_MAX	256
	{
		struct cam_devq *_devq = ha->ha_cam_sim->devq;
		int _i;
		int _active;

		for (_i = 0; _i < HIB_CAM_POLL_MAX; _i++) {
			mtx_lock(&_devq->send_mtx);
			_active = _devq->send_active;
			mtx_unlock(&_devq->send_mtx);
			if (_active == 0)
				break;	/* Quiescent: no outstanding CCBs. */
			xpt_sim_poll(ha->ha_cam_sim);
		}
		if (_i == HIB_CAM_POLL_MAX) {
			/* Re-check after final poll. */
			mtx_lock(&_devq->send_mtx);
			_active = _devq->send_active;
			mtx_unlock(&_devq->send_mtx);
			if (_active != 0) {
				/* Drain did not reach quiescence. */
				hibernate_barrier_unwind(ha, res, stages);
				return (EBUSY);
			}
		}
	}
#undef	HIB_CAM_POLL_MAX

	/*
	 * Step 7: reserve all eligible FREE pages.
	 * Publish the attempt pointer so hibernate_page_is_destination() is
	 * live during classification under each domain free lock.
	 * From this point no allocation may occur.
	 */
	hibernate_barrier_publish_attempt(ha);
	error = vm_phys_hibernate_reserve_all(ha, res, 0);
	if (error != 0) {
		hibernate_barrier_retract_attempt();
		hibernate_barrier_unwind(ha, res, stages);
		return (error);
	}
	*stages |= HIB_STAGE_RESERVED;

	return (0);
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
    size_t free_scratch_capacity, uint64_t payload_cursor,
    struct hibernate_writer_run *runs, size_t runs_capacity,
    size_t *run_count_out)
{
	struct hibernate_writer_run *run;
	vm_paddr_t arena_end, pa;
	vm_paddr_t run_start, prev_dest_pa;
	uint64_t cursor, run_pages, run_bytes;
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

	/*
	 * runs == NULL (with runs_capacity == 0) is a dry-run count pass:
	 * classification is identical, but no run is stored and runs_capacity
	 * is never consulted.  Callers use this to size the real runs[]
	 * array before a second, storing pass.  payload_cursor is ignored
	 * in dry-run mode (file offsets are not meaningful without it).
	 */
	if (ha == NULL || res == NULL || (runs == NULL) != (runs_capacity == 0))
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

	if (align_up_checked(payload_cursor, HIB_PAGE_SIZE, &cursor) != 0)
		return (EOVERFLOW);

	count = 0;
	free_idx = 0;
	run_open = false;
	run_start = 0;
	run_pages = 0;
	prev_dest_pa = 0;

#define HIB_RUN_CLOSE()							\
	do {								\
		if (__builtin_mul_overflow(run_pages, (uint64_t)HIB_PAGE_SIZE, \
			&run_bytes))                                           \
			return (EOVERFLOW);				\
		if (runs != NULL) {					\
			if (count >= runs_capacity)			\
				return (E2BIG);				\
			run = &runs[count];				\
			run->hwr_destination = run_start;		\
			run->hwr_file_offset = cursor;			\
			run->hwr_length = run_bytes;			\
			run->hwr_source = 0;				\
			run->hwr_source_offset = (uint64_t)run_start;	\
			if (__builtin_add_overflow(cursor, run_bytes,	\
				&cursor))				\
				return (EOVERFLOW);			\
		}							\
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
 * The initial image stream always carries eight zero CRC bytes.  K-6 rewrites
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
	return (0);
}

/*
 * Encode and decode the K-10 transition-arena header.  The native structure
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
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_TRAMPOLINE_SAVED_VA,
	    hah->hah_trampoline_saved_va);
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
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_SAVED_HANDOFF_VA,
	    hah->hah_saved_handoff_va);
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_SAVED_PCB_VA,
	    hah->hah_saved_pcb_va);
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
	le64enc(buf + HIBERNATE_ARENA_HEADER_OFF_INSTRUCTION_PAGE_PA,
	    hah->hah_instruction_page_pa);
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
	hah->hah_trampoline_saved_va = le64dec(
	    buf + HIBERNATE_ARENA_HEADER_OFF_TRAMPOLINE_SAVED_VA);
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
	hah->hah_saved_handoff_va = le64dec(
	    buf + HIBERNATE_ARENA_HEADER_OFF_SAVED_HANDOFF_VA);
	hah->hah_saved_pcb_va = le64dec(
	    buf + HIBERNATE_ARENA_HEADER_OFF_SAVED_PCB_VA);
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
	hah->hah_instruction_page_pa = le64dec(
	    buf + HIBERNATE_ARENA_HEADER_OFF_INSTRUCTION_PAGE_PA);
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
 * hibernate_writer_payload_start: see declaration in sys/sys/hibernate.h.
 * Shares the exact prefix-geometry arithmetic hibernate_writer_plan_assemble()
 * performs, so a caller computing run file offsets before assembly cannot
 * drift from what assembly itself will require.
 */
int
hibernate_writer_payload_start(size_t run_count, uint64_t *payload_start_out)
{
	uint64_t phdr_bytes, phdr_end, cb_offset, cb_end;
	uint64_t pcb_offset, pcb_end, payload_start;
	uint64_t phnum64;
	int error;

	if (payload_start_out == NULL)
		return (EINVAL);
	*payload_start_out = 0;
	if (run_count == 0 || run_count > HIBERNATE_MAX_PHDRS - 3)
		return (EINVAL);

	if (__builtin_add_overflow((uint64_t)run_count, UINT64_C(3),
		&phnum64) ||
	    phnum64 > HIBERNATE_MAX_PHDRS || phnum64 > UINT16_MAX)
		return (EOVERFLOW);
	if (__builtin_mul_overflow(phnum64, (uint64_t)PHDR_SIZE, &phdr_bytes) ||
	    __builtin_add_overflow((uint64_t)EHDR_SIZE, phdr_bytes, &phdr_end))
		return (EOVERFLOW);
	if (phdr_end > 50464)
		return (E2BIG);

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
	if (payload_start == 0 || payload_start > 64029 ||
	    payload_start > HIBERNATE_META_BUF_MAX)
		return (E2BIG);

	*payload_start_out = payload_start;
	return (0);
}

/*
 * Assemble and self-decode the immutable ABI 1 writer plan.
 *
 * The caller supplies the exact intended payload file offsets.  Requiring
 * each object to begin at the cursor's canonical aligned position detects
 * omitted gaps, interleaving, backward motion, and duplicate slices before
 * any provider operation can begin.
 */
int
hibernate_writer_plan_assemble(struct hibernate_writer_plan *plan,
    const struct hibernate_cb *input_cb, const struct hibernate_pcb *input_pcb)
{
	struct hibernate_cb cb;
	struct hibernate_pcb pcb;
	struct hibernate_image image;
	const struct hibernate_writer_run *run, *other;
	uint8_t *prefix, *ph;
	uint64_t phdr_bytes, phdr_end, cb_offset, cb_end;
	uint64_t pcb_offset, pcb_end, payload_start;
	uint64_t cursor, image_length, destination_bytes;
	uint64_t destination_pages, destination_end, arena_end;
	uint64_t source_end, other_source_end, xsave_end;
	uint64_t phnum64;
	uint16_t phnum;
	size_t i, j;
	int error;

	if (plan == NULL || input_cb == NULL || input_pcb == NULL)
		return (EINVAL);
	plan->hwp_prefix_length = 0;
	__builtin_memset(&plan->hwp_image, 0, sizeof(plan->hwp_image));
	__builtin_memset(&plan->hwp_iterator, 0, sizeof(plan->hwp_iterator));

	if (plan->hwp_prefix == NULL ||
	    (plan->hwp_run_count != 0 && plan->hwp_runs == NULL) ||
	    plan->hwp_run_count == 0 ||
	    plan->hwp_run_count > HIBERNATE_MAX_PHDRS - 3)
		return (EINVAL);

	if (__builtin_add_overflow((uint64_t)plan->hwp_run_count, UINT64_C(3),
		&phnum64) ||
	    phnum64 > HIBERNATE_MAX_PHDRS || phnum64 > UINT16_MAX)
		return (EOVERFLOW);
	phnum = (uint16_t)phnum64;

	if (__builtin_mul_overflow(phnum64, (uint64_t)PHDR_SIZE, &phdr_bytes) ||
	    __builtin_add_overflow((uint64_t)EHDR_SIZE, phdr_bytes, &phdr_end))
		return (EOVERFLOW);
	if (phdr_end > 50464)
		return (E2BIG);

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
	if (payload_start == 0 || payload_start > 64029 ||
	    payload_start > HIBERNATE_META_BUF_MAX ||
	    payload_start > plan->hwp_prefix_capacity)
		return (E2BIG);

	cb = *input_cb;
	pcb = *input_pcb;
	destination_bytes = 0;
	destination_pages = 0;
	destination_end = 0;

	if (__builtin_add_overflow(cb.hc_arena_start, cb.hc_arena_size,
		&arena_end))
		return (EOVERFLOW);

	cursor = payload_start;
	if (pcb.hp_xsave_length < HIBERNATE_PCB_XSAVE_MIN)
		return (EINVAL);
	if (pcb.hp_xsave_offset != cursor ||
	    (pcb.hp_xsave_offset & (HIBERNATE_PCB_ALIGNMENT - 1)) != 0)
		return (EINVAL);
	if (__builtin_add_overflow(cursor, pcb.hp_xsave_length, &xsave_end))
		return (EOVERFLOW);
	cursor = xsave_end;

	for (i = 0; i < plan->hwp_run_count; i++) {
		run = &plan->hwp_runs[i];
		if (run->hwr_length == 0 ||
		    (run->hwr_destination & (HIB_PAGE_SIZE - 1)) != 0 ||
		    (run->hwr_file_offset & (HIB_PAGE_SIZE - 1)) != 0 ||
		    (run->hwr_length & (HIB_PAGE_SIZE - 1)) != 0)
			return (EINVAL);

		error = align_up_checked(cursor, HIB_PAGE_SIZE, &cursor);
		if (error != 0)
			return (error);
		if (run->hwr_file_offset != cursor)
			return (EINVAL);
		if (i != 0 && run->hwr_destination < destination_end)
			return (EINVAL);
		if (__builtin_add_overflow(run->hwr_destination,
			run->hwr_length, &destination_end))
			return (EOVERFLOW);

		if (cb.hc_arena_size != 0 && run->hwr_destination < arena_end &&
		    destination_end > cb.hc_arena_start)
			return (EINVAL);

		if (__builtin_add_overflow(run->hwr_source_offset,
			run->hwr_length, &source_end))
			return (EOVERFLOW);
		for (j = 0; j < i; j++) {
			other = &plan->hwp_runs[j];
			if (run->hwr_source != other->hwr_source)
				continue;
			if (__builtin_add_overflow(other->hwr_source_offset,
				other->hwr_length, &other_source_end))
				return (EOVERFLOW);
			if (run->hwr_source_offset < other_source_end &&
			    source_end > other->hwr_source_offset)
				return (EINVAL);
		}

		if (__builtin_add_overflow(destination_bytes, run->hwr_length,
			&destination_bytes) ||
		    __builtin_add_overflow(destination_pages,
			run->hwr_length / HIB_PAGE_SIZE, &destination_pages) ||
		    __builtin_add_overflow(cursor, run->hwr_length, &cursor))
			return (EOVERFLOW);
	}
	image_length = cursor;
	if (input_cb->hc_image_length != image_length ||
	    payload_start > image_length)
		return (EINVAL);

	cb.hc_payload_start = payload_start;
	cb.hc_metadata_length = payload_start;
	cb.hc_saved_pcb_offset = pcb_offset;
	cb.hc_saved_pcb_size = HIBERNATE_PCB_ENCODED_SIZE;
	cb.hc_elf_phnum = phnum;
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
	le16enc(prefix + EHDR_OFF_E_PHNUM, phnum);

	ph = prefix + EHDR_SIZE;
	hibernate_writer_phdr_encode(ph, PT_FREEBSD_HIBERNATE_CB, cb_offset,
	    HIBERNATE_CB_ENCODED_SIZE, 0, HIBERNATE_CB_ALIGNMENT);
	ph += PHDR_SIZE;
	hibernate_writer_phdr_encode(ph, PT_FREEBSD_HIBERNATE_PCB, pcb_offset,
	    HIBERNATE_PCB_ENCODED_SIZE, 0, HIBERNATE_PCB_ALIGNMENT);
	ph += PHDR_SIZE;
	hibernate_writer_phdr_encode(ph, PT_FREEBSD_HIBERNATE_XSAVE,
	    pcb.hp_xsave_offset, pcb.hp_xsave_length, 0,
	    HIBERNATE_PCB_ALIGNMENT);
	ph += PHDR_SIZE;
	for (i = 0; i < plan->hwp_run_count; i++) {
		run = &plan->hwp_runs[i];
		hibernate_writer_phdr_encode(ph, PT_LOAD, run->hwr_file_offset,
		    run->hwr_length, run->hwr_destination, HIB_PAGE_SIZE);
		ph += PHDR_SIZE;
	}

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
	if (image.hi_phnum != phnum ||
	    image.hi_load_count != plan->hwp_run_count ||
	    image.hi_payload_start != payload_start ||
	    image.hi_image_length != image_length ||
	    image.hi_destination_bytes != destination_bytes ||
	    image.hi_destination_pages != destination_pages ||
	    image.hi_xsave_offset != pcb.hp_xsave_offset ||
	    image.hi_xsave_length != pcb.hp_xsave_length)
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
 * hibernate_writer_plan_stream: the task-4 forward-stream driver.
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
 * interval aborts the entire stream, per the K-6 transaction contract).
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
 * Execute the K-6 durable-PENDING transaction around one already-planned image
 * operation.  The image callback owns dump start, forward streaming, and the
 * bounded CRC rewrite.  This helper owns only the durability order:
 *
 *   clear, clear flush, image operation, image flush,
 *   PENDING write, PENDING flush.
 *
 * image_committed is cleared before any operation and becomes true only after
 * the final PENDING flush succeeds.  Thus every callback, write, and flush
 * failure leaves the S4 gate closed.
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
	if (pending->hm_magic != HIBERNATE_MARKER_MAGIC ||
	    pending->hm_version != HIBERNATE_MARKER_VERSION ||
	    pending->hm_state != HIBERNATE_MARKER_STATE_PENDING)
		return (EINVAL);

	error = hibernate_marker_clear(ha);
	if (error != 0)
		return (error);
	error = hibernate_marker_flush(ha);
	if (error != 0)
		return (error);

	error = write_image(write_arg);
	if (error != 0)
		return (error);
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
 * K-7 resume coordinator landmarks.  The append-only trace is reset for each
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
 * The formatter is shared with pre-coordinator failures (design section 6.7).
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
 * coordinator return path and the worker's pre-coordinator path (design
 * section 6.7).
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
 * hib_malloc / hib_free: the single K-8 allocation wrapper used for the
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
 * TEST-ONLY K-8 provider-read seam.  NULL means "not wired"; the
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
 * metadata prefix length (payload_start).  Order matches the design:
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
 * hibernate_dst_view_build: H4 -- build the restore-side destination view
 * directly from the already-decoded, already-validated PT_LOAD headers
 * (gap G1; no restore-side code otherwise publishes ha_dst_*).  Reads
 * only p_type/p_paddr/p_filesz; hibernate_image_decode() has already
 * proven every PT_LOAD page aligned, non-overlapping and strictly
 * increasing.  Touching intervals (p_paddr == previous end) are
 * coalesced because hibernate_image_validate() step 4 refuses
 * start <= prev_end.  Intervals are written into the metadata block's
 * tail (ha_meta_buf + HIBERNATE_META_BUF_MAX, capacity
 * 2 * HIBERNATE_MAX_PHDRS vm_paddr_t entries == HIBERNATE_MAX_PHDRS
 * pairs); no page queue is ever consulted.  ha_dst_valid is set last.
 */
static int
hibernate_dst_view_build(struct hibernate_attempt *ha)
{
	const uint8_t *b;
	vm_paddr_t *intervals;
	uint64_t count, total_pages, i, phnum;

	if (ha == NULL || ha->ha_meta_buf == NULL ||
	    ha->ha_image.hi_prefix == NULL)
		return (EINVAL);

	b = ha->ha_image.hi_prefix;
	phnum = ha->ha_image.hi_phnum;
	intervals = (vm_paddr_t *)((uint8_t *)ha->ha_meta_buf +
	    HIBERNATE_META_BUF_MAX);
	count = 0;
	total_pages = 0;

	for (i = 0; i < phnum; i++) {
		const uint8_t *ph;
		uint32_t p_type;
		uint64_t p_paddr, p_filesz, end, pages;

		/* decode() already requires e_phoff == EHDR_SIZE. */
		ph = b + EHDR_SIZE + i * PHDR_SIZE;
		p_type = le32dec(ph + PHDR_OFF_P_TYPE);
		if (p_type != PT_LOAD)
			continue;

		p_paddr = le64dec(ph + PHDR_OFF_P_PADDR);
		p_filesz = le64dec(ph + PHDR_OFF_P_FILESZ);
		if (p_filesz == 0 || (p_filesz & (HIB_PAGE_SIZE - 1)) != 0)
			return (EINVAL);
		if (__builtin_add_overflow(p_paddr, p_filesz, &end))
			return (EOVERFLOW);
		pages = p_filesz / HIB_PAGE_SIZE;
		if (__builtin_add_overflow(total_pages, pages, &total_pages))
			return (EOVERFLOW);

		if (count > 0 && p_paddr == intervals[(count - 1) * 2 + 1]) {
			/* Touching interval: extend the open one. */
			intervals[(count - 1) * 2 + 1] = end;
			continue;
		}
		if (count >= HIBERNATE_MAX_PHDRS)
			return (E2BIG);
		intervals[count * 2] = p_paddr;
		intervals[count * 2 + 1] = end;
		count++;
	}

	if (total_pages != ha->ha_image.hi_destination_pages)
		return (EINVAL);

	ha->ha_dst_intervals = intervals;
	ha->ha_dst_count = count;
	ha->ha_dst_valid = true;
	return (0);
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

	blk_size = HIBERNATE_META_BUF_MAX +
	    2 * HIBERNATE_MAX_PHDRS * sizeof(vm_paddr_t);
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
	if (phnum < 1 || phnum > HIBERNATE_MAX_PHDRS)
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
 * struct hib_page_set: K-8's page-backend record.  It operates on PA
 * lists so the portable ALLOCATE logic (H7) never sees vm_page_t.
 * hp_pa/hp_count/hp_wired are shared by both builds; hp_res (the K-5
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
 * TEST-ONLY K-8 page-backend seams.  NULL means "not wired"; each
 * production body below returns ENOTSUP in that case, matching the
 * landed hibernate_test_probe_fn convention.
 */
int (*hibernate_test_pages_reserve_fn)(struct hibernate_attempt *, size_t,
    struct hib_page_set *);
void *(*hibernate_test_pages_map_fn)(vm_paddr_t);
void (*hibernate_test_pages_release_fn)(struct hib_page_set *);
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

	set->hp_pa = hib_malloc((size_t)vecbytes);
	if (set->hp_pa == NULL) {
		vm_phys_hibernate_release(&set->hp_res);
		return (ENOMEM);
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
 * a direct map at ALLOCATE time (design 035 A5), so no mapping is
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
 * map, unwire exactly hp_wired of them, then release the K-5 record.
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
 * struct hibernate_staging: H7's private ALLOCATE-stage record, owned
 * through ha_staging.  hs_src is the P-page accepted source-page
 * reservation (S); hs_aux is the second, distinct A-page reservation
 * (V vector pages + X XSAVE pages + 1 bounce page).
 */
struct hibernate_staging {
	struct hib_page_set hs_src;
	struct hib_page_set hs_aux;
	u_long hs_vector_pages; /* V */
	u_long hs_xsave_pages;	/* X (always 1; X > 1 refuses E2BIG). */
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

	if (ha->ha_arena_size == 0)
		return (false);
	if (pa < ha->ha_arena_start)
		return (false);
	end = ha->ha_arena_start + ha->ha_arena_size;
	if (end < ha->ha_arena_start)
		return (true);
	return (pa < end);
}

/*
 * hib_pages_verify: H7 steps 6 and 8 -- direct verification of an
 * accepted page set (no page-queue traversal; only vm_page_wire()/
 * PHYS_TO_VM_PAGE()/VM_PAGE_TO_PHYS()).  Checks
 * cardinality, page alignment, PHYS_TO_VM_PAGE(pa) == the recorded
 * vrp_page (_KERNEL only), disjointness from the destination union and
 * the arena, and uniqueness via a transient sorted copy, freed before
 * return.  When other != NULL (the aux call), the transient copy
 * covers both sets, so one adjacent-duplicate scan proves aux's own
 * uniqueness and aux-intersect-src == empty together.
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

static int
hib_pages_verify(const struct hibernate_attempt *ha,
    const struct hib_page_set *set, const struct hib_page_set *other,
    uint64_t expect)
{
	vm_paddr_t *sorted;
	size_t total, n, i;
	int error;

	if (set->hp_count != expect)
		return (EINVAL);

	for (i = 0; i < set->hp_count; i++) {
		vm_paddr_t pa = set->hp_pa[i];

		if ((pa & (HIB_PAGE_SIZE - 1)) != 0)
			return (EINVAL);
#ifdef _KERNEL
		if (PHYS_TO_VM_PAGE(pa) != set->hp_res.vr_pages[i].vrp_page)
			return (EINVAL);
#endif
		if (hib_pa_in_dst(ha, pa))
			return (EINVAL);
		if (hib_pa_in_arena(ha, pa))
			return (EINVAL);
	}

	total = set->hp_count + (other != NULL ? other->hp_count : 0);
	if (total == 0)
		return (0);
	sorted = hib_malloc(total * sizeof(vm_paddr_t));
	if (sorted == NULL)
		return (ENOMEM);

	n = 0;
	for (i = 0; i < set->hp_count; i++)
		sorted[n++] = set->hp_pa[i];
	if (other != NULL)
		for (i = 0; i < other->hp_count; i++)
			sorted[n++] = other->hp_pa[i];

	qsort(sorted, total, sizeof(vm_paddr_t), hib_staging_pa_cmp);
	error = 0;
	for (i = 1; i < total; i++) {
		if (sorted[i] == sorted[i - 1]) {
			error = EINVAL;
			break;
		}
	}
	hib_free(sorted);
	return (error);
}

/*
 * hibernate_safe_pages_alloc: H7 -- the measured-capacity,
 * reserve-as-measured ALLOCATE stage.  See design 035 SS4.2 for the ten
 * ordered steps.  Every return before step 3 leaves ha_has_safe_pages
 * false (nothing was published); every return at or after step 3
 * leaves it true, so K-7's hibernate_safe_pages_free() owns the rest
 * regardless of where ALLOCATE stopped.
 */
int
hibernate_safe_pages_alloc(struct hibernate_attempt *ha)
{
	struct hibernate_staging *st;
	uint64_t P, pbytes, src16, aux16, v_aligned, V, x_aligned, X, A;
	size_t i;
	int error;

	/* Step 1: preconditions. */
	if (ha == NULL || !ha->ha_has_metadata || !ha->ha_dst_valid ||
	    ha->ha_image.hi_prefix == NULL || ha->ha_has_safe_pages ||
	    ha->ha_staging != NULL || ha->ha_image.hi_destination_pages == 0)
		return (EINVAL);

	/*
	 * Step 2: size P, checked P*8 / P*16, V = ceil(P*8/4096),
	 * X = ceil(hi_xsave_length/4096), A = V + X + 1 checked.  X > 1
	 * refuses E2BIG here, before any allocation or reservation.
	 */
	P = ha->ha_image.hi_destination_pages;

	if (__builtin_mul_overflow(P, (uint64_t)8, &pbytes))
		return (EOVERFLOW);
	if (__builtin_mul_overflow(P, (uint64_t)HIB_RESERVATION_RECORD_BYTES,
		&src16))
		return (EOVERFLOW);

	error = align_up_checked(pbytes, HIB_PAGE_SIZE, &v_aligned);
	if (error != 0)
		return (error);
	V = v_aligned / HIB_PAGE_SIZE;

	error = align_up_checked(ha->ha_image.hi_xsave_length, HIB_PAGE_SIZE,
	    &x_aligned);
	if (error != 0)
		return (error);
	X = x_aligned / HIB_PAGE_SIZE;
	if (X > 1)
		return (E2BIG);

	if (__builtin_add_overflow(V, X, &A))
		return (EOVERFLOW);
	if (__builtin_add_overflow(A, (uint64_t)1, &A))
		return (EOVERFLOW);
	if (__builtin_mul_overflow(A, (uint64_t)HIB_RESERVATION_RECORD_BYTES,
		&aux16))
		return (EOVERFLOW);

	/*
	 * Step 3: hib_malloc the staging struct; publish
	 * ha_has_safe_pages as soon as it exists.
	 */
	st = hib_malloc(sizeof(*st));
	if (st == NULL)
		return (ENOMEM);
	ha->ha_staging = st;
	ha->ha_has_safe_pages = true;
	st->hs_vector_pages = V;
	st->hs_xsave_pages = X;

	/* Step 4: hib_malloc the two vr_pages arrays (sizes checked above). */
#ifdef _KERNEL
	st->hs_src.hp_res.vr_pages = hib_malloc((size_t)src16);
	if (st->hs_src.hp_res.vr_pages == NULL)
		return (ENOMEM);
	st->hs_aux.hp_res.vr_pages = hib_malloc((size_t)aux16);
	if (st->hs_aux.hp_res.vr_pages == NULL)
		return (ENOMEM);
#endif

	/* Step 5: reserve exactly P source pages (and wire them). */
	error = hib_pages_reserve(ha, (size_t)P, &st->hs_src);
	if (error != 0)
		return (error);

	/* Step 6: direct verification of S. */
	error = hib_pages_verify(ha, &st->hs_src, NULL, P);
	if (error != 0)
		return (error);

	/* Step 7: wiring is performed inside hib_pages_reserve (step 5). */

	/*
	 * Step 8: a second distinct reserve_count() instance for aux,
	 * plus the same verification, plus aux-intersect-src == empty.
	 */
	error = hib_pages_reserve(ha, (size_t)A, &st->hs_aux);
	if (error != 0)
		return (error);
	error = hib_pages_verify(ha, &st->hs_aux, &st->hs_src, A);
	if (error != 0)
		return (error);

	/*
	 * Step 9: zero every aux page, then fill the source-PA vector
	 * (one checked 64-bit PA per destination page) across the
	 * vector sub-range of aux, in i = 0..P-1 order.
	 */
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
	if (i != (size_t)P)
		return (EINVAL);

	/* Step 10. */
	return (0);
}

/*
 * hibernate_staging_source_pages: K-10 narrow, read-only accessor (issue
 * #12, Design 036 S5.3/S5.4).  struct hibernate_staging stays file-private
 * to this file; this is the sole cross-translation-unit read of its
 * K-8-built shape, for hibernate_machdep_prepare() (sys/amd64/amd64/
 * hibernate_machdep.c).  Performs no allocation and no state change.
 *
 * The source-PA vector written by hibernate_safe_pages_alloc() (step 9)
 * occupies the first hs_vector_pages pages of hs_aux, holding exactly P
 * (ha->ha_image.hi_destination_pages) checked 64-bit source physical
 * addresses, one per destination page in destination order.  A single
 * arena-header PA field (hah_source_vector_pa) can represent this vector
 * only if those hs_vector_pages pages are physically contiguous; this
 * function verifies that contiguity and refuses (EINVAL) otherwise, rather
 * than guessing a scatter-list representation this issue does not define.
 *
 * On success (0): *vector_pa is the physical address of the first vector
 * page; *vector_va is a kernel VA (direct-map) at which the complete
 * P-entry vm_paddr_t array can be read sequentially (vector_va[0..P-1]);
 * *vector_pages is the page count of that vector storage (hs_vector_pages);
 * *xsave_pa is the physical address of the single already-staged XSAVE
 * page immediately following the vector storage
 * (hs_aux.hp_pa[hs_vector_pages]).
 *
 * Returns EINVAL if ha is NULL, any out pointer is NULL, ha->ha_staging is
 * NULL (ALLOCATE not yet complete), the staged XSAVE page count is not
 * exactly 1 (K-8 refuses E2BIG otherwise, so this should not occur), or
 * the vector's pages are not physically contiguous.
 */
int
hibernate_staging_source_pages(struct hibernate_attempt *ha,
    vm_paddr_t *vector_pa, const vm_paddr_t **vector_va, size_t *vector_pages,
    vm_paddr_t *xsave_pa)
{
	struct hibernate_staging *st;
	vm_paddr_t expect;
	void *va;
	u_long i, v;

	if (ha == NULL || vector_pa == NULL || vector_va == NULL ||
	    vector_pages == NULL || xsave_pa == NULL)
		return (EINVAL);
	st = ha->ha_staging;
	if (st == NULL || st->hs_aux.hp_pa == NULL)
		return (EINVAL);
	if (st->hs_xsave_pages != 1)
		return (EINVAL);
	v = st->hs_vector_pages;
	if (v == 0 || v + st->hs_xsave_pages > st->hs_aux.hp_count)
		return (EINVAL);

	expect = st->hs_aux.hp_pa[0];
	for (i = 0; i < v; i++) {
		if (st->hs_aux.hp_pa[i] != expect)
			return (EINVAL);
		expect += (vm_paddr_t)HIB_PAGE_SIZE;
	}

	va = hib_pages_map(st->hs_aux.hp_pa[0]);
	if (va == NULL)
		return (EINVAL);
	*vector_pa = st->hs_aux.hp_pa[0];
	*vector_va = (const vm_paddr_t *)va;
	*vector_pages = (size_t)v;
	*xsave_pa = st->hs_aux.hp_pa[v];
	return (0);
}

#ifdef _HIBERNATE_USERLAND_BUILD
/*
 * TEST-ONLY K-8 coverage-refusal seam.  NULL means "use the real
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
 * the kernel body always calls the real K-2 iterator; the userland
 * body calls the TEST-ONLY seam when installed, else the real
 * iterator, matching every other K-8 seam's NULL convention.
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
 * (design 035 SS5.2).  File-scope static with no initializer is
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
 * body, of hibernate_image_interval_next() itself) in K-8.  Drives one
 * forward pass over [0, hi_image_length) and folds every covered byte
 * into a running CRC32C with the one 8-byte hc_crc32c field virtually
 * zeroed (design 035 SS5).  do_read selects READ_PAYLOAD (true: each
 * payload byte is fetched through hibernate_stage_read() before being
 * CRC'd) or VERIFY (false: every payload byte is read from the
 * already-staged source/XSAVE pages, zero provider reads).  Never
 * reparses a program header; file ranges and classes come exclusively
 * from the iterator and from ha_image scalars.
 *
 * *crc_out is zeroed on entry and is written only on success.
 */
static int
hibernate_image_walk(struct hibernate_attempt *ha, bool do_read,
    uint32_t *crc_out)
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
		} else if (iv.hii_class == HIIC_STORED) {
			/* PT_LOAD: page-by-page into the source-PA vector. */
			uint64_t pages, pg;

			if ((iv.hii_length & (HIB_PAGE_SIZE - 1)) != 0) {
				return (EINVAL);
			}
			pages = iv.hii_length / HIB_PAGE_SIZE;
			for (pg = 0; pg < pages; pg++) {
				void *pva;
				uint64_t poff;

				if (vec >= P) {
					return (EINVAL);
				}
				pva = hib_pages_map(st->hs_src.hp_pa[vec]);
				if (pva == NULL) {
					return (EINVAL);
				}
				poff = cursor + pg * HIB_PAGE_SIZE;
				if (do_read) {
					error = hibernate_stage_read(ha, poff,
					    pva, HIB_PAGE_SIZE);
					if (error != 0) {
						return (error);
					}
				}
				hib_crc_feed(&crc, poff, pva, HIB_PAGE_SIZE,
				    img->hi_crc_zero_offset,
				    img->hi_crc_zero_length);
				vec++;
			}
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
 * hibernate_image_walk() pass that streams every payload byte directly
 * into its accepted source/XSAVE page through hibernate_stage_read();
 * no full-image buffer is allocated.  The XSAVE bound is re-checked
 * here, before any provider read, independent of whether ALLOCATE
 * published a staging record (design 035 SS6.4 "XSAVE bound" row).
 */
int
hibernate_payload_read(struct hibernate_attempt *ha, uint32_t *crc_out)
{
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

	error = hibernate_image_walk(ha, true, crc_out);
	if (error != 0) {
		*crc_out = 0;
		return (error);
	}
	return (0);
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

	error = hibernate_image_walk(ha, false, &recomputed);
	if (error != 0)
		return (error);

	if (recomputed != ha->ha_image.hi_cb.hc_crc32c)
		return (EINVAL);
	if (recomputed != crc)
		return (EINVAL);

	return (0);
}

#ifdef _KERNEL
static bool
hibernate_k12_pci_dispositioned(device_t dev)
{
	u_int bus, slot, function;

	bus = pci_get_bus(dev);
	slot = pci_get_slot(dev);
	function = pci_get_function(dev);
	return (bus == 0 && ((slot == 0 && function == 0) ||
	    (slot == 0x1f && (function == 0 || function == 2 ||
	    function == 3))));
}

static int
hibernate_k12_pci_qualify(device_t controller)
{
	device_t dev, host;
	uint32_t class;
	uint16_t command;
	u_int bus, slot, function;

	host = pci_find_bsf(0, 0, 0);
	if (host == NULL || pci_get_vendor(host) != 0x8086 ||
	    pci_get_device(host) != 0x29c0)
		return (ENOTSUP);
	if (controller == NULL || controller != pci_find_bsf(0, 0x1f, 2) ||
	    pci_get_vendor(controller) != 0x8086 ||
	    pci_get_device(controller) != 0x2922)
		return (ENOTSUP);
	class = (pci_get_class(controller) << 16) |
	    (pci_get_subclass(controller) << 8) |
	    pci_get_progif(controller);
	if (class != 0x010601)
		return (ENOTSUP);

	for (bus = 0; bus <= PCI_BUSMAX; bus++) {
		for (slot = 0; slot <= PCI_SLOTMAX; slot++) {
			for (function = 0; function <= PCI_FUNCMAX;
			    function++) {
				dev = pci_find_bsf(bus, slot, function);
				if (dev == NULL)
					continue;
				command = pci_read_config(dev, PCIR_COMMAND, 2);
				/*
				 * Convention: all-ones means an incomplete
				 * read.
				 */
				if (command == 0xffff)
					return (ENOTSUP);
				if ((command & PCIM_CMD_BUSMASTEREN) != 0 &&
				    !hibernate_k12_pci_dispositioned(dev))
					return (ENOTSUP);
			}
		}
	}
	return (0);
}
#endif

int
hibernate_quiesce(struct hibernate_attempt *ha)
{
#ifdef _KERNEL
	struct ahci_hibernate_owner_snapshot forward;
	struct hibernate_qstate *qs;
	struct cam_periph *periph;
	struct cam_sim *sim;
	struct ahci_channel *ch;
	struct dumperinfo *di;
	struct disk *dp;
	device_t controller;
	bool admission_closed, done_idle;
	int error;

	if (ha == NULL)
		return (EINVAL);
	qs = &ha->ha_q;
	if (ha->ha_dumper == NULL || qs->qs_stages != 0)
		return (ha->ha_dumper == NULL ? ENXIO : EINVAL);

	hibernate_k12_attempt = ha;
	memset(&hibernate_k12_cpus, 0, sizeof(hibernate_k12_cpus));
	memset(&hibernate_k12_owner, 0, sizeof(hibernate_k12_owner));
	di = ha->ha_dumper;
	if (di->priv == NULL || !di->provider_valid ||
	    di->provider_media_size == 0 || di->dumper == NULL)
		return (ENXIO);
	dp = di->priv;
	if (di->dumper != dp->d_dump || dp->d_drv1 == NULL)
		return (ENXIO);
	/*
	 * The provider may be a GPT partition.  The resolved backing disk,
	 * rather than the provider spelling, is the measured dedicated ada0.
	 * K-4's held provider identity supplies the no-sharing ownership proof.
	 */
	if (strcmp(dp->d_name, "ada") != 0 || dp->d_unit != 0 ||
	    !ha->ha_has_provider)
		return (ENOTSUP);
	periph = dp->d_drv1;
	sim = periph->sim;
	if (sim == NULL || !cam_sim_pollable(sim))
		return (ENXIO);
	if (strcmp(cam_sim_name(sim), "ahcich") != 0)
		return (ENOTSUP);
	if (xpt_path_target_id(periph->path) != 0 ||
	    xpt_path_lun_id(periph->path) != 0 ||
	    cam_sim_bus(sim) != 0 || cam_sim_unit(sim) != 0)
		return (ENOTSUP);

	ch = cam_sim_softc(sim);
	if (ch == NULL || ch->unit != 0 ||
	    ch->vendorid != 0x8086 || ch->deviceid != 0x2922)
		return (ENOTSUP);
	controller = device_get_parent(ch->dev);
	error = hibernate_k12_pci_qualify(controller);
	if (error != 0)
		return (error);

	mtx_lock(&ch->mtx);
	if (!ahci_ch_hibernate_quiescent_locked(ch))
		error = EBUSY;
	else
		error = 0;
	mtx_unlock(&ch->mtx);
	if (error != 0) {
		printf("hibernate: k12: periph fail %d\n", error);
		return (error);
	}
	error = cam_periph_acquire(periph);
	if (error != 0) {
		printf("hibernate: k12: periph fail %d\n", ENXIO);
		return (ENXIO);
	}
	qs->qs_periph = periph;
	qs->qs_stages |= HIBERNATE_QS_PERIPH;
	ha->ha_cam_sim = sim;
	ha->ha_has_quiesce = true;
	printf("hibernate: k12: periph ok\n");

	sched_pin();
	qs->qs_cpu = PCPU_GET(cpuid);
	qs->qs_rflags = read_rflags();
	qs->qs_bsp_valid = true;
	qs->qs_stages |= HIBERNATE_QS_BSP;
	printf("hibernate: k12: bsp ok\n");

	qs->qs_simq_pre = xpt_simq_frozen_count(sim);
	xpt_freeze_simq(sim, 1);
	ha->ha_has_admission_closed = true;
	qs->qs_stages |= HIBERNATE_QS_ADMISSION;
	printf("hibernate: k12: admission ok\n");

	qs->qs_deadline = sbinuptime() + HIBERNATE_Q_DRAIN_SBT;
	admission_closed = xpt_simq_frozen_count(sim) ==
	    qs->qs_simq_pre + 1;
	done_idle = xpt_done_queues_idle();
	mtx_lock(&ch->mtx);
	ahci_ch_hibernate_snapshot_locked(ch, NULL, admission_closed,
	    done_idle, &hibernate_k12_owner.before);
	error = ahci_ch_hibernate_arm_locked(ch, qs->qs_deadline);
	mtx_unlock(&ch->mtx);
	if (error != 0) {
		printf("hibernate: k12: armed fail %d\n", error);
		return (error);
	}
	hibernate_k12_owner.ch = ch;
	hibernate_k12_owner.drain_deadline = qs->qs_deadline;
	qs->qs_stages |= HIBERNATE_QS_ARMED;
	printf("hibernate: k12: armed ok\n");

#ifdef INVARIANTS
	if (hibernate_k12_inject_once(1))
		error = EIO;
	else
#endif
	{
		bus_topo_lock();
		error = DEVICE_SUSPEND(root_bus);
		bus_topo_unlock();
	}
	if (error != 0) {
		qs->qs_root_failed = true;
		printf("hibernate: k12: root-susp fail %d\n", error);
		return (error);
	}
	qs->qs_stages |= HIBERNATE_QS_ROOT_SUSP;
	printf("hibernate: k12: root-susp ok\n");

	/*
	 * K13-T00 fix: DEVICE_SUSPEND(root_bus), just called above,
	 * unconditionally walks the device tree and invokes every
	 * attached device's own suspend method -- including
	 * ahci_ch_suspend() (sys/dev/ahci/ahci.c), which independently
	 * calls xpt_freeze_simq(ch->sim, 1) as ordinary AHCI-channel
	 * suspend behavior, on the same sim this quiesce proof already
	 * froze once itself (the "admission ok" freeze above).  The
	 * post-suspend frozen count is therefore qs_simq_pre + 2 (one
	 * freeze from K-12's own pre-suspend admission close, one from
	 * the driver's standard suspend method), not + 1 -- a pre-
	 * existing accounting gap in this proof that a real continuation
	 * through DEVICE_SUSPEND/DEVICE_RESUME never previously exercised.
	 * The pre-suspend admission_closed check above (used for the
	 * before-snapshot/arm sequence) is unaffected: at that point only
	 * the first freeze has happened, so qs_simq_pre + 1 there remains
	 * correct.
	 */
	admission_closed = ha->ha_has_admission_closed &&
	    xpt_simq_frozen_count(sim) == qs->qs_simq_pre + 2;
	done_idle = xpt_done_queues_idle();
	mtx_lock(&ch->mtx);
	ahci_ch_hibernate_snapshot_locked(ch, NULL, admission_closed,
	    done_idle, &forward);
	mtx_unlock(&ch->mtx);
	if (sbinuptime() > qs->qs_deadline
#ifdef INVARIANTS
	    || hibernate_k12_inject_once(2)
#endif
	    ) {
		printf("hibernate: k12: proved fail %d\n", ETIMEDOUT);
		return (ETIMEDOUT);
	}
	/*
	 * Ordered proof: admission is closed; the staged image BIO is already
	 * complete; CAM freeze/drain, engine stop, port-interrupt disable, and
	 * deferred-work idleness are independently observed.  dma_idle means
	 * ch->oslots == 0 && ch->rslots == 0 when before is NULL.  busdma
	 * sync/unload is inferred from that gated zero-slot fact because
	 * ahci_end_transaction performs sync/unload at lines 2060-2065 before
	 * clearing oslots at lines 2119-2123.  The gate consumes every
	 * observable fact.
	 */
	if (!admission_closed || !ha->ha_has_safe_pages ||
	    !forward.dma_idle || !forward.engines_stopped ||
	    !forward.port_interrupts_disabled ||
	    !forward.deferred_work_idle || !done_idle) {
		printf("hibernate: k12: proved fail %d\n", EIO);
		return (EIO);
	}
	qs->qs_stages |= HIBERNATE_QS_PROVED;
	printf("hibernate: k12: proved ok\n");
	return (0);
#else
	(void)ha;
	return (ENOTSUP);
#endif
}

#ifdef _HIBERNATE_USERLAND_BUILD
/* TEST-ONLY K-12 cleanup seam; NULL preserves the temporary ENOTSUP body. */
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
	struct hibernate_qstate *qs;

	if (ha == NULL)
		return (EINVAL);
	if (hibernate_k12_attempt != ha)
		return (EIO);
	qs = &ha->ha_q;
	if ((qs->qs_stages & HIBERNATE_QS_OWNER_MASK) != 0)
		return (EIO);
	if (!hibernate_k12_owner.rollback_valid ||
	    !hibernate_k12_owner.admission_still_closed ||
	    !hibernate_k12_owner.dma_idle ||
	    !hibernate_k12_owner.deferred_work_idle ||
	    !hibernate_k12_owner.interrupt_state_matches)
		return (EIO);
	/*
	 * An AP targeted by the stop IPI that never acknowledged is
	 * unobservable: neither provably stopped nor provably running.
	 * Prefer terminal refusal to inferred safety (design 038, section 7.8).
	 */
	if (!CPU_EMPTY(&hibernate_k12_cpus.missing))
		return (EIO);
	if (qs->qs_deadline <= 0 ||
	    qs->qs_deadline != hibernate_k12_owner.drain_deadline)
		return (EIO);
	if (!xpt_done_queues_idle())
		return (EIO);
	if (!ha->ha_has_admission_closed || ha->ha_cam_sim == NULL ||
	    xpt_simq_frozen_count(ha->ha_cam_sim) != qs->qs_simq_pre + 1)
		return (EIO);
	return (0);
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
	hibernate_k12_cpus.target = target;
	CPU_ZERO(&hibernate_k12_cpus.acknowledged);
	CPU_ZERO(&hibernate_k12_cpus.restarted);
	CPU_ZERO(&hibernate_k12_cpus.missing);
	if (CPU_EMPTY(&target))
		return (0);
#ifdef INVARIANTS
	if (hibernate_k12_inject_once(3)) {
		cpuset_t dispatched;

		dispatched = target;
		CPU_CLR(CPU_FFS(&dispatched) - 1, &dispatched);
		error = stop_cpus_deadline(dispatched, acknowledged);
		if (error == 0)
			error = ETIMEDOUT;
	} else
#endif
		error = stop_cpus_deadline(target, acknowledged);
	hibernate_k12_cpus.acknowledged = *acknowledged;
	if (error != 0) {
		hibernate_k12_cpus.missing = target;
		CPU_ANDNOT(&hibernate_k12_cpus.missing,
		    &hibernate_k12_cpus.missing, acknowledged);
	}
	return (error);
#else
	(void)target;
	(void)acknowledged;
	return (ENOTSUP);
#endif
}

#ifdef _HIBERNATE_USERLAND_BUILD
/* TEST-ONLY K-12 AP-restart seam; NULL preserves temporary ENOTSUP. */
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

	CPU_ZERO(&hibernate_k12_cpus.restarted);
#ifdef INVARIANTS
	if (hibernate_k12_inject_once(4) && !CPU_EMPTY(&acknowledged)) {
		cpuset_t restarted;

		restarted = acknowledged;
		CPU_CLR(CPU_FFS(&restarted) - 1, &restarted);
		error = restart_cpus_deadline(restarted);
		if (error == 0)
			error = ETIMEDOUT;
	} else
#endif
		error = restart_cpus_deadline(acknowledged);
	if (error == 0)
		hibernate_k12_cpus.restarted = acknowledged;
	return (error);
#else
	(void)acknowledged;
	return (ENOTSUP);
#endif
}

/*
 * K23-T09: phase-2 ipi_startup() dispatch/PARK_READY poll and the
 * saved-kernel-side release call (D040 SS4.6, SS5, SS7, SS8.2; K23-T02
 * terminality audit; K23-T06 arbitration verdict item 9).
 */
#ifdef _KERNEL
static void
hibernate_resume_park_terminal(const char *stage, int error)
{
	printf("hibernate: k23: %s terminal fail %d\n", stage, error);
	panic("hibernate: k23: %s terminal failure", stage);
}

/*
 * hibernate_park_dispatch: dispatch ipi_startup() to the phase-1-
 * acknowledged AP set as a single, tight group operation -- no
 * intervening long waits (D040 SS8.2) -- recording the committed subset
 * in a stack-local cpuset_t (never persisted to *ha, matching design
 * 038 SS7.6's D11 rule), then poll the header-resident park-state word
 * for verified PARK_READY (matching sequence), bounded by an
 * SMP_STOP_DEADLINE-class absolute deadline per acknowledged AP.
 * atomic_store_rel_32()/atomic_load_acq_32() match
 * stop_cpus_deadline()/restart_cpus_deadline()'s own idiom
 * (sys/kern/subr_smp.c); no additional fence is needed (K23-T06
 * arbitration verdict item 9/Q5: plain mov is TSO-sufficient here).
 *
 * Terminality (K23-T02): an AP never added to the committed set -- only
 * reachable under fault injection (point 9); D040 SS8.2 notes the
 * normal, single-group-dispatch flow makes committed == acknowledged as
 * one unit -- is phase-1-class: its failure returns ETIMEDOUT/EIO for
 * the existing goto cleanup path, unchanged.  A committed AP's failure
 * is phase-2-committed and terminal: hibernate_restart_cpus() cannot
 * recover an AP that ipi_startup() has already redirected out of
 * cpustop_handler()'s spin loop (K23-T02 SS2).  A committed-AP terminal
 * failure never returns.
 *
 * Returns 0 iff every acknowledged AP reaches verified PARK_READY;
 * otherwise an uncommitted-AP errno (ETIMEDOUT or EIO) for the caller's
 * existing goto cleanup path.
 */
static int
hibernate_park_dispatch(struct hibernate_attempt *ha, cpuset_t acknowledged)
{
	cpuset_t committed;
	volatile struct hibernate_park_state *park;
	vm_paddr_t state_pa;
	sbintime_t deadline;
	int cpu, error;
	uint32_t seq, state;
	bool committed_cpu;
#ifdef INVARIANTS
	bool force_deadline, force_mismatch, force_terminal;
#endif

	CPU_ZERO(&committed);
	if (CPU_EMPTY(&acknowledged))
		return (0);
	if (ha->ha_arena_start == 0 || !ha->ha_has_park_stub)
		return (EINVAL);

	state_pa = ha->ha_arena_start + HIBERNATE_ARENA_HEADER_OFF_RESERVED_0F0;
	park = (volatile struct hibernate_park_state *)PHYS_TO_DMAP(state_pa);

	/* Dispatch to the entire acknowledged set as one tight group. */
	CPU_FOREACH_ISSET(cpu, &acknowledged) {
		ipi_startup(cpu_apic_ids[cpu],
		    (int)((ha->ha_park_stub_pa >> 12) & 0xff));
		CPU_SET(cpu, &committed);
	}

	/* Poll every acknowledged AP for verified PARK_READY. */
	CPU_FOREACH_ISSET(cpu, &acknowledged) {
		committed_cpu = CPU_ISSET(cpu, &committed);
#ifdef INVARIANTS
		/*
		 * Point 9 (phase-1-class deadline): force this AP to be
		 * treated as never committed, exercising the existing
		 * goto-cleanup path even though ipi_startup() was, in
		 * reality, already sent to it.
		 */
		force_deadline = hibernate_k12_inject_once(9);
		if (force_deadline)
			committed_cpu = false;
		/*
		 * Point 11 (sequence mismatch): deterministic EIO on the
		 * first check.  committed_cpu is left at its real value,
		 * so whether this resolves via cleanup or terminal follows
		 * the real commit-point rule (D040 SS7's dual-outcome row),
		 * which in this single-group-dispatch implementation is
		 * always "after commit" in practice (SS8.2).
		 */
		force_mismatch = hibernate_k12_inject_once(11);
		/*
		 * Point 12 (phase-2-committed PARK_READY failure,
		 * terminal): force failure unconditionally on a normally
		 * committed AP, deterministically exercising the terminal
		 * path.
		 */
		force_terminal = hibernate_k12_inject_once(12);
#endif
		deadline = sbinuptime() + HIBERNATE_PARK_READY_SBT;
		error = 0;
		for (;;) {
			seq = atomic_load_acq_32(&park->hps_sequence);
			state = atomic_load_acq_32(&park->hps_state);
#ifdef INVARIANTS
			if (force_mismatch) {
				error = EIO;
				break;
			}
#endif
			if (seq == 1 && state == HIBERNATE_PARK_READY)
				break;
			if (sbinuptime() >= deadline) {
				error = ETIMEDOUT;
				break;
			}
			cpu_spinwait();
		}
#ifdef INVARIANTS
		if (force_deadline && error == 0)
			error = ETIMEDOUT;
		if (force_terminal)
			error = ETIMEDOUT;
#endif
		if (error != 0) {
			if (!committed_cpu)
				return (error);
			hibernate_resume_park_terminal("park-ready", error);
			/* NOTREACHED */
		}
	}
	return (0);
}
#endif /* _KERNEL */

int
hibernate_resume_park_release(cpuset_t target)
{
#ifdef _KERNEL
	volatile struct hibernate_park_state *park;
	vm_paddr_t state_pa;
	sbintime_t deadline;
	int cpu;
	uint32_t seq, state;
	bool found;

	if (CPU_EMPTY(&target))
		return (0);

	/*
	 * Derive the sole targeted AP from live mp_ncpus/cpu_apic_ids[],
	 * never a restored cpuset global: this function executes in the
	 * saved kernel's own context, where any restore-kernel-side cpuset
	 * record (e.g. the file-static hibernate_k12_cpus) is stale,
	 * overwritten saved-kernel bytes, not live state.  D040 SS14.2's
	 * mp_ncpus == 2 singleton model means exactly one non-BSP CPU is
	 * ever targeted; the single park word is not itself per-CPU
	 * addressed, so only membership (any live non-BSP CPU in target)
	 * matters here.
	 */
	found = false;
	for (cpu = 0; cpu < mp_ncpus; cpu++) {
		if (cpu != PCPU_GET(cpuid) && CPU_ISSET(cpu, &target)) {
			found = true;
			break;
		}
	}
	if (!found)
		return (0);

	/*
	 * g_hibernate_early_arena is this (saved) kernel's own instance,
	 * populated at its own original boot via hibernate_arena_derive()/
	 * hibernate_arena_reserve().  Save and restore boots derive the
	 * identical arena tuple deterministically from the firmware memory
	 * map (resume-protocol.md "Arena"), so reading it directly here --
	 * rather than any restore-kernel-side hibernate_attempt, which no
	 * longer exists in this kernel's lifetime -- is the designed
	 * mechanism (D040 SS4.4).
	 */
	if (!g_hibernate_early_arena.hea_valid ||
	    g_hibernate_early_arena.hea_start == 0)
		return (EINVAL);
	state_pa = g_hibernate_early_arena.hea_start +
	    HIBERNATE_ARENA_HEADER_OFF_RESERVED_0F0;
	park = (volatile struct hibernate_park_state *)PHYS_TO_DMAP(state_pa);

	/*
	 * Write the incremented sequence first, then PARK_RELEASE
	 * (sequence-before-state release ordering, D040 SS5.2 step 4),
	 * both via atomic_store_rel_32(); no additional fence is needed
	 * (K23-T06 arbitration verdict item 9/Q5).
	 */
	atomic_store_rel_32(&park->hps_sequence, 2);
	atomic_store_rel_32(&park->hps_state, HIBERNATE_PARK_RELEASE);

	/*
	 * Bounded post-release wait: this ABI has no AP-to-BSP
	 * acknowledgement word (D040 SS5.1-SS5.2 deliberately define
	 * exactly three states, no fourth), so this cannot prove the AP
	 * reached the scheduler -- that remains explicitly unverified in
	 * this session, per D040 SS9.  What it does prove, within the
	 * bound, is that the just-written release word was not
	 * subsequently corrupted or overwritten; any such corruption, or
	 * the injected test condition below, is terminal (D040 SS5.5: a
	 * post-release failure is unrecoverable -- there is no pre-RESTORE
	 * cleanup path left at this point).
	 */
	deadline = sbinuptime() + HIBERNATE_PARK_RELEASE_SBT;
	for (;;) {
		seq = atomic_load_acq_32(&park->hps_sequence);
		state = atomic_load_acq_32(&park->hps_state);
		if (seq == 2 && state == HIBERNATE_PARK_RELEASE)
			break;
#ifdef INVARIANTS
		if (hibernate_k12_inject_once(10))
			hibernate_resume_park_terminal("post-release",
			    ETIMEDOUT);
#endif
		if (sbinuptime() >= deadline)
			hibernate_resume_park_terminal("post-release",
			    ETIMEDOUT);
		cpu_spinwait();
	}
	return (0);
#else
	(void)target;
	return (ENOTSUP);
#endif
}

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
int (*hibernate_test_admission_reopen_fn)(struct hibernate_attempt *) = NULL;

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
 * provider release, arena release, or destination write.  Only K-7's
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
	hib_pages_release(&st->hs_src);

#ifdef _KERNEL
	hib_free(st->hs_aux.hp_res.vr_pages);
	hib_free(st->hs_src.hp_res.vr_pages);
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
	ha->ha_dst_intervals = NULL;
	ha->ha_dst_count = 0;
	hib_free(ha->ha_meta_buf);
	ha->ha_meta_buf = NULL;
	ha->ha_meta_len = 0;
	ha->ha_has_metadata = false;
}

/*
 * K-12 replaces this body when it implements admission closure.  Until then
 * no K-7 path can acquire admission ownership.
 */
static int
hibernate_admission_reopen(struct hibernate_attempt *ha)
{
#ifdef _KERNEL
	if (ha == NULL)
		return (EINVAL);
	if (!ha->ha_has_admission_closed)
		return (0);
	if (ha->ha_cam_sim == NULL)
		return (EIO);
	xpt_release_simq(ha->ha_cam_sim, TRUE);
	if (xpt_simq_frozen_count(ha->ha_cam_sim) !=
	    ha->ha_q.qs_simq_pre)
		return (EIO);
	ha->ha_has_admission_closed = false;
	return (0);
#else
	if (hibernate_test_admission_reopen_fn != NULL)
		return (hibernate_test_admission_reopen_fn(ha));
	ha->ha_has_admission_closed = false;
	return (0);
#endif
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

/*
 * K-12/K-14 replace this verified no-owner default with selected transport
 * rollback.  It does not reopen admission, perform marker I/O, or restore
 * interrupts.
 */
enum hibernate_owner_rollback_outcome {
	HIBERNATE_OWNER_ROLLBACK_VERIFIED = 0,
	HIBERNATE_OWNER_ROLLBACK_UNSAFE,
	HIBERNATE_OWNER_ROLLBACK_UNKNOWN
};

struct hibernate_owner_rollback_proof {
	enum hibernate_owner_rollback_outcome outcome;
	uint32_t completed_stage_bits;
	bool admission_still_closed;
	bool dma_idle;
	bool deferred_work_idle;
	bool interrupt_state_matches;
};

#ifdef _HIBERNATE_USERLAND_BUILD
/*
 * TEST-ONLY selected-owner rollback seam.  NULL retains the verified no-owner
 * K-7 default while an injected function makes exact-once cleanup observable.
 */
int (*hibernate_test_owner_rollback_fn)(struct hibernate_attempt *,
    struct hibernate_owner_rollback_proof *);

void
hibernate_test_proof_fill(struct hibernate_owner_rollback_proof *proof,
    int outcome, uint32_t completed_stage_bits, unsigned facts)
{
	proof->outcome = outcome;
	proof->completed_stage_bits = completed_stage_bits;
	proof->admission_still_closed = (facts & 0x1) != 0;
	proof->dma_idle = (facts & 0x2) != 0;
	proof->deferred_work_idle = (facts & 0x4) != 0;
	proof->interrupt_state_matches = (facts & 0x8) != 0;
}
#endif

static int
hibernate_selected_owner_rollback(struct hibernate_attempt *ha,
    struct hibernate_owner_rollback_proof *proof)
{
#ifdef _HIBERNATE_USERLAND_BUILD
	if (hibernate_test_owner_rollback_fn != NULL)
		return (hibernate_test_owner_rollback_fn(ha, proof));
	(void)ha;
	proof->outcome = HIBERNATE_OWNER_ROLLBACK_VERIFIED;
	proof->completed_stage_bits = 0;
	proof->admission_still_closed = true;
	proof->dma_idle = true;
	proof->deferred_work_idle = true;
	proof->interrupt_state_matches = true;
	return (0);
#else
	struct ahci_hibernate_owner_snapshot after;
	struct hibernate_qstate *qs;
	struct ahci_channel *ch;
	sbintime_t deadline, now, slice;
	uint32_t owned;
	bool admission_closed, done_idle, settle_never;
	int error;

	if (ha == NULL || proof == NULL)
		return (EINVAL);
	if (hibernate_k12_attempt != NULL &&
	    hibernate_k12_attempt != ha)
		return (EIO);
	memset(proof, 0, sizeof(*proof));
	proof->outcome = HIBERNATE_OWNER_ROLLBACK_UNKNOWN;
	qs = &ha->ha_q;
	ch = hibernate_k12_owner.ch;
	owned = qs->qs_stages & HIBERNATE_QS_OWNER_MASK;
	if (owned == 0) {
		proof->outcome = HIBERNATE_OWNER_ROLLBACK_VERIFIED;
		proof->admission_still_closed = !ha->ha_has_quiesce ||
		    ha->ha_has_admission_closed;
		proof->dma_idle = true;
		proof->deferred_work_idle = true;
		proof->interrupt_state_matches = true;
		hibernate_k12_owner.completed_stage_bits = 0;
		hibernate_k12_owner.admission_still_closed =
		    proof->admission_still_closed;
		hibernate_k12_owner.dma_idle = true;
		hibernate_k12_owner.deferred_work_idle = true;
		hibernate_k12_owner.interrupt_state_matches = true;
		hibernate_k12_owner.rollback_valid =
		    proof->admission_still_closed;
		return (proof->admission_still_closed ? 0 : EIO);
	}
	if (ch == NULL)
		return (ENXIO);

	if ((owned & HIBERNATE_QS_ROOT_SUSP) != 0) {
		if (!qs->qs_root_failed) {
			bus_topo_lock();
			error = DEVICE_RESUME(root_bus);
			bus_topo_unlock();
			if (error != 0)
				return (error);
		}
		qs->qs_stages &= ~HIBERNATE_QS_ROOT_SUSP;
		proof->completed_stage_bits |= HIBERNATE_QS_ROOT_SUSP;
	}

	settle_never = false;
#ifdef INVARIANTS
	settle_never = hibernate_k12_inject_once(8);
#endif
	deadline = sbinuptime() + HIBERNATE_Q_SETTLE_SBT;
	mtx_lock(&ch->mtx);
	while (settle_never || !ahci_ch_hibernate_settled_locked(ch)) {
		now = sbinuptime();
		if (now >= deadline) {
			mtx_unlock(&ch->mtx);
			return (ETIMEDOUT);
		}
		slice = MIN(deadline, now + 10 * SBT_1MS);
		error = msleep_sbt(ch, &ch->mtx, PRIBIO, "ahcihib",
		    slice, 0, C_ABSOLUTE);
		if (error != 0 && error != EWOULDBLOCK) {
			mtx_unlock(&ch->mtx);
			return (error);
		}
	}
	if ((owned & HIBERNATE_QS_ARMED) != 0) {
		ahci_ch_hibernate_disarm_locked(ch);
		qs->qs_stages &= ~HIBERNATE_QS_ARMED;
		proof->completed_stage_bits |= HIBERNATE_QS_ARMED;
	}
	mtx_unlock(&ch->mtx);

	/* CAM-global observers stay outside ch->mtx to preserve lock order. */
	admission_closed = ha->ha_has_admission_closed &&
	    xpt_simq_frozen_count(ha->ha_cam_sim) == qs->qs_simq_pre + 1;
	done_idle = xpt_done_queues_idle();

	mtx_lock(&ch->mtx);
	ahci_ch_hibernate_snapshot_locked(ch, &hibernate_k12_owner.before,
	    admission_closed, done_idle, &after);
	mtx_unlock(&ch->mtx);

	proof->admission_still_closed = after.admission_still_closed;
	proof->dma_idle = after.dma_idle;
	proof->deferred_work_idle = after.deferred_work_idle;
	proof->interrupt_state_matches = after.interrupt_state_matches;
	if (proof->completed_stage_bits == owned &&
	    proof->admission_still_closed && proof->dma_idle &&
	    proof->deferred_work_idle && proof->interrupt_state_matches)
		proof->outcome = HIBERNATE_OWNER_ROLLBACK_VERIFIED;
	else
		proof->outcome = HIBERNATE_OWNER_ROLLBACK_UNSAFE;

	hibernate_k12_owner.completed_stage_bits =
	    proof->completed_stage_bits;
	hibernate_k12_owner.admission_still_closed =
	    proof->admission_still_closed;
	hibernate_k12_owner.dma_idle = proof->dma_idle;
	hibernate_k12_owner.deferred_work_idle =
	    proof->deferred_work_idle;
	hibernate_k12_owner.interrupt_state_matches =
	    proof->interrupt_state_matches;
#ifdef INVARIANTS
	if (hibernate_k12_inject_once(6))
		proof->outcome = HIBERNATE_OWNER_ROLLBACK_UNSAFE;
#endif
	hibernate_k12_owner.rollback_valid =
	    proof->outcome == HIBERNATE_OWNER_ROLLBACK_VERIFIED;
	return (hibernate_k12_owner.rollback_valid ? 0 : EIO);
#endif
}

void
hibernate_attempt_cleanup(struct hibernate_attempt *ha)
{
	struct hibernate_owner_rollback_proof proof;
	int error;
#ifdef _KERNEL
	bool k12_active;
#endif

	if (ha == NULL)
		return;
#ifdef _KERNEL
	k12_active = hibernate_k12_attempt != NULL;
#endif

	/* Step 1: admission remains closed if this attempt acquired it. */

	/* Step 2: restart exactly the APs which acknowledged STOP_CPUS. */
#ifdef _KERNEL
	/*
	 * The record is installed only when quiesce starts.  Pre-quiesce
	 * refusals have no K-12 identity or CPU acknowledgement to consume.
	 */
	if (k12_active && hibernate_k12_attempt != ha)
		hibernate_cleanup_terminal("attempt identity");
	if (k12_active && !CPU_EMPTY(&hibernate_k12_cpus.acknowledged)) {
		error = hibernate_restart_cpus(hibernate_k12_cpus.acknowledged);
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

	/* Step 3: roll back the selected owner unconditionally. */
	__builtin_memset(&proof, 0, sizeof(proof));
	proof.outcome = HIBERNATE_OWNER_ROLLBACK_UNKNOWN;
	error = hibernate_selected_owner_rollback(ha, &proof);
	if (error != 0 ||
	    proof.outcome != HIBERNATE_OWNER_ROLLBACK_VERIFIED ||
	    !proof.admission_still_closed || !proof.dma_idle ||
	    !proof.deferred_work_idle || !proof.interrupt_state_matches)
		hibernate_cleanup_terminal("owner rollback");

	/* Step 4: roll back the coordinator while admission remains closed. */
	if (ha->ha_has_quiesce) {
		error = hibernate_quiesce_rollback(ha);
		if (error != 0)
			hibernate_cleanup_terminal("coordinator rollback");
		ha->ha_has_quiesce = false;
	}

	/*
	 * Step 5: restore and verify the BSP IF state captured by quiesce,
	 * then release its scheduler pin.
	 */
	if (ha->ha_q.qs_bsp_valid &&
	    (ha->ha_q.qs_stages & HIBERNATE_QS_BSP) != 0) {
#ifdef _KERNEL
		bool if_mismatch;

		intr_restore(ha->ha_q.qs_rflags);
		if_mismatch = (read_rflags() & PSL_I) !=
		    (ha->ha_q.qs_rflags & PSL_I);
#ifdef INVARIANTS
		if_mismatch |= hibernate_k12_inject_once(5);
#endif
		if (if_mismatch)
			hibernate_cleanup_terminal("BSP IF restore");
		sched_unpin();
#endif
		ha->ha_q.qs_bsp_valid = false;
		ha->ha_q.qs_stages &= ~HIBERNATE_QS_BSP;
	}

	/*
	 * Step 6: reopen admission after the K-12 rollback proof, while
	 * exclusive consumer access still prevents a competing writer.
	 */
	if (ha->ha_has_admission_closed && hibernate_admission_reopen(ha) != 0)
		hibernate_cleanup_terminal("admission reopen");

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
	memset(&hibernate_k12_cpus, 0, sizeof(hibernate_k12_cpus));
	memset(&hibernate_k12_owner, 0, sizeof(hibernate_k12_owner));
	hibernate_k12_attempt = NULL;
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
#ifdef INVARIANTS
	bool inject_after_stop;
#endif

	if (ha == NULL)
		return (EINVAL);

	crc = 0;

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
	if (error == 0)
		error = hibernate_dst_view_build(ha);
	if (error == 0) {
		/*
		 * Claim the K-9 transition arena before validating its tuple
		 * so ha_arena_start/size hold the restore boot's immutable
		 * range, which hibernate_image_validate() cross-checks against
		 * the decoded CB fields.  Cleanup step 7 releases the claim on
		 * any failure.
		 */
		error = hibernate_arena_claim(ha);
		if (error == 0)
			ha->ha_has_arena = true;
	}
	if (error == 0) {
		/*
		 * K23-T08: claim the separately reserved, below-1-MiB K-23
		 * AP park-stub exclusion region alongside the K-9 arena.
		 * hibernate_machdep_prepare()'s phase-1 proofs (verdict item
		 * 4/5) require ha_park_stub_pa to already be populated.
		 */
		error = hibernate_park_stub_claim(ha);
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
	 * MD_PREPARE: K-10 inserts hibernate_machdep_prepare() at this seam.
	 */
	stage = HIB_RESUME_MD_PREPARE;
	hibernate_resume_stage_record(stage);
	error = hibernate_machdep_prepare(ha);
	if (error != 0)
		goto cleanup;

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
#ifdef INVARIANTS
	inject_after_stop = hibernate_k12_inject_once(7);
#endif
	hibernate_resume_stage_record(stage);
#ifdef _KERNEL
	CPU_ZERO(&acknowledged);
	target = all_cpus;
	CPU_CLR(PCPU_GET(cpuid), &target);
#else
	__builtin_memset(&acknowledged, 0, sizeof(acknowledged));
	__builtin_memset(&target, 0, sizeof(target));
#endif
	error = hibernate_stop_cpus(target, &acknowledged);
	if (error != 0) {
#ifndef _KERNEL
		/*
		 * Host test fixture only: it has no K-12 private CPU
		 * record, so the attempt carries the exact subset.  The
		 * kernel path must not touch the attempt after the stop
		 * was issued and consumes hibernate_k12_cpus instead.
		 */
		ha->ha_acknowledged_cpus = acknowledged;
		ha->ha_has_stopped_cpus = false;
#endif
		goto cleanup;
	}
#if defined(_KERNEL) && defined(INVARIANTS)
	if (inject_after_stop) {
		error = EIO;
		goto cleanup;
	}
#endif
	/*
	 * K23-T09 phase-2 seam (K23-T06 arbitration verdict; D040 SS4.6,
	 * SS5, SS7, SS8.2): dispatch ipi_startup()-based AP park and poll
	 * for verified PARK_READY, between hibernate_stop_cpus() having
	 * succeeded and intr_disable()/hibernate_machdep_enter() below.  An
	 * uncommitted-AP failure (phase-1-class) falls through to the
	 * existing goto cleanup, unchanged; a committed AP's failure is
	 * terminal inside hibernate_park_dispatch() itself and never
	 * returns (K23-T02).
	 */
#ifdef _KERNEL
	error = hibernate_park_dispatch(ha, acknowledged);
	if (error != 0)
		goto cleanup;

	(void)intr_disable();
#endif
	hibernate_machdep_enter();

classify_non_pending:
	switch (ha->ha_marker_result.class) {
	case HMC_STALE_CONSUMING:
	case HMC_CONSUMED:
	case HMC_MALFORMED:
		/*
		 * The issue gates this narrow classification clear on K-4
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
	hibernate_refusal_print(stage, error, NULL);
#endif
cleanup_no_refusal:
	hibernate_attempt_cleanup(ha);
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

static uint64_t
hibernate_live_physmem_bytes(void)
{
	return ((uint64_t)physmem * PAGE_SIZE);
}
#else
/* TEST-ONLY deterministic live-platform values for host validation. */
uint64_t hibernate_test_facs_signature;
uint64_t hibernate_test_physmem_bytes;

static uint64_t
hibernate_facs_signature(void)
{
	return (hibernate_test_facs_signature);
}

static uint64_t
hibernate_live_physmem_bytes(void)
{
	return (hibernate_test_physmem_bytes);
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
hibernate_image_validate(struct hibernate_attempt *ha)
{
	const struct hibernate_image *image;
	const struct hibernate_cb *cb;
	vm_paddr_t arena_start, arena_end, start, end;
	bool refuse_la57, refuse_mtrr;
	uint64_t i, count;
	int error;

	if (ha == NULL)
		return (EINVAL);
	image = &ha->ha_image;
	cb = &image->hi_cb;

	/* 1. FACS hardware signature. */
	if (hibernate_facs_signature() != cb->hc_facs_hardware_signature)
		return (EINVAL);

	/* 2. Saved physical-memory size. */
	if (cb->hc_physmem_bytes != hibernate_live_physmem_bytes())
		return (EINVAL);

	/* 3. Arena tuple agreement (K-9). */
	if (cb->hc_arena_start != ha->ha_arena_start ||
	    cb->hc_arena_size != ha->ha_arena_size)
		return (EINVAL);

	/*
	 * 4. Destination union: published K-5 view, checked arithmetic,
	 * strictly increasing non-overlapping, disjoint from the arena.
	 */
	if (!ha->ha_dst_valid || ha->ha_dst_intervals == NULL ||
	    ha->ha_dst_count == 0) {
		return (EINVAL);
	}
	arena_start = ha->ha_arena_start;
	if (__builtin_add_overflow((uint64_t)arena_start, ha->ha_arena_size,
		&end)) {
		return (EOVERFLOW);
	}
	arena_end = end;
	if (!hib_pa_pairs_valid(dump_avail, PHYS_AVAIL_COUNT))
		return (EINVAL);
	count = ha->ha_dst_count;
	for (i = 0; i < count; i++) {
		start = ha->ha_dst_intervals[i * 2];
		end = ha->ha_dst_intervals[i * 2 + 1];
		if (end <= start) {
			return (EINVAL);
		}
		if (i > 0 && start <= ha->ha_dst_intervals[(i - 1) * 2 + 1]) {
			return (EINVAL);
		}
		if (start < arena_end && end > arena_start) {
			return (EINVAL);
		}
		if (!hib_pa_pairs_contains(dump_avail, PHYS_AVAIL_COUNT, start,
			end))
			return (EINVAL);
	}

	/* 5-7. Live CPU/paging + LA57/MTRR refusal via the MD helper. */
	error = hibernate_amd64_cpu_validate(&image->hi_pcb, &refuse_la57,
	    &refuse_mtrr);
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

	/* Structural field validation. */
	if (cb->hc_version != HCB_VERSION)
		return (EINVAL);
	if (cb->hc_encoded_size != HIBERNATE_CB_ENCODED_SIZE)
		return (EINVAL);
	if (cb->hc_page_size != HIB_PAGE_SIZE)
		return (EINVAL);

	/* ABI 1 machine_flags mask is 0: no defined bits. */
	if ((cb->hc_machine_flags & ~HIBERNATE_MACHINE_FLAGS_MASK) != 0)
		return (EINVAL);

	/* Reserved ranges must be zero. */
	if (!is_all_zero(p + HIBERNATE_CB_OFF_RESERVED_0A0,
		HIBERNATE_CB_WIDTH_RESERVED_0A0))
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
	const uint8_t *b;
	struct hibernate_image img;
	uint16_t phnum, i;
	uint64_t phoff, phdr_table_end;
	uint64_t cb_offset, pcb_offset;
	uint64_t cb_aligned, pcb_aligned, payload_aligned, payload_start;
	uint64_t prev_file_end, prev_dest_end, prev_load_file_end;
	uint64_t load_count, cb_count, pcb_count, xsave_count;
	uint64_t load_bytes, load_pages;
	uint64_t first_load_index, last_load_index;
	uint64_t xsave_index, xsave_offset, xsave_length;
	uint64_t tmp;
	int error;

	/* Step 1: validate non-null arguments and minimum ELF header length. */
	if (buf == NULL || out == NULL)
		return (EINVAL);
	if (len < EHDR_SIZE)
		return (EINVAL);

	b = (const uint8_t *)buf;

	/* Step 2: ELF identity and header fields. */
	if (b[EHDR_OFF_EI_MAG0] != ELFMAG0 || b[EHDR_OFF_EI_MAG1] != ELFMAG1 ||
	    b[EHDR_OFF_EI_MAG2] != ELFMAG2 || b[EHDR_OFF_EI_MAG3] != ELFMAG3)
		return (EINVAL);
	if (b[EHDR_OFF_EI_CLASS] != ELFCLASS64)
		return (EINVAL);
	if (b[EHDR_OFF_EI_DATA] != ELFDATA2LSB)
		return (EINVAL);
	if (b[EHDR_OFF_EI_VERSION] != EV_CURRENT)
		return (EINVAL);

	{
		uint16_t e_type, e_machine, e_ehsize, e_phentsize;
		uint32_t e_version;

		e_type = le16dec(b + EHDR_OFF_E_TYPE);
		e_machine = le16dec(b + EHDR_OFF_E_MACHINE);
		e_version = le32dec(b + EHDR_OFF_E_VERSION);
		e_ehsize = le16dec(b + EHDR_OFF_E_EHSIZE);
		e_phentsize = le16dec(b + EHDR_OFF_E_PHENTSIZE);
		phnum = le16dec(b + EHDR_OFF_E_PHNUM);
		phoff = le64dec(b + EHDR_OFF_E_PHOFF);

		if (e_type != ET_FREEBSD_HIBERNATE_IMAGE)
			return (EINVAL);
		if (e_machine != EM_X86_64)
			return (EINVAL);
		if (e_version != EV_CURRENT)
			return (EINVAL);
		if (e_ehsize != EHDR_SIZE)
			return (EINVAL);
		if (e_phentsize != PHDR_SIZE)
			return (EINVAL);
	}

	/* Step 3: phnum range and phdr table bounds. */
	if (phnum < 1 || phnum > HIBERNATE_MAX_PHDRS)
		return (EINVAL);
	if (phoff != EHDR_SIZE)
		return (EINVAL);

	/* checked: phdr_table_end = EHDR_SIZE + phnum * PHDR_SIZE */
	if (__builtin_mul_overflow((uint64_t)phnum, (uint64_t)PHDR_SIZE, &tmp))
		return (EOVERFLOW);
	if (__builtin_add_overflow((uint64_t)EHDR_SIZE, tmp, &phdr_table_end))
		return (EOVERFLOW);
	if (phdr_table_end > len)
		return (EINVAL);
	/* ELF header + phdr table must fit within 50,464 bytes. */
	if (phdr_table_end > 50464)
		return (E2BIG);

	/* Step 4+5: walk phdrs, classify, check monotonicity. */
	cb_count = 0;
	pcb_count = 0;
	xsave_count = 0;
	xsave_index = (uint64_t)-1;
	xsave_offset = 0;
	xsave_length = 0;
	load_count = 0;
	load_bytes = 0;
	load_pages = 0;
	cb_offset = 0;
	pcb_offset = 0;
	prev_file_end = phdr_table_end;
	prev_dest_end = 0;
	prev_load_file_end = 0;
	first_load_index = (uint64_t)-1;
	last_load_index = (uint64_t)-1;

	for (i = 0; i < phnum; i++) {
		const uint8_t *ph;
		uint32_t p_type;
		uint64_t p_offset, p_filesz, p_memsz, p_paddr, seg_end;

		ph = b + phoff + (uint64_t)i * PHDR_SIZE;
		p_type = le32dec(ph + PHDR_OFF_P_TYPE);
		p_offset = le64dec(ph + PHDR_OFF_P_OFFSET);
		p_filesz = le64dec(ph + PHDR_OFF_P_FILESZ);
		p_memsz = le64dec(ph + PHDR_OFF_P_MEMSZ);
		p_paddr = le64dec(ph + PHDR_OFF_P_PADDR);

		/* Closed type set. */
		if (p_type != PT_FREEBSD_HIBERNATE_CB &&
		    p_type != PT_FREEBSD_HIBERNATE_PCB &&
		    p_type != PT_FREEBSD_HIBERNATE_XSAVE && p_type != PT_LOAD)
			return (EINVAL);

		/* Strictly increasing image-relative file offsets. */
		if (p_offset < prev_file_end)
			return (EINVAL);

		/* Checked segment end; metadata must fit within the prefix. */
		if (__builtin_add_overflow(p_offset, p_filesz, &seg_end))
			return (EOVERFLOW);
		if (p_type != PT_LOAD && p_type != PT_FREEBSD_HIBERNATE_XSAVE &&
		    seg_end > len)
			return (EINVAL);

		if (p_type == PT_FREEBSD_HIBERNATE_CB) {
			if (cb_count++ > 0)
				return (EINVAL);
			cb_offset = p_offset;
			if (p_filesz != HIBERNATE_CB_ENCODED_SIZE)
				return (EINVAL);

		} else if (p_type == PT_FREEBSD_HIBERNATE_PCB) {
			if (pcb_count++ > 0)
				return (EINVAL);
			pcb_offset = p_offset;
			if (p_filesz != HIBERNATE_PCB_ENCODED_SIZE)
				return (EINVAL);

		} else if (p_type == PT_FREEBSD_HIBERNATE_XSAVE) {
			if (xsave_count++ > 0)
				return (EINVAL);
			xsave_index = i;
			xsave_offset = p_offset;
			xsave_length = p_filesz;
			if (p_filesz != p_memsz)
				return (EINVAL);
			if (p_paddr != 0)
				return (EINVAL);
			if (p_filesz < HIBERNATE_PCB_XSAVE_MIN)
				return (EINVAL);
			if ((p_offset & 63) != 0)
				return (EINVAL);

		} else {
			/* PT_LOAD */
			if (p_filesz != p_memsz)
				return (EINVAL);
			if (p_filesz == 0)
				return (EINVAL);
			if ((p_paddr & (HIB_PAGE_SIZE - 1)) != 0)
				return (EINVAL);
			if ((p_filesz & (HIB_PAGE_SIZE - 1)) != 0)
				return (EINVAL);

			/* Strictly increasing non-overlapping destinations. */
			if (load_count > 0 && p_paddr < prev_dest_end)
				return (EINVAL);
			if (__builtin_add_overflow(p_paddr, p_filesz,
				&prev_dest_end))
				return (EOVERFLOW);

			/* Strictly increasing non-overlapping file ranges. */
			if (load_count > 0 && p_offset < prev_load_file_end)
				return (EINVAL);
			prev_load_file_end = seg_end;

			if (__builtin_add_overflow(load_bytes, p_filesz,
				&load_bytes))
				return (EOVERFLOW);
			if (__builtin_add_overflow(load_pages,
				p_filesz / HIB_PAGE_SIZE, &load_pages))
				return (EOVERFLOW);

			if (first_load_index == (uint64_t)-1)
				first_load_index = i;
			last_load_index = i;
			load_count++;
		}

		prev_file_end = seg_end;
	}

	/* Require exactly one CB, one PCB, and at least one PT_LOAD. */
	if (cb_count != 1 || pcb_count != 1 || xsave_count != 1 ||
	    load_count < 1)
		return (EINVAL);

	/*
	 * Step 6: derive page-aligned positions for CB, PCB, payload.
	 * Layout: phdr_table_end -> [pad] -> CB(256) -> [pad] ->
	 *         PCB(1024) -> [pad] -> payload.
	 */
	error = align_up_checked(phdr_table_end, HIB_PAGE_SIZE, &cb_aligned);
	if (error != 0)
		return (error);

	if (__builtin_add_overflow(cb_aligned,
		(uint64_t)HIBERNATE_CB_ENCODED_SIZE, &tmp))
		return (EOVERFLOW);
	error = align_up_checked(tmp, HIB_PAGE_SIZE, &pcb_aligned);
	if (error != 0)
		return (error);

	if (__builtin_add_overflow(pcb_aligned,
		(uint64_t)HIBERNATE_PCB_ENCODED_SIZE, &tmp))
		return (EOVERFLOW);
	error = align_up_checked(tmp, HIB_PAGE_SIZE, &payload_aligned);
	if (error != 0)
		return (error);

	payload_start = payload_aligned;

	/* Verify phdr p_offset values match derived positions. */
	if (cb_offset != cb_aligned)
		return (EINVAL);
	if (pcb_offset != pcb_aligned)
		return (EINVAL);

	/* Step 7: metadata bounds. */
	if (payload_start == 0 || payload_start > 64029)
		return (EINVAL);
	if (payload_start > HIBERNATE_META_BUF_MAX)
		return (EINVAL);
	/* buf must be exactly the metadata prefix. */
	if (len != payload_start)
		return (EINVAL);

	/* Step 8: all metadata padding bytes must be zero. */
	/* Padding: phdr_table_end to cb_aligned. */
	if (!is_all_zero(b + phdr_table_end,
		(size_t)(cb_aligned - phdr_table_end)))
		return (EINVAL);

	{
		uint64_t cb_end, pcb_end;

		if (__builtin_add_overflow(cb_aligned,
			(uint64_t)HIBERNATE_CB_ENCODED_SIZE, &cb_end))
			return (EOVERFLOW);
		/* Padding: cb_end to pcb_aligned. */
		if (!is_all_zero(b + cb_end, (size_t)(pcb_aligned - cb_end)))
			return (EINVAL);

		if (__builtin_add_overflow(pcb_aligned,
			(uint64_t)HIBERNATE_PCB_ENCODED_SIZE, &pcb_end))
			return (EOVERFLOW);
		/* Padding: pcb_end to payload_start. */
		if (!is_all_zero(b + pcb_end,
			(size_t)(payload_start - pcb_end)))
			return (EINVAL);
	}

	/* Steps 9-10: decode CB and PCB. */
	__builtin_memset(&img, 0, sizeof(img));

	error = decode_cb(b, cb_aligned, &img.hi_cb);
	if (error != 0)
		return (error);

	error = decode_pcb(b, pcb_aligned, &img.hi_pcb);
	if (error != 0)
		return (error);

	/* Cross-validate CB duplicated fields. */
	if (img.hi_cb.hc_payload_start != payload_start)
		return (EINVAL);
	if (img.hi_cb.hc_elf_phnum != phnum)
		return (EINVAL);
	if (img.hi_cb.hc_image_length < payload_start)
		return (EINVAL);
	if (img.hi_cb.hc_metadata_length != payload_start)
		return (EINVAL);
	if (img.hi_cb.hc_metadata_length > 64029)
		return (EINVAL);
	if (img.hi_cb.hc_saved_pcb_size != HIBERNATE_PCB_ENCODED_SIZE)
		return (EINVAL);
	if (img.hi_cb.hc_saved_pcb_offset != pcb_aligned)
		return (EINVAL);
	if (img.hi_cb.hc_destination_bytes != load_bytes)
		return (EINVAL);
	if (img.hi_cb.hc_destination_pages != load_pages)
		return (EINVAL);

	/*
	 * Step 11: verify PT_LOAD file ranges lie within image and
	 * start at or after payload_start.
	 */
	for (i = 0; i < phnum; i++) {
		const uint8_t *ph;
		uint32_t p_type;
		uint64_t p_offset, p_filesz, seg_end;

		ph = b + phoff + (uint64_t)i * PHDR_SIZE;
		p_type = le32dec(ph + PHDR_OFF_P_TYPE);
		if (p_type != PT_LOAD)
			continue;

		p_offset = le64dec(ph + PHDR_OFF_P_OFFSET);
		p_filesz = le64dec(ph + PHDR_OFF_P_FILESZ);

		if (p_offset < payload_start)
			return (EINVAL);

		if (__builtin_add_overflow(p_offset, p_filesz, &seg_end))
			return (EOVERFLOW);
		if (seg_end > img.hi_cb.hc_image_length)
			return (EINVAL);
	}

	/*
	 * Step 11b: verify the sole XSAVE payload object's placement and
	 * cross-check it against the decoded PCB descriptor.
	 */
	{
		uint64_t xsave_end;

		if (xsave_offset < payload_start)
			return (EINVAL);
		if (__builtin_add_overflow(xsave_offset, xsave_length,
			&xsave_end))
			return (EOVERFLOW);
		if (xsave_end > img.hi_cb.hc_image_length)
			return (EINVAL);
		if (img.hi_pcb.hp_xsave_offset != xsave_offset)
			return (EINVAL);
		if (img.hi_pcb.hp_xsave_length != xsave_length)
			return (EINVAL);
		if (img.hi_pcb.hp_xsave_enabled_mask != img.hi_pcb.hp_xcr0)
			return (EINVAL);
	}

	/* Step 12: ABI-fixed arithmetic bounds. */
	/* destination_bytes == destination_pages * PAGE_SIZE (checked). */
	if (__builtin_mul_overflow(img.hi_cb.hc_destination_pages,
		(uint64_t)HIB_PAGE_SIZE, &tmp))
		return (EOVERFLOW);
	if (img.hi_cb.hc_destination_bytes != tmp)
		return (EINVAL);

	/* Step 13: publish decoded image atomically. */
	img.hi_prefix = b;
	img.hi_prefix_length = len;
	img.hi_phnum = phnum;
	img.hi_load_count = (uint32_t)load_count;
	img.hi_cb_count = 1;
	img.hi_pcb_count = 1;
	img.hi_cb_offset = cb_aligned;
	img.hi_pcb_offset = pcb_aligned;
	img.hi_payload_start = payload_start;
	img.hi_image_length = img.hi_cb.hc_image_length;
	img.hi_destination_pages = img.hi_cb.hc_destination_pages;
	img.hi_destination_bytes = img.hi_cb.hc_destination_bytes;
	img.hi_source_vector_bytes = img.hi_cb.hc_source_vector_bytes;

	/*
	 * CRC virtual-zero interval: the 8 bytes of hc_crc32c at
	 * cb_aligned + HIBERNATE_CB_OFF_CRC32C.
	 */
	img.hi_crc_zero_offset = cb_aligned + HIBERNATE_CB_OFF_CRC32C;
	img.hi_crc_zero_length = HIBERNATE_CB_WIDTH_CRC32C;

	if (first_load_index != (uint64_t)-1)
		img.hi_first_load_index = (uint32_t)first_load_index;
	if (last_load_index != (uint64_t)-1)
		img.hi_last_load_index = (uint32_t)last_load_index;
	if (xsave_index != (uint64_t)-1)
		img.hi_xsave_index = (uint32_t)xsave_index;
	img.hi_xsave_offset = xsave_offset;
	img.hi_xsave_length = xsave_length;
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
		 * Find the next file-backed stored payload object.  Both
		 * PT_LOAD and the sole PT_FREEBSD_HIBERNATE_XSAVE object
		 * are emitted as HIIC_STORED in file-offset order; the
		 * metadata CB/PCB objects live before payload_start and
		 * are already covered by the metadata phase.
		 */
		while (idx < phnum) {
			ph = b + EHDR_SIZE + (uint64_t)idx * PHDR_SIZE;
			p_type = le32dec(ph + PHDR_OFF_P_TYPE);
			if ((p_type == PT_LOAD ||
			    p_type == PT_FREEBSD_HIBERNATE_XSAVE) &&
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

		/* Gap before this PT_LOAD (encoded zero gap). */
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

		/* Emit the PT_LOAD stored interval. */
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

#ifdef _KERNEL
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
	    ws->hww_runs == NULL || ws->hww_free_scratch == NULL ||
	    ws->hww_destination_intervals == NULL ||
	    ws->hww_xsave_terminal == NULL || ws->hww_io_buffer == NULL)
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

void
hibernate_snapshot_reset(void)
{
	struct hibernate_snapshot_ctx *c;

	c = hibernate_snapshot_current;
	if (c == NULL)
		return;
	hibernate_barrier_retract_attempt();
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
 * Build and verify the writer plan over dump_avail[] without allocating.
 *
 * TEMPORARY DUPLICATE: this reimplements the lean assembly that the static
 * hibernate_writer_plan_live() performs in kern_dump.c, minus its printf()
 * (the snapshot section must not print; the offending segment stays in
 * ha_dump_subset_*) and with the PCB and XSAVE taken from susppcbs[0].
 * hibernate_writer_plan_live() and its only caller are deleted by #49/#50;
 * this function is then the sole implementation.  Deletion owner of the old
 * kern_dump.c copy: #49/#50.
 *
 * The PCB must be captured before assembly because the encoded prefix
 * carries it.  The XSAVE bytes come from susppcbs[0]->sp_fpususpend; the
 * live collect only validates XCR0 and derives the exact extent.
 */
static int
hibernate_snapshot_plan(struct hibernate_snapshot_ctx *c, uint64_t *dp)
{
	struct hibernate_xsave_terminal terminal;
	struct hibernate_writer_workspace *ws;
	struct hibernate_attempt *ha;
	struct vm_phys_reservation *res;
	struct hibernate_save_pcb *hpcb;
	struct hibernate_writer_plan *plan;
	struct hibernate_pcb *p;
	struct pcb *pcb;
	uint64_t destination_pages, image_length, payload_start, xsave_end;
	size_t run_count, i;
	register_t cr0;
	int error;

	ha = c->hsc_ha;
	res = c->hsc_res;
	ws = c->hsc_ws;
	hpcb = c->hsc_hpcb;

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
	memcpy(ws->hww_xsave, susppcbs[0]->sp_fpususpend, terminal.hxt_length);
	*ws->hww_xsave_terminal = terminal;

	error = hibernate_amd64_pcb_populate(hpcb, &terminal, &ws->hww_pcb);
	if (error != 0)
		return (error);
	/*
	 * Populate reads live descriptor tables and MSRs; the contract takes
	 * them from the saved context.  PAT, XCR0 and RFLAGS stay live.
	 */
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

	error = hibernate_writer_runs_build(ha, res, ws->hww_free_scratch,
	    ws->hww_free_scratch_capacity, 0, NULL, 0, &run_count);
	if (error != 0)
		return (error);
	if (run_count == 0 || run_count > ws->hww_runs_capacity ||
	    run_count > ws->hww_destination_capacity)
		return (E2BIG);

	error = hibernate_writer_payload_start(run_count, &payload_start);
	if (error != 0)
		return (error);
	p->hp_xsave_offset = payload_start;
	if (__builtin_add_overflow(payload_start, terminal.hxt_length,
		&xsave_end))
		return (EOVERFLOW);

	error = hibernate_writer_runs_build(ha, res, ws->hww_free_scratch,
	    ws->hww_free_scratch_capacity, xsave_end, ws->hww_runs,
	    ws->hww_runs_capacity, &run_count);
	if (error != 0)
		return (error);

	destination_pages = 0;
	for (i = 0; i < run_count; i++) {
		if (__builtin_add_overflow(destination_pages,
			ws->hww_runs[i].hwr_length / HIB_PAGE_SIZE,
			&destination_pages))
			return (EOVERFLOW);
		ws->hww_destination_intervals[i * 2] =
		    ws->hww_runs[i].hwr_destination;
		ws->hww_destination_intervals[i * 2 + 1] =
		    ws->hww_runs[i].hwr_destination +
		    ws->hww_runs[i].hwr_length;
	}
	if (__builtin_add_overflow(ws->hww_runs[run_count - 1].hwr_file_offset,
		ws->hww_runs[run_count - 1].hwr_length, &image_length))
		return (EOVERFLOW);

	bzero(&ws->hww_cb, sizeof(ws->hww_cb));
	ws->hww_cb.hc_magic = HIBERNATE_MARKER_MAGIC;
	ws->hww_cb.hc_version = HCB_VERSION;
	ws->hww_cb.hc_encoded_size = HIBERNATE_CB_ENCODED_SIZE;
	ws->hww_cb.hc_page_size = HIB_PAGE_SIZE;
	ws->hww_cb.hc_physmem_bytes = (uint64_t)physmem * PAGE_SIZE;
	ws->hww_cb.hc_image_length = image_length;
	ws->hww_cb.hc_source_vector_bytes = destination_pages *
	    sizeof(uint64_t);
	ws->hww_cb.hc_arena_start = ha->ha_arena_start;
	ws->hww_cb.hc_arena_size = ha->ha_arena_size;
	ws->hww_cb.hc_facs_hardware_signature =
	    c->hsc_hcb->hc_hardware_signature;
	ws->hww_cb.hc_restore_footprint_pages = hibernate_footprint_effective();
	ws->hww_cb.hc_copy_list_bound = destination_pages;

	plan = &ws->hww_plan;
	bzero(plan, sizeof(*plan));
	plan->hwp_prefix = ws->hww_prefix;
	plan->hwp_prefix_capacity = ws->hww_prefix_capacity;
	plan->hwp_runs = ws->hww_runs;
	plan->hwp_run_count = run_count;
	error = hibernate_writer_plan_assemble(plan, &ws->hww_cb, &ws->hww_pcb);
	if (error != 0)
		return (error);
	if (plan->hwp_image.hi_destination_pages != destination_pages)
		return (EINVAL);

	ha->ha_dst_intervals = ws->hww_destination_intervals;
	ha->ha_dst_count = run_count;
	atomic_thread_fence_rel();
	ha->ha_dst_valid = true;
	error = hibernate_writer_runs_verify(ha, res, ws->hww_free_scratch,
	    ws->hww_free_scratch_capacity);
	if (error != 0)
		return (error);

	*dp = plan->hwp_image.hi_destination_pages;
	return (0);
}

/*
 * Capacity inputs: D is the assembled plan's exact destination page count;
 * arena_pages is the real published arena, page aligned and checked.  The
 * reservation must also hold at least D pages to receive the copy.
 */
static int
hibernate_snapshot_capacity(struct hibernate_snapshot_ctx *c, uint64_t d)
{
	struct hibernate_capacity_budget budget;
	struct hibernate_capacity_result result;
	uint64_t arena_bytes;
	int error;

	arena_bytes = c->hsc_ha->ha_arena_size;
	if (arena_bytes == 0 || (arena_bytes & PAGE_MASK) != 0)
		return (EINVAL);
	budget.physmem_pages = (uint64_t)physmem;
	budget.arena_pages = arena_bytes >> PAGE_SHIFT;
	budget.destination_union_pages = d;
	budget.restore_kernel_footprint_budget = (uint64_t)
	    hibernate_footprint_effective();
	error = hibernate_capacity_check(&budget, &result);
	KFAIL_POINT_ERROR(DEBUG_FP, hibernate_save_capacity, error);
	if (error != 0)
		return (error);
	if (c->hsc_res->vr_count < d)
		return (ENOMEM);
	return (0);
}

/*
 * Snapshot at the S3 sleep point: CPU 0, interrupts off, APs suspended.
 *
 * Nothing below the reserve call allocates, prints, performs I/O or takes a
 * lock; the reserve trylocks are released before it returns.  Everything
 * the copy needs is validated first, so the copy loop only writes the
 * reservation pages and its own stack.  On any error before the copy the
 * partial reservation stays recorded for hibernate_snapshot_release().
 */
int
hibernate_snapshot_copy(void)
{
	struct hibernate_snapshot_ctx *c;
	struct hibernate_writer_workspace *ws;
	struct vm_phys_reservation *res;
	const struct hibernate_writer_run *run;
	uint64_t d, npages, j, k;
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
	d = 0;
	k = 0;

	hibernate_barrier_publish_attempt(c->hsc_ha);
	error = vm_phys_hibernate_reserve_all(c->hsc_ha, res,
	    HIB_RESERVE_TRYLOCK);
	if (error != 0)
		goto done;
	error = hibernate_snapshot_plan(c, &d);
	if (error != 0)
		goto done;
	error = hibernate_snapshot_capacity(c, d);
	if (error != 0)
		goto done;

	/* Prove every source and destination page is in the direct map. */
	npages = 0;
	for (i = 0; i < ws->hww_plan.hwp_run_count; i++) {
		run = &ws->hww_runs[i];
		if ((run->hwr_destination & PAGE_MASK) != 0 ||
		    (run->hwr_length & PAGE_MASK) != 0 ||
		    run->hwr_length == 0 ||
		    !PHYS_IN_DMAP(run->hwr_destination + run->hwr_length - 1)) {
			error = EFAULT;
			goto done;
		}
		npages += run->hwr_length >> PAGE_SHIFT;
	}
	if (npages != d || d > res->vr_count) {
		error = EINVAL;
		goto done;
	}
	for (j = 0; j < d; j++) {
		if (!PHYS_IN_DMAP(VM_PAGE_TO_PHYS(res->vr_pages[j].vrp_page) +
			PAGE_SIZE - 1)) {
			error = EFAULT;
			goto done;
		}
	}

	/* Copy: the k-th page of D, in run order, to the k-th record. */
	for (i = 0; i < ws->hww_plan.hwp_run_count; i++) {
		run = &ws->hww_runs[i];
		npages = run->hwr_length >> PAGE_SHIFT;
		for (j = 0; j < npages; j++, k++)
			memcpy(PHYS_TO_DMAP(
				   VM_PAGE_TO_PHYS(res->vr_pages[k].vrp_page)),
			    PHYS_TO_DMAP(
				run->hwr_destination + (j << PAGE_SHIFT)),
			    PAGE_SIZE);
	}

done:
	/* Results go to the save state only now, so they are not imaged. */
	c->hsc_stats.hss_reserved = res->vr_count;
	c->hsc_stats.hss_destination = d;
	c->hsc_stats.hss_copied = (error == 0) ? k : 0;
	c->hsc_stats.hss_error = error;
	return (error);
}

/*
 * Runs immediately after intr_restore().  No printing, no ACPI, no I/O.
 * A nonzero sleep_result is the resumed kernel (#59); it is not handled
 * here and nothing is touched.
 */
int
hibernate_snapshot_release(int sleep_result)
{
	struct hibernate_snapshot_ctx *c;
	struct vm_phys_reservation *res;
	u_long d;

	c = hibernate_snapshot_current;
	if (c == NULL)
		return (ENXIO);
	if (sleep_result != 0)
		return (EINVAL);
	res = c->hsc_res;
	if (!c->hsc_attempted) {
		/* The sleep point was never reached; nothing is recorded. */
		vm_phys_hibernate_release(res);
		return (ENXIO);
	}
	d = c->hsc_stats.hss_destination;
	if (c->hsc_stats.hss_error == 0 && c->hsc_stats.hss_copied == d &&
	    res->vr_count >= d) {
		vm_phys_hibernate_release_tail(res, d);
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
 * record is k0.  The copy pages are not physically contiguous.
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
	const struct hibernate_writer_run *run;
	uint64_t end, object_end, k;
	size_t i;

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

	k = 0;
	for (i = 0; i < ws->hww_plan.hwp_run_count; i++) {
		run = &ws->hww_runs[i];
		if (__builtin_add_overflow(run->hwr_file_offset,
			run->hwr_length, &object_end))
			return (EOVERFLOW);
		if (file_offset >= run->hwr_file_offset && end <= object_end)
			return (hibernate_snapshot_append_pages(s, k,
			    file_offset - run->hwr_file_offset, length, crc));
		k += run->hwr_length >> PAGE_SHIFT;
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

/*
 * Rewrite the eight-byte hc_crc32c field: the CRC in the low four bytes,
 * the upper four zero.  The block holding it is rewritten in place; the
 * durability flush that follows is owned by hibernate_commit_pending().
 */
static int
hibernate_snapshot_rewrite_crc(void *arg, uint64_t crc_offset,
    uint32_t final_crc)
{
	struct hibernate_snapshot_stream *s;
	size_t within;
	off_t off;
	int error;

	s = arg;
	if (!s->hws_crc_valid) {
		error = hibernate_snapshot_flush_final(s);
		if (error != 0)
			return (error);
	}
	if (!s->hws_crc_valid || crc_offset < s->hws_crc_block_file_offset ||
	    crc_offset - s->hws_crc_block_file_offset + sizeof(uint64_t) >
		s->hws_crc_block_len)
		return (EINVAL);
	within = (size_t)(crc_offset - s->hws_crc_block_file_offset);
	le64enc(s->hws_crc_block + within, (uint64_t)final_crc);
	s->hws_ws->hww_crc32c = final_crc;
	s->hws_pending->hm_crc32c = final_crc;
	error = hibernate_snapshot_io_offset(s, s->hws_crc_block_file_offset,
	    s->hws_crc_block_len, &off);
	if (error != 0)
		return (error);
	return (g_write_data(s->hws_ha->ha_cp, off, s->hws_crc_block,
	    s->hws_crc_block_len));
}

static int
hibernate_snapshot_write_image(void *arg)
{
	struct hibernate_snapshot_stream *s;
	struct hibernate_writer_workspace *ws;
	int error;

	s = arg;
	ws = s->hws_ws;
	error = hibernate_writer_plan_stream(&ws->hww_plan,
	    hibernate_snapshot_write_stored, hibernate_snapshot_write_zero,
	    hibernate_snapshot_rewrite_crc, s);
	if (error != 0)
		return (error);
	error = hibernate_snapshot_flush_final(s);
	if (error != 0)
		return (error);
	if (s->hws_block_used != 0 ||
	    s->hws_cursor != ws->hww_plan.hwp_image.hi_image_length)
		return (EINVAL);
	return (0);
}

/*
 * Write the retained copy through the exclusive consumer, after the thaw and
 * before the final suspend.  hibernate_commit_pending() owns the durability
 * order.  The copy pages are released on every path once streaming starts;
 * the exclusive access is left to the caller.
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
	if (!c->hsc_attempted || c->hsc_stats.hss_error != 0 ||
	    c->hsc_stats.hss_copied != c->hsc_stats.hss_destination ||
	    c->hsc_res->vr_count != c->hsc_stats.hss_destination)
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

	t0 = sbinuptime();
	committed = false;
	error = hibernate_commit_pending(ha, hibernate_snapshot_write_image,
	    &stream, &pending, &committed);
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
	hcb = malloc(hcb_size_spec(0), M_TEMP, M_WAITOK | M_ZERO);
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
#endif /* _KERNEL */
