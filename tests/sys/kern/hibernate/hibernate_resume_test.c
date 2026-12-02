/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Lewis Lakerink
 */

/*
 * Production-source host tests for the K-7 resume coordinator, ownership
 * unwind, temporary stage bodies, and portable live-image validation.
 */

#include <sys/param.h>
#include <sys/errno.h>
#include <sys/hibernate.h>

#include <atf-c.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define	RESUME_MEDIA_SIZE	(HIBERNATE_METADATA_SIZE + DEV_BSIZE)
#define	RESUME_MAX_EVENTS	16
#define	VALID_FACS		UINT64_C(0x12345678)
#define	VALID_PHYSMEM		UINT64_C(0x40000000)
#define	VALID_ARENA_START	UINT64_C(0x100000)
#define	VALID_ARENA_SIZE	UINT64_C(0x200000)

/*
 * TEST-ONLY seams are declared by hibernate_compat.h and hibernate.h, which
 * are included for both this translation unit and production
 * kern_hibernate.c.
 */

struct resume_mock {
	uint8_t sector[DEV_BSIZE];
	char events[RESUME_MAX_EVENTS + 1];
	unsigned int event_count;
	unsigned int reads;
	unsigned int writes;
	unsigned int flushes;
	unsigned int provider_releases;
	unsigned int quiesce_rollbacks;
	unsigned int restarts;
	unsigned int owner_rollbacks;
	enum hibernate_marker_owned ownership_at_write;
};

struct resume_fixture {
	struct resume_mock mock;
	struct dumperinfo di;
	struct hibernate_attempt ha;
};

static struct resume_fixture *active_fixture;
static int cleanup_failure;

static int
platform_check_refuses(const char **reason)
{
	static const char refusal_reason[] = "test platform refusal";

	*reason = refusal_reason;
	return (EOPNOTSUPP);
}

static void
record_event(struct resume_mock *mock, char event)
{

	ATF_REQUIRE(mock->event_count < RESUME_MAX_EVENTS);
	mock->events[mock->event_count++] = event;
	mock->events[mock->event_count] = '\0';
}

static int
mock_read(void *arg, void *buf, off_t offset, size_t length)
{
	struct resume_mock *mock;

	mock = arg;
	record_event(mock, 'R');
	mock->reads++;
	if (offset != 0 || length != DEV_BSIZE)
		return (EINVAL);
	memcpy(buf, mock->sector, DEV_BSIZE);
	return (0);
}

static int
mock_write(void *arg, void *buf, off_t offset, size_t length)
{
	struct resume_mock *mock;

	mock = arg;
	record_event(mock, 'W');
	mock->writes++;
	mock->ownership_at_write = active_fixture->ha.ha_marker_owned;
	if (offset != 0 || length != DEV_BSIZE)
		return (EINVAL);
	if (cleanup_failure == 6)
		return (EIO);
	memcpy(mock->sector, buf, DEV_BSIZE);
	return (0);
}

static int
mock_flush(struct dumperinfo *di)
{
	struct resume_mock *mock;

	mock = di->priv;
	record_event(mock, 'F');
	mock->flushes++;
	return (0);
}

/*
 * Consumer-arm adapters: K-8's hibernate_image_rel_offset() now requires
 * ha_cp != NULL (the F4 contract; design section 6.2), so every fixture
 * here binds a non-NULL sentinel consumer alongside ha_dumper.  These
 * adapters forward to the exact same mock_read/mock_write/mock_flush
 * functions the dumper arm uses, so every existing event-string and
 * side-effect assertion in this file is unaffected by the backend
 * selection (binding io_offset and media bounds are kept numerically
 * identical to the dumper arm: ha_cp_base == 0 == ha_marker_offset,
 * ha_provider_size == RESUME_MEDIA_SIZE == di.mediasize).
 */
static int
resume_consumer_read(struct hibernate_attempt *ha, off_t offset, void *buf,
    size_t length)
{
	return (mock_read(ha->ha_dumper->priv, buf, offset, length));
}

static int
resume_consumer_write(struct hibernate_attempt *ha, off_t offset, void *buf,
    size_t length)
{
	return (mock_write(ha->ha_dumper->priv, buf, offset, length));
}

static int
resume_consumer_flush(struct hibernate_attempt *ha)
{
	return (mock_flush(ha->ha_dumper));
}

static void
fixture_init(struct resume_fixture *f)
{
	static int resume_consumer_token;

	memset(f, 0, sizeof(*f));
	f->di.dumper = mock_write;
	f->di.dumper_read = mock_read;
	f->di.dumper_flush = mock_flush;
	f->di.priv = &f->mock;
	f->di.blocksize = DEV_BSIZE;
	f->di.mediasize = RESUME_MEDIA_SIZE;
	f->ha = (struct hibernate_attempt)HIBERNATE_ATTEMPT_INIT;
	f->ha.ha_dumper = &f->di;
	f->ha.ha_cp = (struct g_consumer *)&resume_consumer_token;
	f->ha.ha_cp_base = 0;
	f->ha.ha_marker_offset = 0;
	f->ha.ha_provider_size = RESUME_MEDIA_SIZE;
	hibernate_test_consumer_read_fn = resume_consumer_read;
	hibernate_test_consumer_write_fn = resume_consumer_write;
	hibernate_test_consumer_flush_fn = resume_consumer_flush;
	active_fixture = f;
}

static int
probe_pending(struct hibernate_attempt *ha)
{

	ha->ha_marker_result.class = HMC_PENDING;
	ha->ha_marker_result.error = 0;
	ha->ha_marker_result.marker.hm_magic = HIBERNATE_MARKER_MAGIC;
	ha->ha_marker_result.marker.hm_version = HIBERNATE_MARKER_VERSION;
	ha->ha_marker_result.marker.hm_state = HIBERNATE_MARKER_STATE_PENDING;
	ha->ha_marker_result.marker.hm_image_offset = HIBERNATE_METADATA_SIZE;
	ha->ha_marker_result.marker.hm_image_length = DEV_BSIZE;
	return (0);
}

static int
probe_absent(struct hibernate_attempt *ha)
{

	ha->ha_marker_result.class = HMC_ABSENT;
	ha->ha_marker_result.error = 0;
	return (0);
}

static int
probe_io_error(struct hibernate_attempt *ha)
{

	ha->ha_marker_result.class = HMC_IO_ERROR;
	ha->ha_marker_result.error = EIO;
	return (EIO);
}

static int
probe_class(struct hibernate_attempt *ha, enum hibernate_marker_class cls)
{

	ha->ha_marker_result.class = cls;
	ha->ha_marker_result.error = 0;
	ha->ha_marker_result.marker.hm_magic = HIBERNATE_MARKER_MAGIC;
	ha->ha_marker_result.marker.hm_version = HIBERNATE_MARKER_VERSION;
	ha->ha_marker_result.marker.hm_state = HIBERNATE_MARKER_STATE_CONSUMING;
	ha->ha_marker_result.marker.hm_image_offset = HIBERNATE_METADATA_SIZE;
	ha->ha_marker_result.marker.hm_image_length = DEV_BSIZE;
	return (0);
}

static int
probe_stale(struct hibernate_attempt *ha)
{
	return (probe_class(ha, HMC_STALE_CONSUMING));
}

static int
probe_consumed(struct hibernate_attempt *ha)
{
	return (probe_class(ha, HMC_CONSUMED));
}

static int
probe_malformed(struct hibernate_attempt *ha)
{
	return (probe_class(ha, HMC_MALFORMED));
}

static void
provider_release(struct hibernate_attempt *ha)
{
	record_event(&active_fixture->mock, 'P');
	active_fixture->mock.provider_releases++;
	ha->ha_has_provider = false;
	ha->ha_has_extent = false;
	ha->ha_has_root_hold = false;
}

static int
admission_reopen(struct hibernate_attempt *ha)
{
	record_event(&active_fixture->mock, 'A');
	if (cleanup_failure == 5)
		return (EIO);
	ha->ha_has_admission_closed = false;
	return (0);
}

/*
 * The resolved quiesce rollback seam models DEVICE_RESUME(root_bus).
 */
static int
device_resume(struct hibernate_attempt *ha)
{
	record_event(&active_fixture->mock, 'D');
	active_fixture->mock.quiesce_rollbacks++;
	(void)ha;
	return (cleanup_failure == 3 ? EIO : 0);
}

static int
restart_cpus(cpuset_t acknowledged)
{
	record_event(&active_fixture->mock, 'C');
	active_fixture->mock.restarts++;
	(void)acknowledged;
	return (cleanup_failure == 4 ? EIO : 0);
}

static int
owner_rollback(struct hibernate_attempt *ha,
    struct hibernate_owner_rollback_proof *proof)
{

	active_fixture->mock.owner_rollbacks++;
	(void)ha;
	hibernate_test_proof_fill(proof, 0, 0, 0xf);
	if (cleanup_failure == 2)
		hibernate_test_proof_fill(proof, 1, 0, 0xf);
	return (cleanup_failure == 1 ? EIO : 0);
}

static int
cpu_validate(const struct hibernate_pcb *pcb, bool *refuse_la57,
    bool *refuse_mtrr)
{

	(void)pcb;
	*refuse_la57 = false;
	*refuse_mtrr = false;
	return (0);
}

static void
install_cleanup_seams(void)
{

	hibernate_test_provider_release_fn = provider_release;
	hibernate_test_admission_reopen_fn = admission_reopen;
	hibernate_test_quiesce_rollback_fn = device_resume;
	hibernate_test_restart_cpus_fn = restart_cpus;
	hibernate_test_owner_rollback_fn = owner_rollback;
}

static void
reset_seams(void)
{

	hibernate_test_probe_fn = NULL;
	hibernate_test_provider_release_fn = NULL;
	hibernate_test_admission_reopen_fn = NULL;
	hibernate_test_quiesce_rollback_fn = NULL;
	hibernate_test_restart_cpus_fn = NULL;
	hibernate_test_owner_rollback_fn = NULL;
}

ATF_TC_WITHOUT_HEAD(coordinator_order_and_marker_ownership);
ATF_TC_BODY(coordinator_order_and_marker_ownership, tc)
{
	struct resume_fixture f;

	fixture_init(&f);
	install_cleanup_seams();
	hibernate_test_probe_fn = probe_pending;
	/*
	 * K-8's hibernate_meta_read() requires ha_has_provider before
	 * issuing any read; with no hibernate_test_provider_read_fn
	 * installed, hibernate_stage_read() still reaches exactly
	 * ENOTSUP (design 035 SS1.5's default-seam expectation), so this
	 * coordinator test's READ_METADATA-stop expectation is unchanged.
	 */
	f.ha.ha_has_provider = true;

	ATF_CHECK_EQ(ENOTSUP, hibernate_resume_attempt(&f.ha));
	ATF_CHECK_EQ(2U, hibernate_resume_stage_log_length);
	ATF_CHECK_EQ(HIB_RESUME_PROBE, hibernate_resume_stage_log[0]);
	ATF_CHECK_EQ(HIB_RESUME_READ_METADATA,
	    hibernate_resume_stage_log[1]);
	ATF_CHECK_EQ(HM_OWNED_PENDING, f.mock.ownership_at_write);
	ATF_CHECK_EQ(HM_OWNED_NONE, f.ha.ha_marker_owned);
	ATF_CHECK_STREQ("RWFP", f.mock.events);
	ATF_CHECK_EQ(1U, f.mock.writes);
	ATF_CHECK_EQ(1U, f.mock.flushes);
	ATF_CHECK_EQ(0U, f.mock.owner_rollbacks);

	fixture_init(&f);
	install_cleanup_seams();
	hibernate_test_probe_fn = probe_absent;
	ATF_CHECK_EQ(ENOENT, hibernate_resume_attempt(&f.ha));
	ATF_CHECK_EQ(HM_OWNED_NONE, f.ha.ha_marker_owned);
	ATF_CHECK_EQ(0U, f.mock.writes);
	ATF_CHECK_EQ(0U, f.mock.flushes);

	fixture_init(&f);
	install_cleanup_seams();
	hibernate_test_probe_fn = probe_io_error;
	ATF_CHECK_EQ(EIO, hibernate_resume_attempt(&f.ha));
	ATF_CHECK_EQ(HM_OWNED_NONE, f.ha.ha_marker_owned);
	ATF_CHECK_EQ(0U, f.mock.writes);
	ATF_CHECK_EQ(0U, f.mock.flushes);

	/*
	 * Non-PENDING, non-ABSENT classes are the coordinator's sole
	 * responsibility: with the exact provider held it must clear and
	 * flush the marker exactly once, even without an image extent
	 * (a malformed marker has no known extent).
	 */
	fixture_init(&f);
	install_cleanup_seams();
	f.ha.ha_has_provider = true;
	hibernate_test_probe_fn = probe_stale;
	ATF_CHECK_EQ(ENOENT, hibernate_resume_attempt(&f.ha));
	ATF_CHECK_EQ(1U, f.mock.writes);
	ATF_CHECK_EQ(1U, f.mock.flushes);

	fixture_init(&f);
	install_cleanup_seams();
	f.ha.ha_has_provider = true;
	hibernate_test_probe_fn = probe_consumed;
	ATF_CHECK_EQ(ENOENT, hibernate_resume_attempt(&f.ha));
	ATF_CHECK_EQ(1U, f.mock.writes);
	ATF_CHECK_EQ(1U, f.mock.flushes);

	fixture_init(&f);
	install_cleanup_seams();
	f.ha.ha_has_provider = true;
	hibernate_test_probe_fn = probe_malformed;
	ATF_CHECK_EQ(ENOENT, hibernate_resume_attempt(&f.ha));
	ATF_CHECK_EQ(1U, f.mock.writes);
	ATF_CHECK_EQ(1U, f.mock.flushes);

	/* Without a held provider there is no safe clear. */
	fixture_init(&f);
	install_cleanup_seams();
	hibernate_test_probe_fn = probe_stale;
	ATF_CHECK_EQ(ENOENT, hibernate_resume_attempt(&f.ha));
	ATF_CHECK_EQ(0U, f.mock.writes);
	ATF_CHECK_EQ(0U, f.mock.flushes);
	reset_seams();
}

static void
set_cleanup_prefix(struct hibernate_attempt *ha, unsigned int prefix)
{

	ha->ha_has_root_hold = prefix >= 1;
	ha->ha_has_provider = prefix >= 2;
	ha->ha_has_extent = prefix >= 3;
	ha->ha_has_metadata = prefix >= 4;
	ha->ha_has_safe_pages = prefix >= 5;
	ha->ha_has_arena = prefix >= 6;
	ha->ha_has_admission_closed = prefix >= 7;
	ha->ha_has_quiesce = prefix >= 8;
	ha->ha_has_stopped_cpus = prefix >= 9;
}

static void
check_flags_clear(const struct hibernate_attempt *ha)
{

	ATF_CHECK(!ha->ha_has_root_hold);
	ATF_CHECK(!ha->ha_has_provider);
	ATF_CHECK(!ha->ha_has_extent);
	ATF_CHECK(!ha->ha_has_metadata);
	ATF_CHECK(!ha->ha_has_safe_pages);
	ATF_CHECK(!ha->ha_has_arena);
	ATF_CHECK(!ha->ha_has_admission_closed);
	ATF_CHECK(!ha->ha_has_quiesce);
	ATF_CHECK(!ha->ha_has_stopped_cpus);
}

ATF_TC_WITHOUT_HEAD(cleanup_idempotence);
ATF_TC_BODY(cleanup_idempotence, tc)
{
	struct resume_fixture f;
	unsigned int prefix;

	for (prefix = 0; prefix <= 9; prefix++) {
		fixture_init(&f);
		install_cleanup_seams();
		set_cleanup_prefix(&f.ha, prefix);
		hibernate_attempt_cleanup(&f.ha);
		hibernate_attempt_cleanup(&f.ha);
		check_flags_clear(&f.ha);
		ATF_CHECK(f.mock.provider_releases <= 1);
		ATF_CHECK(f.mock.quiesce_rollbacks <= 1);
		ATF_CHECK(f.mock.restarts <= 1);
		ATF_CHECK_EQ(0U, f.mock.owner_rollbacks);
	}
	reset_seams();
}

ATF_TC_WITHOUT_HEAD(cleanup_reopens_before_marker_clear);
ATF_TC_BODY(cleanup_reopens_before_marker_clear, tc)
{
	struct resume_fixture f;

	fixture_init(&f);
	install_cleanup_seams();
	f.ha.ha_has_root_hold = true;
	f.ha.ha_has_provider = true;
	f.ha.ha_has_extent = true;
	f.ha.ha_has_admission_closed = true;
	f.ha.ha_has_quiesce = true;
	f.ha.ha_marker_owned = HM_OWNED_CONSUMING;

	hibernate_attempt_cleanup(&f.ha);

	ATF_CHECK_STREQ("DARWFP", f.mock.events);
	ATF_CHECK_EQ(1U, f.mock.writes);
	ATF_CHECK_EQ(1U, f.mock.flushes);
	ATF_CHECK_EQ(1U, f.mock.provider_releases);
	ATF_CHECK_EQ(HM_OWNED_NONE, f.ha.ha_marker_owned);

	fixture_init(&f);
	install_cleanup_seams();
	cleanup_failure = 6;
	f.ha.ha_has_root_hold = true;
	f.ha.ha_has_provider = true;
	f.ha.ha_has_extent = true;
	f.ha.ha_has_admission_closed = true;
	f.ha.ha_marker_owned = HM_OWNED_CONSUMING;

	hibernate_attempt_cleanup(&f.ha);

	ATF_CHECK_STREQ("ARWP", f.mock.events);
	ATF_CHECK_EQ(1U, f.mock.writes);
	ATF_CHECK_EQ(0U, f.mock.flushes);
	ATF_CHECK_EQ(1U, f.mock.provider_releases);
	ATF_CHECK_EQ(HM_OWNED_CONSUMING, f.ha.ha_marker_owned);
	cleanup_failure = 0;
	reset_seams();
}

typedef int (*stage_fn_t)(struct hibernate_attempt *);

static void
check_stub(stage_fn_t fn)
{
	struct hibernate_attempt before, ha;

	ha = (struct hibernate_attempt)HIBERNATE_ATTEMPT_INIT;
	ha.ha_has_root_hold = true;
	ha.ha_has_metadata = true;
	ha.ha_has_arena = true;
	before = ha;
	ATF_CHECK_EQ(ENOTSUP, fn(&ha));
	ATF_CHECK_EQ(0, memcmp(&before, &ha, sizeof(ha)));
}

/*
 * temporary_stubs: K-12 stubs.  hibernate_meta_read(),
 * hibernate_safe_pages_alloc(), hibernate_payload_read() and
 * hibernate_image_crc32c_verify() (formerly hibernate_payload_verify())
 * are landed K-8 bodies (design 035 SS1.5) and no longer compile
 * against check_stub()'s unconditional-ENOTSUP contract; only the
 * still-unimplemented K-12 quiesce/CPU-restart seams remain here.
 */
ATF_TC_WITHOUT_HEAD(temporary_stubs);
ATF_TC_BODY(temporary_stubs, tc)
{
	struct hibernate_attempt before, ha;
	cpuset_t target, acknowledged;

	reset_seams();
	check_stub(hibernate_quiesce);
	check_stub(hibernate_quiesce_rollback);

	ha = (struct hibernate_attempt)HIBERNATE_ATTEMPT_INIT;
	ha.ha_has_extent = true;
	before = ha;
	memset(&target, 0, sizeof(target));
	memset(&acknowledged, 0xa5, sizeof(acknowledged));
	ATF_CHECK_EQ(ENOTSUP, hibernate_stop_cpus(target, &acknowledged));
	ATF_CHECK_EQ(0, memcmp(&before, &ha, sizeof(ha)));
	ATF_CHECK_EQ(ENOTSUP, hibernate_restart_cpus(acknowledged));
	ATF_CHECK_EQ(0, memcmp(&before, &ha, sizeof(ha)));
}

/*
 * The userland stage dispatcher records RESTORE before the kernel-only
 * hibernate_init_aps() call.  This observer checks that exact seam without
 * inventing a LAPIC fake.
 */
static void
hibernate_init_aps_stage_observer(void)
{
	ATF_REQUIRE(hibernate_resume_stage_log_length >= 2);
	ATF_CHECK_EQ(HIB_RESUME_STOP_CPUS,
	    hibernate_resume_stage_log[hibernate_resume_stage_log_length - 2]);
	ATF_CHECK_EQ(HIB_RESUME_RESTORE,
	    hibernate_resume_stage_log[hibernate_resume_stage_log_length - 1]);
}

ATF_TC_WITHOUT_HEAD(stop_cpus_recoverable);
ATF_TC_BODY(stop_cpus_recoverable, tc)
{
	struct resume_fixture f;

	fixture_init(&f);
	install_cleanup_seams();
	f.ha.ha_has_root_hold = true;
	f.ha.ha_has_provider = true;
	f.ha.ha_has_extent = true;
	f.ha.ha_has_admission_closed = true;
	f.ha.ha_has_quiesce = true;
	f.ha.ha_has_stopped_cpus = true;
	f.ha.ha_marker_owned = HM_OWNED_CONSUMING;
	f.ha.ha_q.qs_bsp_valid = true;
	f.ha.ha_q.qs_stages = HIBERNATE_QS_BSP;

	hibernate_resume_stage_log_length = 1;
	hibernate_resume_stage_log[0] = HIB_RESUME_STOP_CPUS;
	hibernate_attempt_cleanup(&f.ha);
	hibernate_attempt_cleanup(&f.ha);

	ATF_CHECK_EQ(1U, hibernate_resume_stage_log_length);
	ATF_CHECK_EQ(HIB_RESUME_STOP_CPUS, hibernate_resume_stage_log[0]);
	ATF_CHECK_STREQ("CDARWFP", f.mock.events);
	ATF_CHECK_EQ(1U, f.mock.restarts);
	ATF_CHECK_EQ(1U, f.mock.quiesce_rollbacks);
	ATF_CHECK_EQ(1U, f.mock.provider_releases);
	ATF_CHECK_EQ(0U, f.mock.owner_rollbacks);
	/*
	 * Clearing the BSP record is the portable result of IF restore and
	 * sched_unbind().  It occurs after device resume and before admission
	 * reopen in hibernate_attempt_cleanup().
	 */
	ATF_CHECK(!f.ha.ha_q.qs_bsp_valid);
	ATF_CHECK_EQ(0, f.ha.ha_q.qs_stages & HIBERNATE_QS_BSP);
	check_flags_clear(&f.ha);
	reset_seams();
}

static void
check_restore_terminal(void)
{
	struct resume_fixture f;
	pid_t pid;
	int status;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		fixture_init(&f);
		install_cleanup_seams();
		hibernate_resume_stage_log_length = 2;
		hibernate_resume_stage_log[0] = HIB_RESUME_STOP_CPUS;
		hibernate_resume_stage_log[1] = HIB_RESUME_RESTORE;
		hibernate_machdep_enter();
		_exit(0);
	}
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK(WIFSIGNALED(status));
	ATF_CHECK_EQ(SIGABRT, WTERMSIG(status));
}

ATF_TC_WITHOUT_HEAD(restore_commitment_boundary);
ATF_TC_BODY(restore_commitment_boundary, tc)
{
	size_t i;

	hibernate_resume_stage_log_length = 2;
	hibernate_resume_stage_log[0] = HIB_RESUME_STOP_CPUS;
	hibernate_resume_stage_log[1] = HIB_RESUME_RESTORE;

	hibernate_init_aps_stage_observer();
	for (i = 0; i < hibernate_resume_stage_log_length; i++)
		ATF_CHECK(
		    hibernate_resume_stage_log[i] != HIB_RESUME_ENTER_SAVED);
	check_restore_terminal();
}

static void
check_cleanup_terminal(int failure)
{
	struct resume_fixture f;
	pid_t pid;
	int status;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		fixture_init(&f);
		install_cleanup_seams();
		cleanup_failure = failure;
		if (failure == 3)
			f.ha.ha_has_quiesce = true;
		if (failure == 4)
			f.ha.ha_has_stopped_cpus = true;
		if (failure == 5)
			f.ha.ha_has_admission_closed = true;
		hibernate_attempt_cleanup(&f.ha);
		_exit(0);
	}
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK(WIFSIGNALED(status));
	ATF_CHECK_EQ(SIGILL, WTERMSIG(status));
}

ATF_TC_WITHOUT_HEAD(cleanup_terminal_failures);
ATF_TC_BODY(cleanup_terminal_failures, tc)
{

	/*
	 * Each failure runs in a child because the production userland
	 * terminal policy is deliberately __builtin_trap().
	 */
	check_cleanup_terminal(3);	/* DEVICE_RESUME(root_bus) failed. */
	check_cleanup_terminal(4);	/* Acknowledged-CPU restart failed. */
	check_cleanup_terminal(5);	/* Admission reopen failed. */
	cleanup_failure = 0;
	reset_seams();
}

static void
validation_fixture(struct hibernate_attempt *ha, vm_paddr_t *intervals)
{

	*ha = (struct hibernate_attempt)HIBERNATE_ATTEMPT_INIT;
	memset(dump_avail, 0, sizeof(dump_avail));
	intervals[0] = UINT64_C(0x400000);
	intervals[1] = UINT64_C(0x402000);
	dump_avail[0] = intervals[0];
	dump_avail[1] = intervals[1];
	ha->ha_dst_intervals = intervals;
	ha->ha_dst_count = 1;
	ha->ha_dst_valid = true;
	/*
	 * Claim the transition arena through the production K-9 path rather
	 * than writing ha_arena_start/size directly, so the arena-agreement
	 * check is exercised against a genuinely claimed tuple.
	 */
	hibernate_arena_reset();
	ATF_REQUIRE_EQ(0, hibernate_arena_reserve(VALID_ARENA_START,
	    VALID_ARENA_SIZE));
	ATF_REQUIRE_EQ(0, hibernate_arena_claim(ha));
	ha->ha_image.hi_cb.hc_facs_hardware_signature = VALID_FACS;
	ha->ha_image.hi_cb.hc_physmem_bytes = VALID_PHYSMEM;
	ha->ha_image.hi_cb.hc_arena_start = ha->ha_arena_start;
	ha->ha_image.hi_cb.hc_arena_size = ha->ha_arena_size;
	hibernate_test_facs_signature = VALID_FACS;
	hibernate_test_physmem_bytes = VALID_PHYSMEM;
	hibernate_test_amd64_cpu_validate = cpu_validate;
}

ATF_TC_WITHOUT_HEAD(image_validation_platform_refusal);
ATF_TC_BODY(image_validation_platform_refusal, tc)
{
	int (*default_check)(const char **);
	struct hibernate_attempt ha;
	vm_paddr_t intervals[2];
	const char *reason;

	validation_fixture(&ha, intervals);
	default_check = hibernate_test_md_platform_check;
	hibernate_test_md_platform_check = platform_check_refuses;
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));
	reason = ha.ha_refusal_reason;
	hibernate_test_md_platform_check = default_check;
	ATF_REQUIRE(reason != NULL);
	ATF_CHECK_STREQ("test platform refusal", reason);
}

ATF_TC_WITHOUT_HEAD(image_validation);
ATF_TC_BODY(image_validation, tc)
{
	struct hibernate_attempt ha;
	vm_paddr_t intervals[2];

	validation_fixture(&ha, intervals);
	ATF_CHECK_EQ(0, hibernate_image_validate(&ha));

	validation_fixture(&ha, intervals);
	ha.ha_image.hi_cb.hc_facs_hardware_signature++;
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));

	validation_fixture(&ha, intervals);
	ha.ha_image.hi_cb.hc_physmem_bytes++;
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));

	validation_fixture(&ha, intervals);
	ha.ha_image.hi_cb.hc_arena_start++;
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));

	validation_fixture(&ha, intervals);
	intervals[0] = VALID_ARENA_START + HIB_PAGE_SIZE;
	intervals[1] = intervals[0] + HIB_PAGE_SIZE;
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));
}

static void
validation_dump_fixture(struct hibernate_attempt *ha, vm_paddr_t *intervals,
    vm_paddr_t dump_start0, vm_paddr_t dump_end0, vm_paddr_t dump_start1,
    vm_paddr_t dump_end1, vm_paddr_t dst_start, vm_paddr_t dst_end)
{
	validation_fixture(ha, intervals);
	memset(vm_phys_segs, 0, sizeof(vm_phys_segs[0]) * 64);
	vm_phys_nsegs = 0;
	memset(dump_avail, 0, sizeof(dump_avail));
	dump_avail[0] = dump_start0;
	dump_avail[1] = dump_end0;
	if (dump_end1 != 0) {
		dump_avail[2] = dump_start1;
		dump_avail[3] = dump_end1;
	}
	intervals[0] = dst_start;
	intervals[1] = dst_end;
	ha->ha_dst_intervals = intervals;
	ha->ha_dst_count = 1;
	ha->ha_dst_valid = true;
}

ATF_TC_WITHOUT_HEAD(image_validation_dump_avail_accepts);
ATF_TC_BODY(image_validation_dump_avail_accepts, tc)
{
	struct hibernate_attempt ha;
	vm_paddr_t intervals[2];

	validation_dump_fixture(&ha, intervals, UINT64_C(0x400000),
	    UINT64_C(0x408000), 0, 0, UINT64_C(0x402000), UINT64_C(0x405000));
	ATF_CHECK_EQ(UINT64_C(0x402000), intervals[0]);
	ATF_CHECK_EQ(UINT64_C(0x405000), intervals[1]);
	ATF_CHECK_EQ(0, hibernate_image_validate(&ha));
}

ATF_TC_WITHOUT_HEAD(image_validation_dump_avail_adjacent);
ATF_TC_BODY(image_validation_dump_avail_adjacent, tc)
{
	struct hibernate_attempt ha;
	vm_paddr_t intervals[2];

	validation_dump_fixture(&ha, intervals, UINT64_C(0x400000),
	    UINT64_C(0x404000), UINT64_C(0x404000), UINT64_C(0x408000),
	    UINT64_C(0x402000), UINT64_C(0x406000));
	ATF_CHECK_EQ(UINT64_C(0x402000), intervals[0]);
	ATF_CHECK_EQ(UINT64_C(0x406000), intervals[1]);
	ATF_CHECK_EQ(0, hibernate_image_validate(&ha));
}

ATF_TC_WITHOUT_HEAD(image_validation_dump_avail_gap_refuses);
ATF_TC_BODY(image_validation_dump_avail_gap_refuses, tc)
{
	struct hibernate_attempt ha;
	vm_paddr_t intervals[2];

	validation_dump_fixture(&ha, intervals, UINT64_C(0x400000),
	    UINT64_C(0x404000), UINT64_C(0x406000), UINT64_C(0x40a000),
	    UINT64_C(0x402000), UINT64_C(0x408000));
	ATF_CHECK_EQ(UINT64_C(0x402000), intervals[0]);
	ATF_CHECK_EQ(UINT64_C(0x408000), intervals[1]);
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));
}

ATF_TC_WITHOUT_HEAD(image_validation_dump_avail_outside_refuses);
ATF_TC_BODY(image_validation_dump_avail_outside_refuses, tc)
{
	struct hibernate_attempt ha;
	vm_paddr_t intervals[2];

	validation_dump_fixture(&ha, intervals, UINT64_C(0x400000),
	    UINT64_C(0x408000), 0, 0, UINT64_C(0x500000), UINT64_C(0x502000));
	ATF_CHECK_EQ(UINT64_C(0x500000), intervals[0]);
	ATF_CHECK_EQ(UINT64_C(0x502000), intervals[1]);
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));
}

ATF_TC_WITHOUT_HEAD(image_validation_dump_avail_overflow_shape);
ATF_TC_BODY(image_validation_dump_avail_overflow_shape, tc)
{
	struct hibernate_attempt ha;
	vm_paddr_t intervals[2];

	validation_dump_fixture(&ha, intervals, UINT64_C(0x400000),
	    UINT64_C(0x408000), 0, 0, UINT64_MAX - HIB_PAGE_SIZE + 1, 0);
	ATF_CHECK_EQ(UINT64_MAX - HIB_PAGE_SIZE + 1, intervals[0]);
	ATF_CHECK_EQ(0, intervals[1]);
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, coordinator_order_and_marker_ownership);
	ATF_TP_ADD_TC(tp, cleanup_idempotence);
	ATF_TP_ADD_TC(tp, cleanup_reopens_before_marker_clear);
	ATF_TP_ADD_TC(tp, stop_cpus_recoverable);
	ATF_TP_ADD_TC(tp, restore_commitment_boundary);
	ATF_TP_ADD_TC(tp, cleanup_terminal_failures);
	ATF_TP_ADD_TC(tp, temporary_stubs);
	ATF_TP_ADD_TC(tp, image_validation_platform_refusal);
	ATF_TP_ADD_TC(tp, image_validation);
	ATF_TP_ADD_TC(tp, image_validation_dump_avail_accepts);
	ATF_TP_ADD_TC(tp, image_validation_dump_avail_adjacent);
	ATF_TP_ADD_TC(tp, image_validation_dump_avail_gap_refuses);
	ATF_TP_ADD_TC(tp, image_validation_dump_avail_outside_refuses);
	ATF_TP_ADD_TC(tp, image_validation_dump_avail_overflow_shape);
	return (atf_no_error());
}
