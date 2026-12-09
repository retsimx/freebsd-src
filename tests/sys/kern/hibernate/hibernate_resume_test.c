/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Lewis Lakerink
 */

/*
 * Production-source host tests for the resume coordinator, ownership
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

#define RESUME_MEDIA_SIZE (HIBERNATE_METADATA_SIZE + DEV_BSIZE)
#define	RESUME_MAX_EVENTS	16
#define	VALID_FACS		UINT64_C(0x12345678)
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
	unsigned int access_drops;
	unsigned int extent_releases;
	unsigned int quiesce_rollbacks;
	unsigned int restarts;
	enum hibernate_marker_owned ownership_at_write;
};

struct resume_fixture {
	struct resume_mock mock;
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
mock_flush(struct resume_mock *mock)
{

	record_event(mock, 'F');
	mock->flushes++;
	return (cleanup_failure == 7 ? EBUSY : 0);
}

/*
 * Consumer adapters use fixture-owned mock state.  The sentinel consumer,
 * zero base, and provider size preserve every lifecycle assertion.
 */
static int
resume_consumer_read(struct hibernate_attempt *ha, off_t offset, void *buf,
    size_t length)
{
	return (mock_read(&active_fixture->mock, buf, offset, length));
}

static int
resume_consumer_write(struct hibernate_attempt *ha, off_t offset, void *buf,
    size_t length)
{
	return (mock_write(&active_fixture->mock, buf, offset, length));
}

static int
resume_consumer_flush(struct hibernate_attempt *ha)
{
	return (mock_flush(&active_fixture->mock));
}

static void
fixture_init(struct resume_fixture *f)
{
	static int resume_consumer_token;

	memset(f, 0, sizeof(*f));
	f->ha = (struct hibernate_attempt)HIBERNATE_ATTEMPT_INIT;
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

static void
seed_consuming_marker(struct resume_fixture *f)
{
	const struct hibernate_marker *marker;

	marker = &f->ha.ha_marker_result.marker;
	le64enc(f->mock.sector + HIBERNATE_MARKER_OFF_MAGIC, marker->hm_magic);
	le32enc(f->mock.sector + HIBERNATE_MARKER_OFF_VERSION,
	    marker->hm_version);
	le32enc(f->mock.sector + HIBERNATE_MARKER_OFF_STATE,
	    HIBERNATE_MARKER_STATE_CONSUMING);
	le64enc(f->mock.sector + HIBERNATE_MARKER_OFF_IMAGE_OFFSET,
	    marker->hm_image_offset);
	le64enc(f->mock.sector + HIBERNATE_MARKER_OFF_IMAGE_LENGTH,
	    marker->hm_image_length);
	le32enc(f->mock.sector + HIBERNATE_MARKER_OFF_CRC32C,
	    marker->hm_crc32c);
	le32enc(f->mock.sector + HIBERNATE_MARKER_OFF_RESERVED_024, 0);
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

static void
save_consumer_complete(struct hibernate_attempt *ha, bool consumed)
{
	record_event(&active_fixture->mock, 'A');
	active_fixture->mock.access_drops++;
	ha->ha_has_provider = false;
	if (consumed) {
		record_event(&active_fixture->mock, 'E');
		active_fixture->mock.extent_releases++;
		ha->ha_has_extent = false;
	}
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
	return (cleanup_failure == 1 ? EIO : 0);
}

static int
restart_cpus(cpuset_t acknowledged)
{
	record_event(&active_fixture->mock, 'C');
	active_fixture->mock.restarts++;
	(void)acknowledged;
	return (cleanup_failure == 2 ? EIO : 0);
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

static int
cpu_validate_la57(const struct hibernate_pcb *pcb, bool *refuse_la57,
    bool *refuse_mtrr)
{
	(void)pcb;
	*refuse_la57 = true;
	*refuse_mtrr = false;
	return (EINVAL);
}

static int
cpu_validate_mtrr(const struct hibernate_pcb *pcb, bool *refuse_la57,
    bool *refuse_mtrr)
{
	(void)pcb;
	*refuse_la57 = false;
	*refuse_mtrr = true;
	return (EINVAL);
}

static int
cpu_validate_la57_flag_only(const struct hibernate_pcb *pcb, bool *refuse_la57,
    bool *refuse_mtrr)
{
	(void)pcb;
	*refuse_la57 = true;
	*refuse_mtrr = false;
	return (0);
}

static int
cpu_validate_mtrr_flag_only(const struct hibernate_pcb *pcb, bool *refuse_la57,
    bool *refuse_mtrr)
{
	(void)pcb;
	*refuse_la57 = false;
	*refuse_mtrr = true;
	return (0);
}

static int
cpu_validate_other(const struct hibernate_pcb *pcb, bool *refuse_la57,
    bool *refuse_mtrr)
{
	(void)pcb;
	*refuse_la57 = false;
	*refuse_mtrr = false;
	return (EINVAL);
}

static int
cpu_validate_both(const struct hibernate_pcb *pcb, bool *refuse_la57,
    bool *refuse_mtrr)
{
	(void)pcb;
	*refuse_la57 = true;
	*refuse_mtrr = true;
	return (EINVAL);
}

static void
install_cleanup_seams(void)
{
	hibernate_test_provider_release_fn = provider_release;
	hibernate_test_quiesce_rollback_fn = device_resume;
	hibernate_test_restart_cpus_fn = restart_cpus;
}

static void
reset_seams(void)
{

	hibernate_test_probe_fn = NULL;
	hibernate_test_provider_release_fn = NULL;
	hibernate_test_save_consumer_complete_fn = NULL;
	hibernate_test_consumed_write_error = 0;
	hibernate_test_quiesce_rollback_fn = NULL;
	hibernate_test_restart_cpus_fn = NULL;
}

ATF_TC_WITHOUT_HEAD(coordinator_order_and_marker_ownership);
ATF_TC_BODY(coordinator_order_and_marker_ownership, tc)
{
	struct resume_fixture f;

	fixture_init(&f);
	install_cleanup_seams();
	hibernate_test_probe_fn = probe_pending;
	/*
	 * hibernate_meta_read() requires ha_has_provider before
	 * issuing any read; with no hibernate_test_provider_read_fn
	 * installed, hibernate_stage_read() still reaches exactly
	 * ENOTSUP from the default seam, so this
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
	}
	reset_seams();
}

ATF_TC_WITHOUT_HEAD(cleanup_resumes_before_marker_clear);
ATF_TC_BODY(cleanup_resumes_before_marker_clear, tc)
{
	struct resume_fixture f;

	fixture_init(&f);
	install_cleanup_seams();
	f.ha.ha_has_root_hold = true;
	f.ha.ha_has_provider = true;
	f.ha.ha_has_extent = true;
	f.ha.ha_has_quiesce = true;
	f.ha.ha_marker_owned = HM_OWNED_CONSUMING;

	hibernate_attempt_cleanup(&f.ha);

	ATF_CHECK_STREQ("DRWFP", f.mock.events);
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
	f.ha.ha_marker_owned = HM_OWNED_CONSUMING;

	hibernate_attempt_cleanup(&f.ha);

	ATF_CHECK_STREQ("RWP", f.mock.events);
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
 * temporary_stubs: remaining stubs.  hibernate_meta_read(),
 * hibernate_safe_pages_alloc(), hibernate_payload_read() and
 * hibernate_image_crc32c_verify() (formerly hibernate_payload_verify())
 * are implemented bodies and no longer compile
 * against check_stub()'s unconditional-ENOTSUP contract; only the
 * still-unimplemented quiesce/CPU-restart seams remain here.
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
	ATF_CHECK_STREQ("CDRWFP", f.mock.events);
	ATF_CHECK_EQ(1U, f.mock.restarts);
	ATF_CHECK_EQ(1U, f.mock.quiesce_rollbacks);
	ATF_CHECK_EQ(1U, f.mock.provider_releases);
	/*
	 * Clearing the BSP record is the portable result of IF restore and
	 * sched_unbind().  It occurs after device resume and before marker
	 * write/flush and provider release in hibernate_attempt_cleanup().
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
		if (failure == 1)
			f.ha.ha_has_quiesce = true;
		if (failure == 2)
			f.ha.ha_has_stopped_cpus = true;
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
	check_cleanup_terminal(1); /* DEVICE_RESUME(root_bus) failed. */
	check_cleanup_terminal(2); /* Acknowledged-CPU restart failed. */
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
	 * Claim the transition arena through the production path rather
	 * than writing ha_arena_start/size directly, so the arena-agreement
	 * check is exercised against a genuinely claimed tuple.
	 */
	hibernate_arena_reset();
	ATF_REQUIRE_EQ(0, hibernate_arena_reserve(VALID_ARENA_START,
	    VALID_ARENA_SIZE));
	ATF_REQUIRE_EQ(0, hibernate_arena_claim(ha));
	ha->ha_image.hi_cb.hc_facs_hardware_signature = VALID_FACS;
	ha->ha_image.hi_cb.hc_physmem_bytes = dump_avail[1] - dump_avail[0];
	ha->ha_image.hi_cb.hc_arena_start = ha->ha_arena_start;
	ha->ha_image.hi_cb.hc_arena_size = ha->ha_arena_size;
	ha->ha_image.hi_cb.hc_landing_pa = intervals[0];
	ha->ha_image.hi_pcb.hp_cr3 = intervals[0] + HIB_PAGE_SIZE;
	ha->ha_image.hi_pcb.hp_cr4 = 0;
	hibernate_test_facs_signature = VALID_FACS;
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
	vm_paddr_t intervals[4];

	validation_fixture(&ha, intervals);
	ATF_CHECK_EQ(0, hibernate_image_validate(&ha));

	validation_fixture(&ha, intervals);
	ha.ha_image.hi_cb.hc_facs_hardware_signature++;
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));
	ATF_REQUIRE(ha.ha_refusal_reason != NULL);
	ATF_CHECK_STREQ("FACS hardware signature changed",
	    ha.ha_refusal_reason);

	validation_fixture(&ha, intervals);
	ha.ha_image.hi_cb.hc_physmem_bytes++;
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));
	ATF_REQUIRE(ha.ha_refusal_reason != NULL);
	ATF_CHECK_STREQ(
	    "memory size changed (image 8193 bytes, this boot 8192 bytes)",
	    ha.ha_refusal_reason);

	validation_fixture(&ha, intervals);
	ha.ha_image.hi_cb.hc_arena_start++;
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));
	ATF_REQUIRE(ha.ha_refusal_reason != NULL);
	ATF_CHECK_STREQ("transition arena changed", ha.ha_refusal_reason);

	validation_fixture(&ha, intervals);
	ha.ha_dst_valid = false;
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));
	ATF_REQUIRE(ha.ha_refusal_reason != NULL);
	ATF_CHECK_STREQ("image destination view unavailable",
	    ha.ha_refusal_reason);

	validation_fixture(&ha, intervals);
	ha.ha_arena_start = UINT64_MAX - HIB_PAGE_SIZE;
	ha.ha_arena_size = HIB_PAGE_SIZE * 2;
	ha.ha_image.hi_cb.hc_arena_start = ha.ha_arena_start;
	ha.ha_image.hi_cb.hc_arena_size = ha.ha_arena_size;
	ATF_CHECK_EQ(EOVERFLOW, hibernate_image_validate(&ha));
	ATF_REQUIRE(ha.ha_refusal_reason != NULL);
	ATF_CHECK_STREQ("transition arena range overflows",
	    ha.ha_refusal_reason);

	validation_fixture(&ha, intervals);
	dump_avail[1] = dump_avail[0];
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));
	ATF_REQUIRE(ha.ha_refusal_reason != NULL);
	ATF_CHECK_STREQ("live memory map invalid", ha.ha_refusal_reason);

	validation_fixture(&ha, intervals);
	intervals[1] = intervals[0];
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));
	ATF_REQUIRE(ha.ha_refusal_reason != NULL);
	ATF_CHECK_STREQ("image destination range invalid",
	    ha.ha_refusal_reason);

	validation_fixture(&ha, intervals);
	intervals[2] = intervals[0] + HIB_PAGE_SIZE;
	intervals[3] = intervals[1] + HIB_PAGE_SIZE;
	ha.ha_dst_count = 2;
	dump_avail[1] = intervals[3];
	ha.ha_image.hi_cb.hc_physmem_bytes = dump_avail[1] - dump_avail[0];
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));
	ATF_REQUIRE(ha.ha_refusal_reason != NULL);
	ATF_CHECK_STREQ("image destination ranges overlap",
	    ha.ha_refusal_reason);

	validation_fixture(&ha, intervals);
	intervals[0] = VALID_ARENA_START + HIB_PAGE_SIZE;
	intervals[1] = intervals[0] + HIB_PAGE_SIZE;
	dump_avail[0] = intervals[0];
	dump_avail[1] = intervals[1];
	ha.ha_image.hi_cb.hc_physmem_bytes = dump_avail[1] - dump_avail[0];
	ha.ha_image.hi_cb.hc_landing_pa = intervals[0];
	ha.ha_image.hi_pcb.hp_cr3 = intervals[0];
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));
	ATF_REQUIRE(ha.ha_refusal_reason != NULL);
	ATF_CHECK_STREQ("image destination range overlaps transition arena",
	    ha.ha_refusal_reason);

	validation_fixture(&ha, intervals);
	intervals[0] = UINT64_C(0x500000);
	intervals[1] = UINT64_C(0x502000);
	ha.ha_image.hi_cb.hc_landing_pa = intervals[0];
	ha.ha_image.hi_pcb.hp_cr3 = intervals[0];
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));
	ATF_REQUIRE(ha.ha_refusal_reason != NULL);
	ATF_CHECK_STREQ("image destination range outside live memory map",
	    ha.ha_refusal_reason);
}

ATF_TC_WITHOUT_HEAD(image_validation_cpu_refusals);
ATF_TC_BODY(image_validation_cpu_refusals, tc)
{
	struct hibernate_attempt ha;
	vm_paddr_t intervals[2];

	validation_fixture(&ha, intervals);
	hibernate_test_amd64_cpu_validate = cpu_validate_la57;
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));
	ATF_REQUIRE(ha.ha_refusal_reason != NULL);
	ATF_CHECK_STREQ("5-level paging is not supported",
	    ha.ha_refusal_reason);

	validation_fixture(&ha, intervals);
	hibernate_test_amd64_cpu_validate = cpu_validate_mtrr;
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));
	ATF_REQUIRE(ha.ha_refusal_reason != NULL);
	ATF_CHECK_STREQ("MTRR transition is not supported",
	    ha.ha_refusal_reason);

	validation_fixture(&ha, intervals);
	hibernate_test_amd64_cpu_validate = cpu_validate_la57_flag_only;
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));
	ATF_REQUIRE(ha.ha_refusal_reason != NULL);
	ATF_CHECK_STREQ("5-level paging is not supported",
	    ha.ha_refusal_reason);

	validation_fixture(&ha, intervals);
	hibernate_test_amd64_cpu_validate = cpu_validate_mtrr_flag_only;
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));
	ATF_REQUIRE(ha.ha_refusal_reason != NULL);
	ATF_CHECK_STREQ("MTRR transition is not supported",
	    ha.ha_refusal_reason);

	validation_fixture(&ha, intervals);
	hibernate_test_amd64_cpu_validate = cpu_validate_other;
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));
	ATF_REQUIRE(ha.ha_refusal_reason != NULL);
	ATF_CHECK_STREQ("CPU or paging state changed", ha.ha_refusal_reason);

	validation_fixture(&ha, intervals);
	hibernate_test_amd64_cpu_validate = cpu_validate_both;
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));
	ATF_REQUIRE(ha.ha_refusal_reason != NULL);
	ATF_CHECK_STREQ("5-level paging is not supported",
	    ha.ha_refusal_reason);
}

ATF_TC_WITHOUT_HEAD(image_validation_reason_buffer_bound);
ATF_TC_BODY(image_validation_reason_buffer_bound, tc)
{
	struct hibernate_attempt ha;
	int length;

	ha = (struct hibernate_attempt)HIBERNATE_ATTEMPT_INIT;
	length = snprintf(ha.ha_refusal_reason_buf,
	    sizeof(ha.ha_refusal_reason_buf),
	    "memory size changed (image %ju bytes, this boot %ju bytes)",
	    (uintmax_t)UINT64_MAX, (uintmax_t)UINT64_MAX);
	ha.ha_refusal_reason = ha.ha_refusal_reason_buf;
	ATF_CHECK_STREQ(
	    "memory size changed (image 18446744073709551615 bytes, this boot "
	    "18446744073709551615 bytes)",
	    ha.ha_refusal_reason);
	ATF_CHECK_EQ((size_t)length, strlen(ha.ha_refusal_reason));
	ATF_CHECK(strlen(ha.ha_refusal_reason) + 1 <=
	    sizeof(ha.ha_refusal_reason_buf));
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
	ha->ha_image.hi_cb.hc_physmem_bytes = dump_end0 - dump_start0;
	if (dump_end1 != 0)
		ha->ha_image.hi_cb.hc_physmem_bytes += dump_end1 - dump_start1;
	intervals[0] = dst_start;
	intervals[1] = dst_end;
	ha->ha_dst_intervals = intervals;
	ha->ha_dst_count = 1;
	ha->ha_dst_valid = true;
	ha->ha_image.hi_cb.hc_landing_pa = dst_start;
	ha->ha_image.hi_pcb.hp_cr3 = dst_start;
}

ATF_TC_WITHOUT_HEAD(image_validation_dump_avail_total);
ATF_TC_BODY(image_validation_dump_avail_total, tc)
{
	struct hibernate_attempt ha;
	vm_paddr_t intervals[2];

	validation_fixture(&ha, intervals);
	dump_avail[0] = UINT64_C(0x400000);
	dump_avail[1] = UINT64_C(0x404000);
	dump_avail[2] = UINT64_C(0x408000);
	dump_avail[3] = UINT64_C(0x40e000);
	ha.ha_image.hi_cb.hc_physmem_bytes = UINT64_C(0xa000);
	ATF_CHECK_EQ(0, hibernate_image_validate(&ha));

	/*
	 * A physmem-derived value may differ from the normalized map total.
	 * Admission follows the map total, and a real total change refuses.
	 */
	ha.ha_image.hi_cb.hc_physmem_bytes = UINT64_C(0xb000);
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));
	ATF_REQUIRE(ha.ha_refusal_reason != NULL);
	ATF_CHECK_STREQ(
	    "memory size changed (image 45056 bytes, this boot 40960 bytes)",
	    ha.ha_refusal_reason);
}

ATF_TC_WITHOUT_HEAD(image_validation_dump_avail_invalid);
ATF_TC_BODY(image_validation_dump_avail_invalid, tc)
{
	struct hibernate_attempt ha;
	vm_paddr_t intervals[2];
	size_t i;

	validation_fixture(&ha, intervals);
	dump_avail[0] = 0;
	dump_avail[1] = 0;
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));
	ATF_REQUIRE(ha.ha_refusal_reason != NULL);
	ATF_CHECK_STREQ(
	    "memory size changed (image 8192 bytes, this boot 0 bytes)",
	    ha.ha_refusal_reason);

	validation_fixture(&ha, intervals);
	dump_avail[0] = UINT64_C(0x402000);
	dump_avail[1] = UINT64_C(0x400000);
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));
	ATF_REQUIRE(ha.ha_refusal_reason != NULL);
	ATF_CHECK_STREQ("live memory map invalid", ha.ha_refusal_reason);

	validation_fixture(&ha, intervals);
	for (i = 0; i < PHYS_AVAIL_COUNT; i += 2) {
		dump_avail[i] = (i + 1) * HIB_PAGE_SIZE;
		dump_avail[i + 1] = (i + 2) * HIB_PAGE_SIZE;
	}
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));
	ATF_REQUIRE(ha.ha_refusal_reason != NULL);
	ATF_CHECK_STREQ("live memory map invalid", ha.ha_refusal_reason);
}

ATF_TC_WITHOUT_HEAD(image_validation_landing_cr3);
ATF_TC_BODY(image_validation_landing_cr3, tc)
{
	struct hibernate_attempt ha;
	vm_paddr_t intervals[2];

	/* Control: landing page and aligned CR3 frame are destinations. */
	validation_fixture(&ha, intervals);
	ATF_CHECK_EQ(0, hibernate_image_validate(&ha));

	/* Landing page lies outside every destination interval. */
	validation_fixture(&ha, intervals);
	ha.ha_image.hi_cb.hc_landing_pa = UINT64_C(0x500000);
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));
	ATF_REQUIRE(ha.ha_refusal_reason != NULL);
	ATF_CHECK_STREQ("invalid landing page or image CR3",
	    ha.ha_refusal_reason);

	/* CR3 root frame lies outside every destination interval. */
	validation_fixture(&ha, intervals);
	ha.ha_image.hi_pcb.hp_cr3 = UINT64_C(0x500000);
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));
	ATF_REQUIRE(ha.ha_refusal_reason != NULL);
	ATF_CHECK_STREQ("invalid landing page or image CR3",
	    ha.ha_refusal_reason);

	/* CR3 bit 63 is never valid in the saved image value. */
	validation_fixture(&ha, intervals);
	ha.ha_image.hi_pcb.hp_cr3 |= UINT64_C(1) << 63;
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));
	ATF_REQUIRE(ha.ha_refusal_reason != NULL);
	ATF_CHECK_STREQ("invalid landing page or image CR3",
	    ha.ha_refusal_reason);

	/* Low CR3 bits are forbidden when saved CR4.PCIDE is clear. */
	validation_fixture(&ha, intervals);
	ha.ha_image.hi_pcb.hp_cr3 |= UINT64_C(0x123);
	ATF_CHECK_EQ(EINVAL, hibernate_image_validate(&ha));
	ATF_REQUIRE(ha.ha_refusal_reason != NULL);
	ATF_CHECK_STREQ("invalid landing page or image CR3",
	    ha.ha_refusal_reason);

	/* With saved CR4.PCIDE set, the low 12 bits carry the PCID. */
	validation_fixture(&ha, intervals);
	ha.ha_image.hi_pcb.hp_cr4 |= CR4_PCIDE;
	ha.ha_image.hi_pcb.hp_cr3 |= UINT64_C(0x123);
	ATF_CHECK_EQ(0, hibernate_image_validate(&ha));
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
	ATF_REQUIRE(ha.ha_refusal_reason != NULL);
	ATF_CHECK_STREQ("image destination range outside live memory map",
	    ha.ha_refusal_reason);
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
	ATF_REQUIRE(ha.ha_refusal_reason != NULL);
	ATF_CHECK_STREQ("image destination range outside live memory map",
	    ha.ha_refusal_reason);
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
	ATF_REQUIRE(ha.ha_refusal_reason != NULL);
	ATF_CHECK_STREQ("image destination range invalid",
	    ha.ha_refusal_reason);
}



static unsigned int snapshot_release_all_calls;
static unsigned int snapshot_release_tail_calls;
static u_long snapshot_release_tail_keep;

static void
snapshot_release_all(struct vm_phys_reservation *res)
{

	snapshot_release_all_calls++;
	res->vr_count = 0;
}

static void
snapshot_release_tail(struct vm_phys_reservation *res, u_long keep)
{

	snapshot_release_tail_calls++;
	snapshot_release_tail_keep = keep;
	res->vr_count = keep;
}

static void
snapshot_release_fixture(struct vm_phys_reservation *res, u_long count,
    bool attempted, u_long destination, u_long copied, u_long changed,
    int error)
{

	memset(res, 0, sizeof(*res));
	res->vr_count = count;
	snapshot_release_all_calls = 0;
	snapshot_release_tail_calls = 0;
	snapshot_release_tail_keep = 0;
	hibernate_test_snapshot_release_all_fn = snapshot_release_all;
	hibernate_test_snapshot_release_tail_fn = snapshot_release_tail;
	hibernate_test_snapshot_release_setup(res, attempted, destination,
	    copied, changed, error);
}

ATF_TC_WITHOUT_HEAD(snapshot_release_matrix);
ATF_TC_BODY(snapshot_release_matrix, tc)
{
	struct vm_phys_reservation res;

	/* Resumed continuation always releases the complete recorded set. */
	snapshot_release_fixture(&res, 8, true, 5, 5, 2, 0);
	ATF_REQUIRE_EQ(0, hibernate_snapshot_release(1));
	ATF_CHECK_EQ(1U, snapshot_release_all_calls);
	ATF_CHECK_EQ(0U, snapshot_release_tail_calls);
	ATF_CHECK_EQ(0U, res.vr_count);

	/* First-pass success retains changed records and releases the tail. */
	snapshot_release_fixture(&res, 8, true, 5, 5, 2, 0);
	ATF_REQUIRE_EQ(0, hibernate_snapshot_release(0));
	ATF_CHECK_EQ(0U, snapshot_release_all_calls);
	ATF_CHECK_EQ(1U, snapshot_release_tail_calls);
	ATF_CHECK_EQ(2U, snapshot_release_tail_keep);
	ATF_CHECK_EQ(2U, res.vr_count);

	/* First-pass copy error preserves the existing full-release result. */
	snapshot_release_fixture(&res, 8, true, 5, 0, 0, EFAULT);
	ATF_REQUIRE_EQ(EFAULT, hibernate_snapshot_release(0));
	ATF_CHECK_EQ(1U, snapshot_release_all_calls);
	ATF_CHECK_EQ(0U, snapshot_release_tail_calls);
	ATF_CHECK_EQ(0U, res.vr_count);
}

ATF_TC_WITHOUT_HEAD(resume_completion_matrix);
ATF_TC_BODY(resume_completion_matrix, tc)
{
	struct resume_fixture f;
	/* Success: write, one flush, access drop, and extent release. */
	fixture_init(&f);
	hibernate_test_save_consumer_complete_fn = save_consumer_complete;
	probe_pending(&f.ha);
	seed_consuming_marker(&f);
	f.ha.ha_has_provider = true;
	f.ha.ha_has_extent = true;
	ATF_REQUIRE_EQ(0, hibernate_resume_complete(&f.ha));
	ATF_CHECK_STREQ("RRWFAE", f.mock.events);
	ATF_CHECK_EQ(1U, f.mock.writes);
	ATF_CHECK_EQ(1U, f.mock.flushes);
	ATF_CHECK_EQ(1U, f.mock.access_drops);
	ATF_CHECK_EQ(1U, f.mock.extent_releases);
	ATF_CHECK(!f.ha.ha_has_extent);
	ATF_CHECK_EQ(HIBERNATE_MARKER_STATE_CONSUMED,
	    le32dec(f.mock.sector + HIBERNATE_MARKER_OFF_STATE));

	/* Injected pre-write failure: no write/flush, drop, retain extent. */
	fixture_init(&f);
	hibernate_test_save_consumer_complete_fn = save_consumer_complete;
	probe_pending(&f.ha);
	seed_consuming_marker(&f);
	f.ha.ha_has_provider = true;
	f.ha.ha_has_extent = true;
	hibernate_test_consumed_write_error = EIO;
	ATF_CHECK_EQ(EIO, hibernate_resume_complete(&f.ha));
	ATF_CHECK_STREQ("A", f.mock.events);
	ATF_CHECK_EQ(0U, f.mock.writes);
	ATF_CHECK_EQ(0U, f.mock.flushes);
	ATF_CHECK_EQ(1U, f.mock.access_drops);
	ATF_CHECK_EQ(0U, f.mock.extent_releases);
	ATF_CHECK(f.ha.ha_has_extent);
	hibernate_test_consumed_write_error = 0;

	/* Real write failure: attempted write, no flush, retain extent. */
	fixture_init(&f);
	hibernate_test_save_consumer_complete_fn = save_consumer_complete;
	probe_pending(&f.ha);
	seed_consuming_marker(&f);
	f.ha.ha_has_provider = true;
	f.ha.ha_has_extent = true;
	cleanup_failure = 6;
	ATF_CHECK_EQ(EIO, hibernate_resume_complete(&f.ha));
	ATF_CHECK_STREQ("RRWA", f.mock.events);
	ATF_CHECK_EQ(1U, f.mock.writes);
	ATF_CHECK_EQ(0U, f.mock.flushes);
	ATF_CHECK_EQ(1U, f.mock.access_drops);
	ATF_CHECK_EQ(0U, f.mock.extent_releases);
	ATF_CHECK(f.ha.ha_has_extent);
	cleanup_failure = 0;

	/* Flush failure: one attempted flush, drop, retain extent. */
	fixture_init(&f);
	hibernate_test_save_consumer_complete_fn = save_consumer_complete;
	probe_pending(&f.ha);
	seed_consuming_marker(&f);
	f.ha.ha_has_provider = true;
	f.ha.ha_has_extent = true;
	cleanup_failure = 7;
	ATF_CHECK_EQ(EBUSY, hibernate_resume_complete(&f.ha));
	ATF_CHECK_STREQ("RRWFA", f.mock.events);
	ATF_CHECK_EQ(1U, f.mock.writes);
	ATF_CHECK_EQ(1U, f.mock.flushes);
	ATF_CHECK_EQ(1U, f.mock.access_drops);
	ATF_CHECK_EQ(0U, f.mock.extent_releases);
	ATF_CHECK(f.ha.ha_has_extent);
	cleanup_failure = 0;
	reset_seams();
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, coordinator_order_and_marker_ownership);
	ATF_TP_ADD_TC(tp, snapshot_release_matrix);
	ATF_TP_ADD_TC(tp, resume_completion_matrix);
	ATF_TP_ADD_TC(tp, cleanup_idempotence);
	ATF_TP_ADD_TC(tp, cleanup_resumes_before_marker_clear);
	ATF_TP_ADD_TC(tp, stop_cpus_recoverable);
	ATF_TP_ADD_TC(tp, restore_commitment_boundary);
	ATF_TP_ADD_TC(tp, cleanup_terminal_failures);
	ATF_TP_ADD_TC(tp, temporary_stubs);
	ATF_TP_ADD_TC(tp, image_validation_platform_refusal);
	ATF_TP_ADD_TC(tp, image_validation);
	ATF_TP_ADD_TC(tp, image_validation_cpu_refusals);
	ATF_TP_ADD_TC(tp, image_validation_reason_buffer_bound);
	ATF_TP_ADD_TC(tp, image_validation_dump_avail_total);
	ATF_TP_ADD_TC(tp, image_validation_dump_avail_invalid);
	ATF_TP_ADD_TC(tp, image_validation_landing_cr3);
	ATF_TP_ADD_TC(tp, image_validation_dump_avail_accepts);
	ATF_TP_ADD_TC(tp, image_validation_dump_avail_adjacent);
	ATF_TP_ADD_TC(tp, image_validation_dump_avail_gap_refuses);
	ATF_TP_ADD_TC(tp, image_validation_dump_avail_outside_refuses);
	ATF_TP_ADD_TC(tp, image_validation_dump_avail_overflow_shape);
	return (atf_no_error());
}
