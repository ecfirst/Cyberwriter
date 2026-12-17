"""CW-13: ownership-checked cache operations of the Scan Processing store are atomic.

:class:`AtomicLifecycleMixin` holds the backend-independent tests. It runs here against
the test settings' ``LocMemCache`` and again, unchanged, against a real Redis server
through django-redis in ``test_scan_processing_redis.py``.

The race tests are deterministic: they hook the one place where a transaction has read
its guard keys but not yet written (``READ_SEAM``), change the owner there exactly as an
expiry followed by a re-acquisition would, and then let the transaction continue.
"""

# Standard Libraries
import threading
from contextlib import contextmanager
from unittest import mock

# Django Imports
from django.core.cache import cache
from django.test import SimpleTestCase, override_settings

# Ghostwriter Libraries
from ghostwriter.rolodex import scan_processing as store
from ghostwriter.rolodex import scan_processing_cache as atomic

SLOT = store.SLOT_WEB


class StoreHarness:
    """Drive the store directly, without HTTP or the database."""

    def workspace(self, user_id=1):
        request = mock.Mock()
        request.user = mock.Mock(pk=user_id)
        request.user.get_username.return_value = f"user-{user_id}"
        request.session = {}
        return store.new_token(request)

    def start_job(self, token, slot=SLOT, filename="scan.xml"):
        job_id = store.new_job_id()
        self.assertTrue(store.acquire_slot(token, slot, job_id, filename=filename))
        self.assertTrue(store.begin_job(token, slot, job_id, filename=filename))
        return job_id

    def publish(self, token, job_id, slot=SLOT, workbook=b"workbook", findings=1):
        return store.publish_result(token, slot, job_id, {"total_findings": findings}, workbook)

    def job_keys(self, token, job_id, slot=SLOT):
        return store._job_data_keys(token, slot, job_id)

    def assert_no_job_data(self, token, job_id, slot=SLOT):
        for key in self.job_keys(token, job_id, slot):
            self.assertIsNone(cache.get(key), key)
        self.assertNotIn(
            store._ledger_entry_id(token, slot, job_id), store._live_ledger(cache.get(store._LEDGER_KEY))
        )

    def ledger(self):
        return store._live_ledger(cache.get(store._LEDGER_KEY))

    def expire_and_reacquire_lock(self, token, slot=SLOT, filename="newer.xml"):
        """What the cache does when a lock's TTL runs out and another upload takes it."""
        cache.delete(store._lock_key(token, slot))
        newer = store.new_job_id()
        self.assertTrue(store.acquire_slot(token, slot, newer, filename=filename))
        return newer


class AtomicLifecycleMixin(StoreHarness):
    # Function in scan_processing_cache that reads a transaction's guard keys.
    READ_SEAM = "_read_locked"

    def setUp(self):
        super().setUp()
        cache.clear()

    @contextmanager
    def after_ownership_read(self, action):
        """Run ``action`` once, right after a transaction's first read of its guards."""
        real = getattr(atomic, self.READ_SEAM)
        state = {"fired": False}

        def hooked(*args, **kwargs):
            result = real(*args, **kwargs)
            if not state["fired"]:
                state["fired"] = True
                action()
            return result

        with mock.patch.object(atomic, self.READ_SEAM, side_effect=hooked):
            yield state

    # -- compare-and-delete --------------------------------------------------

    def test_release_only_deletes_a_reservation_it_owns(self):
        key = store._global_admission_key(0)
        self.assertTrue(atomic.add(key, "owner", 60))
        self.assertFalse(store._release_owned(key, "someone-else"))
        self.assertEqual(cache.get(key), "owner")
        self.assertTrue(store._release_owned(key, "owner"))
        self.assertIsNone(cache.get(key))
        self.assertFalse(store._release_owned(key, "owner"))  # already gone

    def test_reservation_reacquired_between_check_and_release_survives(self):
        """The reviewed defect: expiry and re-acquisition after the ownership check."""
        keys, _refused = store.acquire_admission(7, "old-job")
        self.assertEqual(len(keys), 2)  # one per-user, one global

        for key in keys:

            def reacquire(key=key):
                cache.delete(key)  # TTL expiry
                self.assertTrue(atomic.add(key, "new-job", 60))

            with self.subTest(key=key), self.after_ownership_read(reacquire) as state:
                self.assertFalse(store._release_owned(key, "old-job"))
                self.assertTrue(state["fired"])
                self.assertEqual(cache.get(key), "new-job")

        # release_admission is the same operation per key.
        store.release_admission(keys, "old-job")
        self.assertEqual([cache.get(key) for key in keys], ["new-job", "new-job"])

    def test_slot_lock_reacquired_between_check_and_release_survives(self):
        token = self.workspace()
        old = self.start_job(token)
        newer = {}

        def reacquire():
            newer["job"] = self.expire_and_reacquire_lock(token)

        with self.after_ownership_read(reacquire):
            self.assertFalse(store.release_slot(token, SLOT, old))
        self.assertEqual(cache.get(store._lock_key(token, SLOT))["job_id"], newer["job"])
        # The new owner can still release its own lock.
        self.assertTrue(store.release_slot(token, SLOT, newer["job"]))
        self.assertFalse(store.slot_is_locked(token, SLOT))

    # -- generation pointer --------------------------------------------------

    def test_stale_abort_cannot_delete_a_newer_generation_or_its_lock(self):
        token = self.workspace()
        old = self.start_job(token)
        self.assertEqual(self.publish(token, old), store.PUBLISHED)
        self.assertTrue(store.release_slot(token, SLOT, old))
        newer = self.start_job(token, filename="newer.xml")

        store.abort_job(token, SLOT, old)

        self.assertEqual(store._current_job_id(token, SLOT), newer)
        self.assertEqual(cache.get(store._lock_key(token, SLOT))["job_id"], newer)

    def test_abort_racing_with_a_newer_generation_leaves_it_intact(self):
        token = self.workspace()
        old = self.start_job(token)
        newer = {}

        def take_over():
            newer["job"] = self.expire_and_reacquire_lock(token)
            self.assertTrue(store.begin_job(token, SLOT, newer["job"], filename="newer.xml"))

        with self.after_ownership_read(take_over):
            store.abort_job(token, SLOT, old)

        self.assertEqual(store._current_job_id(token, SLOT), newer["job"])
        self.assertEqual(cache.get(store._lock_key(token, SLOT))["job_id"], newer["job"])

    def test_abort_of_the_current_job_removes_pointer_lock_and_data(self):
        token = self.workspace()
        job = self.start_job(token)
        self.assertEqual(self.publish(token, job), store.PUBLISHED)
        store.abort_job(token, SLOT, job)
        self.assertIsNone(store._current_job_id(token, SLOT))
        self.assertFalse(store.slot_is_locked(token, SLOT))
        self.assert_no_job_data(token, job)

    def test_begin_job_requires_a_lock_the_job_still_owns(self):
        token = self.workspace()
        published = self.start_job(token)
        self.assertEqual(self.publish(token, published), store.PUBLISHED)
        self.assertTrue(store.release_slot(token, SLOT, published))

        never_locked = store.new_job_id()
        self.assertFalse(store.begin_job(token, SLOT, never_locked, filename="x.xml"))
        self.assertEqual(store._current_job_id(token, SLOT), published)
        self.assertIsNotNone(store.read_result(token, SLOT))  # previous data untouched

        # Acquired once, then lost to expiry and a newer upload.
        stale = store.new_job_id()
        self.assertTrue(store.acquire_slot(token, SLOT, stale, filename="stale.xml"))
        newer = self.expire_and_reacquire_lock(token)
        self.assertTrue(store.begin_job(token, SLOT, newer, filename="newer.xml"))

        self.assertFalse(store.begin_job(token, SLOT, stale, filename="stale.xml"))
        self.assertEqual(store._current_job_id(token, SLOT), newer)
        self.assertEqual(cache.get(store._lock_key(token, SLOT))["job_id"], newer)

    def test_begin_job_that_loses_the_lock_mid_transaction_changes_nothing(self):
        token = self.workspace()
        stale = store.new_job_id()
        self.assertTrue(store.acquire_slot(token, SLOT, stale, filename="stale.xml"))
        newer = {}

        def take_over():
            newer["job"] = self.expire_and_reacquire_lock(token)
            self.assertTrue(store.begin_job(token, SLOT, newer["job"], filename="newer.xml"))

        with self.after_ownership_read(take_over):
            self.assertFalse(store.begin_job(token, SLOT, stale, filename="stale.xml"))

        self.assertEqual(store._current_job_id(token, SLOT), newer["job"])
        self.assertEqual(cache.get(store._lock_key(token, SLOT))["job_id"], newer["job"])

    def test_begin_job_refuses_a_cleared_workspace_and_releases_its_lock(self):
        token = self.workspace()
        job = store.new_job_id()
        self.assertTrue(store.acquire_slot(token, SLOT, job, filename="x.xml"))
        cache.delete(store._meta_key(token))
        self.assertFalse(store.begin_job(token, SLOT, job, filename="x.xml"))
        self.assertIsNone(cache.get(store._pointer_key(token, SLOT)))
        self.assertFalse(store.slot_is_locked(token, SLOT))

    def test_begin_job_deletes_the_previous_generation_with_the_pointer_swap(self):
        token = self.workspace()
        first = self.start_job(token)
        self.assertEqual(self.publish(token, first), store.PUBLISHED)
        self.assertTrue(store.release_slot(token, SLOT, first))
        second = self.start_job(token)
        self.assert_no_job_data(token, first)
        self.assertEqual(store._current_job_id(token, SLOT), second)
        self.assertEqual(self.ledger(), {})

    # -- publication vs. clear / remove / newer job ---------------------------

    def test_publish_stores_result_workbook_and_ledger_entry_together(self):
        token = self.workspace(user_id=3)
        job = self.start_job(token)
        self.assertEqual(self.publish(token, job, workbook=b"x" * 100), store.PUBLISHED)
        result, workbook = store.read_slot(token, SLOT)
        self.assertEqual(result, {"total_findings": 1})
        self.assertEqual(workbook, b"x" * 100)
        entry = self.ledger()[store._ledger_entry_id(token, SLOT, job)]
        self.assertEqual(entry["u"], 3)
        self.assertEqual(entry["b"], store.result_size({"total_findings": 1}, b"x" * 100))

    def test_publish_after_clear_remove_or_replacement_stores_nothing(self):
        for name, invalidate in (
            ("clear", lambda token: store.delete_all(token)),
            ("remove", lambda token: store.delete_result(token, SLOT)),
            ("newer job", lambda token: self.start_job_after_expiry(token)),
        ):
            with self.subTest(invalidated_by=name):
                token = self.workspace()
                job = self.start_job(token)
                invalidate(token)
                self.assertEqual(self.publish(token, job), store.PUBLISH_STALE)
                self.assert_no_job_data(token, job)
                self.assertFalse(store.publish_error(token, SLOT, job, "late error"))
                self.assert_no_job_data(token, job)

    def start_job_after_expiry(self, token):
        newer = self.expire_and_reacquire_lock(token)
        self.assertTrue(store.begin_job(token, SLOT, newer, filename="newer.xml"))
        return newer

    def test_clear_landing_inside_a_publish_leaves_no_retained_data(self):
        """Clear/remove/replace between the publisher's check and its write."""
        for name, invalidate in (
            ("clear", lambda token: store.delete_all(token)),
            ("remove", lambda token: store.delete_result(token, SLOT)),
            ("newer job", lambda token: self.start_job_after_expiry(token)),
        ):
            with self.subTest(invalidated_by=name):
                token = self.workspace()
                job = self.start_job(token)
                with self.after_ownership_read(lambda token=token: invalidate(token)) as state:
                    outcome = self.publish(token, job)
                self.assertTrue(state["fired"])
                self.assertEqual(outcome, store.PUBLISH_STALE)
                self.assert_no_job_data(token, job)

    def test_clear_after_publish_deletes_data_and_ledger_entry(self):
        token = self.workspace()
        job = self.start_job(token)
        self.assertEqual(self.publish(token, job), store.PUBLISHED)
        store.delete_all(token)
        self.assert_no_job_data(token, job)
        self.assertEqual(self.ledger(), {})
        self.assertIsNone(cache.get(store._pointer_key(token, SLOT)))
        self.assertFalse(store.slot_is_locked(token, SLOT))

    def test_remove_refuses_while_a_job_holds_the_lock_and_never_unlocks_it(self):
        token = self.workspace()
        job = self.start_job(token)
        self.assertFalse(store.remove_result(token, SLOT))
        self.assertEqual(cache.get(store._lock_key(token, SLOT))["job_id"], job)
        self.assertEqual(store._current_job_id(token, SLOT), job)
        self.assertEqual(self.publish(token, job), store.PUBLISHED)
        self.assertTrue(store.release_slot(token, SLOT, job))

        self.assertTrue(store.remove_result(token, SLOT))
        self.assert_no_job_data(token, job)
        self.assertFalse(store.slot_is_locked(token, SLOT))
        self.assertEqual(self.ledger(), {})

    # -- backend failure ------------------------------------------------------

    def test_backend_failure_never_reports_success_or_unlocks_anything(self):
        token = self.workspace()
        job = self.start_job(token)
        keys, _refused = store.acquire_admission(1, job)
        failed = atomic.Outcome(failed=True, reason="backend")

        with mock.patch.object(atomic, "transact", return_value=failed):
            self.assertFalse(store.release_slot(token, SLOT, job))
            self.assertFalse(store._release_owned(keys[0], job))
            self.assertEqual(self.publish(token, job), store.PUBLISH_FAILED)
            self.assertFalse(store.publish_error(token, SLOT, job, "boom"))
            other = store.new_job_id()
            self.assertFalse(store.begin_job(token, SLOT, other, filename="other.xml"))
            self.assertFalse(store.remove_result(token, SLOT))

        self.assertEqual(cache.get(store._lock_key(token, SLOT))["job_id"], job)
        self.assertEqual([cache.get(key) for key in keys], [job, job])
        self.assertEqual(store._current_job_id(token, SLOT), job)
        self.assert_no_job_data(token, job)

    def test_unavailable_cache_fails_closed_at_every_reservation(self):
        token = self.workspace()
        with mock.patch.object(atomic, "add", return_value=False):
            self.assertFalse(store.acquire_slot(token, SLOT, "job", filename="x.xml"))
            self.assertEqual(store.acquire_admission(1, "job"), (None, "user"))
            self.assertEqual(store.acquire_upload_stage(1, "request"), (None, "user"))
            self.assertFalse(store.remove_result(token, SLOT))

    # -- concurrency ----------------------------------------------------------

    def _run_threads(self, count, target):
        barrier = threading.Barrier(count)
        results, errors = [None] * count, []

        def runner(index):
            try:
                barrier.wait(timeout=10)
                results[index] = target(index)
            except Exception as exc:  # pragma: no cover - reported below
                errors.append(exc)

        threads = [threading.Thread(target=runner, args=(index,)) for index in range(count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        self.assertEqual(errors, [])
        return results

    @override_settings(SCAN_PROCESSING_MAX_ACTIVE_JOBS_PER_USER=2, SCAN_PROCESSING_MAX_ACTIVE_JOBS_GLOBAL=3)
    def test_concurrent_admission_with_stale_releases_never_exceeds_the_limits(self):
        users = 4
        for _round in range(5):
            cache.clear()
            # A stale owner keeps trying to release every slot while others acquire.
            stale_keys = [store._global_admission_key(index) for index in range(3)] + [
                store._user_admission_key(user, index) for user in range(users) for index in range(2)
            ]

            def attempt(index):
                for key in stale_keys:
                    store._release_owned(key, "expired-job")
                job = f"job-{index}"
                keys, _refused = store.acquire_admission(index % users, job)
                for key in stale_keys:
                    store._release_owned(key, "expired-job")
                return (job, keys)

            results = self._run_threads(16, attempt)
            admitted = [(job, keys) for job, keys in results if keys]
            self.assertLessEqual(len(admitted), 3)
            self.assertGreaterEqual(len(admitted), 1)
            for user in range(users):
                held = [job for job, _keys in admitted if int(job.split("-")[1]) % users == user]
                self.assertLessEqual(len(held), 2)
            # Every admitted job still holds exactly the keys it was given.
            for job, keys in admitted:
                self.assertEqual([cache.get(key) for key in keys], [job, job])
            self.assertEqual(len({key for _job, keys in admitted for key in keys}), 2 * len(admitted))
            for job, keys in admitted:
                store.release_admission(keys, job)
            self.assertEqual([cache.get(key) for key in stale_keys], [None] * len(stale_keys))

    def test_concurrent_uploads_for_one_slot_admit_exactly_one_current_job(self):
        token = self.workspace()

        def attempt(index):
            job = store.new_job_id()
            # A release by a job that never owned the lock must not let a second one in.
            store.release_slot(token, SLOT, "expired-job")
            if not store.acquire_slot(token, SLOT, job, filename=f"{index}.xml"):
                return None
            return job if store.begin_job(token, SLOT, job, filename=f"{index}.xml") else None

        winners = [job for job in self._run_threads(12, attempt) if job]
        self.assertEqual(len(winners), 1)
        self.assertEqual(store._current_job_id(token, SLOT), winners[0])
        self.assertEqual(cache.get(store._lock_key(token, SLOT))["job_id"], winners[0])

    @override_settings(
        SCAN_PROCESSING_MAX_RETAINED_RESULTS_PER_USER=3, SCAN_PROCESSING_MAX_RETAINED_RESULTS_GLOBAL=50
    )
    def test_concurrent_publishes_respect_the_retention_quota_exactly(self):
        jobs = []
        for _index in range(10):
            token = self.workspace(user_id=5)
            jobs.append((token, self.start_job(token)))

        outcomes = self._run_threads(len(jobs), lambda index: self.publish(*jobs[index]))

        self.assertEqual(outcomes.count(store.PUBLISHED), 3)
        self.assertEqual(outcomes.count(store.PUBLISH_QUOTA_USER), 7)
        self.assertEqual(len(self.ledger()), 3)
        stored = [token for token, _job in jobs if store.read_result(token, SLOT) is not None]
        self.assertEqual(len(stored), 3)
        for (token, job), outcome in zip(jobs, outcomes):
            if outcome != store.PUBLISHED:
                self.assert_no_job_data(token, job)


class LocMemAtomicLifecycleTests(AtomicLifecycleMixin, SimpleTestCase):
    """The fallback used by the test settings (process lock around the cache API)."""

    def test_backend_is_reported_atomic(self):
        self.assertFalse(atomic.is_redis())
        self.assertTrue(atomic.backend_is_atomic())

    def test_other_writers_wait_for_a_transaction_in_progress(self):
        """``add`` (lock acquisition) cannot land between a transaction's read and write."""
        key = "scan_processing:test:lock"
        self.assertTrue(atomic.add(key, "old", 60))
        inside, finished = threading.Event(), threading.Event()
        observed = {}

        def other_writer():
            inside.wait(timeout=5)
            cache.delete(key)  # expiry is not serialized by the lock ...
            observed["added"] = atomic.add(key, "new", 60)  # ... but re-acquisition is
            finished.set()

        def plan(values):
            inside.set()
            # Give the other thread ample time; it must still be blocked in ``add``.
            observed["finished_during_plan"] = finished.wait(timeout=0.3)
            return atomic.Plan(deletes=[key]) if values[key] == "old" else atomic.Abort()

        thread = threading.Thread(target=other_writer)
        thread.start()
        outcome = atomic.transact([key], plan, 60)
        thread.join(timeout=5)

        self.assertFalse(observed["finished_during_plan"])
        self.assertTrue(observed["added"])
        self.assertEqual(cache.get(key), "new")
        # The guard changed (expired) under the transaction, so it re-read and refused.
        self.assertFalse(outcome.applied)

    def test_interrupted_publish_is_removed_by_clear(self):
        """A worker dying between the workbook write and the result write."""
        token = self.workspace()
        job = self.start_job(token)
        result_key = store._result_key(token, SLOT, job)
        real_set = cache.set

        def dying_set(key, value, *args, **kwargs):
            if key == result_key:
                raise KeyboardInterrupt("worker killed")
            return real_set(key, value, *args, **kwargs)

        with mock.patch.object(cache, "set", side_effect=dying_set):
            with self.assertRaises(KeyboardInterrupt):
                self.publish(token, job)
        self.assertIsNone(store.read_result(token, SLOT))  # never served half-written

        store.delete_all(token)
        self.assert_no_job_data(token, job)
        self.assertEqual(self.ledger(), {})
