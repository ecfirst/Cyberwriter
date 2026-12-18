"""CW-13 and CW-05 (round 3): one lifetime per job, deletion that works from the ledger,
deletes that are reported honestly, and parked-byte reservations.

:class:`JobLifecycleMixin` and :class:`ParkedReservationMixin` hold the
backend-independent tests. They run here against the test settings' ``LocMemCache``
and again, unchanged, against a real Redis server through django-redis in
``test_scan_processing_redis.py``.

Time is never slept through. A key's remaining lifetime is read from the backend
(:meth:`JobLifecycleMixin.remaining`), earlier writes are aged with ``cache.touch``,
and the LocMem-only tests move the clock itself.
"""

# Standard Libraries
import asyncio
import os
import shutil
import tempfile
import threading
import time
from contextlib import contextmanager
from unittest import mock

# Django Imports
from django.core.cache import cache
from django.core.files.base import ContentFile
from django.core.files.storage import default_storage
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import SimpleTestCase, override_settings

# Ghostwriter Libraries
from ghostwriter.rolodex import scan_processing as store
from ghostwriter.rolodex import scan_processing_cache as atomic
from ghostwriter.rolodex.tests.test_scan_processing_atomic import SLOT, StoreHarness

TTL = store.SCAN_PROCESSING_TTL


@contextmanager
def failing_transactions(count=None):
    """Make the next ``count`` store transactions (all of them if ``None``) fail.

    What the store sees when the cache does not complete a transaction: an outcome
    that is neither applied nor refused, with nothing written.
    """
    real = atomic.transact
    state = {"left": count, "failed": 0}

    def flaky(*args, **kwargs):
        if state["left"] is None or state["left"] > 0:
            if state["left"] is not None:
                state["left"] -= 1
            state["failed"] += 1
            return atomic.Outcome(failed=True, reason="backend")
        return real(*args, **kwargs)

    with mock.patch.object(atomic, "transact", side_effect=flaky):
        yield state


class JobLifecycleMixin(StoreHarness):
    # Function in scan_processing_cache that reads a transaction's guard keys.
    READ_SEAM = "_read_locked"

    def setUp(self):
        super().setUp()
        cache.clear()

    def remaining(self, key):
        """Seconds until ``key`` expires; ``None`` if it is absent or never expires."""
        expires = cache._expire_info.get(cache.make_key(key))
        if expires is None or cache.get(key) is None:
            return None
        return expires - time.time()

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

    def published(self, user_id=1, workbook=b"workbook"):
        token = self.workspace(user_id=user_id)
        job = self.start_job(token)
        self.assertEqual(self.publish(token, job, workbook=workbook), store.PUBLISHED)
        self.assertTrue(store.release_slot(token, SLOT, job))
        return token, job

    def failed_job(self, user_id=1, message="boom"):
        token = self.workspace(user_id=user_id)
        job = self.start_job(token)
        self.assertTrue(store.publish_error(token, SLOT, job, message))
        self.assertTrue(store.release_slot(token, SLOT, job))
        return token, job

    def entry_id(self, token, job, slot=SLOT):
        return store._ledger_entry_id(token, slot, job)

    def lose_pointer(self, token, slot=SLOT):
        """The slot's pointer expired or was evicted while its data survived."""
        cache.delete(store._pointer_key(token, slot))

    # -- one lifetime ---------------------------------------------------------

    def assert_one_lifetime(self, keys):
        lifetimes = {key: self.remaining(key) for key in keys}
        for key, lifetime in lifetimes.items():
            self.assertIsNotNone(lifetime, key)
            # Never beyond the retention policy, and freshly written.
            self.assertLessEqual(lifetime, TTL, key)
            self.assertGreater(lifetime, TTL - 60, key)
        self.assertLess(max(lifetimes.values()) - min(lifetimes.values()), 1.0, lifetimes)

    def test_late_publish_gives_pointer_workspace_result_and_workbook_one_expiry(self):
        """The reviewed defect: the pointer kept the expiry it got when the job began."""
        token = self.workspace()
        job = self.start_job(token)
        pointer_key, meta_key = store._pointer_key(token, SLOT), store._meta_key(token)
        # The job ran for almost the whole retention period before it published.
        for key in (pointer_key, meta_key):
            self.assertTrue(cache.touch(key, 120))
            self.assertLessEqual(self.remaining(key), 120)

        self.assertEqual(self.publish(token, job), store.PUBLISHED)

        self.assert_one_lifetime(
            [pointer_key, meta_key, store._result_key(token, SLOT, job), store._xlsx_key(token, SLOT, job)]
        )
        entry = self.ledger()[self.entry_id(token, job)]
        self.assertLessEqual(entry["e"], time.time() + TTL)

    def test_recorded_error_shares_its_expiry_with_pointer_and_workspace(self):
        token = self.workspace()
        job = self.start_job(token)
        pointer_key, meta_key = store._pointer_key(token, SLOT), store._meta_key(token)
        for key in (pointer_key, meta_key):
            self.assertTrue(cache.touch(key, 120))

        self.assertTrue(store.publish_error(token, SLOT, job, "boom"))

        self.assert_one_lifetime([pointer_key, meta_key, store._error_key(token, SLOT, job)])

    def test_new_job_renews_the_workspace_record_with_its_pointer(self):
        token = self.workspace()
        self.assertTrue(cache.touch(store._meta_key(token), 120))
        self.start_job(token)
        self.assert_one_lifetime([store._pointer_key(token, SLOT), store._meta_key(token)])

    def test_publish_never_extends_another_slots_data(self):
        """Renewing the workspace record must not lengthen what another slot stored."""
        token = self.workspace()
        other = self.start_job(token, slot=store.SLOT_NEXPOSE)
        self.assertEqual(self.publish(token, other, slot=store.SLOT_NEXPOSE), store.PUBLISHED)
        other_keys = [
            store._pointer_key(token, store.SLOT_NEXPOSE),
            store._result_key(token, store.SLOT_NEXPOSE, other),
            store._xlsx_key(token, store.SLOT_NEXPOSE, other),
        ]
        for key in other_keys:
            self.assertTrue(cache.touch(key, 300))

        job = self.start_job(token)
        self.assertEqual(self.publish(token, job), store.PUBLISHED)

        for key in other_keys:
            self.assertLessEqual(self.remaining(key), 300, key)

    # -- deletion finds generations through the ledger ------------------------

    def test_clear_with_a_missing_pointer_deletes_result_workbook_and_entry(self):
        """The reviewed defect: clear only looked at the pointer and dropped the entry."""
        token, job = self.published()
        self.lose_pointer(token)

        self.assertEqual(store.delete_workspace(token), store.CLEARED)

        self.assert_no_job_data(token, job)
        self.assertEqual(self.ledger(), {})
        self.assertFalse(store.workspace_exists(token))

    def test_clear_with_a_missing_pointer_deletes_a_recorded_error(self):
        token, job = self.failed_job()
        self.lose_pointer(token)
        self.assertEqual(store.delete_workspace(token), store.CLEARED)
        self.assert_no_job_data(token, job)
        self.assertEqual(self.ledger(), {})

    def test_remove_with_a_missing_pointer_deletes_result_workbook_and_entry(self):
        for name, make in (("result", self.published), ("error", self.failed_job)):
            with self.subTest(stored=name):
                token, job = make()
                self.lose_pointer(token)
                self.assertEqual(store.remove_slot(token, SLOT), store.REMOVED)
                self.assert_no_job_data(token, job)
                self.assertNotIn(self.entry_id(token, job), self.ledger())
                self.assertFalse(store.slot_is_locked(token, SLOT))
                self.assertTrue(store.workspace_exists(token))

    def test_replacement_with_a_missing_pointer_deletes_the_old_generation_only(self):
        token, old = self.published()
        self.lose_pointer(token)

        new = self.start_job(token, filename="replacement.xml")
        # The old generation went with the pointer swap, not at some later time.
        self.assert_no_job_data(token, old)
        self.assertEqual(self.publish(token, new, workbook=b"new workbook", findings=2), store.PUBLISHED)

        self.assertEqual(store.read_slot(token, SLOT), ({"total_findings": 2}, b"new workbook"))
        self.assertEqual(list(self.ledger()), [self.entry_id(token, new)])
        self.assert_no_job_data(token, old)

    def test_delete_never_touches_another_workspace_or_slot(self):
        token, job = self.published(user_id=1)
        other_token, other_job = self.published(user_id=2)
        nexpose = self.start_job(token, slot=store.SLOT_NEXPOSE)
        self.assertEqual(self.publish(token, nexpose, slot=store.SLOT_NEXPOSE), store.PUBLISHED)
        self.assertTrue(store.release_slot(token, store.SLOT_NEXPOSE, nexpose))
        self.lose_pointer(token)

        self.assertEqual(store.remove_slot(token, SLOT), store.REMOVED)

        self.assert_no_job_data(token, job)
        self.assertIsNotNone(store.read_result(token, store.SLOT_NEXPOSE))
        self.assertIsNotNone(store.read_result(other_token, SLOT))
        self.assertEqual(
            sorted(self.ledger()),
            sorted([self.entry_id(token, nexpose, store.SLOT_NEXPOSE), self.entry_id(other_token, other_job)]),
        )

    # -- a publish that lands inside a delete ---------------------------------

    def test_publish_landing_inside_clear_remove_or_replacement_is_deleted_with_it(self):
        """The deleting transaction re-reads and takes the late result with it."""

        def replace(token):
            newer = store.new_job_id()
            self.assertTrue(store.begin_job(token, SLOT, newer, filename="newer.xml"))

        for name, delete in (
            ("clear", lambda token: self.assertEqual(store.delete_workspace(token), store.CLEARED)),
            ("remove", lambda token: self.assertTrue(store.delete_result(token, SLOT))),
            ("replacement", replace),
        ):
            with self.subTest(deleted_by=name):
                token = self.workspace()
                job = self.start_job(token)
                outcome = {}
                if name == "replacement":
                    # A newer upload took the lock after the old job's lock expired.
                    newer = self.expire_and_reacquire_lock(token)

                    def replace_with_newer(token, newer=newer):
                        self.assertTrue(store.begin_job(token, SLOT, newer, filename="newer.xml"))

                    delete = replace_with_newer

                def late_publish(token=token, job=job, outcome=outcome):
                    outcome["publish"] = self.publish(token, job)

                with self.after_ownership_read(late_publish) as state:
                    delete(token)

                self.assertTrue(state["fired"])
                self.assertEqual(outcome["publish"], store.PUBLISHED)
                self.assert_no_job_data(token, job)
                self.assertNotIn(self.entry_id(token, job), self.ledger())

    # -- reconciliation of partial loss ---------------------------------------

    def test_reconcile_keeps_a_whole_reachable_job(self):
        token, job = self.published()
        failed_token, failed = self.failed_job(user_id=2)
        self.assertEqual(store.reconcile_retention(), 0)
        self.assertEqual(store.sweep_unindexed_job_data(), 0)
        self.assertIsNotNone(store.read_result(token, SLOT))
        self.assertEqual(store.get_errors(failed_token), {store.UPLOAD_FIELD_BURP: "boom"})
        self.assertEqual(len(self.ledger()), 2)

    def test_reconcile_deletes_the_workbook_of_an_evicted_result(self):
        """The reviewed defect: the entry was dropped and the workbook left behind."""
        token, job = self.published()
        cache.delete(store._result_key(token, SLOT, job))

        self.assertEqual(store.reconcile_retention(), 1)

        self.assertIsNone(cache.get(store._xlsx_key(token, SLOT, job)))
        self.assert_no_job_data(token, job)

    def test_reconcile_deletes_a_result_whose_workbook_was_evicted(self):
        token, job = self.published()
        cache.delete(store._xlsx_key(token, SLOT, job))
        self.assertEqual(store.reconcile_retention(), 1)
        self.assert_no_job_data(token, job)

    def test_reconcile_drops_an_error_entry_whose_error_was_evicted(self):
        token, job = self.failed_job()
        cache.delete(store._error_key(token, SLOT, job))
        self.assertEqual(store.reconcile_retention(), 1)
        self.assert_no_job_data(token, job)

    def test_reconcile_deletes_data_nobody_can_reach(self):
        for name, lose in (
            ("pointer", lambda token: self.lose_pointer(token)),
            ("workspace record", lambda token: cache.delete(store._meta_key(token))),
        ):
            for stored, make in (("result", self.published), ("error", self.failed_job)):
                with self.subTest(lost=name, stored=stored):
                    token, job = make()
                    lose(token)
                    self.assertEqual(store.reconcile_retention(), 1)
                    self.assert_no_job_data(token, job)
                    # A pointer is not left naming deleted data in a dead workspace.
                    if name == "workspace record":
                        self.assertIsNone(cache.get(store._pointer_key(token, SLOT)))

    def test_reconcile_deletes_the_data_of_an_expired_entry(self):
        token, job = self.published()
        raw = cache.get(store._LEDGER_KEY)
        raw[self.entry_id(token, job)]["e"] = time.time() - 1
        cache.set(store._LEDGER_KEY, raw, TTL)

        self.assertEqual(store.reconcile_retention(), 1)

        for key in self.job_keys(token, job):
            self.assertIsNone(cache.get(key), key)
        self.assertEqual(cache.get(store._LEDGER_KEY), {})

    def test_reconcile_never_deletes_when_the_cache_cannot_be_read(self):
        """A quiet ``None`` from a failing cache is not "the result is missing"."""
        token, job = self.published()
        with mock.patch.object(cache, "has_key", return_value=False), failing_transactions():
            self.assertEqual(store.reconcile_retention(), 0)
        with mock.patch.object(atomic, "healthy", return_value=False):
            self.assertEqual(store.reconcile_retention(), 0)
            self.assertEqual(store.sweep_unindexed_job_data(), 0)
        self.assertEqual(store.read_slot(token, SLOT), ({"total_findings": 1}, b"workbook"))
        self.assertIn(self.entry_id(token, job), self.ledger())

    def test_reconcile_leaves_a_result_that_reappears_under_the_transaction(self):
        """A key believed missing is a guard: the delete is refused if it is there."""
        token, job = self.published()
        result_key = store._result_key(token, SLOT, job)
        with mock.patch.object(cache, "has_key", return_value=False):
            self.assertEqual(store.reconcile_retention(), 0)
        self.assertIsNotNone(cache.get(result_key))
        self.assertIn(self.entry_id(token, job), self.ledger())

    def test_sweep_deletes_job_data_the_ledger_does_not_name(self):
        token, job = self.published()
        orphan_token, orphan = self.workspace(user_id=2), store.new_job_id()
        orphan_keys = self.job_keys(orphan_token, orphan)
        for key in orphan_keys:
            cache.set(key, {"left": "behind"}, TTL)
        # Not job data: never touched.
        cache.set(store._lock_key(orphan_token, SLOT), {"job_id": "x"}, 60)

        self.assertEqual(store.sweep_unindexed_job_data(), len(orphan_keys))

        for key in orphan_keys:
            self.assertIsNone(cache.get(key), key)
        self.assertIsNotNone(cache.get(store._lock_key(orphan_token, SLOT)))
        self.assertIsNotNone(cache.get(store._meta_key(orphan_token)))
        self.assertEqual(store.read_slot(token, SLOT), ({"total_findings": 1}, b"workbook"))
        self.assertEqual(store.sweep_unindexed_job_data(), 0)

    def test_sweep_finds_everything_after_the_ledger_itself_was_lost(self):
        token, job = self.published()
        cache.delete(store._LEDGER_KEY)  # evicted
        self.assertEqual(store.retention_usage(1)["user_count"], 0)

        self.assertEqual(store.sweep_unindexed_job_data(), 2)  # result and workbook

        for key in self.job_keys(token, job):
            self.assertIsNone(cache.get(key), key)

    def test_sweep_spares_a_result_published_after_it_listed_the_keys(self):
        token = self.workspace()
        job = self.start_job(token)
        real = atomic.list_keys

        def listing_then_publish(pattern):
            keys = real(pattern)
            self.assertEqual(self.publish(token, job), store.PUBLISHED)
            return keys

        orphan = self.job_keys(self.workspace(user_id=2), store.new_job_id())[0]
        cache.set(orphan, {"left": "behind"}, TTL)
        with mock.patch.object(atomic, "list_keys", side_effect=listing_then_publish):
            self.assertEqual(store.sweep_unindexed_job_data(), 1)

        self.assertIsNone(cache.get(orphan))
        self.assertEqual(store.read_slot(token, SLOT), ({"total_findings": 1}, b"workbook"))

    def test_housekeeping_reports_what_it_reconciled(self):
        token, job = self.published()
        self.lose_pointer(token)
        cache.set(self.job_keys(self.workspace(user_id=2), store.new_job_id())[0], {"x": 1}, TTL)

        summary = store.run_housekeeping()

        self.assertEqual(summary["ledger_entries_removed"], 1)
        self.assertEqual(summary["unindexed_keys_removed"], 1)
        self.assert_no_job_data(token, job)

    # -- accounting -----------------------------------------------------------

    @override_settings(SCAN_PROCESSING_MAX_RETAINED_RESULTS_PER_USER=1)
    def test_errors_are_indexed_but_hold_no_quota(self):
        failed_token, failed = self.failed_job(user_id=4)
        self.assertEqual(self.ledger()[self.entry_id(failed_token, failed)]["k"], "e")
        self.assertEqual(store.retention_usage(4)["user_count"], 0)
        self.assertEqual(store.retention_refusal(4, "another-token", SLOT), "")

        token = self.workspace(user_id=4)
        job = self.start_job(token)
        self.assertEqual(self.publish(token, job), store.PUBLISHED)
        self.assertEqual(store.retention_usage(4)["user_count"], 1)

    def test_recorded_errors_are_capped_per_account_and_evicted_with_their_keys(self):
        with mock.patch.object(store, "_MAX_ERROR_ENTRIES_PER_USER", 3):
            failures = [self.failed_job(user_id=6, message=f"error {index}") for index in range(5)]
            other_token, other = self.failed_job(user_id=7)

        ledger = self.ledger()
        kept = [(token, job) for token, job in failures if self.entry_id(token, job) in ledger]
        self.assertEqual(kept, failures[2:])
        for token, job in failures[:2]:
            self.assert_no_job_data(token, job)
        for token, job in failures[2:]:
            self.assertIsNotNone(cache.get(store._error_key(token, SLOT, job)))
        self.assertIn(self.entry_id(other_token, other), ledger)

    def test_error_after_an_uncertain_publish_leaves_no_result_behind(self):
        """A publish whose reply was lost may have stored the result; the error replaces it."""
        token = self.workspace()
        job = self.start_job(token)
        self.assertEqual(self.publish(token, job), store.PUBLISHED)

        self.assertTrue(store.publish_error(token, SLOT, job, "could not be confirmed"))

        self.assertIsNone(cache.get(store._result_key(token, SLOT, job)))
        self.assertIsNone(cache.get(store._xlsx_key(token, SLOT, job)))
        self.assertIsNone(store.read_result(token, SLOT))
        entry = self.ledger()[self.entry_id(token, job)]
        self.assertEqual((entry["k"], entry["b"]), ("e", 0))
        self.assertEqual(store.retention_usage(1)["user_count"], 0)

    def test_result_after_an_error_replaces_the_error_entry(self):
        token = self.workspace()
        job = self.start_job(token)
        self.assertTrue(store.publish_error(token, SLOT, job, "first attempt"))
        self.assertEqual(self.publish(token, job), store.PUBLISHED)
        self.assertIsNone(cache.get(store._error_key(token, SLOT, job)))
        entry = self.ledger()[self.entry_id(token, job)]
        self.assertNotIn("k", entry)
        self.assertEqual(entry["x"], 1)

    def test_entries_written_by_the_previous_release_are_still_read_and_deleted(self):
        """Rollout: an entry without the new fields is a result; its workbook is not required."""
        token, job = self.published()
        raw = cache.get(store._LEDGER_KEY)
        raw[self.entry_id(token, job)].pop("x")
        cache.set(store._LEDGER_KEY, raw, TTL)
        cache.delete(store._xlsx_key(token, SLOT, job))  # that release stored none for some results

        self.assertEqual(store.reconcile_retention(), 0)
        self.assertEqual(store.retention_usage(1)["user_count"], 1)
        self.assertEqual(store.delete_workspace(token), store.CLEARED)
        self.assert_no_job_data(token, job)

    # -- honest deletes -------------------------------------------------------

    def test_clear_that_is_not_confirmed_is_pending_and_housekeeping_finishes_it(self):
        token, job = self.published()
        running = self.start_job(token, slot=store.SLOT_NEXPOSE)

        with failing_transactions(1):
            self.assertEqual(store.delete_workspace(token), store.CLEAR_PENDING)

        # Closed: nothing can write to it or start in it any more ...
        self.assertFalse(store.workspace_exists(token))
        self.assertEqual(self.publish(token, running, slot=store.SLOT_NEXPOSE), store.PUBLISH_STALE)
        self.assertFalse(store.job_may_start(token, store.SLOT_NEXPOSE, running))
        # ... but the stored result is still there and still accounted for.
        self.assertIsNotNone(cache.get(store._result_key(token, SLOT, job)))
        self.assertIn(self.entry_id(token, job), self.ledger())
        self.assertEqual(store.retention_usage(1)["user_count"], 1)

        self.assertEqual(store.reconcile_retention(), 1)
        self.assert_no_job_data(token, job)
        self.assertIsNone(cache.get(store._pointer_key(token, SLOT)))
        self.assertEqual(store.retention_usage(1)["user_count"], 0)

    def test_clear_with_the_cache_failing_is_failed_and_changes_nothing(self):
        token, job = self.published()
        with failing_transactions():
            self.assertEqual(store.delete_workspace(token), store.CLEAR_FAILED)
            self.assertFalse(store.delete_all(token))

        self.assertTrue(store.workspace_exists(token))
        self.assertEqual(store.read_slot(token, SLOT), ({"total_findings": 1}, b"workbook"))
        self.assertIn(self.entry_id(token, job), self.ledger())
        # It can simply be cleared again.
        self.assertEqual(store.delete_workspace(token), store.CLEARED)
        self.assert_no_job_data(token, job)

    def test_clear_workspace_keeps_the_session_on_a_workspace_it_could_not_clear(self):
        request = mock.Mock()
        request.user = mock.Mock(pk=1)
        request.user.get_username.return_value = "user-1"
        request.session = {}
        token = store.new_token(request)
        job = self.start_job(token)
        self.assertEqual(self.publish(token, job), store.PUBLISHED)

        with failing_transactions():
            self.assertEqual(store.clear_workspace(request), (token, store.CLEAR_FAILED))
        self.assertEqual(request.session[store.SESSION_TOKEN_KEY], token)

        with failing_transactions(1):
            pending_token, status = store.clear_workspace(request)
        self.assertEqual(status, store.CLEAR_PENDING)
        self.assertNotEqual(pending_token, token)
        self.assertEqual(request.session[store.SESSION_TOKEN_KEY], pending_token)

        cleared_token, status = store.clear_workspace(request)
        self.assertEqual(status, store.CLEARED)
        self.assertNotEqual(cleared_token, pending_token)

    def test_remove_that_is_not_confirmed_reports_failure_and_keeps_the_result(self):
        token, job = self.published()

        with failing_transactions(1):
            self.assertEqual(store.remove_slot(token, SLOT), store.REMOVE_FAILED)

        self.assertEqual(store.read_slot(token, SLOT), ({"total_findings": 1}, b"workbook"))
        self.assertIn(self.entry_id(token, job), self.ledger())
        self.assertFalse(store.slot_is_locked(token, SLOT))  # its own lock was given back
        with failing_transactions():
            self.assertFalse(store.remove_result(token, SLOT))
            self.assertFalse(store.delete_result(token, SLOT))
        self.assertIsNotNone(store.read_result(token, SLOT))

    def test_remove_with_the_cache_down_is_a_failure_not_busy(self):
        token, _job = self.published()
        with mock.patch.object(atomic, "add", return_value=False), mock.patch.object(
            atomic, "healthy", return_value=False
        ):
            self.assertEqual(store.remove_slot(token, SLOT), store.REMOVE_FAILED)
        # A slot that really is being processed is still "busy".
        self.start_job(token)
        self.assertEqual(store.remove_slot(token, SLOT), store.REMOVE_BUSY)

    def test_failed_delete_of_a_result_does_not_delete_piecemeal(self):
        """No fallback that drops the pointer or lock while the data survives."""
        token, job = self.published()
        with failing_transactions(), mock.patch.object(cache, "delete") as plain_delete, mock.patch.object(
            cache, "delete_many"
        ) as plain_delete_many:
            self.assertFalse(store.delete_result(token, SLOT))
        plain_delete.assert_not_called()
        plain_delete_many.assert_not_called()
        self.assertEqual(store._current_job_id(token, SLOT), job)


class LocMemJobLifecycleTests(JobLifecycleMixin, SimpleTestCase):
    """The fallback used by the test settings, where the clock can be moved."""

    @contextmanager
    def at(self, moment):
        with mock.patch("time.time", return_value=moment):
            yield

    def test_everything_a_job_stored_is_reachable_until_it_expires_and_then_gone_together(self):
        start = time.time()
        with self.at(start):
            token = self.workspace()
            job = self.start_job(token)
        keys = [
            store._meta_key(token),
            store._pointer_key(token, SLOT),
            store._result_key(token, SLOT, job),
            store._xlsx_key(token, SLOT, job),
        ]
        with self.at(start + 1800):  # half an hour of processing
            self.assertEqual(self.publish(token, job), store.PUBLISHED)
            self.assertTrue(store.release_slot(token, SLOT, job))

        # Past the moment the pointer written at the start would have expired: the
        # result must still be reachable (to read, and so to delete).
        with self.at(start + TTL + 60):
            self.assertEqual(store.read_slot(token, SLOT), ({"total_findings": 1}, b"workbook"))
            self.assertEqual(store.get_errors(token), {})
            self.assertEqual(store.reconcile_retention(), 0)
            self.assertEqual(store.retention_usage(1)["user_count"], 1)

        with self.at(start + 1800 + TTL - 1):
            self.assertEqual([cache.get(key) is not None for key in keys], [True] * 4)
        # One second after the retention period, counted from the publication.
        with self.at(start + 1800 + TTL + 1):
            self.assertEqual([cache.get(key) for key in keys], [None] * 4)
            self.assertEqual(store.retention_usage(1)["user_count"], 0)
            self.assertEqual(self.ledger(), {})

    def test_recorded_error_is_reachable_until_it_expires_and_then_gone_with_its_pointer(self):
        start = time.time()
        with self.at(start):
            token = self.workspace()
            job = self.start_job(token)
        keys = [store._meta_key(token), store._pointer_key(token, SLOT), store._error_key(token, SLOT, job)]
        with self.at(start + 3600):
            self.assertTrue(store.publish_error(token, SLOT, job, "boom"))
            self.assertTrue(store.release_slot(token, SLOT, job))
        with self.at(start + TTL + 60):
            self.assertEqual(store.get_errors(token), {store.UPLOAD_FIELD_BURP: "boom"})
        with self.at(start + 3600 + TTL + 1):
            self.assertEqual([cache.get(key) for key in keys], [None] * 3)

    def test_interrupted_fallback_write_is_overcounted_then_reconciled(self):
        """A worker dying between the ledger write and the data writes (LocMem only)."""
        token = self.workspace()
        job = self.start_job(token)
        real_set = cache.set

        def dying_set(key, value, *args, **kwargs):
            if key == store._xlsx_key(token, SLOT, job):
                raise KeyboardInterrupt("worker killed")
            return real_set(key, value, *args, **kwargs)

        with mock.patch.object(cache, "set", side_effect=dying_set):
            with self.assertRaises(KeyboardInterrupt):
                self.publish(token, job)

        # Counted although nothing readable was stored: never the other way round.
        self.assertIn(self.entry_id(token, job), self.ledger())
        self.assertIsNone(store.read_result(token, SLOT))
        self.assertEqual(store.reconcile_retention(), 1)
        self.assert_no_job_data(token, job)


# ---------------------------------------------------------------------------
# Parked-byte reservations (CW-05)
# ---------------------------------------------------------------------------


class ParkedHarness:
    """A private media volume with a 100-byte parked-upload cap, and helpers around it."""

    CAP = 100

    def setUp(self):
        super().setUp()
        cache.clear()
        self.media_root = tempfile.mkdtemp(prefix="cw-parked-")
        self.addCleanup(shutil.rmtree, self.media_root, ignore_errors=True)
        settings_override = override_settings(
            MEDIA_ROOT=self.media_root, SCAN_PROCESSING_MAX_PARKED_BYTES=self.CAP
        )
        settings_override.enable()
        self.addCleanup(settings_override.disable)

    # -- helpers --------------------------------------------------------------

    def upload(self, size, name="scan.xml"):
        return SimpleUploadedFile(name, b"x" * size, content_type="text/xml")

    def park(self, size, job_id):
        return store.save_temp_upload(self.upload(size), job_id=job_id)

    def stored_files(self):
        directory = os.path.join(self.media_root, store.TEMP_UPLOAD_DIR)
        if not os.path.isdir(directory):
            return {}
        return {
            f"{store.TEMP_UPLOAD_DIR}/{name}": os.path.getsize(os.path.join(directory, name))
            for name in os.listdir(directory)
        }

    def stored_bytes(self):
        return sum(self.stored_files().values())

    def reservations(self):
        return store._live_reservations(cache.get(store._PARKED_KEY))

    def rewrite_reservation(self, job_id, **changes):
        raw = cache.get(store._PARKED_KEY)
        raw[job_id].update(changes)
        cache.set(store._PARKED_KEY, raw, store.job_lock_ttl())

    def expire_reservation(self, job_id):
        """What the passage of the job's whole lifetime does to its reservation."""
        self.rewrite_reservation(job_id, e=time.time() - 1)

    def make_old(self, storage_path):
        """Age a parked file beyond anything a live job could still need."""
        old = time.time() - store.stale_upload_max_age().total_seconds() - 60
        os.utime(default_storage.path(storage_path), (old, old))

    def drop_marker(self, storage_path):
        cache.delete(store._upload_marker_key(storage_path))


class ParkedReservationMixin(ParkedHarness):
    """Uploads parked for workers are capped by a reservation taken before the write."""

    # -- the reviewed race ----------------------------------------------------

    def test_second_upload_is_refused_while_the_first_is_still_being_written(self):
        """Cap 100, two 75-byte uploads, the second arriving before the first is on disk."""
        writing, proceed = threading.Event(), threading.Event()
        real_save = default_storage.save
        first = {}

        def gated_save(name, content, *args, **kwargs):
            writing.set()
            proceed.wait(timeout=30)
            return real_save(name, content, *args, **kwargs)

        def first_upload():
            try:
                first["path"] = self.park(75, "first")
            except BaseException as exc:  # pragma: no cover - reported below
                first["error"] = exc

        with mock.patch.object(default_storage, "save", side_effect=gated_save):
            thread = threading.Thread(target=first_upload)
            thread.start()
            try:
                self.assertTrue(writing.wait(timeout=30))
                # Reserved, and not a byte written yet: a directory listing sees nothing.
                self.assertEqual(self.stored_bytes(), 0)
                self.assertEqual(store.parked_upload_bytes(), 75)
                with self.assertRaises(store.ParkedStorageFull) as refused:
                    self.park(75, "second")
                self.assertNotIsInstance(refused.exception, store.ParkedStorageUnavailable)
                # Refusing the second did not disturb the first one's reservation.
                self.assertEqual(list(self.reservations()), ["first"])
            finally:
                proceed.set()
                thread.join(timeout=30)

        self.assertNotIn("error", first)
        self.assertEqual(self.stored_files(), {first["path"]: 75})
        self.assertEqual(store.parked_upload_bytes(), 75)
        self.assertEqual(list(self.reservations()), ["first"])

    def test_concurrent_uploads_never_exceed_the_cap(self):
        """Eight 30-byte uploads at once: exactly three fit under 100 bytes."""
        count = 8
        barrier = threading.Barrier(count)
        real_save = default_storage.save
        peak, outcomes, errors = [], [None] * count, []

        def measured_save(name, content, *args, **kwargs):
            saved = real_save(name, content, *args, **kwargs)
            peak.append(self.stored_bytes())
            return saved

        def attempt(index):
            try:
                barrier.wait(timeout=30)
                outcomes[index] = self.park(30, f"job-{index}")
            except store.ParkedStorageFull as exc:
                outcomes[index] = exc
            except Exception as exc:  # pragma: no cover - reported below
                errors.append(exc)

        with mock.patch.object(default_storage, "save", side_effect=measured_save):
            threads = [threading.Thread(target=attempt, args=(index,)) for index in range(count)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=60)

        self.assertEqual(errors, [])
        stored = [outcome for outcome in outcomes if isinstance(outcome, str)]
        refused = [outcome for outcome in outcomes if isinstance(outcome, store.ParkedStorageFull)]
        self.assertEqual((len(stored), len(refused)), (3, 5))
        self.assertFalse(any(isinstance(exc, store.ParkedStorageUnavailable) for exc in refused))
        self.assertLessEqual(max(peak), self.CAP)
        self.assertEqual(self.stored_bytes(), 90)
        self.assertEqual(store.parked_upload_bytes(), 90)
        self.assertEqual(len(self.reservations()), 3)

    def test_upload_that_exactly_fills_the_cap_is_accepted(self):
        self.park(60, "a")
        self.park(40, "b")
        with self.assertRaises(store.ParkedStorageFull):
            self.park(1, "c")
        self.assertEqual(store.parked_upload_bytes(), 100)

    # -- release --------------------------------------------------------------

    def test_finished_job_releases_its_bytes_after_its_file_is_gone(self):
        path = self.park(75, "a")
        self.assertIsNotNone(cache.get(store._upload_marker_key(path)))
        self.assertEqual(self.reservations()["a"]["p"], path)

        self.assertTrue(store.delete_temp_upload(path, job_id="a"))

        self.assertEqual(self.stored_files(), {})
        self.assertEqual(self.reservations(), {})
        self.assertIsNone(cache.get(store._upload_marker_key(path)))
        self.assertEqual(store.parked_upload_bytes(), 0)
        self.park(75, "b")  # the space is available again

    def test_bytes_stay_reserved_when_the_file_could_not_be_deleted(self):
        path = self.park(75, "a")
        with mock.patch.object(default_storage, "delete", side_effect=OSError("read-only volume")):
            self.assertFalse(store.delete_temp_upload(path, job_id="a"))

        self.assertEqual(self.reservations()["a"]["b"], 75)
        self.assertIsNotNone(cache.get(store._upload_marker_key(path)))
        with self.assertRaises(store.ParkedStorageFull):
            self.park(75, "b")
        # Once the storage works again the same call completes the release.
        self.assertTrue(store.delete_temp_upload(path, job_id="a"))
        self.assertEqual(store.parked_upload_bytes(), 0)

    def test_stale_owner_cannot_delete_or_release_another_jobs_upload(self):
        path = self.park(75, "owner")

        self.assertFalse(store.delete_temp_upload(path, job_id="stale"))
        self.assertFalse(store._release_parked_bytes(job_id="stale", storage_path=path))
        self.assertFalse(store._release_parked_bytes(job_id="stale"))
        self.assertFalse(store._release_parked_bytes())

        self.assertEqual(self.stored_files(), {path: 75})
        self.assertEqual(list(self.reservations()), ["owner"])
        self.assertIsNotNone(cache.get(store._upload_marker_key(path)))
        self.assertTrue(store.delete_temp_upload(path, job_id="owner"))
        self.assertEqual(self.reservations(), {})

    def test_same_job_cannot_reserve_twice(self):
        self.park(30, "a")
        with self.assertRaises(store.ParkedStorageFull):
            self.park(30, "a")
        self.assertEqual(store.parked_upload_bytes(), 30)
        self.assertEqual(len(self.stored_files()), 1)

    # -- failed, partial, and cancelled writes --------------------------------

    def test_failed_write_stores_nothing_and_releases_the_reservation(self):
        with mock.patch.object(default_storage, "save", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.park(75, "a")

        self.assertEqual(self.stored_files(), {})
        self.assertEqual(self.reservations(), {})
        self.assertEqual(atomic.list_keys(f"{store.CACHE_PREFIX}:upload:*"), [])
        self.park(75, "b")

    def _partial_save(self, error):
        real_save = default_storage.save

        def partial(name, content, *args, **kwargs):
            real_save(name, ContentFile(b"x" * 10))
            raise error

        return mock.patch.object(default_storage, "save", side_effect=partial)

    def test_partial_write_is_deleted_and_then_released(self):
        with self._partial_save(OSError("volume went away")):
            with self.assertRaises(OSError):
                self.park(75, "a")
        self.assertEqual(self.stored_files(), {})
        self.assertEqual(self.reservations(), {})
        self.assertEqual(store.parked_upload_bytes(), 0)

    def test_cancelled_write_is_deleted_and_then_released(self):
        """A cancelled request (``BaseException``) must not leave unaccounted bytes."""
        for error in (asyncio.CancelledError(), KeyboardInterrupt()):
            with self.subTest(error=type(error).__name__):
                with self._partial_save(error):
                    with self.assertRaises(type(error)):
                        self.park(75, "a")
                self.assertEqual(self.stored_files(), {})
                self.assertEqual(self.reservations(), {})

    def test_partial_write_that_cannot_be_deleted_keeps_its_reservation(self):
        with self._partial_save(OSError("volume went away")), mock.patch.object(
            default_storage, "delete", side_effect=OSError("still away")
        ):
            with self.assertRaises(OSError):
                self.park(75, "a")

        (path, size), = self.stored_files().items()
        self.assertEqual(size, 10)
        # The bytes on disk are still counted (at the reserved size, never less).
        self.assertEqual(self.reservations()["a"]["b"], 75)
        self.assertEqual(store.parked_upload_bytes(), 75)
        with self.assertRaises(store.ParkedStorageFull):
            self.park(75, "b")

        # Housekeeping alone finishes the job once nothing can still need the file.
        self.assertEqual(store.run_housekeeping()["uploads_removed"], 0)  # still protected
        self.expire_reservation("a")
        self.drop_marker(path)
        self.make_old(path)
        summary = store.run_housekeeping()
        self.assertEqual(summary["uploads_removed"], 1)
        self.assertEqual(self.stored_files(), {})
        self.assertEqual(self.reservations(), {})
        self.assertEqual(store.parked_upload_bytes(), 0)

    def test_file_larger_than_its_reservation_is_not_kept(self):
        upload = self.upload(80)
        upload.size = 50  # the request understated it
        with self.assertRaises(store.ParkedStorageUnavailable):
            store.save_temp_upload(upload, job_id="a")
        self.assertEqual(self.stored_files(), {})
        self.assertEqual(self.reservations(), {})

    # -- expiry, rollout, dead workers ----------------------------------------

    def test_file_of_an_expired_reservation_still_counts(self):
        path = self.park(75, "a")
        self.expire_reservation("a")

        self.assertEqual(self.reservations(), {})
        self.assertEqual(store.parked_upload_bytes(), 75)  # from the storage listing now
        with self.assertRaises(store.ParkedStorageFull):
            self.park(75, "b")
        self.assertEqual(self.stored_files(), {path: 75})

    def test_files_parked_before_the_upgrade_count_against_the_cap(self):
        """Rollout: files on the volume that no reservation knows about."""
        default_storage.save(f"{store.TEMP_UPLOAD_DIR}/legacy.xml", ContentFile(b"x" * 60))
        self.assertIsNone(cache.get(store._PARKED_KEY))

        self.assertEqual(store.parked_upload_bytes(), 60)
        with self.assertRaises(store.ParkedStorageFull):
            self.park(75, "a")
        self.park(40, "b")
        self.assertEqual(store.parked_upload_bytes(), 100)

    def test_lost_reservation_key_falls_back_to_the_stored_files(self):
        self.park(75, "a")
        cache.delete(store._PARKED_KEY)  # evicted
        self.assertEqual(store.parked_upload_bytes(), 75)
        with self.assertRaises(store.ParkedStorageFull):
            self.park(75, "b")

    def test_housekeeping_releases_a_reservation_whose_write_never_happened(self):
        """A request that died between reserving and writing, with no further upload."""
        store.reserve_parked_bytes("dead", 60, f"{store.TEMP_UPLOAD_DIR}/never-written.xml")
        self.assertEqual(store.parked_upload_bytes(), 60)

        # Young: it may be an upload that is being written right now.
        self.assertEqual(store.run_housekeeping()["parked_reservations_released"], 0)
        self.assertEqual(store.parked_upload_bytes(), 60)

        self.rewrite_reservation("dead", t=time.time() - store._parked_write_grace() - 1)
        self.assertEqual(store.run_housekeeping()["parked_reservations_released"], 1)
        self.assertEqual(self.reservations(), {})
        self.assertEqual(store.parked_upload_bytes(), 0)

    def test_full_storage_reclaims_what_dead_requests_reserved_before_refusing(self):
        store.reserve_parked_bytes("dead", 60, f"{store.TEMP_UPLOAD_DIR}/never-written.xml")
        self.rewrite_reservation("dead", t=time.time() - store._parked_write_grace() - 1)
        self.park(75, "a")  # fits only because the dead reservation was dropped
        self.assertEqual(list(self.reservations()), ["a"])

    def test_housekeeping_never_touches_a_live_jobs_file_or_reservation(self):
        path = self.park(75, "live")
        # Even with its marker gone and the file looking old, the reservation protects it.
        self.drop_marker(path)
        self.make_old(path)
        self.rewrite_reservation("live", t=time.time() - store._parked_write_grace() - 1)

        summary = store.run_housekeeping()

        self.assertEqual((summary["uploads_removed"], summary["parked_reservations_released"]), (0, 0))
        self.assertEqual(self.stored_files(), {path: 75})
        self.assertEqual(self.reservations()["live"]["p"], path)
        self.assertTrue(store.delete_temp_upload(path, job_id="live"))

    def test_housekeeping_reclaims_a_dead_workers_file_and_reservation(self):
        """Killed at its time limit: the file stays, everything in the cache expires."""
        path = self.park(75, "dead")
        self.expire_reservation("dead")
        self.drop_marker(path)

        # Not old enough yet: the expired reservation goes, the file keeps counting.
        summary = store.run_housekeeping()
        self.assertEqual((summary["uploads_removed"], summary["parked_reservations_released"]), (0, 1))
        self.assertEqual(store.parked_upload_bytes(), 75)

        self.make_old(path)
        self.assertEqual(store.run_housekeeping()["uploads_removed"], 1)
        self.assertEqual(self.stored_files(), {})
        self.assertEqual(store.parked_upload_bytes(), 0)

    def test_reconcile_only_drops_the_reservation_it_examined(self):
        """The dead reservation's job id is reused before the release is applied."""
        store.reserve_parked_bytes("job", 60, f"{store.TEMP_UPLOAD_DIR}/never-written.xml")
        self.rewrite_reservation("job", t=time.time() - store._parked_write_grace() - 1)
        real = atomic.transact
        state = {"swapped": False}

        def swap_then_transact(*args, **kwargs):
            if not state["swapped"]:
                state["swapped"] = True
                self.assertTrue(store._release_parked_bytes(job_id="job"))
                store.reserve_parked_bytes("job", 40, f"{store.TEMP_UPLOAD_DIR}/in-flight.xml")
            return real(*args, **kwargs)

        with mock.patch.object(atomic, "transact", side_effect=swap_then_transact):
            self.assertEqual(store.reconcile_parked_storage(), 0)
        self.assertEqual(self.reservations()["job"]["b"], 40)

    # -- fail closed ----------------------------------------------------------

    def test_storage_that_cannot_report_sizes_admits_nothing(self):
        path = self.park(10, "a")
        with mock.patch.object(default_storage, "size", side_effect=OSError("stale handle")):
            with self.assertRaises(store.ParkedStorageUnavailable):
                self.park(10, "b")
            with self.assertRaises(store.ParkedStorageUnavailable):
                store.parked_upload_bytes()
            self.assertEqual(store.reconcile_parked_storage(), 0)
        self.assertEqual(self.stored_files(), {path: 10})
        self.assertEqual(list(self.reservations()), ["a"])

    def test_storage_that_cannot_be_listed_admits_nothing(self):
        for error in (PermissionError("denied"), NotImplementedError("no listing")):
            with self.subTest(error=type(error).__name__):
                with mock.patch.object(default_storage, "listdir", side_effect=error):
                    with self.assertRaises(store.ParkedStorageUnavailable):
                        self.park(10, "a")
                self.assertEqual(self.stored_files(), {})
                self.assertEqual(self.reservations(), {})

    def test_cache_that_cannot_reserve_admits_nothing(self):
        with failing_transactions():
            with self.assertRaises(store.ParkedStorageUnavailable):
                self.park(10, "a")
        self.assertEqual(self.stored_files(), {})
        self.assertEqual(self.reservations(), {})

    def test_upload_without_a_known_size_admits_nothing(self):
        upload = self.upload(10)
        upload.size = None
        with self.assertRaises(store.ParkedStorageUnavailable):
            store.save_temp_upload(upload, job_id="a")
        self.assertEqual(self.stored_files(), {})


class LocMemParkedReservationTests(ParkedReservationMixin, SimpleTestCase):
    """The process-lock fallback used by the test settings."""
