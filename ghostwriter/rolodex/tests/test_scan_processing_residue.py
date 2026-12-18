"""CW-13 (round 4): a clear or a remove is only reported once the data is gone.

The slot's pointer and the retention ledger are two indexes of a job's stored data.
Deletion worked from both, so a job that *both* had lost (each evicted or expired on
its own while the result and workbook stayed) was not in the delete, and the clear
still answered "cleared". These tests lose the indexes in every combination and check
what is actually left in the cache, not what the indexes say.

:class:`ResidueMixin` holds the backend-independent tests. They run here against the
test settings' ``LocMemCache`` and again, unchanged, against a real Redis server in
``test_scan_processing_redis.py``, where the concurrency tests are too.
"""

# Standard Libraries
from contextlib import contextmanager
from unittest import mock

# Django Imports
from django.core.cache import cache
from django.test import SimpleTestCase, override_settings

# Ghostwriter Libraries
from ghostwriter.rolodex import scan_processing as store
from ghostwriter.rolodex import scan_processing_cache as atomic
from ghostwriter.rolodex.tests.test_scan_processing import (
    TEMP_MEDIA_ROOT,
    _burp_upload,
    _ScanProcessingTestBase,
)
from ghostwriter.rolodex.tests.test_scan_processing_atomic import SLOT, StoreHarness

TTL = store.SCAN_PROCESSING_TTL
OTHER_SLOT = store.SLOT_NEXPOSE


@contextmanager
def transactions_failing_from(first):
    """Let ``first - 1`` store transactions through, then fail every later one.

    A cache that completes the transaction closing the workspace and then stops
    answering: what follows is neither applied nor refused, and writes nothing.
    """
    real = atomic.transact
    state = {"seen": 0, "failed": 0}

    def flaky(*args, **kwargs):
        state["seen"] += 1
        if state["seen"] >= first:
            state["failed"] += 1
            return atomic.Outcome(failed=True, reason="backend")
        return real(*args, **kwargs)

    with mock.patch.object(atomic, "transact", side_effect=flaky):
        yield state


class ResidueMixin(StoreHarness):
    def setUp(self):
        super().setUp()
        cache.clear()

    # -- helpers --------------------------------------------------------------

    def published(self, user_id=1, slot=SLOT, token=None):
        token = token or self.workspace(user_id=user_id)
        job = self.start_job(token, slot=slot)
        self.assertEqual(self.publish(token, job, slot=slot), store.PUBLISHED)
        self.assertTrue(store.release_slot(token, slot, job))
        return token, job

    def failed_job(self, user_id=1, slot=SLOT, token=None):
        token = token or self.workspace(user_id=user_id)
        job = self.start_job(token, slot=slot)
        self.assertTrue(store.publish_error(token, slot, job, "boom"))
        self.assertTrue(store.release_slot(token, slot, job))
        return token, job

    def lose_pointer(self, token, slot=SLOT):
        cache.delete(store._pointer_key(token, slot))

    def lose_ledger(self):
        cache.delete(store._LEDGER_KEY)

    def lose_both(self, token, slot=SLOT):
        """Both indexes of the slot's job are gone; what the job stored is not."""
        self.lose_pointer(token, slot)
        self.lose_ledger()

    def stored_keys(self, token):
        """Every job key the cache really holds for ``token``, read by listing it."""
        return sorted(
            key
            for key in atomic.list_keys(f"{store.CACHE_PREFIX}:*")
            if (store._parse_job_key(key) or ("",))[0] == token
        )

    def assert_result_readable(self, token, slot=SLOT):
        self.assertEqual(store.read_slot(token, slot), ({"total_findings": 1}, b"workbook"))

    # -- the reviewed defect --------------------------------------------------

    def test_clear_deletes_a_result_that_neither_index_names(self):
        """Was: ``CLEARED``, with the result and the workbook still in the cache."""
        token, job = self.published()
        self.lose_both(token)
        self.assertEqual(
            self.stored_keys(token),
            sorted([store._result_key(token, SLOT, job), store._xlsx_key(token, SLOT, job)]),
        )

        self.assertEqual(store.delete_workspace(token), store.CLEARED)

        self.assertEqual(self.stored_keys(token), [])
        self.assert_no_job_data(token, job)
        self.assertFalse(store.workspace_exists(token))

    def test_clear_deletes_a_recorded_error_that_neither_index_names(self):
        token, job = self.failed_job()
        self.lose_both(token)
        self.assertEqual(self.stored_keys(token), [store._error_key(token, SLOT, job)])

        self.assertEqual(store.delete_workspace(token), store.CLEARED)

        self.assertEqual(self.stored_keys(token), [])

    def test_clear_with_either_index_lost_alone(self):
        for name, lose in (("pointer", self.lose_pointer), ("ledger", lambda token: self.lose_ledger())):
            with self.subTest(lost=name):
                cache.clear()
                token, job = self.published()
                lose(token)
                self.assertEqual(store.delete_workspace(token), store.CLEARED)
                self.assertEqual(self.stored_keys(token), [])
                self.assertEqual(self.ledger(), {})

    def test_clear_covers_every_slot_generation_and_error_of_the_workspace(self):
        token, web_job = self.published()
        _token, failed = self.failed_job(slot=OTHER_SLOT, token=token)
        # An older generation of the web slot that nothing replaced properly.
        older = store.new_job_id()
        for key in self.job_keys(token, older)[:2]:
            cache.set(key, b"left behind", TTL)
        self.lose_both(token)
        self.lose_pointer(token, OTHER_SLOT)
        self.assertEqual(len(self.stored_keys(token)), 5)

        self.assertEqual(store.delete_workspace(token), store.CLEARED)

        self.assertEqual(self.stored_keys(token), [])
        for job, slot in ((web_job, SLOT), (older, SLOT), (failed, OTHER_SLOT)):
            self.assert_no_job_data(token, job, slot)

    def test_clear_leaves_other_workspaces_alone(self):
        """Same account or another, indexed or not: only this workspace's keys go."""
        token, _job = self.published(user_id=1)
        same_account, same_job = self.published(user_id=1)
        other_account, other_job = self.published(user_id=2)
        # A workspace of another account whose own indexes are lost is not this one's
        # to delete either.
        orphaned, orphan_job = self.published(user_id=3)
        self.lose_pointer(token)
        self.lose_pointer(orphaned)
        raw = cache.get(store._LEDGER_KEY)
        for lost_token, lost_job in ((token, _job), (orphaned, orphan_job)):
            raw.pop(store._ledger_entry_id(lost_token, SLOT, lost_job))
        cache.set(store._LEDGER_KEY, raw, TTL)

        self.assertEqual(store.delete_workspace(token), store.CLEARED)

        self.assertEqual(self.stored_keys(token), [])
        self.assert_result_readable(same_account)
        self.assert_result_readable(other_account)
        self.assertEqual(len(self.stored_keys(orphaned)), 2)
        self.assertEqual(
            sorted(self.ledger()),
            sorted(
                [
                    store._ledger_entry_id(same_account, SLOT, same_job),
                    store._ledger_entry_id(other_account, SLOT, other_job),
                ]
            ),
        )
        self.assertEqual(store.retention_usage(1)["user_count"], 1)
        self.assertEqual(store.retention_usage(2)["user_count"], 1)

    def test_listing_never_matches_a_token_that_only_shares_a_prefix(self):
        for token in ("abc", "abcd", "abc-web"):
            cache.set(store._meta_key(token), {"owner_id": 1}, TTL)
            cache.set(store._result_key(token, SLOT, "job"), {"total_findings": 1}, TTL)
        # Shaped like a job key of "abc" with one segment too many: not one of its keys.
        cache.set(f"{store.CACHE_PREFIX}:abc:{SLOT}:x:job:1", "not a job key", TTL)

        self.assertEqual(
            store._stored_generations("abc", store.SLOTS),
            {(SLOT, "job"): [store._result_key("abc", SLOT, "job")]},
        )
        self.assertEqual(store.delete_workspace("abc"), store.CLEARED)

        self.assertEqual(self.stored_keys("abc"), [])
        self.assertEqual(len(self.stored_keys("abcd")), 1)
        self.assertEqual(len(self.stored_keys("abc-web")), 1)
        self.assertIsNotNone(cache.get(f"{store.CACHE_PREFIX}:abc:{SLOT}:x:job:1"))

    def test_a_token_that_would_read_as_a_pattern_is_never_listed(self):
        token, _job = self.published()
        self.lose_both(token)
        for pattern in ("*", "a*", "[a-z]*", "a?c", "a:b", ""):
            with self.subTest(token=pattern):
                with mock.patch.object(atomic, "list_keys") as listing:
                    self.assertIsNone(store._stored_generations(pattern, store.SLOTS))
                    self.assertEqual(store.delete_workspace(pattern), store.CLEAR_PENDING)
                listing.assert_not_called()
        self.assertEqual(len(self.stored_keys(token)), 2)

    # -- not confirmed is never "cleared" -------------------------------------

    def test_clear_is_pending_when_the_keys_cannot_be_listed(self):
        token, job = self.published()
        self.lose_both(token)

        with mock.patch.object(atomic, "list_keys", return_value=None):
            self.assertEqual(store.delete_workspace(token), store.CLEAR_PENDING)
            self.assertFalse(store.delete_all(self.workspace()))

        # Closed, so nothing can open or add to it, but the data is still there ...
        self.assertFalse(store.workspace_exists(token))
        self.assertEqual(len(self.stored_keys(token)), 2)
        # ... until housekeeping, which is what "pending" promises.
        self.assertEqual(store.run_housekeeping()["unindexed_keys_removed"], 2)
        self.assertEqual(self.stored_keys(token), [])
        self.assert_no_job_data(token, job)

    def test_clear_is_pending_when_the_leftover_cannot_be_deleted(self):
        token, _job = self.published()
        self.lose_both(token)

        # The first transaction closes the workspace; the one deleting what the
        # listing found is not completed.
        with transactions_failing_from(2) as state:
            self.assertEqual(store.delete_workspace(token), store.CLEAR_PENDING)
        self.assertEqual(state["failed"], 1)

        self.assertFalse(store.workspace_exists(token))
        self.assertEqual(len(self.stored_keys(token)), 2)
        self.assertEqual(store.sweep_unindexed_job_data(), 2)
        self.assertEqual(self.stored_keys(token), [])

    def test_clear_is_pending_when_data_keeps_reappearing(self):
        """Never "cleared" on the strength of a delete alone: a listing has to show it."""
        token, job = self.published()
        self.lose_both(token)
        real = atomic.list_keys

        def always_something(pattern):
            cache.set(store._result_key(token, SLOT, job), {"total_findings": 1}, TTL)
            return real(pattern)

        with mock.patch.object(atomic, "list_keys", side_effect=always_something) as listing:
            self.assertEqual(store.delete_workspace(token), store.CLEAR_PENDING)
        self.assertEqual(listing.call_count, store._RESIDUE_PASSES)

    def test_clear_that_cannot_close_the_workspace_is_failed(self):
        token, _job = self.published()
        self.lose_both(token)
        with transactions_failing_from(1):
            self.assertEqual(store.delete_workspace(token), store.CLEAR_FAILED)
        self.assertTrue(store.workspace_exists(token))
        self.assertEqual(len(self.stored_keys(token)), 2)

    def test_clear_workspace_moves_the_session_on_only_when_the_old_one_is_closed(self):
        request = mock.Mock()
        request.user = mock.Mock(pk=1)
        request.user.get_username.return_value = "user-1"
        request.session = {}
        token = store.new_token(request)
        self.published(token=token)
        self.lose_both(token)

        with mock.patch.object(atomic, "list_keys", return_value=None):
            new_token, status = store.clear_workspace(request)

        self.assertEqual(status, store.CLEAR_PENDING)
        self.assertNotEqual(new_token, token)
        self.assertEqual(request.session[store.SESSION_TOKEN_KEY], new_token)

    # -- a stale worker, and a result published meanwhile ---------------------

    def test_worker_cannot_publish_while_the_leftover_is_being_cleared(self):
        token, _job = self.published()
        running = self.start_job(token, slot=OTHER_SLOT)
        self.lose_both(token)
        real = atomic.list_keys
        attempts = []

        def publish_then_list(pattern):
            attempts.append(self.publish(token, running, slot=OTHER_SLOT))
            attempts.append(store.publish_error(token, OTHER_SLOT, running, "late"))
            return real(pattern)

        with mock.patch.object(atomic, "list_keys", side_effect=publish_then_list):
            self.assertEqual(store.delete_workspace(token), store.CLEARED)

        self.assertEqual(set(attempts), {store.PUBLISH_STALE, False})
        self.assertEqual(self.stored_keys(token), [])
        self.assertEqual(self.ledger(), {})

    # -- remove ---------------------------------------------------------------

    def test_remove_deletes_a_result_that_neither_index_names(self):
        """Was: ``REMOVED``, with the slot's result and workbook still stored."""
        token, job = self.published()
        _token, kept = self.published(slot=OTHER_SLOT, token=token)
        self.lose_pointer(token)
        raw = cache.get(store._LEDGER_KEY)
        raw.pop(store._ledger_entry_id(token, SLOT, job))
        cache.set(store._LEDGER_KEY, raw, TTL)

        self.assertEqual(store.remove_slot(token, SLOT), store.REMOVED)

        self.assert_no_job_data(token, job)
        self.assertEqual(
            self.stored_keys(token),
            sorted(
                [store._result_key(token, OTHER_SLOT, kept), store._xlsx_key(token, OTHER_SLOT, kept)]
            ),
        )
        self.assert_result_readable(token, OTHER_SLOT)
        self.assertEqual(sorted(self.ledger()), [store._ledger_entry_id(token, OTHER_SLOT, kept)])
        self.assertFalse(store.slot_is_locked(token, SLOT))

    def test_remove_is_not_reported_when_the_keys_cannot_be_listed(self):
        token, job = self.published()
        self.lose_both(token)

        with mock.patch.object(atomic, "list_keys", return_value=None):
            self.assertEqual(store.remove_slot(token, SLOT), store.REMOVE_FAILED)
            self.assertFalse(store.remove_result(token, SLOT))
            self.assertFalse(store.delete_result(token, SLOT))
        self.assertEqual(len(self.stored_keys(token)), 2)
        self.assertFalse(store.slot_is_locked(token, SLOT))

        # Asking again gives a confirmed answer.
        self.assertEqual(store.remove_slot(token, SLOT), store.REMOVED)
        self.assert_no_job_data(token, job)

    def test_remove_is_not_reported_when_the_leftover_cannot_be_deleted(self):
        token, _job = self.published()
        self.lose_both(token)
        with transactions_failing_from(2):
            self.assertEqual(store.remove_slot(token, SLOT), store.REMOVE_FAILED)
        self.assertEqual(len(self.stored_keys(token)), 2)
        self.assertEqual(store.sweep_unindexed_job_data(), 2)

    def test_delete_result_is_confirmed_only_without_leftover(self):
        token, job = self.published()
        self.lose_both(token)
        self.assertTrue(store.delete_result(token, SLOT))
        self.assert_no_job_data(token, job)

    def test_remove_spares_a_result_published_after_the_slot_was_released(self):
        """The leftover goes; the upload that took the slot in the meantime does not."""
        token, old = self.published()
        self.lose_both(token)
        real = atomic.list_keys
        newer = []

        def upload_then_list(pattern):
            if not newer:
                # remove_slot has given the slot back, so an upload can take it.
                newer.append(store.new_job_id())
                self.assertTrue(store.acquire_slot(token, SLOT, newer[0], filename="scan.xml"))
                self.assertTrue(store.begin_job(token, SLOT, newer[0], filename="scan.xml"))
                self.assertEqual(self.publish(token, newer[0], findings=2), store.PUBLISHED)
            return real(pattern)

        with mock.patch.object(atomic, "list_keys", side_effect=upload_then_list):
            self.assertEqual(store.remove_slot(token, SLOT), store.REMOVED)

        self.assert_no_job_data(token, old)
        self.assertEqual(store.read_slot(token, SLOT), ({"total_findings": 2}, b"workbook"))
        self.assertEqual(sorted(self.ledger()), [store._ledger_entry_id(token, SLOT, newer[0])])

    def test_leftover_delete_restarts_when_a_new_upload_lands_under_it(self):
        """The delete is decided from a snapshot; a change to it makes it decide again."""
        token, old = self.published()
        self.lose_both(token)
        fired = []
        real = getattr(atomic, self.READ_SEAM)

        def begin_after_read(*args, **kwargs):
            values = real(*args, **kwargs)
            if not fired:
                fired.append(store.new_job_id())
                self.assertTrue(store.acquire_slot(token, SLOT, fired[0], filename="scan.xml"))
                self.assertTrue(store.begin_job(token, SLOT, fired[0], filename="scan.xml"))
            return values

        with mock.patch.object(atomic, self.READ_SEAM, side_effect=begin_after_read):
            self.assertTrue(store._purge_residue(token, [SLOT]))

        self.assert_no_job_data(token, old)
        self.assertEqual(store._current_job_id(token, SLOT), fired[0])
        self.assertEqual(self.publish(token, fired[0]), store.PUBLISHED)
        self.assert_result_readable(token)

    # -- replacement ----------------------------------------------------------

    def test_new_upload_replaces_a_result_that_neither_index_names(self):
        token, old = self.published()
        self.lose_both(token)

        new = self.start_job(token)

        self.assert_no_job_data(token, old)
        self.assertEqual(self.publish(token, new, findings=2), store.PUBLISHED)
        self.assertEqual(
            self.stored_keys(token),
            sorted([store._result_key(token, SLOT, new), store._xlsx_key(token, SLOT, new)]),
        )

    def test_new_upload_is_not_refused_when_the_keys_cannot_be_listed(self):
        token, old = self.published()
        self.lose_both(token)
        with mock.patch.object(atomic, "list_keys", return_value=None):
            new = self.start_job(token)
            self.assertEqual(self.publish(token, new, findings=2), store.PUBLISHED)
        # Left for housekeeping, which spares the new result.
        self.assertIsNotNone(cache.get(store._result_key(token, SLOT, old)))
        self.assertEqual(store.sweep_unindexed_job_data(), 2)
        self.assert_no_job_data(token, old)
        self.assertEqual(store.read_slot(token, SLOT), ({"total_findings": 2}, b"workbook"))

    # -- accounting -----------------------------------------------------------

    def test_leftover_is_deleted_together_with_an_entry_it_still_has(self):
        """An entry is never left for data that is gone, nor dropped for data that stays."""
        token, current = self.published()
        # An older generation the ledger names, whose keys survive, under a pointer
        # that has moved on: stored, accounted, and not the slot's current job.
        older = store.new_job_id()
        for key in self.job_keys(token, older)[:2]:
            cache.set(key, b"left behind", TTL)
        raw = cache.get(store._LEDGER_KEY)
        raw[store._ledger_entry_id(token, SLOT, older)] = dict(
            raw[store._ledger_entry_id(token, SLOT, current)]
        )
        cache.set(store._LEDGER_KEY, raw, TTL)
        self.assertEqual(store.retention_usage(1)["user_count"], 2)

        self.assertTrue(store._purge_residue(token, [SLOT]))

        self.assert_no_job_data(token, older)
        self.assert_result_readable(token)
        self.assertEqual(sorted(self.ledger()), [store._ledger_entry_id(token, SLOT, current)])
        self.assertEqual(store.retention_usage(1)["user_count"], 1)

    def test_nothing_left_writes_nothing(self):
        token, _job = self.published()
        with mock.patch.object(cache, "delete_many") as plain_delete, mock.patch.object(
            cache, "delete"
        ) as single_delete:
            self.assertTrue(store._purge_residue(token, store.SLOTS))
        plain_delete.assert_not_called()
        single_delete.assert_not_called()
        self.assert_result_readable(token)


class LocMemResidueTests(ResidueMixin, SimpleTestCase):
    """The fallback used by the test settings."""

    READ_SEAM = "_read_locked"


@override_settings(MEDIA_ROOT=TEMP_MEDIA_ROOT)
class ResidueResponseTests(_ScanProcessingTestBase):
    """What the page is told when a clear or a remove left something it cannot confirm."""

    def _stored_result(self):
        self.assertEqual(self._post("burp_xml", _burp_upload()).status_code, 202)
        token = self._token()
        self.assertIsNotNone(store.read_result(token, store.SLOT_WEB))
        return token

    def _lose_both(self, token):
        cache.delete(store._pointer_key(token, store.SLOT_WEB))
        cache.delete(store._LEDGER_KEY)

    def _stored(self, token):
        return store._stored_generations(token, store.SLOTS)

    def test_clear_of_unindexed_data_is_confirmed_once_it_is_gone(self):
        token = self._stored_result()
        self._lose_both(token)
        self.assertEqual(len(self._stored(token)), 1)

        response = self.client.post(self.clear_url)

        self.assertEqual(response.status_code, 200)
        self.assertNotEqual(self._token(), token)
        self.assertEqual(self._stored(token), {})

    def test_clear_says_pending_when_unindexed_data_cannot_be_listed(self):
        token = self._stored_result()
        self._lose_both(token)

        with mock.patch.object(atomic, "list_keys", return_value=None):
            response = self.client.post(self.clear_url)

        self.assertEqual(response.status_code, 503)
        self.assertEqual(response["Retry-After"], "60")
        message = response.json()["error"]
        self.assertIn("could not confirm that they were deleted", message)
        self.assertIn("removed automatically", message)
        # The old workspace is closed and the session has moved to a new one.
        self.assertFalse(store.workspace_exists(token))
        self.assertNotEqual(self._token(), token)
        self.assertEqual(len(self._stored(token)), 1)

        store.run_housekeeping()
        self.assertEqual(self._stored(token), {})

    def test_clear_says_pending_when_unindexed_data_cannot_be_deleted(self):
        token = self._stored_result()
        self._lose_both(token)

        with transactions_failing_from(2):
            response = self.client.post(self.clear_url)

        self.assertEqual(response.status_code, 503)
        self.assertIn("could not confirm that they were deleted", response.json()["error"])
        self.assertEqual(len(self._stored(token)), 1)

    def test_clear_says_failed_when_the_workspace_could_not_be_closed(self):
        token = self._stored_result()
        self._lose_both(token)

        with transactions_failing_from(1):
            response = self.client.post(self.clear_url)

        self.assertEqual(response.status_code, 503)
        self.assertIn("Nothing is confirmed deleted", response.json()["error"])
        self.assertEqual(self._token(), token)
        self.assertTrue(store.workspace_exists(token))

    def test_remove_is_an_error_until_unindexed_data_is_gone(self):
        token = self._stored_result()
        self._lose_both(token)

        with mock.patch.object(atomic, "list_keys", return_value=None):
            response = self.client.post(self.remove_web_url)

        self.assertEqual(response.status_code, 503)
        self.assertIn("could not confirm that the data was removed", response.json()["error"])
        self.assertEqual(len(self._stored(token)), 1)

        self.assertEqual(self.client.post(self.remove_web_url).status_code, 200)
        self.assertEqual(self._stored(token), {})
