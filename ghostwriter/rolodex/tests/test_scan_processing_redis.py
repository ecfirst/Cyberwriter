"""CW-13/CW-05 integration tests against a real Redis server through django-redis.

Skipped unless ``SCAN_PROCESSING_TEST_REDIS_URL`` names a Redis database that may be
used for testing, for example::

    SCAN_PROCESSING_TEST_REDIS_URL=redis://127.0.0.1:6379/15 \\
        python manage.py test ghostwriter.rolodex.tests.test_scan_processing_redis

The cache is configured exactly like production (``django_redis.cache.RedisCache``,
``DefaultClient``, ``IGNORE_EXCEPTIONS``) plus a random ``KEY_PREFIX``. The tests call
``cache.clear()``, which on django-redis flushes the *whole* database the URL names, so
point it at a database that holds nothing else.

``RedisMultiProcessParkedTests`` starts separate Python processes that race for the
parked-upload cap through the same Redis database.
"""

# Standard Libraries
import json
import os
import subprocess
import sys
import time
import unittest
import uuid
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
    _nexpose_upload,
    _ScanProcessingTestBase,
    _temp_upload_names,
)
from ghostwriter.rolodex.tests.test_scan_processing_atomic import SLOT, AtomicLifecycleMixin
from ghostwriter.rolodex.tests.test_scan_processing_lifecycle import (
    JobLifecycleMixin,
    ParkedHarness,
    ParkedReservationMixin,
)
from ghostwriter.rolodex.tests.test_scan_processing_residue import ResidueMixin

REDIS_URL = os.environ.get("SCAN_PROCESSING_TEST_REDIS_URL", "")
KEY_PREFIX = f"cw-test-{uuid.uuid4().hex[:12]}"


def redis_caches(location=REDIS_URL, **options):
    return {
        "default": {
            "BACKEND": "django_redis.cache.RedisCache",
            "LOCATION": location,
            "KEY_PREFIX": KEY_PREFIX,
            "OPTIONS": {
                "CLIENT_CLASS": "django_redis.client.DefaultClient",
                "IGNORE_EXCEPTIONS": True,
                **options,
            },
        }
    }


requires_redis = unittest.skipUnless(
    REDIS_URL, "set SCAN_PROCESSING_TEST_REDIS_URL to run the Redis integration tests"
)


def _raw_connection():
    # 3rd Party Libraries
    from django_redis import get_redis_connection

    return get_redis_connection("default")


@contextmanager
def lost_reply():
    """The next script runs on the server, but its reply never reaches the client."""
    connection_class = type(_raw_connection())
    real_register = connection_class.register_script
    state = {"lost": False}

    def register(self_, script):
        real = real_register(self_, script)

        def run(*args, **kwargs):
            result = real(*args, **kwargs)
            if not state["lost"]:
                state["lost"] = True
                raise TimeoutError("reply lost")
            return result

        return run

    with mock.patch.object(connection_class, "register_script", register):
        yield state


@requires_redis
@override_settings(CACHES=redis_caches())
class RedisAtomicLifecycleTests(AtomicLifecycleMixin, SimpleTestCase):
    """Every backend-independent lifecycle and race test, on the production backend."""

    READ_SEAM = "_redis_read"

    def tearDown(self):
        cache.clear()
        super().tearDown()

    def _raw(self):
        # 3rd Party Libraries
        from django_redis import get_redis_connection

        return get_redis_connection("default")

    def test_backend_is_the_lua_path(self):
        self.assertTrue(atomic.is_redis())
        self.assertTrue(atomic.backend_is_atomic())
        self.assertTrue(atomic.healthy())

    def test_keys_use_the_backend_prefix_and_values_stay_readable(self):
        token = self.workspace()
        job = self.start_job(token)
        self.assertEqual(self.publish(token, job, workbook=b"\x00\xffbinary"), store.PUBLISHED)

        raw = self._raw()
        real_pointer = cache.make_key(store._pointer_key(token, SLOT))
        self.assertTrue(real_pointer.startswith(KEY_PREFIX + ":"))
        self.assertEqual(raw.exists(real_pointer), 1)
        self.assertEqual(raw.exists(store._pointer_key(token, SLOT)), 0)  # never unprefixed
        # Written by the script, read back by the ordinary cache API.
        self.assertEqual(cache.get(store._pointer_key(token, SLOT))["job_id"], job)
        self.assertEqual(store.read_slot(token, SLOT), ({"total_findings": 1}, b"\x00\xffbinary"))

    def test_everything_written_has_a_ttl(self):
        token = self.workspace()
        job = self.start_job(token)
        admission, _refused = store.acquire_admission(1, job)
        uploading, _refused = store.acquire_upload_stage(1, "request")
        self.assertEqual(self.publish(token, job), store.PUBLISHED)

        def ttl(key):
            return cache.ttl(key)

        for key in admission + [store._lock_key(token, SLOT)]:
            self.assertTrue(0 < ttl(key) <= store.job_lock_ttl(), key)
        for key in uploading:
            self.assertTrue(0 < ttl(key) <= store.upload_stage_timeout(), key)
        for key in (
            store._pointer_key(token, SLOT),
            store._result_key(token, SLOT, job),
            store._xlsx_key(token, SLOT, job),
            store._LEDGER_KEY,
        ):
            self.assertTrue(0 < ttl(key) <= store.SCAN_PROCESSING_TTL, key)

    def test_integer_and_compressed_values_compare_exactly(self):
        """django-redis stores ints unpickled; the comparison is on the stored bytes."""
        key = "scan_processing:test:value"
        for value in (5, "5", {"job_id": "a", "n": 1}, b"\x00bytes"):
            with self.subTest(value=value):
                cache.set(key, value, 60)

                def plan(values, value=value):
                    return atomic.Plan(deletes=[key]) if values[key] == value else atomic.Abort()

                self.assertTrue(atomic.transact([key], plan, 60).applied)
                self.assertIsNone(cache.get(key))

    def test_script_refuses_when_a_guard_changed_and_then_retries_from_fresh_state(self):
        key = "scan_processing:test:counter"
        cache.set(key, {"n": 0}, 60)
        calls = []

        def plan(values):
            calls.append(values[key]["n"])
            return atomic.Plan(sets={key: {"n": values[key]["n"] + 1}})

        with self.after_ownership_read(lambda: cache.set(key, {"n": 10}, 60)):
            outcome = atomic.transact([key], plan, 60)

        self.assertTrue(outcome.applied)
        self.assertEqual(calls, [0, 10])  # the first plan was discarded, not applied
        self.assertEqual(cache.get(key), {"n": 11})

    def test_raw_connection_errors_fail_closed(self):
        """``IGNORE_EXCEPTIONS`` does not cover the raw connection; nothing may leak out."""
        # 3rd Party Libraries
        from redis.exceptions import ConnectionError as RedisConnectionError

        token = self.workspace()
        job = self.start_job(token)
        keys, _refused = store.acquire_admission(1, job)

        with mock.patch.object(atomic, "_redis_read", side_effect=RedisConnectionError("down")):
            self.assertFalse(store.release_slot(token, SLOT, job))
            self.assertFalse(store._release_owned(keys[0], job))
            self.assertEqual(self.publish(token, job), store.PUBLISH_FAILED)
            self.assertFalse(store.publish_error(token, SLOT, job, "boom"))
            store.abort_job(token, SLOT, job)  # must not raise

        self.assertEqual(cache.get(store._lock_key(token, SLOT))["job_id"], job)
        self.assertEqual([cache.get(key) for key in keys], [job, job])
        self.assertEqual(store._current_job_id(token, SLOT), job)
        self.assert_no_job_data(token, job)

    def test_lost_reply_after_the_script_ran_is_cleaned_up_as_a_failure(self):
        """The script applied but the client never learned: report failure, keep nothing."""
        token = self.workspace()
        job = self.start_job(token)
        connection_class = type(self._raw())
        real_register = connection_class.register_script
        state = {"lost": False}

        def register(self_, script):
            real = real_register(self_, script)

            def run(*args, **kwargs):
                result = real(*args, **kwargs)
                if not state["lost"]:
                    state["lost"] = True
                    raise TimeoutError("reply lost")
                return result

            return run

        with mock.patch.object(connection_class, "register_script", register):
            outcome = self.publish(token, job)

        self.assertTrue(state["lost"])
        self.assertEqual(outcome, store.PUBLISH_FAILED)
        self.assert_no_job_data(token, job)
        self.assertIsNone(store.read_result(token, SLOT))


@requires_redis
@override_settings(CACHES=redis_caches())
class RedisJobLifecycleTests(JobLifecycleMixin, SimpleTestCase):
    """Lifetimes, ledger-driven deletion, and honest deletes on the production backend."""

    READ_SEAM = "_redis_read"

    def tearDown(self):
        cache.clear()
        super().tearDown()

    def remaining(self, key):
        milliseconds = _raw_connection().pttl(cache.make_key(key))
        return milliseconds / 1000 if milliseconds >= 0 else None

    def test_one_script_gives_every_key_of_a_publication_the_same_expiry(self):
        """Read in one MULTI, the remaining lifetimes differ by at most a few ms."""
        token = self.workspace()
        job = self.start_job(token)
        keys = [
            store._meta_key(token),
            store._pointer_key(token, SLOT),
            store._result_key(token, SLOT, job),
            store._xlsx_key(token, SLOT, job),
            store._LEDGER_KEY,
        ]
        for key in keys[:2]:
            self.assertTrue(cache.touch(key, 120))
        self.assertEqual(self.publish(token, job), store.PUBLISHED)

        pipeline = _raw_connection().pipeline(transaction=True)
        for key in keys:
            pipeline.pttl(cache.make_key(key))
        lifetimes = pipeline.execute()

        self.assertLessEqual(max(lifetimes), store.SCAN_PROCESSING_TTL * 1000)
        self.assertGreater(min(lifetimes), (store.SCAN_PROCESSING_TTL - 60) * 1000)
        self.assertLessEqual(max(lifetimes) - min(lifetimes), 5, lifetimes)

    def test_sweep_lists_keys_through_the_backend_prefix(self):
        token, job = self.published()
        listed = atomic.list_keys(store._JOB_KEY_PATTERN)
        self.assertEqual(
            sorted(listed), sorted([store._result_key(token, SLOT, job), store._xlsx_key(token, SLOT, job)])
        )
        # A key of another deployment sharing the database is neither listed nor deleted.
        foreign = "another-prefix:1:" + store._result_key("token", SLOT, "job")
        _raw_connection().set(foreign, "x", ex=60)
        self.assertEqual(sorted(atomic.list_keys(store._JOB_KEY_PATTERN)), sorted(listed))
        self.assertEqual(store.sweep_unindexed_job_data(), 0)
        self.assertEqual(_raw_connection().exists(foreign), 1)

    def test_clear_whose_reply_was_lost_is_not_reported_as_cleared(self):
        """The script ran, the client cannot know: "pending", and nothing is left."""
        token, job = self.published()
        with lost_reply() as state:
            self.assertEqual(store.delete_workspace(token), store.CLEAR_PENDING)
        self.assertTrue(state["lost"])
        self.assert_no_job_data(token, job)
        self.assertFalse(store.workspace_exists(token))
        self.assertEqual(store.reconcile_retention(), 0)

    def test_remove_whose_reply_was_lost_is_not_reported_as_removed(self):
        token, job = self.published()
        with lost_reply() as state:
            self.assertEqual(store.remove_slot(token, SLOT), store.REMOVE_FAILED)
        self.assertTrue(state["lost"])
        # Asking again gives a confirmed answer.
        self.assertEqual(store.remove_slot(token, SLOT), store.REMOVED)
        self.assert_no_job_data(token, job)
        self.assertFalse(store.slot_is_locked(token, SLOT))


@requires_redis
@override_settings(CACHES=redis_caches())
class RedisResidueTests(ResidueMixin, SimpleTestCase):
    """CW-13 (round 4): data neither index names, on the production backend."""

    READ_SEAM = "_redis_read"

    def tearDown(self):
        cache.clear()
        super().tearDown()

    def _command_calls(self, name):
        stats = _raw_connection().info("commandstats")
        return int(stats.get(f"cmdstat_{name}", {}).get("calls", 0))

    def test_keys_are_found_with_scan_and_never_with_keys(self):
        token, job = self.published()
        other, _other_job = self.published(user_id=2)
        self.lose_both(token)
        keys_before, scans_before = self._command_calls("keys"), self._command_calls("scan")

        self.assertEqual(store.delete_workspace(token), store.CLEARED)
        self.assertEqual(store.remove_slot(other, SLOT), store.REMOVED)
        store.run_housekeeping()

        self.assertEqual(self._command_calls("keys"), keys_before)
        self.assertGreater(self._command_calls("scan"), scans_before)
        self.assert_no_job_data(token, job)

    def test_only_this_deployments_prefix_and_version_are_listed_and_deleted(self):
        token, job = self.published()
        self.lose_both(token)
        raw = _raw_connection()
        result_key = store._result_key(token, SLOT, job)
        # The same workspace and job under another deployment's prefix, and under
        # another cache version of this one, sharing the database.
        foreign = "another-prefix:1:" + result_key
        other_version = cache.make_key(result_key, version=2)
        raw.set(foreign, "x", ex=60)
        raw.set(other_version, "x", ex=60)
        self.addCleanup(raw.delete, foreign, other_version)

        stored = store._stored_generations(token, store.SLOTS)
        self.assertEqual(list(stored), [(SLOT, job)])
        self.assertEqual(
            sorted(stored[(SLOT, job)]), sorted([result_key, store._xlsx_key(token, SLOT, job)])
        )
        self.assertEqual(store.delete_workspace(token), store.CLEARED)

        self.assertEqual(raw.exists(cache.make_key(result_key)), 0)
        self.assertEqual(raw.exists(foreign), 1)
        self.assertEqual(raw.exists(other_version), 1)

    def test_listing_a_large_keyspace_is_complete(self):
        """More keys than one SCAN batch, most of them not this workspace's."""
        token, job = self.published()
        self.lose_both(token)
        pipeline = _raw_connection().pipeline(transaction=False)
        for index in range(3 * atomic._SCAN_BATCH):
            pipeline.set(cache.make_key(f"unrelated:{index}"), "x", ex=120)
        pipeline.execute()

        self.assertEqual(len(store._stored_generations(token, store.SLOTS)[(SLOT, job)]), 2)
        self.assertEqual(store.delete_workspace(token), store.CLEARED)
        self.assertEqual(store._stored_generations(token, store.SLOTS), {})
        self.assertEqual(_raw_connection().exists(cache.make_key("unrelated:0")), 1)

    def test_clear_whose_leftover_delete_lost_its_reply_is_pending(self):
        """The second script ran, the client cannot know: not "cleared"."""
        token, job = self.published()
        self.lose_both(token)
        connection_class = type(_raw_connection())
        real_register = connection_class.register_script
        state = {"runs": 0}

        def register(self_, script):
            real = real_register(self_, script)

            def run(*args, **kwargs):
                result = real(*args, **kwargs)
                state["runs"] += 1
                if state["runs"] == 2:
                    raise TimeoutError("reply lost")
                return result

            return run

        with mock.patch.object(connection_class, "register_script", register):
            self.assertEqual(store.delete_workspace(token), store.CLEAR_PENDING)

        self.assertEqual(state["runs"], 2)
        self.assert_no_job_data(token, job)

    def test_remove_racing_new_uploads_never_deletes_a_current_result(self):
        """Threads on real connections: removes against uploads that publish.

        Whatever the interleaving, once everything has stopped the cache holds job
        data only for the slot's current job, and the ledger names exactly that.
        """
        # Standard Libraries
        import threading

        token = self.workspace()
        published = []
        errors = []
        done = threading.Event()
        deadline = time.time() + 20

        def uploader():
            try:
                while len(published) < 20 and time.time() < deadline:
                    job = store.new_job_id()
                    if not store.acquire_slot(token, SLOT, job, filename="scan.xml"):
                        continue
                    if not store.begin_job(token, SLOT, job, filename="scan.xml"):
                        continue
                    if store.publish_result(token, SLOT, job, {"job": job}, b"workbook") == store.PUBLISHED:
                        published.append(job)
                    store.release_slot(token, SLOT, job)
            except Exception as exc:  # pragma: no cover - reported below
                errors.append(exc)

        def remover(lose_indexes):
            try:
                while not done.is_set():
                    if lose_indexes:
                        # Both indexes of whatever is stored are lost on their own.
                        cache.delete(store._pointer_key(token, SLOT))
                        cache.delete(store._LEDGER_KEY)
                    store.remove_slot(token, SLOT)
                    time.sleep(0.002)
            except Exception as exc:  # pragma: no cover - reported below
                errors.append(exc)

        uploaders = [threading.Thread(target=uploader) for _ in range(2)]
        removers = [threading.Thread(target=remover, args=(flag,)) for flag in (True, False)]
        for thread in uploaders + removers:
            thread.start()
        for thread in uploaders:
            thread.join(timeout=60)
        done.set()
        for thread in removers:
            thread.join(timeout=60)
        self.assertEqual(errors, [])
        self.assertTrue(published)

        # The removers deleted pointers by hand, so settle once more, then compare
        # what is stored with what the indexes say.
        current = store._current_job_id(token, SLOT)
        self.assertTrue(store._purge_residue(token, [SLOT]))
        stored = store._stored_generations(token, store.SLOTS)
        expected = {(SLOT, current)} if current and (SLOT, current) in stored else set()
        self.assertEqual(set(stored), expected)
        self.assertEqual(
            {entry_id for entry_id in self.ledger() if entry_id.startswith(f"{token}:")},
            {store._ledger_entry_id(token, slot, job) for slot, job in expected},
        )
        if expected:
            self.assertEqual(store.read_slot(token, SLOT), ({"job": current}, b"workbook"))

    def test_clear_racing_a_publishing_worker_leaves_nothing_stored(self):
        """A worker publishing while its workspace is cleared: stale, or deleted with it."""
        # Standard Libraries
        import threading

        for _round in range(20):
            token = self.workspace()
            job = self.start_job(token)
            self.lose_ledger()
            outcome = {}
            barrier = threading.Barrier(2)

            def publish():
                barrier.wait()
                outcome["publish"] = self.publish(token, job)

            def clear():
                barrier.wait()
                outcome["clear"] = store.delete_workspace(token)

            threads = [threading.Thread(target=publish), threading.Thread(target=clear)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=30)

            self.assertEqual(outcome["clear"], store.CLEARED, outcome)
            self.assertIn(outcome["publish"], (store.PUBLISHED, store.PUBLISH_STALE), outcome)
            self.assertEqual(store._stored_generations(token, store.SLOTS), {}, outcome)
            self.assertEqual(
                [entry_id for entry_id in self.ledger() if entry_id.startswith(f"{token}:")], []
            )
            self.assertEqual(store.publish_result(token, SLOT, job, {"late": 1}, None), store.PUBLISH_STALE)


@requires_redis
@override_settings(CACHES=redis_caches())
class RedisParkedReservationTests(ParkedReservationMixin, SimpleTestCase):
    """Parked-byte reservations through the Lua compare-and-apply script."""

    def tearDown(self):
        cache.clear()
        super().tearDown()

    def test_backend_is_the_lua_path(self):
        self.assertTrue(atomic.is_redis())

    def test_reservation_key_outlives_every_reservation_in_it(self):
        self.park(10, "a")
        lifetime = _raw_connection().ttl(cache.make_key(store._PARKED_KEY))
        self.assertGreaterEqual(lifetime, store.job_lock_ttl())
        self.assertLessEqual(self.reservations()["a"]["e"], time.time() + store.job_lock_ttl())

    def test_reservation_whose_reply_was_lost_is_taken_back_and_nothing_is_stored(self):
        with lost_reply() as state:
            with self.assertRaises(store.ParkedStorageUnavailable):
                self.park(75, "a")
        self.assertTrue(state["lost"])
        self.assertEqual(self.stored_files(), {})
        self.assertEqual(self.reservations(), {})
        self.park(75, "b")


_PARKING_PROCESS = r"""
import json, os, sys, time

import django

django.setup()

from django.core.files.storage import default_storage
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test.utils import override_settings

from ghostwriter.rolodex import scan_processing as store
from ghostwriter.rolodex import scan_processing_cache as atomic

config = json.loads(sys.argv[1])
with override_settings(
    CACHES=config["caches"],
    MEDIA_ROOT=config["media_root"],
    SCAN_PROCESSING_MAX_PARKED_BYTES=config["cap"],
):
    assert atomic.is_redis()
    open(os.path.join(config["signals"], "ready-" + config["job"]), "w").close()
    deadline = time.time() + 120
    while not os.path.exists(os.path.join(config["signals"], "go")):
        if time.time() > deadline:
            sys.exit(3)
        time.sleep(0.001)
    if config.get("die_before_write"):
        # Killed after reserving, before a byte reaches the volume.
        default_storage.save = lambda *args, **kwargs: os._exit(9)
    try:
        upload = SimpleUploadedFile("scan.xml", b"x" * config["size"])
        print(json.dumps({"stored": store.save_temp_upload(upload, job_id=config["job"])}))
    except store.ParkedStorageUnavailable as exc:
        print(json.dumps({"unavailable": str(exc)}))
    except store.ParkedStorageFull:
        print(json.dumps({"refused": True}))
"""


@requires_redis
@override_settings(CACHES=redis_caches())
class RedisMultiProcessParkedTests(ParkedHarness, SimpleTestCase):
    """Separate OS processes racing for the parked-upload cap through one Redis."""

    def tearDown(self):
        cache.clear()
        super().tearDown()

    def _start(self, jobs):
        """Start one process per ``(job id, size, options)`` and release them together."""
        signals = os.path.join(self.media_root, "signals")
        os.makedirs(signals, exist_ok=True)
        environment = dict(os.environ)
        environment["PYTHONPATH"] = os.pathsep.join(path for path in sys.path if path)
        environment.setdefault("DJANGO_SETTINGS_MODULE", os.environ.get("DJANGO_SETTINGS_MODULE", ""))
        processes = []
        for job_id, size, options in jobs:
            config = {
                "caches": redis_caches(),
                "media_root": self.media_root,
                "cap": self.CAP,
                "signals": signals,
                "job": job_id,
                "size": size,
                **options,
            }
            processes.append(
                subprocess.Popen(
                    [sys.executable, "-c", _PARKING_PROCESS, json.dumps(config)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=environment,
                    text=True,
                )
            )
            self.addCleanup(processes[-1].kill)
        deadline = time.time() + 120
        while len([name for name in os.listdir(signals) if name.startswith("ready-")]) < len(jobs):
            self.assertLess(time.time(), deadline, "the upload processes did not start")
            for process in processes:
                self.assertIsNone(process.poll(), process.stderr.read() if process.poll() else "")
            time.sleep(0.01)
        open(os.path.join(signals, "go"), "w").close()
        finished = []
        for process in processes:
            stdout, stderr = process.communicate(timeout=120)
            finished.append((process.returncode, stdout.strip().splitlines()[-1:] or [""], stderr))
        os.remove(os.path.join(signals, "go"))
        for name in os.listdir(signals):
            os.remove(os.path.join(signals, name))
        return finished

    def _outcomes(self, finished):
        outcomes = []
        for returncode, last_line, stderr in finished:
            self.assertEqual(returncode, 0, stderr)
            outcomes.append(json.loads(last_line[0]))
        return outcomes

    def test_two_processes_uploading_75_bytes_each_cannot_both_be_stored(self):
        for _round in range(3):
            cache.clear()
            outcomes = self._outcomes(self._start([("first", 75, {}), ("second", 75, {})]))

            stored = [outcome["stored"] for outcome in outcomes if "stored" in outcome]
            self.assertEqual(len(stored), 1, outcomes)
            self.assertEqual([outcome for outcome in outcomes if "refused" in outcome], [{"refused": True}])
            self.assertEqual(self.stored_files(), {stored[0]: 75})
            self.assertEqual(store.parked_upload_bytes(), 75)
            self.assertEqual(len(self.reservations()), 1)
            for path in stored:
                self.assertTrue(store.delete_temp_upload(path))

    def test_six_processes_uploading_30_bytes_each_store_exactly_three(self):
        jobs = [(f"job-{index}", 30, {}) for index in range(6)]
        outcomes = self._outcomes(self._start(jobs))

        self.assertEqual(len([outcome for outcome in outcomes if "stored" in outcome]), 3, outcomes)
        self.assertEqual(len([outcome for outcome in outcomes if "refused" in outcome]), 3, outcomes)
        self.assertEqual(self.stored_bytes(), 90)
        self.assertLessEqual(store.parked_upload_bytes(), self.CAP)

    def test_process_killed_between_reserving_and_writing_is_reconciled_by_housekeeping(self):
        ((returncode, _last_line, stderr),) = self._start([("dead", 75, {"die_before_write": True})])
        self.assertEqual(returncode, 9, stderr)

        # Its reservation outlives it: the bytes stay counted, and it is not released
        # while it could still be an upload that is being written.
        self.assertEqual(self.stored_files(), {})
        self.assertEqual(store.parked_upload_bytes(), 75)
        with self.assertRaises(store.ParkedStorageFull):
            self.park(75, "next")
        self.assertEqual(store.run_housekeeping()["parked_reservations_released"], 0)

        # No further upload is needed to reclaim it once the write grace has passed.
        self.rewrite_reservation("dead", t=time.time() - store._parked_write_grace() - 1)
        self.assertEqual(store.run_housekeeping()["parked_reservations_released"], 1)
        self.assertEqual(store.parked_upload_bytes(), 0)
        self.park(75, "next")


@requires_redis
@override_settings(CACHES=redis_caches("redis://127.0.0.1:1/0", SOCKET_CONNECT_TIMEOUT=0.2, SOCKET_TIMEOUT=0.2))
class RedisUnreachableTests(SimpleTestCase):
    """A Redis that is down, with production's ``IGNORE_EXCEPTIONS`` turned on."""

    def test_every_operation_fails_closed_without_raising(self):
        token = "unreachable-token"
        self.assertFalse(atomic.healthy())
        self.assertFalse(store.acquire_slot(token, SLOT, "job", filename="x.xml"))
        self.assertEqual(store.acquire_admission(1, "job"), (None, "user"))
        self.assertEqual(store.acquire_upload_stage(1, "request"), (None, "user"))
        self.assertFalse(store.release_slot(token, SLOT, "job"))
        self.assertFalse(store._release_owned(store._global_admission_key(0), "job"))
        self.assertFalse(store.begin_job(token, SLOT, "job", filename="x.xml"))
        self.assertEqual(
            store.publish_result(token, SLOT, "job", {"total_findings": 1}, b"workbook"),
            store.PUBLISH_FAILED,
        )
        self.assertFalse(store.publish_error(token, SLOT, "job", "boom"))
        self.assertFalse(store.remove_result(token, SLOT))
        store.abort_job(token, SLOT, "job")
        self.assertFalse(store.delete_all(token))
        self.assertEqual(store.reconcile_retention(), 0)

    def test_deletes_are_never_reported_as_done(self):
        token = "unreachable-token"
        self.assertEqual(store.delete_workspace(token), store.CLEAR_FAILED)
        self.assertEqual(store.remove_slot(token, SLOT), store.REMOVE_FAILED)
        self.assertFalse(store.delete_result(token, SLOT))
        self.assertEqual(
            store.run_housekeeping()["ledger_entries_removed"] + store.sweep_unindexed_job_data(), 0
        )

    def test_parked_bytes_cannot_be_reserved_so_nothing_is_stored(self):
        # Standard Libraries
        import shutil
        import tempfile

        # Django Imports
        from django.core.files.uploadedfile import SimpleUploadedFile

        media_root = tempfile.mkdtemp(prefix="cw-parked-")
        self.addCleanup(shutil.rmtree, media_root, ignore_errors=True)
        with override_settings(MEDIA_ROOT=media_root):
            with self.assertRaises(store.ParkedStorageUnavailable):
                store.save_temp_upload(SimpleUploadedFile("scan.xml", b"x" * 10), job_id="job")
            self.assertEqual(store.reconcile_parked_storage(), 0)
        self.assertFalse(os.path.isdir(os.path.join(media_root, store.TEMP_UPLOAD_DIR)))


@requires_redis
@override_settings(CACHES=redis_caches(), MEDIA_ROOT=TEMP_MEDIA_ROOT)
class RedisUploadFlowTests(_ScanProcessingTestBase):
    """The HTTP flow end to end with results, locks, and quotas in Redis."""

    def tearDown(self):
        cache.clear()
        super().tearDown()

    def test_uploads_are_processed_downloaded_and_released(self):
        self.assertEqual(self._post("nexpose_xml", _nexpose_upload()).status_code, 202)
        self.assertEqual(self._post("burp_xml", _burp_upload()).status_code, 202)
        token = self._token()

        self.assertEqual(store.read_result(token, store.SLOT_NEXPOSE)["total_findings"], 1)
        self.assertEqual(self.client.get(self.nexpose_download_url).status_code, 200)
        self.assertEqual(self.client.get(self.web_download_url).status_code, 200)
        self.assertEqual(store.get_processing_uploads(token), {})
        self.assertEqual(store.retention_usage(self.user.pk)["user_count"], 2)
        self._assert_no_admission_held()
        self.assertEqual(_temp_upload_names(), [])

        self.assertEqual(self.client.post(self.clear_url).status_code, 200)
        self.assertEqual(store.retention_usage(self.user.pk)["user_count"], 0)

    @override_settings(SCAN_PROCESSING_MAX_RETAINED_RESULTS_PER_USER=1)
    def test_retention_quota_is_enforced_across_sessions(self):
        self.assertEqual(self._post("burp_xml", _burp_upload()).status_code, 202)
        other_session = self._login(self.user)
        response = self._post("burp_xml", _burp_upload(), client=other_session)
        self.assertEqual(response.status_code, 429)
        self.assertEqual(store.retention_usage(self.user.pk)["user_count"], 1)
        # Replacing the retained result in the first session is still allowed.
        self.assertEqual(self._post("burp_xml", _burp_upload()).status_code, 202)
        self.assertEqual(store.retention_usage(self.user.pk)["user_count"], 1)
