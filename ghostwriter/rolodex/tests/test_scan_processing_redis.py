"""CW-13/CW-05 integration tests against a real Redis server through django-redis.

Skipped unless ``SCAN_PROCESSING_TEST_REDIS_URL`` names a Redis database that may be
used for testing, for example::

    SCAN_PROCESSING_TEST_REDIS_URL=redis://127.0.0.1:6379/15 \\
        python manage.py test ghostwriter.rolodex.tests.test_scan_processing_redis

The cache is configured exactly like production (``django_redis.cache.RedisCache``,
``DefaultClient``, ``IGNORE_EXCEPTIONS``) plus a random ``KEY_PREFIX``, so only keys
these tests created are ever deleted.
"""

# Standard Libraries
import os
import unittest
import uuid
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
        store.delete_all(token)
        self.assertEqual(store.reconcile_retention(), 0)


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
