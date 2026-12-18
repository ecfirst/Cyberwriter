"""CW-05: ingress, pre-validation, retention, storage, and housekeeping bounds."""

# Standard Libraries
import asyncio
import contextlib
import io
import json
import os
import resource
import shutil
import sys
import tempfile
import threading
import time
import unittest
from io import StringIO
from unittest import mock

# Django Imports
from django.core.cache import cache
from django.core.files.storage import default_storage
from django.core.files.uploadhandler import TemporaryFileUploadHandler
from django.core.management import call_command
from django.http.multipartparser import MultiPartParser
from django.test import Client, SimpleTestCase, TestCase, override_settings
from django.utils.module_loading import import_string

# 3rd Party Libraries
from asgiref.sync import async_to_sync
from django_q.models import Schedule

# Ghostwriter Libraries
from ghostwriter.rolodex import data_parsers
from ghostwriter.rolodex import scan_processing as store
from ghostwriter.rolodex import scan_processing_cache as atomic
from ghostwriter.rolodex import scan_processing_ingress as ingress
from ghostwriter.rolodex import signals, tasks, views_scan_processing
from ghostwriter.rolodex.tests.test_scan_processing import (
    BURP_XML,
    TEMP_MEDIA_ROOT,
    _burp_upload,
    _nexpose_upload,
    _ScanProcessingTestBase,
    _temp_upload_names,
)
from ghostwriter.rolodex.tests.test_scan_processing_atomic import SLOT, StoreHarness
from ghostwriter.rolodex.tests.test_scan_processing_lifecycle import failing_transactions

KIB = 1024


def _padded_burp(prefix: str, size: int = 0) -> str:
    """A Burp export with ``prefix`` between the XML declaration and the root element."""
    body = "<issues>" + ("<!-- pad -->" * (size // 12)) + "</issues>"
    return "<?xml version='1.0' encoding='UTF-8'?>" + prefix + body


class _CountingFile(io.BytesIO):
    """Records how many bytes were actually read from it."""

    def __init__(self, data):
        super().__init__(data)
        self.bytes_read = 0

    def read(self, size=-1):
        data = super().read(size)
        self.bytes_read += len(data)
        return data


def _multipart(file_bytes, *, field="file", filename="scan.xml", extra_files=()):
    boundary = "cwboundary"
    parts = []
    for name, value in (("upload_field", "burp_xml"),):
        parts.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
        )
    for part_field, part_name, part_bytes in ((field, filename, file_bytes), *extra_files):
        parts.append(
            (
                f'--{boundary}\r\nContent-Disposition: form-data; name="{part_field}"; '
                f'filename="{part_name}"\r\nContent-Type: text/xml\r\n\r\n'
            ).encode()
            + part_bytes
            + b"\r\n"
        )
    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


# ---------------------------------------------------------------------------
# Bounded pre-read
# ---------------------------------------------------------------------------


class BoundedPreReadTests(SimpleTestCase):
    """The request-thread XML check costs the same whatever the file contains."""

    def test_only_the_first_bytes_of_a_valid_export_are_read(self):
        content = _padded_burp("", size=2 * 1024 * KIB).encode()
        handle = _CountingFile(content)
        with mock.patch.object(store.ElementTree, "iterparse") as iterparse:
            store.validate_scan_xml(handle, "burp_xml")
        iterparse.assert_not_called()
        self.assertLessEqual(handle.bytes_read, store.root_sniff_bytes() + 1)
        self.assertEqual(handle.tell(), 0)  # rewound for the caller

    def test_large_segment_before_the_root_is_rejected_after_a_bounded_read(self):
        megabyte = 1024 * KIB
        prefixes = {
            "comment": "<!--" + "A" * megabyte + "-->",
            "whitespace": " " * megabyte,
            "processing instruction": "<?pad " + "A" * megabyte + "?>",
            "doctype": "<!DOCTYPE issues [" + "<!-- pad -->" * (megabyte // 12) + "]>",
        }
        for name, prefix in prefixes.items():
            with self.subTest(prefix=name):
                handle = _CountingFile(_padded_burp(prefix).encode())
                with self.assertRaises(store.InvalidScanXML):
                    store.validate_scan_xml(handle, "burp_xml")
                self.assertLessEqual(handle.bytes_read, store.root_sniff_bytes() + 1)

    def test_worker_rejects_it_before_streaming_the_document(self):
        handle = _CountingFile(_padded_burp("<!--" + "A" * (1024 * KIB) + "-->").encode())
        with mock.patch.object(store.ElementTree, "iterparse") as iterparse:
            with self.assertRaises(store.InvalidScanXML):
                store.validate_scan_xml(handle, "burp_xml", full=True)
        iterparse.assert_not_called()
        self.assertLessEqual(handle.bytes_read, store.root_sniff_bytes() + 1)

    @override_settings(SCAN_PROCESSING_ROOT_SNIFF_BYTES=256)
    def test_limit_is_configurable_and_exact(self):
        fits = "<!--" + "A" * 100 + "-->"
        too_long = "<!--" + "A" * 400 + "-->"
        store.validate_scan_xml(io.BytesIO(_padded_burp(fits).encode()), "burp_xml")
        with self.assertRaises(store.InvalidScanXML):
            store.validate_scan_xml(io.BytesIO(_padded_burp(too_long).encode()), "burp_xml")

    def test_real_export_preambles_are_accepted(self):
        burp_doctype = (
            "<!DOCTYPE issues [\n<!ELEMENT issues (issue*)>\n<!ATTLIST issues burpVersion CDATA \"\">\n"
            "<!ELEMENT issue (serialNumber, type, name, host, path, location, severity, confidence)>\n]>\n"
        )
        store.validate_scan_xml(io.BytesIO(_padded_burp(burp_doctype).encode()), "burp_xml")
        store.validate_scan_xml(io.BytesIO(("﻿" + BURP_XML).encode("utf-8")), "burp_xml")
        nexpose = "<?xml version='1.0'?>\n<!-- generated -->\n<NexposeReport version='2.0'><nodes/></NexposeReport>"
        store.validate_scan_xml(io.BytesIO(nexpose.encode()), "nexpose_xml")
        store.validate_scan_xml(io.BytesIO(nexpose.encode()), "nexpose_xml", full=True)

    def test_wrong_root_empty_and_hostile_documents_are_rejected(self):
        with self.assertRaises(store.InvalidScanXML):
            store.validate_scan_xml(io.BytesIO(b"<NexposeReport/>"), "burp_xml")
        with self.assertRaises(store.InvalidScanXML):
            store.validate_scan_xml(io.BytesIO(b""), "burp_xml")
        with self.assertRaises(store.InvalidScanXML):
            store.validate_scan_xml(io.BytesIO(b"not xml at all"), "burp_xml")
        entity = b"<!DOCTYPE issues [<!ENTITY a 'aaaa'>]><issues>&a;</issues>"
        with self.assertRaises(store.InvalidScanXML):
            store.validate_scan_xml(io.BytesIO(entity), "burp_xml")


# ---------------------------------------------------------------------------
# Upload handler (multipart parsing)
# ---------------------------------------------------------------------------


class UploadHandlerTests(SimpleTestCase):
    def _parse(self, body, content_type, *, declared_length, max_file_bytes=4 * KIB, sniff_bytes=256):
        handler = ingress.ScanUploadHandler(max_file_bytes=max_file_bytes, sniff_bytes=sniff_bytes)
        meta = {"CONTENT_TYPE": content_type, "CONTENT_LENGTH": str(declared_length)}
        stream = _CountingFile(body)
        parser = MultiPartParser(meta, stream, [handler, TemporaryFileUploadHandler()])
        post, files = parser.parse()
        return handler, post, files, stream

    def test_accepts_a_file_within_the_limits(self):
        body, content_type = _multipart(b"<issues>" + b"x" * 1000 + b"</issues>")
        handler, post, files, _stream = self._parse(body, content_type, declared_length=len(body))
        self.assertEqual(handler.refused, "")
        self.assertEqual(post["upload_field"], "burp_xml")
        self.assertEqual(files["file"].size, 1017)

    def test_understated_content_length_cannot_raise_the_limit(self):
        """The handler counts received bytes; the declared length is not trusted."""
        file_bytes = b"<issues>" + b"x" * (2 * 1024 * KIB) + b"</issues>"
        body, content_type = _multipart(file_bytes)
        for declared in (100, len(body)):
            with self.subTest(declared=declared):
                handler, _post, files, stream = self._parse(body, content_type, declared_length=declared)
                self.assertEqual(handler.refused, ingress.REFUSED_TOO_LARGE)
                self.assertNotIn("file", files)
                # Stopped at the limit (plus at most one parser chunk), not at the end.
                self.assertLessEqual(handler.received, 4 * KIB + 64 * KIB)
                self.assertLess(stream.bytes_read, len(body) // 4)

    def test_a_large_file_that_is_not_an_export_is_dropped_after_the_sniff_window(self):
        file_bytes = ("<!--" + "A" * (1024 * KIB) + "--><issues/>").encode()
        body, content_type = _multipart(file_bytes)
        handler, _post, files, stream = self._parse(
            body, content_type, declared_length=len(body), max_file_bytes=8 * 1024 * KIB, sniff_bytes=4 * KIB
        )
        self.assertEqual(handler.refused, ingress.REFUSED_INVALID)
        self.assertNotIn("file", files)
        self.assertLess(stream.bytes_read, len(body) // 4)

    def test_only_one_file_in_the_expected_field_is_accepted(self):
        good = b"<issues/>"
        for name, (body, content_type) in {
            "wrong field": _multipart(good, field="attachment"),
            "second file": _multipart(good, extra_files=(("file", "again.xml", good),)),
            "extra field": _multipart(good, extra_files=(("other", "x.xml", good),)),
        }.items():
            with self.subTest(case=name):
                handler, _post, _files, _stream = self._parse(body, content_type, declared_length=len(body))
                self.assertEqual(handler.refused, ingress.REFUSED_UNEXPECTED)


# ---------------------------------------------------------------------------
# Upload view: ordering, admission, CSRF
# ---------------------------------------------------------------------------


@override_settings(MEDIA_ROOT=TEMP_MEDIA_ROOT)
class UploadIngressViewTests(_ScanProcessingTestBase):
    def _recording_handler(self):
        created = []
        real = ingress.ScanUploadHandler

        def factory(*args, **kwargs):
            handler = real(*args, **kwargs)
            created.append(handler)
            return handler

        patcher = mock.patch.object(views_scan_processing.ingress, "ScanUploadHandler", side_effect=factory)
        patcher.start()
        self.addCleanup(patcher.stop)
        return created

    def _assert_no_upload_stage_held(self, user=None):
        user = user or self.user
        for index in range(store.max_uploading_per_user()):
            self.assertIsNone(cache.get(store._user_uploading_key(user.pk, index)))
        for index in range(store.max_uploading_global()):
            self.assertIsNone(cache.get(store._global_uploading_key(index)))

    @override_settings(
        SCAN_PROCESSING_NEXPOSE_MAX_UPLOAD_BYTES=200 * KIB, SCAN_PROCESSING_BURP_MAX_UPLOAD_BYTES=100 * KIB
    )
    def test_file_over_every_limit_is_cut_off_during_parsing(self):
        """Honest Content-Length under the request limit, file over the file limit."""
        queue = self._queue_only()
        handlers = self._recording_handler()
        content = "<issues>" + "x" * (230 * KIB) + "</issues>"
        self.assertLess(len(content), store.max_request_bytes())
        with mock.patch(
            "ghostwriter.rolodex.views_scan_processing.ScanProcessingUploadForm"
        ) as form, mock.patch.object(store, "validate_scan_xml") as validate:
            response = self._post("burp_xml", _burp_upload(content=content))
        self.assertEqual(response.status_code, 413)
        self.assertIn("too large", response.json()["error"])
        form.assert_not_called()
        validate.assert_not_called()
        queue.assert_not_called()
        self.assertEqual(handlers[0].refused, ingress.REFUSED_TOO_LARGE)
        self.assertLessEqual(handlers[0].received, 200 * KIB + 64 * KIB)
        self.assertEqual(_temp_upload_names(), [])
        self._assert_no_upload_stage_held()
        self._assert_no_admission_held()

    def test_large_pre_root_segment_is_refused_without_a_full_parse_or_a_job(self):
        queue = self._queue_only()
        handlers = self._recording_handler()
        content = _padded_burp("<!--" + "A" * (2 * 1024 * KIB) + "-->")
        with mock.patch.object(store.ElementTree, "iterparse") as iterparse:
            response = self._post("burp_xml", _burp_upload(content=content))
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["error"], "The file is not a Burp XML export.")
        iterparse.assert_not_called()
        queue.assert_not_called()
        self.assertEqual(handlers[0].refused, ingress.REFUSED_INVALID)
        self.assertLess(handlers[0].received, len(content) // 4)
        self.assertEqual(_temp_upload_names(), [])
        self.assertEqual(store.get_processing_uploads(self._token()), {})
        self._assert_no_upload_stage_held()
        self._assert_no_admission_held()

    def test_small_invalid_files_keep_their_specific_messages(self):
        self._queue_only()
        response = self._post("burp_xml", _burp_upload(content="<NexposeReport version='1.0'/>"))
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["error"], "The file is not a Burp XML export.")
        response = self._post("nexpose_xml", _nexpose_upload(content="<<<"))
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["error"], "The file is not valid XML.")
        self._assert_no_upload_stage_held()

    def test_upload_stage_limit_per_account_spans_sessions_and_blocks_parsing(self):
        queue = self._queue_only()
        handlers = self._recording_handler()
        for index in range(store.max_uploading_per_user()):
            keys, _refused = store.acquire_upload_stage(self.user.pk, f"in-flight-{index}")
            self.assertIsNotNone(keys)

        other_session = self._login(self.user)
        with mock.patch(
            "ghostwriter.rolodex.views_scan_processing.ScanProcessingUploadForm"
        ) as form:
            response = self._post("burp_xml", _burp_upload(), client=other_session)
        self.assertEqual(response.status_code, 429)
        self.assertEqual(response["Retry-After"], "60")
        self.assertIn("uploads in progress", response.json()["error"])
        self.assertEqual(handlers, [])  # the body was never parsed
        form.assert_not_called()
        queue.assert_not_called()
        self.assertEqual(_temp_upload_names(), [])

        # Another account is not affected by this account's limit.
        other_user = self._login(self.other_user)
        self.assertEqual(self._post("burp_xml", _burp_upload(), client=other_user).status_code, 202)

    @override_settings(SCAN_PROCESSING_MAX_UPLOADING_GLOBAL=2)
    def test_upload_stage_limit_is_global_across_accounts(self):
        queue = self._queue_only()
        handlers = self._recording_handler()
        for index in range(2):
            keys, _refused = store.acquire_upload_stage(10_000 + index, f"in-flight-{index}")
            self.assertIsNotNone(keys)
        response = self._post("burp_xml", _burp_upload())
        self.assertEqual(response.status_code, 429)
        self.assertIn("busy", response.json()["error"])
        self.assertEqual(handlers, [])
        queue.assert_not_called()
        # The refused request did not keep its per-account reservation either.
        for index in range(store.max_uploading_per_user()):
            self.assertIsNone(cache.get(store._user_uploading_key(self.user.pk, index)))

    def test_upload_stage_reservation_is_released_after_every_outcome(self):
        self._queue_only()
        self.assertEqual(self._post("burp_xml", _burp_upload()).status_code, 202)
        self._assert_no_upload_stage_held()
        self.assertEqual(self._post("burp_xml", _burp_upload()).status_code, 409)  # slot busy
        self._assert_no_upload_stage_held()
        self.assertEqual(self._post("nexpose_xml", _nexpose_upload(name="x.txt")).status_code, 400)
        self._assert_no_upload_stage_held()
        with mock.patch(
            "ghostwriter.rolodex.views_scan_processing.ScanProcessingUploadForm", side_effect=RuntimeError
        ):
            with self.assertRaises(RuntimeError):
                self._post("nexpose_xml", _nexpose_upload())
        self._assert_no_upload_stage_held()

    def test_upload_stage_reservations_expire_on_their_own(self):
        with mock.patch.object(atomic, "add", wraps=atomic.add) as add:
            keys, _refused = store.acquire_upload_stage(self.user.pk, "dead-request")
        self.assertEqual({call.args[2] for call in add.call_args_list}, {store.upload_stage_timeout()})
        for key in keys:  # what the TTL does
            cache.delete(key)
        self._queue_only()
        self.assertEqual(self._post("burp_xml", _burp_upload()).status_code, 202)

    def test_anonymous_request_is_redirected_before_anything_is_read(self):
        handlers = self._recording_handler()
        with mock.patch.object(store, "acquire_upload_stage") as acquire:
            response = Client().post(self.upload_url, {"upload_field": "burp_xml", "file": _burp_upload()})
        self.assertEqual(response.status_code, 302)
        self.assertIn("login", response["Location"])
        acquire.assert_not_called()
        self.assertEqual(handlers, [])

    def test_csrf_is_still_enforced_with_the_custom_upload_handler(self):
        queue = self._queue_only()
        client = Client(enforce_csrf_checks=True)
        self.assertTrue(client.login(username=self.user.username, password="SuperNaturalReporting!"))
        client.get(self.page_url)
        csrf_cookie = client.cookies["csrftoken"].value

        response = client.post(self.upload_url, {"upload_field": "burp_xml", "file": _burp_upload()})
        self.assertEqual(response.status_code, 403)
        response = client.post(
            self.upload_url,
            {"upload_field": "burp_xml", "file": _burp_upload()},
            HTTP_X_CSRFTOKEN="not-the-token-not-the-token-not-",
        )
        self.assertEqual(response.status_code, 403)
        queue.assert_not_called()
        self.assertEqual(_temp_upload_names(), [])
        self._assert_no_upload_stage_held()

        response = client.post(
            self.upload_url,
            {"upload_field": "burp_xml", "file": _burp_upload()},
            HTTP_X_CSRFTOKEN=csrf_cookie,
        )
        self.assertEqual(response.status_code, 202)
        queue.assert_called_once()

    @override_settings(SCAN_PROCESSING_MAX_PARKED_BYTES=16)
    def test_parked_storage_cap_refuses_the_upload_and_holds_nothing(self):
        queue = self._queue_only()
        response = self._post("burp_xml", _burp_upload())
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response["Retry-After"], "60")
        queue.assert_not_called()
        token = self._token()
        self.assertEqual(_temp_upload_names(), [])
        self.assertFalse(store.slot_is_locked(token, store.SLOT_WEB))
        self.assertIsNone(store._current_job_id(token, store.SLOT_WEB))
        self._assert_no_admission_held()
        self._assert_no_upload_stage_held()

    def test_parked_storage_cap_defaults_to_what_admitted_jobs_can_need(self):
        self.assertEqual(
            store.max_parked_bytes(),
            store.max_jobs_global() * store.max_upload_bytes(store.UPLOAD_FIELD_NEXPOSE),
        )
        with override_settings(SCAN_PROCESSING_MAX_PARKED_BYTES=123):
            self.assertEqual(store.max_parked_bytes(), 123)


# ---------------------------------------------------------------------------
# ASGI ingress limiter
# ---------------------------------------------------------------------------


class AsgiIngressLimiterTests(SimpleTestCase):
    PATH = "/rolodex/ajax/scan-processing/upload"

    def _scope(self, *, path=None, method="POST", content_length=None):
        headers = [(b"content-type", b"multipart/form-data; boundary=x")]
        if content_length is not None:
            headers.append((b"content-length", str(content_length).encode()))
        return {"type": "http", "method": method, "path": path or self.PATH, "headers": headers}

    def _drive(self, limiter, scope, chunks):
        """Send ``chunks`` as the request body; return what the client and Django saw."""
        pending = [
            {"type": "http.request", "body": chunk, "more_body": index < len(chunks) - 1}
            for index, chunk in enumerate(chunks)
        ]
        state = {"client_chunks_taken": 0, "sent": []}

        async def receive():
            if pending:
                state["client_chunks_taken"] += 1
                return pending.pop(0)
            return {"type": "http.disconnect"}

        async def send(message):
            state["sent"].append(message)

        async_to_sync(limiter)(scope, receive, send)
        start = next((m for m in state["sent"] if m["type"] == "http.response.start"), None)
        body = b"".join(m.get("body", b"") for m in state["sent"] if m["type"] == "http.response.body")
        state["status"] = start["status"] if start else None
        state["json"] = json.loads(body) if body else None
        return state

    def _django_like_app(self, record):
        """Reads the whole body first, like Django's ASGI handler, then answers 200."""

        async def app(scope, receive, send):
            record["called"] = True
            record["received"] = 0
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    record["aborted"] = True
                    return
                record["received"] += len(message.get("body") or b"")
                if not message.get("more_body"):
                    break
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"{}"})

        return app

    def _limiter(self, record, **kwargs):
        kwargs.setdefault("path", self.PATH)
        return ingress.ScanProcessingIngressLimiter(self._django_like_app(record), **kwargs)

    def test_upload_url_matches_the_route(self):
        limiter = ingress.ScanProcessingIngressLimiter(lambda *args: None)
        self.assertEqual(limiter._upload_path(), self.PATH)

    def test_declared_length_over_the_limit_is_refused_without_reading(self):
        record = {}
        limiter = self._limiter(record, max_body_bytes=1000, max_in_flight=4)
        state = self._drive(limiter, self._scope(content_length=1001), [b"x" * 1001])
        self.assertEqual(state["status"], 413)
        self.assertIn("too large", state["json"]["error"])
        self.assertEqual(state["client_chunks_taken"], 0)
        self.assertNotIn("called", record)

    def test_chunked_body_without_content_length_is_stopped_at_the_limit(self):
        record = {}
        limiter = self._limiter(record, max_body_bytes=1000, max_in_flight=4)
        chunks = [b"x" * 300] * 50  # 15,000 bytes, no Content-Length
        state = self._drive(limiter, self._scope(), chunks)
        self.assertEqual(state["status"], 413)
        self.assertTrue(record["aborted"])  # Django saw a disconnect, not the body
        self.assertLessEqual(record["received"], 1000)
        self.assertEqual(state["client_chunks_taken"], 4)  # 1,200 bytes read, then no more
        self.assertEqual(limiter._in_flight, 0)

    def test_body_longer_than_its_declared_length_is_still_counted(self):
        record = {}
        limiter = self._limiter(record, max_body_bytes=1000, max_in_flight=4)
        state = self._drive(limiter, self._scope(content_length=10), [b"x" * 600, b"x" * 600, b"x" * 600])
        self.assertEqual(state["status"], 413)
        self.assertLessEqual(record["received"], 1000)

    def test_body_within_the_limit_passes_through_untouched(self):
        record = {}
        limiter = self._limiter(record, max_body_bytes=1000, max_in_flight=4)
        state = self._drive(limiter, self._scope(), [b"x" * 400, b"x" * 600])
        self.assertEqual(state["status"], 200)
        self.assertEqual(record["received"], 1000)
        self.assertEqual(limiter._in_flight, 0)

    def test_other_urls_and_methods_are_not_limited(self):
        for scope in (
            self._scope(path="/rolodex/ajax/project/1/upload", content_length=10_000),
            self._scope(method="GET", content_length=10_000),
        ):
            record = {}
            limiter = self._limiter(record, max_body_bytes=1000, max_in_flight=4)
            state = self._drive(limiter, scope, [b"x" * 10_000])
            self.assertEqual(state["status"], 200)
            self.assertEqual(record["received"], 10_000)

    def test_in_flight_uploads_per_process_are_capped(self):
        record = {}
        limiter = self._limiter(record, max_body_bytes=1000, max_in_flight=2)
        limiter._in_flight = 2
        state = self._drive(limiter, self._scope(content_length=10), [b"x" * 10])
        self.assertEqual(state["status"], 429)
        self.assertEqual(state["client_chunks_taken"], 0)
        self.assertNotIn("called", record)
        self.assertEqual(limiter._in_flight, 2)

    @override_settings(
        SCAN_PROCESSING_NEXPOSE_MAX_UPLOAD_BYTES=2000,
        SCAN_PROCESSING_BURP_MAX_UPLOAD_BYTES=1000,
        SCAN_PROCESSING_MAX_UPLOADING_GLOBAL=3,
    )
    def test_defaults_come_from_the_scan_processing_settings(self):
        limiter = ingress.ScanProcessingIngressLimiter(lambda *args: None)
        self.assertEqual(limiter._limits(), (store.max_request_bytes(), 3))
        self.assertEqual(store.max_request_bytes(), 2000 + 64 * KIB)

    @override_settings(SCAN_PROCESSING_UPLOAD_RECEIVE_TIMEOUT=77)
    def test_receive_deadline_defaults_to_its_setting(self):
        limiter = ingress.ScanProcessingIngressLimiter(lambda *args: None)
        self.assertEqual(limiter._receive_timeout(), 77)
        self.assertEqual(store.upload_receive_timeout(), 77)
        with override_settings(SCAN_PROCESSING_UPLOAD_RECEIVE_TIMEOUT=0):
            self.assertEqual(store.upload_receive_timeout(), 30 * 60)

    def test_body_that_stops_arriving_is_cut_off_and_frees_its_place(self):
        """A trickled upload cannot hold an in-flight place (and its spool) for ever."""
        record = {}
        limiter = self._limiter(record, max_body_bytes=1000, max_in_flight=2, max_receive_seconds=0.05)
        first = [{"type": "http.request", "body": b"x" * 10, "more_body": True}]
        sent = []

        async def receive():
            if first:
                return first.pop()
            await asyncio.sleep(30)  # the client went quiet

        async def send(message):
            sent.append(message)

        started = time.monotonic()
        async_to_sync(limiter)(self._scope(content_length=100), receive, send)

        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual([m["status"] for m in sent if m["type"] == "http.response.start"], [408])
        body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
        self.assertEqual(json.loads(body), {"error": ingress.TOO_SLOW_MESSAGE})
        # Django saw the client go away and produced nothing of its own.
        self.assertEqual((record["received"], record.get("aborted")), (10, True))
        self.assertEqual(limiter._in_flight, 0)

    def test_receive_deadline_covers_the_body_only_not_the_processing(self):
        record = {}

        async def slow_app(scope, receive, send):
            while (await receive()).get("more_body"):
                pass
            await asyncio.sleep(0.2)  # longer than the receive deadline
            record["done"] = True
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"{}"})

        limiter = ingress.ScanProcessingIngressLimiter(
            slow_app, path=self.PATH, max_body_bytes=1000, max_in_flight=2, max_receive_seconds=0.05
        )
        state = self._drive(limiter, self._scope(content_length=20), [b"x" * 10, b"y" * 10])
        self.assertEqual(state["status"], 200)
        self.assertTrue(record["done"])
        self.assertEqual(limiter._in_flight, 0)

    def test_application_is_wired_into_the_asgi_entry_point(self):
        source = (import_string("config.settings.base.ROOT_DIR") / "config" / "asgi.py").read_text()
        self.assertIn('"http": ScanProcessingIngressLimiter(django_application)', source)


# ---------------------------------------------------------------------------
# Retention quotas
# ---------------------------------------------------------------------------


class RetentionLedgerTests(StoreHarness, SimpleTestCase):
    def setUp(self):
        cache.clear()

    def _published(self, user_id, workbook=b"w" * 1000, slot=SLOT):
        token = self.workspace(user_id=user_id)
        job = self.start_job(token, slot=slot)
        outcome = self.publish(token, job, slot=slot, workbook=workbook)
        store.release_slot(token, slot, job)
        return token, job, outcome

    @override_settings(SCAN_PROCESSING_MAX_RETAINED_RESULTS_PER_USER=2)
    def test_count_quota_per_account_across_many_workspaces(self):
        outcomes = [self._published(1)[2] for _index in range(5)]
        self.assertEqual(outcomes, [store.PUBLISHED] * 2 + [store.PUBLISH_QUOTA_USER] * 3)
        self.assertEqual(store.retention_usage(1)["user_count"], 2)
        # Another account has its own allowance.
        self.assertEqual(self._published(2)[2], store.PUBLISHED)

    def test_byte_quota_per_account(self):
        size = store.result_size({"total_findings": 1}, b"w" * 1000)
        with override_settings(SCAN_PROCESSING_MAX_RETAINED_BYTES_PER_USER=2 * size + 200):
            outcomes = [self._published(1)[2] for _index in range(3)]
            self.assertEqual(outcomes, [store.PUBLISHED, store.PUBLISHED, store.PUBLISH_QUOTA_USER])
            self.assertEqual(store.retention_usage(1)["user_bytes"], 2 * size)
            # A smaller result still fits in what is left.
            self.assertEqual(self._published(1, workbook=b"")[2], store.PUBLISHED)

    def test_global_quotas_span_accounts(self):
        size = store.result_size({"total_findings": 1}, b"w" * 1000)
        with override_settings(SCAN_PROCESSING_MAX_RETAINED_RESULTS_GLOBAL=2):
            outcomes = [self._published(user)[2] for user in (1, 2, 3)]
            self.assertEqual(outcomes, [store.PUBLISHED, store.PUBLISHED, store.PUBLISH_QUOTA_GLOBAL])
        cache.clear()
        with override_settings(SCAN_PROCESSING_MAX_RETAINED_BYTES_GLOBAL=size + 10):
            outcomes = [self._published(user)[2] for user in (1, 2)]
            self.assertEqual(outcomes, [store.PUBLISHED, store.PUBLISH_QUOTA_GLOBAL])
            self.assertEqual(store.retention_usage(2)["global_bytes"], size)

    @override_settings(SCAN_PROCESSING_MAX_RETAINED_RESULTS_PER_USER=1)
    def test_replace_remove_and_clear_free_the_quota(self):
        token, first, outcome = self._published(1)
        self.assertEqual(outcome, store.PUBLISHED)

        # Replacement in the same slot: the old entry goes when the new job begins.
        second = self.start_job(token)
        self.assertEqual(store.retention_usage(1)["user_count"], 0)
        self.assertEqual(self.publish(token, second), store.PUBLISHED)
        store.release_slot(token, SLOT, second)
        self.assertEqual(list(self.ledger()), [store._ledger_entry_id(token, SLOT, second)])
        self.assert_no_job_data(token, first)

        self.assertEqual(self._published(1)[2], store.PUBLISH_QUOTA_USER)
        self.assertTrue(store.remove_result(token, SLOT))
        self.assertEqual(store.retention_usage(1)["user_count"], 0)

        other_token, _job, outcome = self._published(1)
        self.assertEqual(outcome, store.PUBLISHED)
        store.delete_all(other_token)
        self.assertEqual(self.ledger(), {})
        self.assertEqual(self._published(1)[2], store.PUBLISHED)

    @override_settings(SCAN_PROCESSING_MAX_RETAINED_RESULTS_PER_USER=1)
    def test_expired_results_stop_counting(self):
        self.assertEqual(self._published(1)[2], store.PUBLISHED)
        self.assertEqual(self._published(1)[2], store.PUBLISH_QUOTA_USER)
        later = time.time() + store.SCAN_PROCESSING_TTL + 1
        with mock.patch.object(store.time, "time", return_value=later):
            self.assertEqual(store.retention_usage(1)["user_count"], 0)
            token, job, outcome = self._published(1)
            self.assertEqual(outcome, store.PUBLISHED)
            # The expired entry was pruned by that write.
            self.assertEqual(list(self.ledger()), [store._ledger_entry_id(token, SLOT, job)])

    @override_settings(SCAN_PROCESSING_MAX_RETAINED_RESULTS_PER_USER=1)
    def test_failed_and_stale_publishes_do_not_consume_quota(self):
        token = self.workspace(user_id=1)
        job = self.start_job(token)
        real_set = cache.set

        def lossy_set(key, value, *args, **kwargs):
            if key == store._result_key(token, SLOT, job):
                return None  # a silently dropped write (IGNORE_EXCEPTIONS)
            return real_set(key, value, *args, **kwargs)

        with mock.patch.object(cache, "set", side_effect=lossy_set):
            self.assertEqual(self.publish(token, job), store.PUBLISH_FAILED)
        self.assertEqual(self.ledger(), {})
        self.assert_no_job_data(token, job)

        store.delete_all(token)
        self.assertEqual(self.publish(token, job), store.PUBLISH_STALE)
        self.assertEqual(self.ledger(), {})
        self.assertEqual(self._published(1)[2], store.PUBLISHED)

    @override_settings(SCAN_PROCESSING_MAX_RETAINED_RESULTS_PER_USER=1)
    def test_entries_for_evicted_results_are_reconciled(self):
        token, job, _outcome = self._published(1)
        cache.delete(store._result_key(token, SLOT, job))  # what a Redis eviction does

        with mock.patch.object(atomic, "healthy", return_value=False):
            # An unreachable cache must not be read as "every result is gone".
            self.assertEqual(store.reconcile_retention(), 0)
        self.assertEqual(len(self.ledger()), 1)

        # A publish that hits the quota reconciles and retries by itself.
        self.assertEqual(self._published(1)[2], store.PUBLISHED)
        self.assertEqual(len(self.ledger()), 1)

        other_token, other_job, _outcome = self._published(2)
        cache.delete(store._result_key(other_token, SLOT, other_job))
        self.assertEqual(store.run_housekeeping()["ledger_entries_removed"], 1)
        self.assertEqual(store.retention_usage(2)["user_count"], 0)

    def test_result_larger_than_the_output_bound_is_not_stored(self):
        token = self.workspace(user_id=1)
        job = self.start_job(token)
        with override_settings(SCAN_PROCESSING_MAX_RESULT_BYTES=500):
            self.assertEqual(self.publish(token, job, workbook=b"w" * 1000), store.PUBLISH_TOO_LARGE)
        self.assert_no_job_data(token, job)
        self.assertEqual(self.ledger(), {})

    def test_malformed_ledger_values_are_ignored(self):
        cache.set(store._LEDGER_KEY, {"a": "junk", "b": {"u": 1, "b": "x", "e": 0}, "c": None}, 60)
        self.assertEqual(self.ledger(), {})
        cache.set(store._LEDGER_KEY, "junk", 60)
        self.assertEqual(self._published(1)[2], store.PUBLISHED)


@override_settings(MEDIA_ROOT=TEMP_MEDIA_ROOT)
class RetentionFlowTests(_ScanProcessingTestBase):
    """The quotas as a user meets them, through the views and the worker task."""

    @override_settings(SCAN_PROCESSING_MAX_RETAINED_RESULTS_PER_USER=2)
    def test_full_account_is_refused_at_upload_until_something_is_freed(self):
        self.assertEqual(self._post("burp_xml", _burp_upload()).status_code, 202)
        self.assertEqual(self._post("nexpose_xml", _nexpose_upload()).status_code, 202)

        second_session = self._login(self.user)
        with mock.patch("ghostwriter.rolodex.views_scan_processing.async_task") as queue:
            response = self._post("burp_xml", _burp_upload(), client=second_session)
        self.assertEqual(response.status_code, 429)
        self.assertIn("storage limit", response.json()["error"])
        queue.assert_not_called()
        self.assertEqual(_temp_upload_names(), [])
        self._assert_no_admission_held()

        # Replacing a result this session already holds is not a new retained result.
        self.assertEqual(self._post("burp_xml", _burp_upload()).status_code, 202)
        self.assertEqual(store.retention_usage(self.user.pk)["user_count"], 2)

        self.assertEqual(self.client.post(self.remove_web_url).status_code, 200)
        self.assertEqual(self._post("burp_xml", _burp_upload(), client=second_session).status_code, 202)
        self.assertEqual(store.retention_usage(self.user.pk)["user_count"], 2)

        self.assertEqual(self.client.post(self.clear_url).status_code, 200)
        self.assertEqual(store.retention_usage(self.user.pk)["user_count"], 1)

    @override_settings(SCAN_PROCESSING_MAX_RETAINED_RESULTS_PER_USER=1)
    def test_quota_reached_while_queued_is_a_controlled_error(self):
        """Two uploads admitted while nothing was retained yet; only one result fits."""
        queue = self._queue_only()
        second_session = self._login(self.user)
        self.assertEqual(self._post("burp_xml", _burp_upload(name="first.xml")).status_code, 202)
        self.assertEqual(
            self._post("burp_xml", _burp_upload(name="second.xml"), client=second_session).status_code, 202
        )
        first, second = queue.call_args_list

        outcome, notify = self._run(first)
        self.assertEqual(outcome["status"], "success")
        outcome, notify = self._run(second)
        self.assertEqual(outcome["status"], "error")
        self.assertEqual(notify.call_args.kwargs["status"], "error")
        self.assertIn("could not be kept", notify.call_args.kwargs["message"])

        token = self._token(second_session)
        self.assertIsNone(store.read_result(token, store.SLOT_WEB))
        self.assertIn("storage limit", store.get_errors(token)["burp_xml"])
        self.assertEqual(store.get_processing_uploads(token), {})
        self.assertEqual(store.retention_usage(self.user.pk)["user_count"], 1)
        self.assertEqual(_temp_upload_names(), [])
        self._assert_no_admission_held()

    @override_settings(SCAN_PROCESSING_MAX_RESULT_BYTES=64)
    def test_oversized_generated_output_is_a_controlled_error(self):
        temp_dir = tempfile.mkdtemp(prefix="cw-scan-output-")
        self.addCleanup(shutil.rmtree, temp_dir, ignore_errors=True)
        queue = self._queue_only()
        for upload_field, upload, slot in (
            ("nexpose_xml", _nexpose_upload(), store.SLOT_NEXPOSE),
            ("burp_xml", _burp_upload(), store.SLOT_WEB),
        ):
            with self.subTest(upload_field=upload_field):
                self.assertEqual(self._post(upload_field, upload).status_code, 202)
                with mock.patch.object(tempfile, "tempdir", temp_dir):
                    outcome, notify = self._run(queue.call_args)
                self.assertEqual(outcome["status"], "error")
                self.assertIn("larger than this server keeps", notify.call_args.kwargs["message"])
                token = self._token()
                self.assertIsNone(store.read_result(token, slot))
                self.assertIn(upload_field, store.get_errors(token))
                self.assertEqual(os.listdir(temp_dir), [])  # rendered workbook removed
        self.assertEqual(store.retention_usage(self.user.pk)["user_count"], 0)
        self.assertEqual(_temp_upload_names(), [])
        self._assert_no_admission_held()


# ---------------------------------------------------------------------------
# Housekeeping
# ---------------------------------------------------------------------------


@override_settings(MEDIA_ROOT=TEMP_MEDIA_ROOT)
class HousekeepingTests(_ScanProcessingTestBase):
    def _age(self, storage_path, seconds):
        old = time.time() - seconds
        os.utime(default_storage.path(storage_path), (old, old))

    def _orphan(self, name, age_seconds):
        path = default_storage.save(f"{store.TEMP_UPLOAD_DIR}/{name}", io.BytesIO(b"<x/>"))
        self._age(path, age_seconds)
        return path

    def test_orphans_are_reclaimed_without_any_further_upload(self):
        """A worker killed at its time limit: file left, lock/admission/marker expired."""
        queue = self._queue_only()
        self.assertEqual(self._post("burp_xml", _burp_upload()).status_code, 202)
        storage_path = queue.call_args.kwargs["storage_path"]
        token = self._token()
        cache.delete(store._lock_key(token, store.SLOT_WEB))
        for key in queue.call_args.kwargs["admission_keys"]:
            cache.delete(key)
        cache.delete(store._upload_marker_key(storage_path))
        cache.delete(store._PARKED_KEY)  # the parked-byte reservation has the same TTL
        self._age(storage_path, store.job_lock_ttl() + 60)

        summary = tasks.scan_processing_housekeeping()

        self.assertEqual(summary["uploads_removed"], 1)
        self.assertEqual(_temp_upload_names(), [])
        self.assertIn("did not finish", store.get_errors(token)["burp_xml"])
        self._assert_no_admission_held()

    def test_management_command_runs_the_same_housekeeping(self):
        self._orphan("dead.xml", store.job_lock_ttl() + 60)
        output = StringIO()
        call_command("scan_processing_housekeeping", stdout=output)
        self.assertIn("uploads_removed: 1", output.getvalue())
        self.assertEqual(_temp_upload_names(), [])

    def test_live_jobs_file_is_never_removed_however_old_it_looks(self):
        queue = self._queue_only()
        self.assertEqual(self._post("burp_xml", _burp_upload()).status_code, 202)
        storage_path = queue.call_args.kwargs["storage_path"]
        self.assertIsNotNone(cache.get(store._upload_marker_key(storage_path)))
        self._age(storage_path, 30 * 24 * 3600)

        self.assertEqual(store.run_housekeeping()["uploads_removed"], 0)
        self.assertTrue(default_storage.exists(storage_path))

        # The worker can still process it, and removes the file and the marker itself.
        outcome, _notify = self._run(queue.call_args)
        self.assertEqual(outcome["status"], "success")
        self.assertEqual(_temp_upload_names(), [])
        self.assertIsNone(cache.get(store._upload_marker_key(storage_path)))

    def test_young_file_is_kept_even_without_a_marker(self):
        """The age rule alone protects a live job when the cache is unreachable."""
        path = self._orphan("young.xml", store.job_lock_ttl() - 120)
        self.assertEqual(store.run_housekeeping()["uploads_removed"], 0)
        self.assertTrue(default_storage.exists(path))

    def test_marker_lives_as_long_as_the_job_lock(self):
        queue = self._queue_only()
        with mock.patch.object(store.cache, "set", wraps=cache.set) as cache_set:
            self.assertEqual(self._post("burp_xml", _burp_upload()).status_code, 202)
        marker_key = store._upload_marker_key(queue.call_args.kwargs["storage_path"])
        ttls = [call.args[2] for call in cache_set.call_args_list if call.args[0] == marker_key]
        self.assertEqual(ttls, [store.job_lock_ttl()])
        self.assertEqual(cache.get(marker_key)["job_id"], queue.call_args.kwargs["job_id"])

    @override_settings(SCAN_PROCESSING_JOB_TIMEOUT=10 * 3600, SCAN_PROCESSING_QUEUE_TIMEOUT=3600)
    def test_cleanup_age_follows_the_configured_time_limits(self):
        """No fixed cap: with an 11 hour lifetime, a 7 hour old file may still be live."""
        self.assertEqual(store.stale_upload_max_age().total_seconds(), store.job_lock_ttl())
        self.assertGreater(store.stale_upload_max_age(), store.STALE_UPLOAD_MAX_AGE)
        kept = self._orphan("seven-hours.xml", 7 * 3600)
        removed = self._orphan("twelve-hours.xml", 12 * 3600)
        self.assertEqual(store.run_housekeeping()["uploads_removed"], 1)
        self.assertTrue(default_storage.exists(kept))
        self.assertFalse(default_storage.exists(removed))

    def test_stale_rendered_workbooks_are_removed_from_the_temp_directory(self):
        temp_dir = tempfile.mkdtemp(prefix="cw-scan-housekeeping-")
        self.addCleanup(shutil.rmtree, temp_dir, ignore_errors=True)
        horizon = max(store.settings.Q_CLUSTER["timeout"], store.job_lock_ttl())

        def make(name, age):
            path = os.path.join(temp_dir, name)
            with open(path, "wb") as handle:
                handle.write(b"x")
            old = time.time() - age
            os.utime(path, (old, old))
            return path

        stale = [make("nexpose_metrics_dead.xlsx", horizon + 3600), make("firewall_metrics_dead.xlsx", horizon + 3600)]
        row_dir = os.path.join(temp_dir, "nexpose_metrics_rows_dead")
        os.mkdir(row_dir)
        make(os.path.join("nexpose_metrics_rows_dead", "tmprow"), horizon + 3600)
        os.utime(row_dir, (time.time() - horizon - 3600,) * 2)
        stale.append(row_dir)
        kept = [
            make("nexpose_metrics_running.xlsx", horizon - 3600),
            make("someone_elses.xlsx", horizon + 3600),
            make("nexpose_metrics_notes.txt", horizon + 3600),
        ]
        with mock.patch.object(store.tempfile, "gettempdir", return_value=temp_dir):
            self.assertEqual(store.run_housekeeping()["temp_workbooks_removed"], 3)
        self.assertEqual([os.path.exists(path) for path in stale], [False, False, False])
        self.assertEqual([os.path.exists(path) for path in kept], [True, True, True])


class HousekeepingScheduleTests(TestCase):
    def test_schedule_is_registered_after_migrate_and_points_at_the_task(self):
        schedules = Schedule.objects.filter(func=signals.SCAN_PROCESSING_HOUSEKEEPING_FUNC)
        self.assertEqual(schedules.count(), 1)  # created by post_migrate for the test database
        schedule = schedules.get()
        self.assertEqual(schedule.schedule_type, Schedule.MINUTES)
        self.assertEqual(schedule.minutes, signals.SCAN_PROCESSING_HOUSEKEEPING_MINUTES)
        self.assertEqual(schedule.repeats, -1)
        self.assertIs(import_string(schedule.func), tasks.scan_processing_housekeeping)

    def test_registration_is_idempotent_and_keeps_administrator_changes(self):
        rolodex = import_string("django.apps.apps").get_app_config("rolodex")
        Schedule.objects.filter(func=signals.SCAN_PROCESSING_HOUSEKEEPING_FUNC).update(minutes=5)
        signals.ensure_scan_processing_schedule(sender=rolodex)
        signals.ensure_scan_processing_schedule(sender=rolodex)
        schedule = Schedule.objects.get(func=signals.SCAN_PROCESSING_HOUSEKEEPING_FUNC)
        self.assertEqual(schedule.minutes, 5)

        schedule.delete()
        signals.ensure_scan_processing_schedule(sender=import_string("django.apps.apps").get_app_config("home"))
        self.assertFalse(Schedule.objects.filter(func=signals.SCAN_PROCESSING_HOUSEKEEPING_FUNC).exists())
        signals.ensure_scan_processing_schedule(sender=rolodex)
        self.assertTrue(Schedule.objects.filter(func=signals.SCAN_PROCESSING_HOUSEKEEPING_FUNC).exists())


# ---------------------------------------------------------------------------
# Round 3: deletes reported honestly, storage that cannot be measured
# ---------------------------------------------------------------------------


@override_settings(MEDIA_ROOT=TEMP_MEDIA_ROOT)
class HonestDeleteViewTests(_ScanProcessingTestBase):
    """A clear or remove the cache did not confirm is an error, never "done"."""

    def _stored_result(self):
        self.assertEqual(self._post("burp_xml", _burp_upload()).status_code, 202)
        token = self._token()
        self.assertIsNotNone(store.read_result(token, store.SLOT_WEB))
        return token

    def test_clear_that_is_not_confirmed_is_an_error_and_housekeeping_finishes_it(self):
        token = self._stored_result()

        with failing_transactions(1):
            response = self.client.post(self.clear_url)

        self.assertEqual(response.status_code, 503)
        self.assertEqual(response["Retry-After"], "60")
        self.assertIn("could not confirm that they were deleted", response.json()["error"])
        self.assertNotIn("uploads", response.json())  # not an empty "cleared" state
        # The session moved to a fresh workspace; the old one is closed but not empty.
        self.assertNotEqual(self._token(), token)
        self.assertFalse(store.workspace_exists(token))
        self.assertEqual(store.retention_usage(self.user.pk)["user_count"], 1)
        self.assertEqual(self.client.get(self.web_download_url).status_code, 302)

        summary = tasks.scan_processing_housekeeping()
        self.assertEqual(summary["ledger_entries_removed"], 1)
        self.assertEqual(store.retention_usage(self.user.pk)["user_count"], 0)
        self.assertEqual(atomic.list_keys(store._JOB_KEY_PATTERN), [])

    def test_clear_with_the_cache_failing_keeps_the_session_and_its_results(self):
        token = self._stored_result()

        with failing_transactions():
            response = self.client.post(self.clear_url)

        self.assertEqual(response.status_code, 503)
        self.assertIn("Nothing is confirmed deleted", response.json()["error"])
        self.assertEqual(self._token(), token)
        self.assertEqual(self.client.get(self.web_download_url).status_code, 200)
        self.assertEqual(store.retention_usage(self.user.pk)["user_count"], 1)

        self.assertEqual(self.client.post(self.clear_url).status_code, 200)
        self.assertEqual(store.retention_usage(self.user.pk)["user_count"], 0)

    def test_remove_that_is_not_confirmed_is_an_error_and_the_result_stays(self):
        token = self._stored_result()

        with failing_transactions(1):
            response = self.client.post(self.remove_web_url)

        self.assertEqual(response.status_code, 503)
        self.assertEqual(response["Retry-After"], "60")
        self.assertIn("could not confirm that the data was removed", response.json()["error"])
        self.assertIsNotNone(store.read_result(token, store.SLOT_WEB))
        self.assertEqual(self.client.get(self.web_download_url).status_code, 200)
        self.assertFalse(store.slot_is_locked(token, store.SLOT_WEB))

        self.assertEqual(self.client.post(self.remove_web_url).status_code, 200)
        self.assertIsNone(store.read_result(token, store.SLOT_WEB))
        self.assertEqual(store.retention_usage(self.user.pk)["user_count"], 0)

    def test_clear_reaches_a_result_whose_pointer_already_expired(self):
        """The reviewed defect, through the view: the workbook stayed for its full TTL."""
        token = self._stored_result()
        job = store._current_job_id(token, store.SLOT_WEB)
        cache.delete(store._pointer_key(token, store.SLOT_WEB))

        self.assertEqual(self.client.post(self.clear_url).status_code, 200)

        for key in self._job_keys(token, store.SLOT_WEB, job):
            self.assertIsNone(cache.get(key), key)
        self.assertEqual(store.retention_usage(self.user.pk)["user_count"], 0)

    def test_upload_is_refused_when_parked_storage_cannot_be_measured(self):
        queue = self._queue_only()
        for name, patch in (
            ("listing", mock.patch.object(default_storage, "listdir", side_effect=PermissionError("denied"))),
            ("reservation", failing_parked_reservation()),
        ):
            with self.subTest(unavailable=name), patch:
                response = self._post("burp_xml", _burp_upload())
                self.assertEqual(response.status_code, 503)
                self.assertEqual(response["Retry-After"], "60")
                self.assertIn("could not check its storage", response.json()["error"])
                queue.assert_not_called()
                token = self._token()
                self.assertEqual(_temp_upload_names(), [])
                self.assertFalse(store.slot_is_locked(token, store.SLOT_WEB))
                self.assertIsNone(store._current_job_id(token, store.SLOT_WEB))
                self._assert_no_admission_held()

    @override_settings(SCAN_PROCESSING_MAX_PARKED_BYTES=len(BURP_XML.encode()) + 10)
    def test_parked_bytes_are_released_when_the_job_finishes(self):
        queue = self._queue_only()
        self.assertEqual(self._post("burp_xml", _burp_upload()).status_code, 202)
        # A second session's upload does not fit while the first file is parked.
        other = self._login(self.other_user)
        self.assertEqual(self._post("burp_xml", _burp_upload(), client=other).status_code, 503)
        self.assertEqual(queue.call_count, 1)

        outcome, _notify = self._run(queue.call_args)
        self.assertEqual(outcome["status"], "success")
        self.assertEqual(store.parked_upload_bytes(), 0)
        self.assertIsNone(cache.get(store._PARKED_KEY) or None)
        self.assertEqual(self._post("burp_xml", _burp_upload(), client=other).status_code, 202)


@contextlib.contextmanager
def failing_parked_reservation():
    """The cache does not complete the transaction that reserves parked bytes."""
    real = atomic.transact

    def flaky(keys, *args, **kwargs):
        if list(keys) == [store._PARKED_KEY]:
            return atomic.Outcome(failed=True, reason="backend")
        return real(keys, *args, **kwargs)

    with mock.patch.object(atomic, "transact", side_effect=flaky):
        yield


# ---------------------------------------------------------------------------
# Round 3: output bounded while it is generated, job memory limit
# ---------------------------------------------------------------------------


class _RecordingSheet:
    def __init__(self):
        self.cells = []

    def _write(self, row, col, value, cell_format=None):
        self.cells.append(value)

    write_blank = write_boolean = write_number = write_string = _write


class WorkbookOutputBudgetTests(SimpleTestCase):
    def _write(self, *values):
        sheet = _RecordingSheet()
        for index, value in enumerate(values):
            data_parsers._write_literal_cell(sheet, index, 0, value)
        return sheet

    def test_no_budget_applies_outside_the_context(self):
        """Project uploads use the same writers and are not limited by this."""
        self.assertIsNone(data_parsers._WORKBOOK_BUDGET.get())
        sheet = self._write(*["x" * 1000] * 50)
        self.assertEqual(len(sheet.cells), 50)

    def test_cells_are_charged_their_text_plus_a_fixed_overhead(self):
        overhead = data_parsers._WORKBOOK_CELL_OVERHEAD
        with data_parsers.workbook_output_budget(10_000):
            budget = data_parsers._WORKBOOK_BUDGET.get()
            self._write("abcde")
            self.assertEqual(budget[0], 10_000 - overhead - 5)
            self._write(12345.678, True, None)  # no text: the overhead only
            self.assertEqual(budget[0], 10_000 - 4 * overhead - 5)
        self.assertIsNone(data_parsers._WORKBOOK_BUDGET.get())

    def test_a_cell_is_charged_at_most_what_xlsx_can_store(self):
        with data_parsers.workbook_output_budget(1_000_000):
            budget = data_parsers._WORKBOOK_BUDGET.get()
            self._write("x" * 500_000)
            self.assertEqual(
                budget[0],
                1_000_000 - data_parsers._WORKBOOK_CELL_OVERHEAD - data_parsers._WORKBOOK_MAX_CELL_CHARS,
            )

    def test_writing_stops_at_the_cell_that_exceeds_the_budget(self):
        sheet = _RecordingSheet()
        with data_parsers.workbook_output_budget(3 * (data_parsers._WORKBOOK_CELL_OVERHEAD + 10)):
            with self.assertRaises(data_parsers.WorkbookBudgetExceeded):
                for index in range(100):
                    data_parsers._write_literal_cell(sheet, index, 0, "0123456789")
        self.assertEqual(len(sheet.cells), 3)  # the fourth was refused before it was written

    def test_budget_is_per_context_and_not_shared_between_threads(self):
        seen = {}

        def other_thread():
            seen["budget"] = data_parsers._WORKBOOK_BUDGET.get()

        with data_parsers.workbook_output_budget(100):
            thread = threading.Thread(target=other_thread)
            thread.start()
            thread.join()
        self.assertIsNone(seen["budget"])

    def test_default_budget_is_derived_from_the_result_limit(self):
        with override_settings(SCAN_PROCESSING_MAX_RESULT_BYTES=1000, SCAN_PROCESSING_MAX_WORKBOOK_CELL_BYTES=0):
            self.assertEqual(store.max_workbook_cell_bytes(), store._WORKBOOK_TEXT_PER_RESULT_BYTE * 1000)
        with override_settings(SCAN_PROCESSING_MAX_WORKBOOK_CELL_BYTES=4321):
            self.assertEqual(store.max_workbook_cell_bytes(), 4321)

    def test_file_backed_writers_stop_and_leave_nothing_in_the_temp_directory(self):
        temp_dir = tempfile.mkdtemp(prefix="cw-scan-budget-")
        self.addCleanup(shutil.rmtree, temp_dir, ignore_errors=True)
        for name, render in (
            ("nexpose", data_parsers._render_nexpose_metrics_workbook_to_tempfile),
            ("firewall", data_parsers._render_firewall_metrics_workbook_to_tempfile),
        ):
            with self.subTest(writer=name), mock.patch.object(tempfile, "tempdir", temp_dir):
                with data_parsers.workbook_output_budget(100):
                    with self.assertRaises(data_parsers.WorkbookBudgetExceeded):
                        render({})
                self.assertEqual(os.listdir(temp_dir), [])
                # Without a budget the same call renders a workbook.
                path = render({})
                self.assertTrue(path and os.path.getsize(path) > 0)
                os.unlink(path)

    def test_in_memory_writer_stops(self):
        with data_parsers.workbook_output_budget(100):
            with self.assertRaises(data_parsers.WorkbookBudgetExceeded):
                data_parsers._render_web_metrics_workbook({})
        self.assertTrue(data_parsers._render_web_metrics_workbook({}))


@override_settings(MEDIA_ROOT=TEMP_MEDIA_ROOT)
class GenerationBoundFlowTests(_ScanProcessingTestBase):
    @override_settings(SCAN_PROCESSING_MAX_WORKBOOK_CELL_BYTES=200)
    def test_generation_is_stopped_at_the_budget_and_reported(self):
        temp_dir = tempfile.mkdtemp(prefix="cw-scan-budget-")
        self.addCleanup(shutil.rmtree, temp_dir, ignore_errors=True)
        queue = self._queue_only()
        for upload_field, upload, slot in (
            ("nexpose_xml", _nexpose_upload(), store.SLOT_NEXPOSE),
            ("burp_xml", _burp_upload(), store.SLOT_WEB),
        ):
            with self.subTest(upload_field=upload_field):
                self.assertEqual(self._post(upload_field, upload).status_code, 202)
                with mock.patch.object(tempfile, "tempdir", temp_dir), mock.patch.object(
                    store, "_consume_nexpose_workbook"
                ) as consume:
                    outcome, notify = self._run(queue.call_args)
                consume.assert_not_called()  # stopped before any workbook existed
                self.assertEqual(outcome["status"], "error")
                self.assertIn("larger than this server keeps", notify.call_args.kwargs["message"])
                token = self._token()
                self.assertIsNone(store.read_result(token, slot))
                self.assertIn(upload_field, store.get_errors(token))
                self.assertEqual(os.listdir(temp_dir), [])
        self.assertEqual(store.retention_usage(self.user.pk)["user_count"], 0)
        self.assertEqual(_temp_upload_names(), [])
        self.assertEqual(store.parked_upload_bytes(), 0)
        self._assert_no_admission_held()

    def test_default_budget_does_not_affect_ordinary_uploads(self):
        self.assertEqual(self._post("nexpose_xml", _nexpose_upload()).status_code, 202)
        self.assertEqual(self._post("burp_xml", _burp_upload()).status_code, 202)
        token = self._token()
        self.assertIsNotNone(store.read_xlsx(token, store.SLOT_NEXPOSE))
        self.assertIsNotNone(store.read_xlsx(token, store.SLOT_WEB))

    def test_job_that_runs_out_of_memory_is_a_controlled_error(self):
        queue = self._queue_only()
        self.assertEqual(self._post("burp_xml", _burp_upload(name="huge.xml")).status_code, 202)

        with mock.patch.object(store, "process_burp_upload", side_effect=MemoryError()):
            outcome, notify = self._run(queue.call_args)

        self.assertEqual(outcome["status"], "error")
        self.assertIn("needs more memory to process", notify.call_args.kwargs["message"])
        token = self._token()
        self.assertIn("huge.xml needs more memory", store.get_errors(token)["burp_xml"])
        self.assertIsNone(store.read_result(token, store.SLOT_WEB))
        self.assertEqual(store.get_processing_uploads(token), {})
        self.assertEqual(_temp_upload_names(), [])
        self.assertEqual(store.parked_upload_bytes(), 0)
        self._assert_no_admission_held()

    def test_task_processes_inside_the_job_memory_limit(self):
        queue = self._queue_only()
        self.assertEqual(self._post("burp_xml", _burp_upload()).status_code, 202)
        events = []
        real_process = store.process_burp_upload

        @contextlib.contextmanager
        def recording_limit(*args, **kwargs):
            events.append("limit on")
            try:
                yield None
            finally:
                events.append("limit off")

        def process(*args, **kwargs):
            events.append("process")
            return real_process(*args, **kwargs)

        with mock.patch.object(store, "job_memory_limit", recording_limit), mock.patch.object(
            store, "process_burp_upload", side_effect=process
        ):
            outcome, _notify = self._run(queue.call_args)

        self.assertEqual(outcome["status"], "success")
        self.assertEqual(events, ["limit on", "process", "limit off"])


MIB = 1024 * 1024
ON_LINUX = sys.platform.startswith("linux")


class JobMemoryLimitTests(SimpleTestCase):
    """``SCAN_PROCESSING_JOB_MEMORY_LIMIT_BYTES``: off by default, worker-only, Linux-only."""

    def setUp(self):
        self.before = resource.getrlimit(resource.RLIMIT_AS)
        self.addCleanup(resource.setrlimit, resource.RLIMIT_AS, self.before)

    def _setrlimit_calls(self):
        return mock.patch.object(resource, "setrlimit", wraps=resource.setrlimit)

    def test_off_by_default(self):
        self.assertEqual(store.job_memory_limit_bytes(), 0)
        with self._setrlimit_calls() as setrlimit, mock.patch.object(
            store, "in_dedicated_worker", return_value=True
        ):
            with store.job_memory_limit() as applied:
                self.assertIsNone(applied)
        setrlimit.assert_not_called()

    def test_setting_is_read_defensively(self):
        for value, expected in ((512 * MIB, 512 * MIB), (-5, 0), ("junk", 0), (None, 0), ("1048576", MIB)):
            with self.subTest(value=value), override_settings(SCAN_PROCESSING_JOB_MEMORY_LIMIT_BYTES=value):
                self.assertEqual(store.job_memory_limit_bytes(), expected)

    @override_settings(SCAN_PROCESSING_JOB_MEMORY_LIMIT_BYTES=512 * MIB)
    def test_never_applied_where_tasks_run_inside_a_web_process(self):
        """The test settings run tasks inline (``Q_CLUSTER["sync"]``), like a web process would."""
        self.assertFalse(store.in_dedicated_worker())
        with self._setrlimit_calls() as setrlimit:
            with store.job_memory_limit() as applied:
                self.assertIsNone(applied)
        setrlimit.assert_not_called()
        self.assertEqual(resource.getrlimit(resource.RLIMIT_AS), self.before)

    def test_dedicated_worker_means_a_queue_process_main_thread(self):
        with override_settings(Q_CLUSTER={"sync": False}):
            self.assertTrue(store.in_dedicated_worker())
            seen = []
            thread = threading.Thread(target=lambda: seen.append(store.in_dedicated_worker()))
            thread.start()
            thread.join()
            self.assertEqual(seen, [False])
        with override_settings(Q_CLUSTER={"sync": True}):
            self.assertFalse(store.in_dedicated_worker())

    @override_settings(SCAN_PROCESSING_JOB_MEMORY_LIMIT_BYTES=512 * MIB)
    def test_not_applied_on_platforms_that_do_not_enforce_it(self):
        with self._setrlimit_calls() as setrlimit, mock.patch.object(store.sys, "platform", "darwin"):
            with store.job_memory_limit(force=True) as applied:
                self.assertIsNone(applied)
        setrlimit.assert_not_called()

    @override_settings(SCAN_PROCESSING_JOB_MEMORY_LIMIT_BYTES=512 * MIB)
    def test_unknown_address_space_size_applies_nothing(self):
        with self._setrlimit_calls() as setrlimit, mock.patch.object(
            store.sys, "platform", "linux"
        ), mock.patch.object(store, "_address_space_bytes", return_value=None):
            with store.job_memory_limit(force=True) as applied:
                self.assertIsNone(applied)
        setrlimit.assert_not_called()

    @unittest.skipUnless(ON_LINUX, "RLIMIT_AS is only enforced on Linux")
    def test_limit_is_enforced_inside_the_block_and_lifted_after_it(self):
        if self.before[0] != resource.RLIM_INFINITY:
            self.skipTest("the test process already runs under an address-space limit")
        with store.job_memory_limit(256 * MIB, force=True) as applied:
            soft, hard = resource.getrlimit(resource.RLIMIT_AS)
            self.assertEqual(soft, applied)
            self.assertEqual(hard, self.before[1])  # the hard limit is never touched
            self.assertLessEqual(applied - store._address_space_bytes(), 256 * MIB)
            bytearray(16 * MIB)  # within the allowance
            with self.assertRaises(MemoryError):
                bytearray(1024 * MIB)
        self.assertEqual(resource.getrlimit(resource.RLIMIT_AS), self.before)
        self.assertEqual(len(bytearray(1024 * MIB)), 1024 * MIB)

    @unittest.skipUnless(ON_LINUX, "RLIMIT_AS is only enforced on Linux")
    def test_limit_is_lifted_when_the_job_raises(self):
        if self.before[0] != resource.RLIM_INFINITY:
            self.skipTest("the test process already runs under an address-space limit")
        with self.assertRaises(MemoryError):
            with store.job_memory_limit(256 * MIB, force=True):
                raise MemoryError()
        self.assertEqual(resource.getrlimit(resource.RLIMIT_AS), self.before)
