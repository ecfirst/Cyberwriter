"""Tests for the project-less Scan Processing page and its cache-backed workspace."""

# Standard Libraries
import base64
import csv
import datetime
import io
import os
import shutil
import tempfile
import threading
from unittest import mock

# Django Imports
from django.core.cache import cache
from django.core.files.storage import default_storage
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, TestCase, override_settings
from django.urls import reverse

# 3rd Party Libraries
from openpyxl import load_workbook
from tablib import Dataset

# Ghostwriter Libraries
from ghostwriter.factories import UserFactory
from ghostwriter.rolodex import data_parsers
from ghostwriter.rolodex import scan_processing as store
from ghostwriter.rolodex import tasks
from ghostwriter.rolodex.matrix_text import neutralize_csv_cell, strip_csv_neutralization
from ghostwriter.rolodex.models import VulnerabilityMatrixEntry, WebIssueMatrixEntry
from ghostwriter.rolodex.resources import (
    VulnerabilityMatrixEntryResource,
    WebIssueMatrixEntryResource,
)
from ghostwriter.rolodex.views import render_nexpose_missing_csv, render_web_issue_missing_csv
from ghostwriter.rolodex.workbook_metrics import (
    derive_nexpose_workbook_section,
    derive_web_workbook_section,
)

PASSWORD = "SuperNaturalReporting!"
TEMP_MEDIA_ROOT = tempfile.mkdtemp(prefix="cw-scan-processing-")

NEXPOSE_XML = """<?xml version='1.0' encoding='UTF-8'?>
<NexposeReport version='1.0'>
  <nodes>
    <node address='10.0.0.5' status='alive'>
      <names><name>async-host.example.com</name></names>
      <tests>
        <test id='async-issue' status='vulnerable-exploited'>
          <Paragraph><Paragraph>Async proof</Paragraph></Paragraph>
        </test>
      </tests>
    </node>
  </nodes>
  <vulnerabilityDefinitions>
    <vulnerability id='async-issue' title='Async Issue' severity='8'>
      <description>Async description</description>
      <solution>Fix async issue</solution>
    </vulnerability>
  </vulnerabilityDefinitions>
</NexposeReport>
"""

_BURP_RESPONSE = base64.b64encode(
    b"HTTP/1.1 200 OK\r\nHeader: value\r\n\r\n<html>content</html>"
).decode()

BURP_XML = f"""<?xml version='1.0' encoding='UTF-8'?>
<issues>
  <issue>
    <serialNumber>1</serialNumber>
    <type>134217728</type>
    <name>SQL Server injection</name>
    <host ip='192.0.2.1'>app.example.com</host>
    <path>/login</path>
    <location>/login</location>
    <severity>High</severity>
    <confidence>Firm</confidence>
    <issueBackground><p>Some background</p></issueBackground>
    <issueDetail><b>Example evidence</b></issueDetail>
    <remediationBackground>Patch immediately</remediationBackground>
    <requestresponse>
      <response base64='true'>{_BURP_RESPONSE}</response>
    </requestresponse>
  </issue>
  <issue>
    <serialNumber>2</serialNumber>
    <type>99999</type>
    <name>Vulnerable Software detected on host</name>
    <host ip='198.51.100.2'>app.example.com</host>
    <path>/status</path>
    <location>/status</location>
    <severity>Information</severity>
    <confidence>Certain</confidence>
    <issueDetail>Software outdated</issueDetail>
    <remediationDetail></remediationDetail>
  </issue>
</issues>
"""


def _nexpose_upload(name="external_scan.xml", content=NEXPOSE_XML):
    return SimpleUploadedFile(name, content.encode("utf-8"), content_type="text/xml")


def _burp_upload(name="burp_export.xml", content=BURP_XML):
    return SimpleUploadedFile(name, content.encode("utf-8"), content_type="text/xml")


def _temp_upload_names():
    try:
        _dirs, files = default_storage.listdir(store.TEMP_UPLOAD_DIR)
    except (FileNotFoundError, NotADirectoryError, OSError):
        return []
    return list(files)


@override_settings(MEDIA_ROOT=TEMP_MEDIA_ROOT)
class ScanProcessingViewTests(TestCase):
    """Exercise the page, uploads, downloads, and workspace lifecycle."""

    @classmethod
    def setUpTestData(cls):
        cls.user = UserFactory(password=PASSWORD)
        cls.other_user = UserFactory(password=PASSWORD)
        cls.page_url = reverse("rolodex:scan_processing")
        cls.upload_url = reverse("rolodex:ajax_upload_scan_processing_file")
        cls.state_url = reverse("rolodex:ajax_scan_processing_state")
        cls.clear_url = reverse("rolodex:ajax_clear_scan_processing")
        cls.remove_nexpose_url = reverse(
            "rolodex:ajax_remove_scan_processing_result", kwargs={"slot": store.SLOT_NEXPOSE}
        )
        cls.remove_web_url = reverse(
            "rolodex:ajax_remove_scan_processing_result", kwargs={"slot": store.SLOT_WEB}
        )
        cls.nexpose_download_url = reverse("rolodex:scan_processing_nexpose_data_download")
        cls.web_download_url = reverse("rolodex:scan_processing_web_data_download")
        cls.nexpose_missing_url = reverse("rolodex:scan_processing_nexpose_missing_download")
        cls.web_missing_url = reverse("rolodex:scan_processing_web_issue_missing_download")

    @classmethod
    def tearDownClass(cls):
        super().tearDownClass()
        shutil.rmtree(TEMP_MEDIA_ROOT, ignore_errors=True)

    def setUp(self):
        cache.clear()
        self.client = Client()
        self.assertTrue(self.client.login(username=self.user.username, password=PASSWORD))

    def _token(self, client=None):
        client = client or self.client
        return client.session.get(store.SESSION_TOKEN_KEY)

    # -- page ---------------------------------------------------------------

    def test_page_requires_login(self):
        response = Client().get(self.page_url)
        self.assertEqual(response.status_code, 302)
        self.assertIn("login", response["Location"])

    def test_page_renders_empty_state_and_creates_token(self):
        response = self.client.get(self.page_url)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "rolodex/scan_processing.html")
        self.assertContains(response, "Scan Processing")
        self.assertContains(response, "No Nexpose XML has been processed.")
        self.assertContains(response, "No sites have been added yet.")
        self.assertContains(response, 'data-processing="0"')
        token = self._token()
        self.assertTrue(token)
        self.assertEqual(cache.get(store._meta_key(token))["owner_id"], self.user.pk)

    def test_sidebar_links_to_page(self):
        response = self.client.get(reverse("home:dashboard"))
        self.assertContains(response, self.page_url)
        self.assertContains(response, "Scan Processing")

    # -- nexpose ------------------------------------------------------------

    def test_nexpose_upload_is_queued_processed_and_cleaned_up(self):
        response = self.client.post(
            self.upload_url, {"upload_field": "nexpose_xml", "file": _nexpose_upload()}
        )
        self.assertEqual(response.status_code, 202)
        payload = response.json()
        self.assertTrue(payload["queued"])
        self.assertEqual(payload["upload_field"], "nexpose_xml")

        # Q_CLUSTER["sync"] = True ran the task inline, so results are visible now.
        token = self._token()
        result = store.read_result(token, store.SLOT_NEXPOSE)
        self.assertIsNotNone(result)
        self.assertEqual(result["file_name"], "external_scan.xml")
        self.assertEqual(result["total_findings"], 1)
        self.assertEqual(result["metrics"]["summary"]["total"], 1)
        self.assertEqual(result["metrics"]["summary"]["total_high"], 1)
        self.assertIn("xlsx", result["metrics"])
        for trimmed in ("all_issues", "high_issues", "majority_unique", "_xlsx_temp_path"):
            self.assertNotIn(trimmed, result["metrics"])
        self.assertEqual(result["workbook"]["total"], 1)
        self.assertEqual(result["workbook"]["total_high"], 1)
        self.assertEqual([row["Vulnerability"] for row in result["missing_matrix_entries"]], ["Async Issue"])

        workbook_bytes = store.read_xlsx(token, store.SLOT_NEXPOSE)
        self.assertTrue(workbook_bytes)
        self.assertTrue(load_workbook(io.BytesIO(workbook_bytes)).sheetnames)

        self.assertEqual(store.get_processing_uploads(token), {})
        self.assertEqual(_temp_upload_names(), [])

        page = self.client.get(self.page_url)
        self.assertContains(page, "Total Count")
        self.assertContains(page, "Download Nexpose Data file")
        self.assertContains(page, "Missing Nexpose issues identified!")
        self.assertContains(page, "external_scan.xml")
        self.assertContains(page, 'data-processing="0"')

    def test_nexpose_downloads(self):
        self.client.post(self.upload_url, {"upload_field": "nexpose_xml", "file": _nexpose_upload()})

        response = self.client.get(self.nexpose_download_url)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response["Content-Type"],
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
        self.assertIn("nexpose_data.xlsx", response["Content-Disposition"])

        response = self.client.get(self.nexpose_missing_url)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"], "text/csv")
        lines = response.content.decode().splitlines()
        self.assertEqual(
            lines[0], "Vulnerability,Action Required,Remediation Impact,Vulnerability Threat,Category,CVE"
        )
        self.assertTrue(lines[1].startswith("Async Issue"))

    def test_nexpose_download_without_data_redirects(self):
        response = self.client.get(self.nexpose_download_url)
        self.assertRedirects(response, self.page_url, fetch_redirect_response=False)
        response = self.client.get(self.nexpose_missing_url)
        self.assertRedirects(response, self.page_url, fetch_redirect_response=False)

    def test_page_shows_processing_state(self):
        token = store.get_or_create_token(self._request_stub())
        job_id = store.new_job_id()
        self.assertTrue(store.acquire_slot(token, store.SLOT_NEXPOSE, job_id, filename="big.xml"))
        self.assertTrue(store.begin_job(token, store.SLOT_NEXPOSE, job_id, filename="big.xml"))
        session = self.client.session
        session[store.SESSION_TOKEN_KEY] = token
        session.save()

        page = self.client.get(self.page_url)
        self.assertContains(page, 'data-processing="1"')
        self.assertContains(page, "Processing upload")
        self.assertContains(page, "big.xml")

        state = self.client.get(self.state_url).json()
        self.assertIn("nexpose_xml", state["data_artifacts"]["processing_uploads"])

        # A second Nexpose upload while one is processing is refused.
        response = self.client.post(
            self.upload_url, {"upload_field": "nexpose_xml", "file": _nexpose_upload()}
        )
        self.assertEqual(response.status_code, 409)
        response = self.client.post(self.remove_nexpose_url)
        self.assertEqual(response.status_code, 409)

    def test_nexpose_task_failure_cleans_up_and_notifies(self):
        with mock.patch(
            "ghostwriter.rolodex.scan_processing.process_nexpose_upload",
            side_effect=RuntimeError("boom"),
        ), mock.patch("ghostwriter.rolodex.tasks._notify_user") as notify:
            response = self.client.post(
                self.upload_url, {"upload_field": "nexpose_xml", "file": _nexpose_upload()}
            )
        self.assertEqual(response.status_code, 202)
        token = self._token()
        self.assertIsNone(store.read_result(token, store.SLOT_NEXPOSE))
        self.assertEqual(store.get_processing_uploads(token), {})
        self.assertEqual(_temp_upload_names(), [])
        self.assertIn("nexpose_xml", store.get_errors(token))
        notify.assert_called_once()
        self.assertEqual(notify.call_args.kwargs["status"], "error")
        self.assertEqual(notify.call_args.kwargs["event"], "scan_processing_complete")
        self.assertEqual(notify.call_args.kwargs["token"], token)

        page = self.client.get(self.page_url)
        self.assertContains(page, "Something went wrong while processing external_scan.xml")

    def test_nexpose_xml_without_findings_yields_warning_notification(self):
        with mock.patch("ghostwriter.rolodex.tasks._notify_user") as notify:
            response = self.client.post(
                self.upload_url,
                {
                    "upload_field": "nexpose_xml",
                    "file": _nexpose_upload(content="<NexposeReport version='1.0'/>"),
                },
            )
        self.assertEqual(response.status_code, 202)
        self.assertEqual(notify.call_args.kwargs["status"], "warning")
        self.assertEqual(_temp_upload_names(), [])

    # -- burp / web ---------------------------------------------------------

    def test_burp_upload_is_queued_and_processed(self):
        WebIssueMatrixEntry.objects.create(
            title="SQL injection", impact="Matrix impact", fix="Matrix fix"
        )
        with mock.patch("ghostwriter.rolodex.data_parsers._build_web_issue_ai_response") as ai:
            response = self.client.post(
                self.upload_url, {"upload_field": "burp_xml", "file": _burp_upload()}
            )
        self.assertEqual(response.status_code, 202)
        self.assertTrue(response.json()["queued"])
        self.assertEqual(response.json()["upload_field"], "burp_xml")
        ai.assert_not_called()
        self.assertEqual(_temp_upload_names(), [])

        # Q_CLUSTER["sync"] = True ran the task inline; the state endpoint (the page's
        # polling fallback) now reports the finished result.
        payload = self.client.get(self.state_url).json()
        self.assertNotIn("processing_uploads", payload["data_artifacts"])
        summary = payload["data_artifacts"]["web_metrics"]["summary"]
        self.assertEqual(summary["host_risk_counts"][0]["host"], "app.example.com")
        self.assertEqual(summary["unique_high"], 1)
        self.assertNotIn("xlsx_base64", payload["data_artifacts"]["web_metrics"])
        self.assertIn("xlsx", payload["data_artifacts"]["web_metrics"])
        self.assertEqual(payload["workbook_data"]["web"]["sites"][0]["url"], "app.example.com")
        self.assertEqual(payload["workbook_data"]["web"]["sites"][0]["unique_high"], 1)
        self.assertEqual(payload["workbook_data"]["web"]["combined_unique_high"], 1)
        gaps = payload["data_artifacts"]["web_issue_matrix_gaps"]["entries"]
        self.assertTrue(any("Vulnerable Software" in row["issue"] for row in gaps))

        page = self.client.get(self.page_url)
        self.assertContains(page, "Site/App 1")
        self.assertContains(page, "app.example.com")
        self.assertContains(page, "Combined Metrics")
        self.assertContains(page, "Download Web Data file")
        self.assertContains(page, "Missing Web issues identified!")
        self.assertContains(page, "burp_export.xml")

        response = self.client.get(self.web_download_url)
        self.assertEqual(response.status_code, 200)
        self.assertIn("burp_data.xlsx", response["Content-Disposition"])
        self.assertTrue(load_workbook(io.BytesIO(response.content)).sheetnames)

        response = self.client.get(self.web_missing_url)
        self.assertEqual(response.status_code, 200)
        lines = response.content.decode().splitlines()
        self.assertEqual(lines[0], "issue,impact,fix")
        self.assertGreaterEqual(len(lines), 2)

    def test_burp_upload_never_calls_openai(self):
        with mock.patch("ghostwriter.rolodex.data_parsers.submit_prompt_to_assistant") as prompt:
            response = self.client.post(
                self.upload_url, {"upload_field": "burp_xml", "file": _burp_upload()}
            )
        self.assertEqual(response.status_code, 202)
        prompt.assert_not_called()
        self.assertIsNotNone(store.read_result(self._token(), store.SLOT_WEB))

    def test_burp_xml_without_issues_yields_warning(self):
        with mock.patch("ghostwriter.rolodex.tasks._notify_user") as notify:
            response = self.client.post(
                self.upload_url, {"upload_field": "burp_xml", "file": _burp_upload(content="<issues/>")}
            )
        self.assertEqual(response.status_code, 202)
        self.assertEqual(notify.call_args.kwargs["status"], "warning")
        result = store.read_result(self._token(), store.SLOT_WEB)
        self.assertEqual(result["total_findings"], 0)
        self.assertIsNone(store.read_xlsx(self._token(), store.SLOT_WEB))

    def test_unavailable_cache_refuses_upload_without_processing(self):
        """A cache that is down (every ``add`` fails) fails closed: nothing is queued."""
        with mock.patch.object(store.cache, "add", return_value=False), mock.patch(
            "ghostwriter.rolodex.views_scan_processing.async_task"
        ) as queue:
            response = self.client.post(
                self.upload_url, {"upload_field": "burp_xml", "file": _burp_upload()}
            )
        # Refused at the first reservation (the upload stage), before the body is parsed.
        self.assertEqual(response.status_code, 429)
        self.assertIn("error", response.json())
        queue.assert_not_called()
        self.assertEqual(_temp_upload_names(), [])

    # -- validation ---------------------------------------------------------

    def test_rejects_non_xml_and_unknown_field(self):
        response = self.client.post(
            self.upload_url,
            {"upload_field": "burp_xml", "file": SimpleUploadedFile("notes.txt", b"hello")},
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn(".xml", response.json()["error"])

        response = self.client.post(
            self.upload_url, {"upload_field": "firewall_xml", "file": _burp_upload()}
        )
        self.assertEqual(response.status_code, 400)

        response = self.client.post(self.upload_url, {"upload_field": "burp_xml"})
        self.assertEqual(response.status_code, 400)

        response = self.client.post(reverse("rolodex:ajax_remove_scan_processing_result", kwargs={"slot": "bogus"}))
        self.assertEqual(response.status_code, 400)

    # -- lifecycle ----------------------------------------------------------

    def test_remove_and_clear(self):
        self.client.post(self.upload_url, {"upload_field": "nexpose_xml", "file": _nexpose_upload()})
        self.client.post(self.upload_url, {"upload_field": "burp_xml", "file": _burp_upload()})
        token = self._token()
        self.assertIsNotNone(store.read_result(token, store.SLOT_NEXPOSE))
        self.assertIsNotNone(store.read_result(token, store.SLOT_WEB))

        response = self.client.post(self.remove_web_url)
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(store.read_result(token, store.SLOT_WEB))
        self.assertIsNone(store.read_xlsx(token, store.SLOT_WEB))
        self.assertIsNotNone(store.read_result(token, store.SLOT_NEXPOSE))
        self.assertNotIn("web_metrics", response.json()["data_artifacts"])

        response = self.client.post(self.clear_url)
        self.assertEqual(response.status_code, 200)
        new_token = self._token()
        self.assertNotEqual(new_token, token)
        self.assertIsNone(store.read_result(token, store.SLOT_NEXPOSE))
        self.assertIsNone(store.read_xlsx(token, store.SLOT_NEXPOSE))
        self.assertIsNone(cache.get(store._meta_key(token)))
        self.assertEqual(response.json()["token"], new_token)

    def test_workspaces_are_isolated_per_user(self):
        self.client.post(self.upload_url, {"upload_field": "burp_xml", "file": _burp_upload()})
        token_a = self._token()

        other = Client()
        self.assertTrue(other.login(username=self.other_user.username, password=PASSWORD))
        page = other.get(self.page_url)
        self.assertContains(page, "No sites have been added yet.")
        self.assertNotEqual(self._token(other), token_a)

        # A session carrying another user's token is rotated, never read.
        session = other.session
        session[store.SESSION_TOKEN_KEY] = token_a
        session.save()
        page = other.get(self.page_url)
        self.assertContains(page, "No sites have been added yet.")
        self.assertNotEqual(self._token(other), token_a)
        self.assertIsNotNone(store.read_result(token_a, store.SLOT_WEB))

    def test_stale_upload_cleanup_only_removes_old_files(self):
        stale_path = default_storage.save(f"{store.TEMP_UPLOAD_DIR}/stale.xml", io.BytesIO(b"<x/>"))
        fresh_path = default_storage.save(f"{store.TEMP_UPLOAD_DIR}/fresh.xml", io.BytesIO(b"<x/>"))
        with mock.patch.object(
            store.default_storage,
            "get_modified_time",
            side_effect=lambda path: store.timezone.now()
            - (store.STALE_UPLOAD_MAX_AGE * 2 if "stale" in path else store.datetime.timedelta(0)),
        ):
            removed = store.cleanup_stale_uploads()
        self.assertEqual(removed, 1)
        self.assertFalse(default_storage.exists(stale_path))
        self.assertTrue(default_storage.exists(fresh_path))
        default_storage.delete(fresh_path)

    # -- helpers ------------------------------------------------------------

    def _request_stub(self):
        request = mock.Mock()
        request.user = self.user
        request.session = {}
        return request


def _large_nexpose_xml(count):
    nodes = "".join(
        f"<node address='10.1.{index // 250}.{index % 250}' status='alive'>"
        f"<names><name>host-{index}.example.com</name></names>"
        "<tests><test id='async-issue' status='vulnerable-exploited'>"
        "<Paragraph><Paragraph>Proof</Paragraph></Paragraph></test></tests></node>"
        for index in range(count)
    )
    return (
        "<?xml version='1.0' encoding='UTF-8'?><NexposeReport version='1.0'>"
        f"<nodes>{nodes}</nodes><vulnerabilityDefinitions>"
        "<vulnerability id='async-issue' title='Async Issue' severity='8'>"
        "<description>Async description</description><solution>Fix it</solution>"
        "</vulnerability></vulnerabilityDefinitions></NexposeReport>"
    )


def _large_burp_xml(count):
    issues = "".join(
        f"<issue><serialNumber>{index}</serialNumber><type>1</type>"
        f"<name>Synthetic issue {index % 7}</name>"
        f"<host ip='192.0.2.{index % 250}'>app{index % 5}.example.com</host>"
        f"<path>/p{index}</path><location>/p{index}</location>"
        "<severity>Medium</severity><confidence>Firm</confidence>"
        "<issueDetail>Detail</issueDetail></issue>"
        for index in range(count)
    )
    return f"<?xml version='1.0' encoding='UTF-8'?><issues>{issues}</issues>"


class _ScanProcessingTestBase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = UserFactory(password=PASSWORD)
        cls.other_user = UserFactory(password=PASSWORD)
        cls.page_url = reverse("rolodex:scan_processing")
        cls.upload_url = reverse("rolodex:ajax_upload_scan_processing_file")
        cls.state_url = reverse("rolodex:ajax_scan_processing_state")
        cls.clear_url = reverse("rolodex:ajax_clear_scan_processing")
        cls.remove_web_url = reverse(
            "rolodex:ajax_remove_scan_processing_result", kwargs={"slot": store.SLOT_WEB}
        )
        cls.nexpose_download_url = reverse("rolodex:scan_processing_nexpose_data_download")
        cls.web_download_url = reverse("rolodex:scan_processing_web_data_download")
        cls.nexpose_missing_url = reverse("rolodex:scan_processing_nexpose_missing_download")
        cls.web_missing_url = reverse("rolodex:scan_processing_web_issue_missing_download")

    def setUp(self):
        cache.clear()
        self.addCleanup(shutil.rmtree, TEMP_MEDIA_ROOT, ignore_errors=True)
        self.client = self._login(self.user)

    def _login(self, user):
        client = Client()
        self.assertTrue(client.login(username=user.username, password=PASSWORD))
        return client

    def _token(self, client=None):
        return (client or self.client).session.get(store.SESSION_TOKEN_KEY)

    def _post(self, upload_field, upload, client=None):
        return (client or self.client).post(
            self.upload_url, {"upload_field": upload_field, "file": upload}
        )

    def _queue_only(self):
        """Patch ``async_task`` so uploads are admitted but not run."""
        patcher = mock.patch(
            "ghostwriter.rolodex.views_scan_processing.async_task", return_value="task-id"
        )
        queue = patcher.start()
        self.addCleanup(patcher.stop)
        return queue

    @staticmethod
    def _job_kwargs(call):
        kwargs = dict(call.kwargs)
        kwargs.pop("group", None)
        kwargs.pop("timeout", None)
        return kwargs

    def _run(self, call):
        with mock.patch("ghostwriter.rolodex.tasks._notify_user") as notify:
            outcome = tasks.process_scan_processing_upload(**self._job_kwargs(call))
        return outcome, notify

    def _job_keys(self, token, slot, job_id):
        return [
            store._result_key(token, slot, job_id),
            store._xlsx_key(token, slot, job_id),
            store._error_key(token, slot, job_id),
        ]

    def _assert_no_admission_held(self, user=None):
        user = user or self.user
        for index in range(store.max_jobs_per_user()):
            self.assertIsNone(cache.get(store._user_admission_key(user.pk, index)))
        for index in range(store.max_jobs_global()):
            self.assertIsNone(cache.get(store._global_admission_key(index)))


@override_settings(MEDIA_ROOT=TEMP_MEDIA_ROOT)
class ScanProcessingResourceLimitTests(_ScanProcessingTestBase):
    """CW-05: size limits, XML validation, background Burp, admission limits, cleanup."""

    @override_settings(
        SCAN_PROCESSING_NEXPOSE_MAX_UPLOAD_BYTES=64, SCAN_PROCESSING_BURP_MAX_UPLOAD_BYTES=32
    )
    def test_oversized_uploads_are_rejected_without_processing(self):
        queue = self._queue_only()
        for upload_field, upload in (
            ("nexpose_xml", _nexpose_upload()),
            ("burp_xml", _burp_upload()),
        ):
            with mock.patch.object(store, "validate_scan_xml") as validate:
                response = self._post(upload_field, upload)
            self.assertEqual(response.status_code, 413, upload_field)
            self.assertIn("too large", response.json()["error"])
            validate.assert_not_called()
        queue.assert_not_called()
        self.assertEqual(_temp_upload_names(), [])
        self.assertEqual(store.get_processing_uploads(self._token()), {})
        self._assert_no_admission_held()

        # The limits are per scanner: a Burp-sized file is still fine for Nexpose.
        small = "<NexposeReport version='1.0'/>"
        self.assertGreater(len(small), 0)
        self.assertLess(len(small), 64)
        self.assertEqual(self._post("nexpose_xml", _nexpose_upload(content=small)).status_code, 202)

    @override_settings(
        SCAN_PROCESSING_NEXPOSE_MAX_UPLOAD_BYTES=64, SCAN_PROCESSING_BURP_MAX_UPLOAD_BYTES=32
    )
    def test_request_larger_than_any_limit_is_rejected_on_content_length(self):
        queue = self._queue_only()
        huge = _burp_upload(content="<issues>" + "x" * (store.max_request_bytes() + 1) + "</issues>")
        with mock.patch(
            "ghostwriter.rolodex.views_scan_processing.ScanProcessingUploadForm"
        ) as form:
            response = self._post("burp_xml", huge)
        self.assertEqual(response.status_code, 413)
        form.assert_not_called()
        queue.assert_not_called()

    def test_file_content_must_be_the_expected_xml_export(self):
        queue = self._queue_only()
        billion_laughs = (
            "<?xml version='1.0'?><!DOCTYPE issues [<!ENTITY a 'aaaa'>"
            "<!ENTITY b '&a;&a;&a;&a;'>]><issues><issue><name>&b;</name></issue></issues>"
        )
        cases = (
            ("nexpose_xml", _nexpose_upload(content="<not-xml")),
            ("burp_xml", _burp_upload(content="plain text, not XML at all")),
            # A real export of the *other* scanner: the .xml extension is not enough.
            ("nexpose_xml", _nexpose_upload(content=BURP_XML)),
            ("burp_xml", _burp_upload(content=NEXPOSE_XML)),
            ("burp_xml", _burp_upload(content=billion_laughs)),
        )
        for upload_field, upload in cases:
            response = self._post(upload_field, upload)
            self.assertEqual(response.status_code, 400, upload_field)
            self.assertIn("error", response.json())
        queue.assert_not_called()
        self.assertEqual(_temp_upload_names(), [])
        self.assertEqual(store.get_processing_uploads(self._token()), {})

    def test_truncated_xml_is_reported_as_an_error_and_cleaned_up(self):
        """The root tag passes the upload check; the worker's full pass rejects the rest."""
        truncated = BURP_XML[: BURP_XML.index("</issue>")]
        with mock.patch("ghostwriter.rolodex.tasks._notify_user") as notify, mock.patch.object(
            store, "process_burp_upload"
        ) as processor:
            response = self._post("burp_xml", _burp_upload(content=truncated))
        self.assertEqual(response.status_code, 202)
        processor.assert_not_called()
        self.assertEqual(notify.call_args.kwargs["status"], "error")
        token = self._token()
        self.assertIsNone(store.read_result(token, store.SLOT_WEB))
        self.assertIn("not valid XML", store.get_errors(token)["burp_xml"])
        self.assertEqual(store.get_processing_uploads(token), {})
        self.assertEqual(_temp_upload_names(), [])
        self._assert_no_admission_held()
        self.assertContains(self.client.get(self.page_url), "not valid XML")

    def test_full_validation_streams_without_keeping_the_tree(self):
        handle = io.BytesIO(_large_burp_xml(500).encode())
        store.validate_scan_xml(handle, "burp_xml", full=True)
        self.assertEqual(handle.tell(), 0)
        with self.assertRaises(store.InvalidScanXML):
            store.validate_scan_xml(io.BytesIO(b"<issues><issue></issues>"), "burp_xml", full=True)
        with self.assertRaises(store.InvalidScanXML):
            store.validate_scan_xml(io.BytesIO(b""), "burp_xml")

    def test_burp_upload_returns_queued_then_polling_and_download_work(self):
        queue = self._queue_only()
        with mock.patch.object(store, "process_burp_upload") as processor:
            response = self._post("burp_xml", _burp_upload())
        self.assertEqual(response.status_code, 202)
        self.assertTrue(response.json()["queued"])
        processor.assert_not_called()  # nothing expensive ran in the request
        self.assertEqual(queue.call_args.kwargs["timeout"], store.job_timeout())

        state = self.client.get(self.state_url).json()
        self.assertIn("burp_xml", state["data_artifacts"]["processing_uploads"])
        page = self.client.get(self.page_url)
        self.assertContains(page, 'data-processing="1"')
        self.assertContains(page, "burp_export.xml")
        self.assertEqual(self.client.post(self.remove_web_url).status_code, 409)
        self.assertEqual(len(_temp_upload_names()), 1)

        outcome, notify = self._run(queue.call_args)
        self.assertEqual(outcome["status"], "success")
        self.assertEqual(notify.call_args.kwargs["event"], "scan_processing_complete")
        self.assertEqual(notify.call_args.kwargs["upload_field"], "burp_xml")

        state = self.client.get(self.state_url).json()
        self.assertNotIn("processing_uploads", state["data_artifacts"])
        self.assertIn("web_metrics", state["data_artifacts"])
        self.assertContains(self.client.get(self.page_url), 'data-processing="0"')
        response = self.client.get(self.web_download_url)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(load_workbook(io.BytesIO(response.content)).sheetnames)
        self.assertEqual(_temp_upload_names(), [])
        self._assert_no_admission_held()

    def test_representative_larger_inputs_within_limits_process(self):
        response = self._post("nexpose_xml", _nexpose_upload(content=_large_nexpose_xml(400)))
        self.assertEqual(response.status_code, 202)
        response = self._post("burp_xml", _burp_upload(content=_large_burp_xml(400)))
        self.assertEqual(response.status_code, 202)
        token = self._token()
        self.assertEqual(store.read_result(token, store.SLOT_NEXPOSE)["total_findings"], 400)
        self.assertEqual(store.read_result(token, store.SLOT_WEB)["total_findings"], 400)
        self.assertTrue(store.read_xlsx(token, store.SLOT_NEXPOSE))
        self.assertTrue(store.read_xlsx(token, store.SLOT_WEB))
        self.assertEqual(_temp_upload_names(), [])

    @override_settings(
        SCAN_PROCESSING_MAX_ACTIVE_JOBS_PER_USER=1, SCAN_PROCESSING_MAX_ACTIVE_JOBS_GLOBAL=5
    )
    def test_per_user_limit_applies_across_sessions(self):
        queue = self._queue_only()
        self.assertEqual(self._post("nexpose_xml", _nexpose_upload()).status_code, 202)

        second_session = self._login(self.user)
        self.assertNotEqual(self._token(second_session), self._token())
        response = self._post("burp_xml", _burp_upload(), client=second_session)
        self.assertEqual(response.status_code, 429)
        self.assertIn("Retry-After", response)
        self.assertEqual(queue.call_count, 1)
        self.assertEqual(len(_temp_upload_names()), 1)
        # The refused request left no lock behind in its own workspace.
        self.assertFalse(store.slot_is_locked(self._token(second_session), store.SLOT_WEB))

        # Another account is not affected by this account's limit.
        other = self._login(self.other_user)
        self.assertEqual(self._post("burp_xml", _burp_upload(), client=other).status_code, 202)

        # Finishing the first job frees the account's slot.
        self._run(queue.call_args_list[0])
        self.assertEqual(
            self._post("burp_xml", _burp_upload(), client=second_session).status_code, 202
        )

    @override_settings(
        SCAN_PROCESSING_MAX_ACTIVE_JOBS_PER_USER=5, SCAN_PROCESSING_MAX_ACTIVE_JOBS_GLOBAL=1
    )
    def test_global_limit_applies_across_users(self):
        queue = self._queue_only()
        self.assertEqual(self._post("nexpose_xml", _nexpose_upload()).status_code, 202)
        other = self._login(self.other_user)
        response = self._post("nexpose_xml", _nexpose_upload(), client=other)
        self.assertEqual(response.status_code, 429)
        self.assertEqual(queue.call_count, 1)
        self.assertEqual(store.get_processing_uploads(self._token(other)), {})
        # The refused user's own slot was released again.
        self.assertIsNone(cache.get(store._user_admission_key(self.other_user.pk, 0)))

        self._run(queue.call_args)
        self.assertEqual(self._post("nexpose_xml", _nexpose_upload(), client=other).status_code, 202)

    def test_admission_slots_expire_on_their_own(self):
        with mock.patch.object(store.cache, "add", wraps=store.cache.add) as add:
            keys, refused = store.acquire_admission(self.user.pk, "job")
        self.assertEqual(refused, "")
        self.assertEqual(len(keys), 2)
        for call in add.call_args_list:
            self.assertEqual(call.args[2], store.job_lock_ttl())
        # Releasing with another job's id never frees someone else's slot.
        store.release_admission(keys, "another-job")
        self.assertEqual(cache.get(keys[0]), "job")
        store.release_admission(keys, "job")
        self.assertIsNone(cache.get(keys[0]))

    def test_queue_failure_cleans_up(self):
        with mock.patch(
            "ghostwriter.rolodex.views_scan_processing.async_task", side_effect=RuntimeError("down")
        ):
            response = self._post("burp_xml", _burp_upload())
        self.assertEqual(response.status_code, 503)
        token = self._token()
        self.assertEqual(_temp_upload_names(), [])
        self.assertEqual(store.get_processing_uploads(token), {})
        self.assertEqual(store.get_errors(token), {})
        self._assert_no_admission_held()
        self.assertEqual(self._post("burp_xml", _burp_upload()).status_code, 202)

    @override_settings(SCAN_PROCESSING_QUEUE_TIMEOUT=60)
    def test_job_queued_too_long_is_discarded_and_reported(self):
        queue = self._queue_only()
        self._post("burp_xml", _burp_upload())
        token = self._token()
        key = store._lock_key(token, store.SLOT_WEB)
        marker = cache.get(key)
        marker["started"] = (store.timezone.now() - datetime.timedelta(seconds=120)).isoformat()
        cache.set(key, marker, 600)

        with mock.patch.object(store, "process_burp_upload") as processor:
            outcome, notify = self._run(queue.call_args)
        self.assertEqual(outcome["status"], "discarded")
        processor.assert_not_called()
        notify.assert_not_called()
        self.assertEqual(_temp_upload_names(), [])
        self._assert_no_admission_held()
        # The slot is free again and the page says what happened.
        self.assertEqual(store.get_processing_uploads(token), {})
        self.assertIn("did not finish", store.get_errors(token)["burp_xml"])


@override_settings(MEDIA_ROOT=TEMP_MEDIA_ROOT)
class ScanProcessingConcurrencyTests(_ScanProcessingTestBase):
    """CW-13: atomic slot lock, job generations, clear/remove versus running jobs."""

    def test_simultaneous_uploads_for_one_slot_admit_exactly_one(self):
        queue = self._queue_only()
        first = self._post("nexpose_xml", _nexpose_upload(name="first.xml"))
        second = self._post("nexpose_xml", _nexpose_upload(name="second.xml"))
        self.assertEqual(first.status_code, 202)
        self.assertEqual(second.status_code, 409)
        self.assertEqual(queue.call_count, 1)
        self.assertEqual(len(_temp_upload_names()), 1)
        marker = store.get_processing_uploads(self._token())["nexpose_xml"]
        self.assertEqual(marker["filename"], "first.xml")
        self.assertEqual(marker["job_id"], queue.call_args.kwargs["job_id"])
        # The refused request did not keep an admission slot.
        held = [
            cache.get(store._user_admission_key(self.user.pk, index))
            for index in range(store.max_jobs_per_user())
        ]
        self.assertEqual([value for value in held if value], [marker["job_id"]])

    def test_slot_lock_is_atomic_across_threads(self):
        token = store.get_or_create_token(self._request_stub())
        barrier = threading.Barrier(12)
        winners = []

        def contend(index):
            barrier.wait()
            if store.acquire_slot(token, store.SLOT_WEB, f"job-{index}", filename="x.xml"):
                winners.append(index)

        threads = [threading.Thread(target=contend, args=(index,)) for index in range(12)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(winners), 1)

    def test_clear_while_running_cannot_recreate_old_data(self):
        queue = self._queue_only()
        self._post("nexpose_xml", _nexpose_upload())
        old_token = self._token()
        job_id = queue.call_args.kwargs["job_id"]

        self.assertEqual(self.client.post(self.clear_url).status_code, 200)
        self.assertNotEqual(self._token(), old_token)

        outcome, notify = self._run(queue.call_args)
        self.assertEqual(outcome["status"], "discarded")
        notify.assert_not_called()
        for key in self._job_keys(old_token, store.SLOT_NEXPOSE, job_id):
            self.assertIsNone(cache.get(key), key)
        self.assertIsNone(cache.get(store._lock_key(old_token, store.SLOT_NEXPOSE)))
        self.assertIsNone(cache.get(store._pointer_key(old_token, store.SLOT_NEXPOSE)))
        self.assertIsNone(cache.get(store._meta_key(old_token)))
        self.assertEqual(store.get_errors(old_token), {})
        self.assertEqual(_temp_upload_names(), [])
        self._assert_no_admission_held()

    def test_clear_during_parsing_discards_the_result(self):
        """The clear lands after the worker's first validity check, before it publishes."""
        queue = self._queue_only()
        self._post("burp_xml", _burp_upload())
        old_token = self._token()
        job_id = queue.call_args.kwargs["job_id"]
        real_processor = store.process_burp_upload

        def clear_then_process(handle):
            self.assertEqual(self.client.post(self.clear_url).status_code, 200)
            return real_processor(handle)

        with mock.patch.object(store, "process_burp_upload", side_effect=clear_then_process):
            outcome, notify = self._run(queue.call_args)
        self.assertEqual(outcome["status"], "discarded")
        notify.assert_not_called()
        for key in self._job_keys(old_token, store.SLOT_WEB, job_id):
            self.assertIsNone(cache.get(key), key)
        self.assertEqual(store.get_processing_uploads(old_token), {})
        self.assertEqual(_temp_upload_names(), [])

    def test_clear_between_write_and_recheck_deletes_what_was_written(self):
        """Even a clear that lands *after* the cache writes leaves nothing behind."""
        token = store.get_or_create_token(self._request_stub())
        job_id = store.new_job_id()
        self.assertTrue(store.acquire_slot(token, store.SLOT_WEB, job_id, filename="x.xml"))
        self.assertTrue(store.begin_job(token, store.SLOT_WEB, job_id, filename="x.xml"))
        real_delete = cache.delete
        cleared = []

        def clear_on_first_delete(key, *args, **kwargs):
            # publish_result deletes the job's error key right after writing the result.
            if not cleared:
                cleared.append(key)
                store.delete_all(token)
            return real_delete(key, *args, **kwargs)

        with mock.patch.object(store.cache, "delete", side_effect=clear_on_first_delete):
            outcome = store.publish_result(token, store.SLOT_WEB, job_id, {"a": 1}, b"workbook")
        self.assertEqual(outcome, store.PUBLISH_STALE)
        for key in self._job_keys(token, store.SLOT_WEB, job_id):
            self.assertIsNone(cache.get(key), key)

    def test_stale_worker_cannot_overwrite_or_unlock_a_newer_job(self):
        queue = self._queue_only()
        self._post("nexpose_xml", _nexpose_upload(name="old.xml"))
        token = self._token()
        old_call = queue.call_args
        # The old job's lock expires (worker stalled past its time limit) ...
        cache.delete(store._lock_key(token, store.SLOT_NEXPOSE))
        # ... and a newer upload takes the slot.
        self.assertEqual(
            self._post("nexpose_xml", _nexpose_upload(name="new.xml")).status_code, 202
        )
        new_call = queue.call_args
        new_job = new_call.kwargs["job_id"]
        self.assertNotEqual(old_call.kwargs["job_id"], new_job)

        # The stale worker wakes up while the newer job is still running.
        outcome, notify = self._run(old_call)
        self.assertEqual(outcome["status"], "discarded")
        notify.assert_not_called()
        marker = store.get_processing_uploads(token)["nexpose_xml"]
        self.assertEqual(marker["job_id"], new_job)  # the newer job's marker survived
        self.assertIsNone(store.read_result(token, store.SLOT_NEXPOSE))
        self.assertEqual(store.get_errors(token), {})
        # Only the newer job's admission slot is still held.
        held = [
            cache.get(store._user_admission_key(self.user.pk, index))
            for index in range(store.max_jobs_per_user())
        ]
        self.assertEqual([value for value in held if value], [new_job])

        outcome, _notify = self._run(new_call)
        self.assertEqual(outcome["status"], "success")
        self.assertEqual(store.read_result(token, store.SLOT_NEXPOSE)["file_name"], "new.xml")

        # A stale worker finishing after the newer result exists changes nothing either.
        store.publish_result(
            token, store.SLOT_NEXPOSE, old_call.kwargs["job_id"], {"file_name": "old.xml"}, b"old"
        )
        store.publish_error(token, store.SLOT_NEXPOSE, old_call.kwargs["job_id"], "old error")
        result, workbook = store.read_slot(token, store.SLOT_NEXPOSE)
        self.assertEqual(result["file_name"], "new.xml")
        self.assertNotEqual(workbook, b"old")
        self.assertEqual(store.get_errors(token), {})
        for key in self._job_keys(token, store.SLOT_NEXPOSE, old_call.kwargs["job_id"]):
            self.assertIsNone(cache.get(key), key)

    def test_new_upload_replaces_previous_generation(self):
        self._post("burp_xml", _burp_upload(name="one.xml"))
        token = self._token()
        first_job = cache.get(store._pointer_key(token, store.SLOT_WEB))["job_id"]
        self._post("burp_xml", _burp_upload(name="two.xml"))
        self.assertEqual(store.read_result(token, store.SLOT_WEB)["file_name"], "two.xml")
        for key in self._job_keys(token, store.SLOT_WEB, first_job):
            self.assertIsNone(cache.get(key), key)

    def test_remove_holds_the_slot_lock_and_discards_a_racing_job(self):
        queue = self._queue_only()
        self._post("burp_xml", _burp_upload())
        token = self._token()
        self.assertEqual(self.client.post(self.remove_web_url).status_code, 409)
        self._run(queue.call_args)
        self.assertIsNotNone(store.read_result(token, store.SLOT_WEB))

        # While a remove holds the lock, an upload for the same slot is refused.
        self.assertTrue(
            cache.add(store._lock_key(token, store.SLOT_WEB), {"kind": "remove", "job_id": "r"}, 30)
        )
        self.assertEqual(self._post("burp_xml", _burp_upload()).status_code, 409)
        self.assertEqual(store.get_processing_uploads(token), {})
        cache.delete(store._lock_key(token, store.SLOT_WEB))

        self.assertEqual(self.client.post(self.remove_web_url).status_code, 200)
        self.assertIsNone(store.read_result(token, store.SLOT_WEB))
        self.assertFalse(store.slot_is_locked(token, store.SLOT_WEB))

    def test_silent_cache_write_failure_is_never_reported_as_success(self):
        """Production Redis runs with IGNORE_EXCEPTIONS: a failed ``set`` returns quietly."""
        queue = self._queue_only()
        self._post("nexpose_xml", _nexpose_upload())
        token = self._token()
        job_id = queue.call_args.kwargs["job_id"]
        real_set = cache.set

        for dropped in (store._result_key, store._xlsx_key):
            dropped_key = dropped(token, store.SLOT_NEXPOSE, job_id)

            def lossy_set(key, value, *args, _dropped_key=dropped_key, **kwargs):
                if key == _dropped_key:
                    return None
                return real_set(key, value, *args, **kwargs)

            with mock.patch.object(store.cache, "set", side_effect=lossy_set):
                outcome = store.publish_result(
                    token, store.SLOT_NEXPOSE, job_id, {"total_findings": 1}, b"workbook"
                )
            self.assertEqual(outcome, store.PUBLISH_FAILED)
            # Nothing half-written is left to be served as a mismatched pair.
            for key in self._job_keys(token, store.SLOT_NEXPOSE, job_id):
                self.assertIsNone(cache.get(key), key)

        with mock.patch.object(
            store, "publish_result", return_value=store.PUBLISH_FAILED
        ):
            outcome, notify = self._run(queue.call_args)
        self.assertEqual(outcome["status"], "error")
        self.assertEqual(notify.call_args.kwargs["status"], "error")
        self.assertIsNone(store.read_result(token, store.SLOT_NEXPOSE))
        self.assertIn("nexpose_xml", store.get_errors(token))
        self.assertEqual(store.get_processing_uploads(token), {})
        self.assertEqual(_temp_upload_names(), [])
        self._assert_no_admission_held()

    def test_expired_lock_without_result_is_reported_and_slot_is_reusable(self):
        """A worker killed at its time limit never runs its cleanup."""
        queue = self._queue_only()
        self._post("burp_xml", _burp_upload(name="killed.xml"))
        token = self._token()
        dead_job = queue.call_args.kwargs["job_id"]
        # Expiry of the lock, of the admission slots, and of the parked file's marker
        # and parked-byte reservation (all four share the lock TTL).
        cache.delete(store._lock_key(token, store.SLOT_WEB))
        for key in queue.call_args.kwargs["admission_keys"]:
            cache.delete(key)
        cache.delete(store._upload_marker_key(queue.call_args.kwargs["storage_path"]))
        cache.delete(store._PARKED_KEY)

        self.assertEqual(store.get_processing_uploads(token), {})
        self.assertIn("killed.xml", store.get_errors(token)["burp_xml"])
        page = self.client.get(self.page_url)
        self.assertContains(page, 'data-processing="0"')
        self.assertContains(page, "did not finish")

        # The orphaned upload is swept once it is older than any live job can be.
        self.assertEqual(len(_temp_upload_names()), 1)
        self.assertLessEqual(
            store.stale_upload_max_age(), datetime.timedelta(seconds=store.job_lock_ttl())
        )
        with mock.patch.object(
            store.default_storage,
            "get_modified_time",
            return_value=store.timezone.now() - store.stale_upload_max_age() * 2,
        ):
            self.assertEqual(self._post("burp_xml", _burp_upload(name="again.xml")).status_code, 202)
        self.assertEqual(len(_temp_upload_names()), 1)  # only the new upload is parked
        self.assertNotIn("burp_xml", store.get_errors(token))

        # Django-Q re-delivering the killed task later does nothing.
        outcome, _notify = self._run(queue.call_args_list[0])
        self.assertEqual(outcome["status"], "discarded")
        self.assertNotEqual(queue.call_args.kwargs["job_id"], dead_job)
        self.assertEqual(
            store.get_processing_uploads(token)["burp_xml"]["job_id"],
            queue.call_args.kwargs["job_id"],
        )

    def test_download_never_pairs_a_result_with_another_jobs_workbook(self):
        self._post("burp_xml", _burp_upload())
        token = self._token()
        job_id = cache.get(store._pointer_key(token, store.SLOT_WEB))["job_id"]
        cache.delete(store._xlsx_key(token, store.SLOT_WEB, job_id))
        response = self.client.get(self.web_download_url)
        self.assertRedirects(response, self.page_url, fetch_redirect_response=False)

    def _request_stub(self):
        request = mock.Mock()
        request.user = self.user
        request.session = {}
        return request


FORMULA_STRINGS = (
    "=HYPERLINK(\"http://example.invalid\",\"x\")",
    "+1+1",
    "-2+3",
    "@SUM(1)",
    "  =1+1",
    "\t=1+1",
    "\r=1+1",
    "\x00=1+1",
)


@override_settings(MEDIA_ROOT=TEMP_MEDIA_ROOT)
class ScanProcessingFormulaInjectionTests(_ScanProcessingTestBase):
    """CW-12: scanner text is never a spreadsheet formula, in XLSX or CSV."""

    BURP_NAME = "=HYPERLINK(\"http://example.invalid\",\"click\")"
    NEXPOSE_TITLE = "=1+1"

    def _formula_cells(self, workbook_bytes):
        workbook = load_workbook(io.BytesIO(workbook_bytes))
        formulas, numbers, strings, links = [], 0, set(), 0
        for sheet in workbook.worksheets:
            for row in sheet.iter_rows():
                for cell in row:
                    if cell.data_type == "f":
                        formulas.append((sheet.title, cell.coordinate, cell.value))
                    elif cell.data_type == "n" and cell.value is not None:
                        numbers += 1
                    elif isinstance(cell.value, str):
                        strings.add(cell.value)
                    if cell.hyperlink is not None:
                        links += 1
        return formulas, numbers, strings, links

    def test_burp_workbook_and_csv_hold_formula_text_as_literals(self):
        content = BURP_XML.replace("SQL Server injection", self.BURP_NAME.replace('"', "&quot;"))
        content = content.replace("<host ip='192.0.2.1'>app.example.com</host>", "<host ip='192.0.2.1'>http://app.example.com</host>")
        self.assertEqual(self._post("burp_xml", _burp_upload(content=content)).status_code, 202)

        response = self.client.get(self.web_download_url)
        self.assertEqual(response.status_code, 200)
        formulas, numbers, strings, links = self._formula_cells(response.content)
        self.assertEqual(formulas, [])
        self.assertEqual(links, 0)
        self.assertGreater(numbers, 0)  # real counts stay numeric
        self.assertTrue(any(self.BURP_NAME in value for value in strings))

        response = self.client.get(self.web_missing_url)
        rows = list(csv.DictReader(io.StringIO(response.content.decode())))
        issues = [row["issue"] for row in rows]
        self.assertIn("'" + self.BURP_NAME, issues)
        self.assertFalse(any(issue.startswith("=") for issue in issues))

    def test_nexpose_workbook_and_csv_hold_formula_text_as_literals(self):
        content = NEXPOSE_XML.replace("title='Async Issue'", f"title='{self.NEXPOSE_TITLE}'")
        content = content.replace("Async proof", "=cmd|' /C calc'!A0")
        self.assertEqual(self._post("nexpose_xml", _nexpose_upload(content=content)).status_code, 202)

        response = self.client.get(self.nexpose_download_url)
        self.assertEqual(response.status_code, 200)
        formulas, numbers, strings, links = self._formula_cells(response.content)
        self.assertEqual(formulas, [])
        self.assertEqual(links, 0)
        self.assertGreater(numbers, 0)
        self.assertTrue(any(value.startswith("=") for value in strings))

        response = self.client.get(self.nexpose_missing_url)
        rows = list(csv.DictReader(io.StringIO(response.content.decode())))
        self.assertEqual([row["Vulnerability"] for row in rows], ["'" + self.NEXPOSE_TITLE])

    def test_firewall_workbook_holds_formula_text_as_literals(self):
        """The project-based firewall writer shares the same hazard and the same fix."""
        metrics = data_parsers._build_firewall_metrics_payload(
            [
                {
                    "Risk": "High",
                    "Issue": "=1+1",
                    "Devices": "@SUM(1)",
                    "Solution": "+1+1",
                    "Impact": "-2+3",
                    "Details": "=cmd|' /C calc'!A0",
                    "Reference": "http://example.invalid/ref",
                    "Accepted": "No",
                    "Type": "Rule",
                    "Score": "8.0",
                }
            ]
        )
        temp_path = metrics.pop("_xlsx_temp_path")
        self.addCleanup(lambda: os.path.exists(temp_path) and os.unlink(temp_path))
        with open(temp_path, "rb") as handle:
            formulas, numbers, strings, links = self._formula_cells(handle.read())
        self.assertEqual(formulas, [])
        self.assertEqual(links, 0)
        self.assertGreater(numbers, 0)
        self.assertIn("=1+1", strings)

    def test_csv_renderers_neutralize_every_formula_prefix(self):
        """Shared by the project-based and the standalone "Download Missing" views."""
        for value in FORMULA_STRINGS:
            nexpose = list(
                csv.DictReader(io.StringIO(render_nexpose_missing_csv([{"Vulnerability": value, "CVE": value}])))
            )
            self.assertEqual(nexpose[0]["Vulnerability"], "'" + value, repr(value))
            self.assertEqual(nexpose[0]["CVE"], "'" + value, repr(value))
            web = list(
                csv.DictReader(
                    io.StringIO(render_web_issue_missing_csv([{"issue": value, "impact": value, "fix": "ok"}]))
                )
            )
            self.assertEqual(web[0]["issue"], "'" + value, repr(value))
            self.assertEqual(web[0]["impact"], "'" + value, repr(value))
            self.assertEqual(web[0]["fix"], "ok")

    def test_csv_renderers_leave_ordinary_values_usable(self):
        ordinary = [
            "Plain text",
            'Has, a comma and a "quote"',
            "Two\nlines",
            "CVE-2024-0001",
            "it's fine",
            "a = b",
            "",
        ]
        rendered = render_web_issue_missing_csv(
            [{"issue": value, "impact": 7, "fix": 2.5} for value in ordinary if value]
        )
        rows = list(csv.DictReader(io.StringIO(rendered)))
        self.assertEqual([row["issue"] for row in rows], [value for value in ordinary if value])
        self.assertEqual(rows[0]["impact"], "7")
        self.assertEqual(rows[0]["fix"], "2.5")
        for value in ordinary:
            self.assertEqual(neutralize_csv_cell(value), value)
        self.assertEqual(neutralize_csv_cell(-5), -5)
        self.assertIsNone(neutralize_csv_cell(None))

    def test_neutralization_round_trips(self):
        for value in FORMULA_STRINGS:
            self.assertEqual(strip_csv_neutralization(neutralize_csv_cell(value)), value)
        # An apostrophe that is ordinary text is not stripped.
        self.assertEqual(strip_csv_neutralization("'quoted' word"), "'quoted' word")
        self.assertEqual(strip_csv_neutralization("it's"), "it's")

    def test_matrix_import_restores_text_and_export_neutralizes_it(self):
        """The Download Missing CSV is filled in and imported as matrix entries."""
        dataset = Dataset(headers=["title", "impact", "fix"])
        dataset.append(["'=1+1", "'-Impact text", "Plain fix"])
        resource = WebIssueMatrixEntryResource()
        result = resource.import_data(dataset, dry_run=False, raise_errors=True)
        self.assertFalse(result.has_errors())
        entry = WebIssueMatrixEntry.objects.get()
        self.assertEqual((entry.title, entry.impact, entry.fix), ("=1+1", "-Impact text", "Plain fix"))

        exported = list(csv.DictReader(io.StringIO(resource.export().csv)))
        self.assertEqual(exported[0]["title"], "'=1+1")
        self.assertEqual(exported[0]["impact"], "'-Impact text")
        self.assertEqual(exported[0]["fix"], "Plain fix")

        # Re-importing the exported file leaves the stored text unchanged.
        again = Dataset()
        again.load(resource.export().csv, format="csv")
        resource.import_data(again, dry_run=False, raise_errors=True)
        entry = WebIssueMatrixEntry.objects.get()
        self.assertEqual((entry.title, entry.impact), ("=1+1", "-Impact text"))

        vulnerability = Dataset(
            headers=["vulnerability", "action_required", "remediation_impact", "vulnerability_threat", "category"]
        )
        vulnerability.append(["'@SUM(1)", "Act", "Impact", "Threat", "OOD"])
        VulnerabilityMatrixEntryResource().import_data(vulnerability, dry_run=False, raise_errors=True)
        self.assertEqual(VulnerabilityMatrixEntry.objects.get().vulnerability, "@SUM(1)")


class WorkbookMetricsDerivationTests(TestCase):
    """The lifted derivation helpers behave like the closures they replaced."""

    def test_nexpose_section_maps_summary_and_category_labels(self):
        metrics = {
            "summary": {
                "total": "7",
                "total_high": 2,
                "total_med": 3,
                "total_low": 2,
                "unique": 5,
                "unique_high_med": 4,
                "total_ood": 3,
                "total_isc": 1,
                "total_iwc": 1,
                "majority_count": 9,
                "minority_count": 8,
            },
            "majority_type": "ood",
            "minority_type": "even",
            "host_counts": [{"host": "a", "count": 1}],
            "top_hosts": ["a"],
            "top_hosts_high": "2",
            "top_hosts_total": None,
        }
        existing = {"unique_majority_sub": 42, "total": 0}
        section = derive_nexpose_workbook_section(metrics, existing)

        self.assertEqual(existing["total"], 0)  # caller's dict untouched
        self.assertEqual(section["unique_majority_sub"], 42)
        self.assertEqual(section["total"], 7)
        self.assertEqual(section["unique_high_med"], 4)
        self.assertEqual(section["host_counts"], [{"host": "a", "count": 1}])
        self.assertEqual(section["top_hosts_high"], 2)
        self.assertEqual(section["top_hosts_total"], 0)
        self.assertEqual(section["majority_type"], "OOD Software or Missing Patches")
        self.assertEqual(section["unique_majority"], 3)
        self.assertEqual(section["minority_type"], "Even")
        self.assertEqual(section["unique_minority"], 8)

    def test_nexpose_section_without_summary_zeroes_counts(self):
        section = derive_nexpose_workbook_section({}, None)
        self.assertEqual(section["total"], 0)
        self.assertNotIn("majority_type", section)

    def test_web_section_builds_sites_from_host_risk_counts(self):
        metrics = {
            "summary": {
                "unique": 3,
                "unique_high": 1,
                "unique_med": "1",
                "unique_low": 1,
                "host_risk_counts": [
                    {"host": "app.example.com", "high": 1, "medium": 1, "low": 1},
                    {"host": "", "high": 9},
                    "not-a-dict",
                ],
            }
        }
        section = derive_web_workbook_section(metrics, {"sites": [{"url": "old"}]})
        self.assertEqual(section["combined_unique"], 3)
        self.assertEqual(section["combined_unique_med"], 1)
        self.assertEqual(
            section["sites"],
            [{"url": "app.example.com", "unique_high": 1, "unique_med": 1, "unique_low": 1}],
        )

    def test_web_section_without_summary_is_unchanged(self):
        existing = {"sites": [{"url": "keep"}], "combined_unique": 2}
        section = derive_web_workbook_section({"summary": None}, existing)
        self.assertEqual(section, existing)
        self.assertIsNot(section, existing)
