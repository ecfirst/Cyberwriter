"""Nexpose, web and firewall workbooks cached before every cell was written literally are not served.

The renderers have written every cell as what it holds since review finding
CW-12. A workbook cached before that may hold scanner text turned into a
formula or a hyperlink. Such a cache is marked by having no renderer version:
the analyst's download refuses it, the client's ZIP leaves it out, the report
checklist says so, and the next rebuild of the project's data makes it again
(a stale Nexpose key is reparsed even when its XML has not changed). Every
value here is made up.
"""

# Standard Libraries
import base64
import io
import os
import zipfile
from unittest import mock

# Django Imports
from django.core.files.base import ContentFile
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, SimpleTestCase, TestCase
from django.urls import reverse

# Ghostwriter Libraries
from ghostwriter.factories import ProjectFactory, UserFactory
from ghostwriter.reporting.supplemental_export import SupplementalDocumentBuilder
from ghostwriter.reporting.views2.report import ReportDetailView
from ghostwriter.rolodex import data_parsers
from ghostwriter.rolodex.models import Project, ProjectArtifactFile, ProjectDataFile

LOGIN = "Synthetic-Test-Login-1"

NEXPOSE_XML = b"""<?xml version='1.0' encoding='UTF-8'?>
<NexposeReport version='1.0'>
  <nodes>
    <node address='10.0.0.1' status='alive'>
      <names><name>=1+1</name></names>
      <tests>
        <test id='alpha-high' status='vulnerable-exploited'>
          <Paragraph><Paragraph>https://example.test/evidence</Paragraph></Paragraph>
        </test>
      </tests>
    </node>
  </nodes>
  <vulnerabilityDefinitions>
    <vulnerability id='alpha-high' title='=1+1' severity='9'>
      <description>High issue description</description>
      <solution>https://example.test/fix</solution>
    </vulnerability>
  </vulnerabilityDefinitions>
</NexposeReport>
"""

WEB_FINDINGS = [
    {"Issue": "=1+1", "Impact": "Session theft", "Risk": "High", "Host": "https://example.test", "Score": "8.6"}
]
FIREWALL_FINDINGS = [
    {
        "Risk": "High",
        "Issue": "=1+1",
        "Devices": "FW-EDGE",
        "Solution": "Restrict access",
        "Impact": "Allows remote compromise.",
        "Details": "https://example.test",
        "Reference": "https://example.test/ref",
        "Accepted": "No",
        "Type": "Rule",
        "Score": "8.0",
    }
]


def legacy_workbook():
    """A workbook as the earlier writer made one: ``write()`` turned text into a formula and a link."""

    # 3rd Party Libraries
    from xlsxwriter import Workbook

    buffer = io.BytesIO()
    workbook = Workbook(buffer, {"in_memory": True})
    sheet = workbook.add_worksheet("All Issues")
    sheet.write(0, 0, "Issue")
    sheet.write(1, 0, "=1+1")
    sheet.write(1, 1, "https://example.test")
    workbook.close()
    return buffer.getvalue()


def xl_parts(content):
    archive = zipfile.ZipFile(io.BytesIO(content))
    return {name: archive.read(name).decode("utf-8") for name in archive.namelist() if name.startswith("xl/")}


def assert_literal(test, content):
    for part, xml in xl_parts(content).items():
        test.assertNotIn("<f>", xml, part)
        test.assertNotIn("<f ", xml, part)
        test.assertNotIn("hyperlink", xml.lower(), part)


def discard_temp_path(payload):
    path = payload.pop("_xlsx_temp_path", None)
    if path and os.path.exists(path):
        os.unlink(path)


class RendererMarkTests(SimpleTestCase):
    def test_the_web_workbook_is_marked_when_made_and_the_file_backed_ones_only_once_stored(self):
        web = data_parsers._build_web_metrics_payload(WEB_FINDINGS)
        firewall = data_parsers._build_firewall_metrics_payload(FIREWALL_FINDINGS)
        nexpose = data_parsers._build_nexpose_metrics_payload(
            [{"Asset IP Address": "10.0.0.1", "Vulnerability Title": "Old Patch", "Vulnerability Severity Level": 9}]
        )
        try:
            self.assertEqual(web["xlsx_renderer"], data_parsers.SCANNER_WORKBOOK_RENDERER)
            # Made, not yet stored: no mark (review CW-SC-01).
            for payload in (firewall, nexpose):
                self.assertIn("_xlsx_temp_path", payload)
                self.assertNotIn("xlsx_renderer", payload)
        finally:
            discard_temp_path(firewall)
            discard_temp_path(nexpose)
        stored, failed = {}, {}
        data_parsers._record_stored_workbook(stored, {"artifact_file_id": 7})
        data_parsers._record_stored_workbook(failed, None)
        self.assertEqual(
            stored, {"xlsx": {"artifact_file_id": 7}, "xlsx_renderer": data_parsers.SCANNER_WORKBOOK_RENDERER}
        )
        self.assertEqual(failed, {"xlsx_pending": True})
        # A failure leaves nothing on the payload that says otherwise.
        conflicting = {"xlsx": {"artifact_file_id": 7}, "xlsx_base64": "UEs=", "xlsx_renderer": 2, "summary": {}}
        data_parsers._record_stored_workbook(conflicting, None)
        self.assertEqual(conflicting, {"summary": {}, "xlsx_pending": True})

    def test_what_has_to_be_made_again(self):
        problem = data_parsers.scanner_workbook_problem
        current = data_parsers.SCANNER_WORKBOOK_RENDERER
        # Nothing to report needs no workbook.
        self.assertIsNone(problem(None, None))
        self.assertIsNone(problem(None, {}))
        # Nor the placeholder the page fills in for a scan never uploaded: it has not failed.
        self.assertIsNone(problem(None, data_parsers._normalize_nexpose_metrics_payload(None)))
        # Healthy: an embedded workbook of the current renderer.
        self.assertIsNone(problem(None, {"summary": {"total": 1}, "xlsx_base64": "UEs=", "xlsx_renderer": current}))
        self.assertEqual(problem(None, {"summary": {"total": 1}, "xlsx_base64": "UEs="}), "stale")
        self.assertEqual(problem(None, {"summary": {"total": 1}, "xlsx_pending": True}), "pending")
        # As an earlier version left a workbook that failed: marked current, nothing stored.
        legacy_failure = {"summary": {"total": 1}, "xlsx_filename": "nexpose_data.xlsx", "xlsx_renderer": current}
        self.assertEqual(problem(None, legacy_failure), "missing")
        # And a renderer failure from before failures were marked: no mark, nothing stored.
        self.assertEqual(problem(None, {"summary": {"total": 1}, "xlsx_filename": "nexpose_data.xlsx"}), "missing")
        self.assertTrue(data_parsers.scanner_workbook_needs_rebuild(None, legacy_failure))

    def test_what_counts_as_stale(self):
        stale = data_parsers.scanner_workbook_stale
        self.assertFalse(stale(None))
        self.assertFalse(stale({"summary": {}}))
        self.assertTrue(stale({"xlsx_base64": "UEs="}))
        self.assertTrue(stale({"xlsx": {"artifact_file_id": 3}}))
        self.assertTrue(stale({"xlsx_base64": "UEs=", "xlsx_renderer": 1}))
        self.assertFalse(stale({"xlsx_base64": "UEs=", "xlsx_renderer": data_parsers.SCANNER_WORKBOOK_RENDERER}))
        self.assertFalse(stale({"xlsx": {}, "xlsx_renderer": None}))


class StaleDownloadTests(TestCase):
    """The analyst's downloads refuse a stale cache and serve a current one."""

    def setUp(self):
        self.manager = UserFactory(password=LOGIN, role="manager")
        self.project = ProjectFactory()
        self.http = Client()
        self.assertTrue(self.http.login(username=self.manager.username, password=LOGIN))
        self.legacy = legacy_workbook()

    def payload(self, current):
        payload = {"summary": {}, "xlsx_filename": "data.xlsx", "xlsx_base64": base64.b64encode(self.legacy).decode()}
        if current:
            payload["xlsx_renderer"] = data_parsers.SCANNER_WORKBOOK_RENDERER
        return payload

    def get(self, url_name, artifacts, **params):
        self.project.data_artifacts = artifacts
        self.project.save(update_fields=["data_artifacts"])
        return self.http.get(reverse(f"rolodex:{url_name}", kwargs={"pk": self.project.pk}), params, follow=False)

    def test_each_download_refuses_a_stale_cache_and_serves_a_current_one(self):
        cases = (
            ("project_nexpose_data_download", "internal_nexpose_metrics", {"artifact": "internal_nexpose_metrics"}),
            ("project_web_data_download", "web_metrics", {}),
            ("project_firewall_data_download", "firewall_metrics", {}),
        )
        for url_name, key, params in cases:
            with self.subTest(download=url_name):
                refused = self.get(url_name, {key: self.payload(current=False)}, **params)
                self.assertEqual(refused.status_code, 302)
                self.assertNotEqual(refused.content, self.legacy)
                served = self.get(url_name, {key: self.payload(current=True)}, **params)
                self.assertEqual(served.status_code, 200)
                self.assertEqual(b"".join(getattr(served, "streaming_content", [served.content])), self.legacy)

    def test_a_stale_file_reference_is_refused_too(self):
        artifact_file = ProjectArtifactFile.objects.create(project=self.project, artifact_key="firewall_metrics")
        artifact_file.file.save("firewall_data.xlsx", ContentFile(self.legacy), save=True)
        self.addCleanup(lambda: artifact_file.file.delete(save=False))
        payload = {"summary": {}, "xlsx": {"artifact_file_id": artifact_file.pk}}
        response = self.get("project_firewall_data_download", {"firewall_metrics": payload})
        self.assertEqual(response.status_code, 302)
        messages = [str(message) for message in response.wsgi_request._messages]
        self.assertTrue(any("not served" in message for message in messages), messages)


class StaleClientExportTests(TestCase):
    """The client's ZIP leaves a stale web or firewall workbook out, and the checklist says why."""

    def build(self, artifacts):
        project = ProjectFactory()
        project.data_artifacts = artifacts
        project.save(update_fields=["data_artifacts"])
        project = Project.objects.get(pk=project.pk)
        files = dict(SupplementalDocumentBuilder(project).build())
        return project, files

    def test_stale_workbooks_are_left_out_and_listed_and_current_ones_are_delivered(self):
        legacy = base64.b64encode(legacy_workbook()).decode()
        stale = {"summary": {}, "xlsx_base64": legacy}
        project, files = self.build({"web_metrics": dict(stale), "firewall_metrics": dict(stale)})
        self.assertFalse([name for name in files if "Web App" in name or "Firewall" in name])
        missing = ReportDetailView._build_missing_supplemental_files(project)
        for label in ("Web application", "Firewall"):
            self.assertIn(
                f"{label} findings workbook (save the Workbook tab to make it again: the stored one predates the "
                "current format and is not delivered)",
                missing,
            )
        current = dict(stale, xlsx_renderer=data_parsers.SCANNER_WORKBOOK_RENDERER)
        project, files = self.build({"web_metrics": dict(current), "firewall_metrics": dict(current)})
        self.assertEqual(len([name for name in files if "Web App" in name or "Firewall" in name]), 2)
        missing = ReportDetailView._build_missing_supplemental_files(project)
        self.assertFalse([line for line in missing if "predates" in line])


class PendingDownloadTests(TestCase):
    def test_a_workbook_that_could_not_be_stored_says_so(self):
        manager = UserFactory(password=LOGIN, role="manager")
        project = ProjectFactory()
        project.data_artifacts = {"firewall_metrics": {"summary": {}, "xlsx_pending": True}}
        project.save(update_fields=["data_artifacts"])
        http = Client()
        self.assertTrue(http.login(username=manager.username, password=LOGIN))
        response = http.get(reverse("rolodex:project_firewall_data_download", kwargs={"pk": project.pk}))
        self.assertEqual(response.status_code, 302)
        messages = [str(message) for message in response.wsgi_request._messages]
        self.assertTrue(any("could not be made or stored" in message for message in messages), messages)


class StaleNexposeRebuildTests(TestCase):
    """The next rebuild reparses a stale Nexpose key and makes its workbook again."""

    def setUp(self):
        self.project = ProjectFactory()
        upload = ProjectDataFile.objects.create(
            project=self.project,
            file=SimpleUploadedFile("internal_nexpose_xml.xml", NEXPOSE_XML, content_type="text/xml"),
            requirement_label="internal_nexpose_xml.xml",
            requirement_slug="required_internal_nexpose_xml-xml",
        )
        self.addCleanup(lambda: ProjectDataFile.objects.filter(pk=upload.pk).delete())
        self.project.rebuild_data_artifacts()
        self.project.refresh_from_db()

    def metrics(self):
        self.project.refresh_from_db()
        return self.project.data_artifacts["internal_nexpose_metrics"]

    def workbook(self):
        artifact_file = ProjectArtifactFile.objects.get(pk=self.metrics()["xlsx"]["artifact_file_id"])
        with artifact_file.file.open("rb") as handle:
            return handle.read()

    def test_a_stale_key_is_reparsed_and_a_current_one_is_not(self):
        self.assertEqual(self.metrics()["xlsx_renderer"], data_parsers.SCANNER_WORKBOOK_RENDERER)
        assert_literal(self, self.workbook())
        # A current workbook: a rebuild that changes no file does not reparse the XML.
        with mock.patch.object(
            data_parsers, "_build_nexpose_metrics_payload", wraps=data_parsers._build_nexpose_metrics_payload
        ) as built:
            self.project.rebuild_data_artifacts(changed_file_ids=set())
        built.assert_not_called()
        # As a workbook cached before CW-12 is stored: no renderer mark, and the old bytes.
        artifacts = dict(self.project.data_artifacts)
        metrics = dict(artifacts["internal_nexpose_metrics"])
        metrics.pop("xlsx_renderer")
        artifacts["internal_nexpose_metrics"] = metrics
        Project.objects.filter(pk=self.project.pk).update(data_artifacts=artifacts)
        artifact_file = ProjectArtifactFile.objects.get(pk=metrics["xlsx"]["artifact_file_id"])
        artifact_file.file.save("nexpose_data.xlsx", ContentFile(legacy_workbook()), save=True)
        self.project.refresh_from_db()
        self.assertTrue(data_parsers.scanner_workbook_stale(self.metrics()))
        with mock.patch.object(
            data_parsers, "_build_nexpose_metrics_payload", wraps=data_parsers._build_nexpose_metrics_payload
        ) as built:
            self.project.rebuild_data_artifacts(changed_file_ids=set())
        built.assert_called_once()
        self.assertFalse(data_parsers.scanner_workbook_stale(self.metrics()))
        assert_literal(self, self.workbook())

    def rebuild_counting_parses(self):
        with mock.patch.object(
            data_parsers, "_build_nexpose_metrics_payload", wraps=data_parsers._build_nexpose_metrics_payload
        ) as built:
            self.project.rebuild_data_artifacts(changed_file_ids=set())
        self.project.refresh_from_db()
        return built.call_count

    def test_an_upgrade_whose_workbook_cannot_be_stored_is_retried_on_the_next_save(self):
        # Stale, as before CW-12.
        artifacts = dict(self.project.data_artifacts)
        metrics = dict(artifacts["internal_nexpose_metrics"])
        metrics.pop("xlsx_renderer")
        artifacts["internal_nexpose_metrics"] = metrics
        Project.objects.filter(pk=self.project.pk).update(data_artifacts=artifacts)
        self.project.refresh_from_db()
        # The first save makes the workbook again and cannot store it.
        with mock.patch.object(data_parsers, "_persist_generated_workbook", return_value=None):
            self.assertEqual(self.rebuild_counting_parses(), 1)
        pending = self.metrics()
        self.assertTrue(pending["xlsx_pending"])
        self.assertNotIn("xlsx_renderer", pending)
        self.assertNotIn("xlsx", pending)
        # The next save, which changes no file, tries again and succeeds.
        self.assertEqual(self.rebuild_counting_parses(), 1)
        current = self.metrics()
        self.assertNotIn("xlsx_pending", current)
        self.assertEqual(current["xlsx_renderer"], data_parsers.SCANNER_WORKBOOK_RENDERER)
        assert_literal(self, self.workbook())
        # And once current, a save that changes no file parses nothing.
        self.assertEqual(self.rebuild_counting_parses(), 0)

    def test_a_workbook_whose_stored_file_is_gone_is_made_again(self):
        artifact_file = ProjectArtifactFile.objects.get(pk=self.metrics()["xlsx"]["artifact_file_id"])
        artifact_file.file.delete(save=True)
        self.assertEqual(self.rebuild_counting_parses(), 1)
        assert_literal(self, self.workbook())
        ProjectArtifactFile.objects.filter(pk=self.metrics()["xlsx"]["artifact_file_id"]).delete()
        self.assertEqual(self.rebuild_counting_parses(), 1)
        assert_literal(self, self.workbook())

    def test_the_earlier_marked_but_never_stored_state_is_made_again(self):
        artifacts = dict(self.project.data_artifacts)
        metrics = dict(artifacts["internal_nexpose_metrics"])
        metrics.pop("xlsx")
        self.assertEqual(metrics["xlsx_renderer"], data_parsers.SCANNER_WORKBOOK_RENDERER)
        artifacts["internal_nexpose_metrics"] = metrics
        Project.objects.filter(pk=self.project.pk).update(data_artifacts=artifacts)
        self.project.refresh_from_db()
        self.assertEqual(self.rebuild_counting_parses(), 1)
        self.assertEqual(self.metrics()["xlsx_renderer"], data_parsers.SCANNER_WORKBOOK_RENDERER)
        assert_literal(self, self.workbook())
        self.assertEqual(self.rebuild_counting_parses(), 0)

    def test_a_renderer_that_fails_is_retried(self):
        artifacts = dict(self.project.data_artifacts)
        metrics = dict(artifacts["internal_nexpose_metrics"])
        metrics.pop("xlsx_renderer")
        artifacts["internal_nexpose_metrics"] = metrics
        Project.objects.filter(pk=self.project.pk).update(data_artifacts=artifacts)
        self.project.refresh_from_db()
        with mock.patch.object(data_parsers, "_render_nexpose_metrics_workbook_to_tempfile", return_value=None):
            self.assertEqual(self.rebuild_counting_parses(), 1)
        failed = self.metrics()
        self.assertTrue(failed["xlsx_pending"])
        self.assertNotIn("xlsx", failed)
        self.assertNotIn("xlsx_renderer", failed)
        self.assertEqual(self.rebuild_counting_parses(), 1)
        self.assertNotIn("xlsx_pending", self.metrics())
        assert_literal(self, self.workbook())
        self.assertEqual(self.rebuild_counting_parses(), 0)

    def test_a_file_gone_from_storage_with_its_row_kept_is_made_again(self):
        artifact_file = ProjectArtifactFile.objects.get(pk=self.metrics()["xlsx"]["artifact_file_id"])
        artifact_file.file.storage.delete(artifact_file.file.name)
        self.assertTrue(ProjectArtifactFile.objects.filter(pk=artifact_file.pk).exists())
        self.assertEqual(self.rebuild_counting_parses(), 1)
        assert_literal(self, self.workbook())
        self.assertEqual(self.rebuild_counting_parses(), 0)


class FirewallRebuildTests(TestCase):
    """The firewall workbook through the real rebuild, save and reload (review CW-SC-01, round 3)."""

    def setUp(self):
        from ghostwriter.rolodex.tests.test_ca_followup import attach_firewall

        self.manager = UserFactory(password=LOGIN, role="manager")
        self.project = ProjectFactory()
        upload = attach_firewall(self.project)
        self.addCleanup(lambda: ProjectDataFile.objects.filter(pk=upload.pk).delete())
        self.http = Client()
        self.assertTrue(self.http.login(username=self.manager.username, password=LOGIN))

    def rebuild(self):
        project = Project.objects.get(pk=self.project.pk)
        project.rebuild_data_artifacts()
        return Project.objects.get(pk=self.project.pk)

    def download(self):
        return self.http.get(reverse("rolodex:project_firewall_data_download", kwargs={"pk": self.project.pk}))

    def delivered(self, project):
        files = dict(SupplementalDocumentBuilder(project).build())
        return [content for name, content in files.items() if "Firewall" in name]

    def firewall_lines(self, project):
        return [line for line in ReportDetailView._build_missing_supplemental_files(project) if "Firewall" in line]

    def messages(self, response):
        return [str(message) for message in response.wsgi_request._messages]

    def test_a_stored_workbook_keeps_its_mark_and_is_delivered_to_both(self):
        project = self.rebuild()
        metrics = project.data_artifacts["firewall_metrics"]
        self.assertEqual(metrics["xlsx_renderer"], data_parsers.SCANNER_WORKBOOK_RENDERER)
        self.assertFalse(data_parsers.scanner_workbook_stale(metrics))
        response = self.download()
        self.assertEqual(response.status_code, 200)
        assert_literal(self, b"".join(response.streaming_content))
        (content,) = self.delivered(project)
        assert_literal(self, content)
        self.assertEqual(self.firewall_lines(project), [])
        # Still so after another rebuild.
        project = self.rebuild()
        self.assertEqual(
            project.data_artifacts["firewall_metrics"]["xlsx_renderer"], data_parsers.SCANNER_WORKBOOK_RENDERER
        )

    def test_a_workbook_that_cannot_be_made_or_stored_is_named_everywhere_and_made_next_time(self):
        for target in ("_persist_generated_workbook", "_render_firewall_metrics_workbook_to_tempfile"):
            with self.subTest(failure=target):
                with mock.patch.object(data_parsers, target, return_value=None):
                    project = self.rebuild()
                metrics = project.data_artifacts["firewall_metrics"]
                self.assertTrue(metrics["xlsx_pending"])
                self.assertNotIn("xlsx_renderer", metrics)
                self.assertFalse(metrics.get("xlsx"))
                response = self.download()
                self.assertEqual(response.status_code, 302)
                self.assertTrue(any("could not be made or stored" in text for text in self.messages(response)))
                self.assertEqual(self.delivered(project), [])
                self.assertEqual(
                    self.firewall_lines(project),
                    [
                        "Firewall findings workbook (save the Workbook tab to make it again: it could not be made "
                        "or stored the last time)"
                    ],
                )
                project = self.rebuild()
                metrics = project.data_artifacts["firewall_metrics"]
                self.assertNotIn("xlsx_pending", metrics)
                self.assertEqual(metrics["xlsx_renderer"], data_parsers.SCANNER_WORKBOOK_RENDERER)
                self.assertEqual(self.download().status_code, 200)

    def test_a_stored_file_that_is_gone_is_named_and_not_served(self):
        project = self.rebuild()
        artifact_file = ProjectArtifactFile.objects.get(
            pk=project.data_artifacts["firewall_metrics"]["xlsx"]["artifact_file_id"]
        )
        artifact_file.file.storage.delete(artifact_file.file.name)
        self.assertEqual(
            self.firewall_lines(project),
            ["Firewall findings workbook (save the Workbook tab to make it again: the stored one cannot be found)"],
        )
        self.assertEqual(self.delivered(project), [])
        response = self.download()
        self.assertEqual(response.status_code, 302)
        self.assertTrue(any("cannot be found in storage" in text for text in self.messages(response)))


class ProcessedScannerCardTests(TestCase):
    """The Processed Data cards say why a scanner workbook is not offered and how to have it made (round 4)."""

    def setUp(self):
        self.manager = UserFactory(password=LOGIN, role="manager")
        self.project = ProjectFactory()
        upload = ProjectDataFile.objects.create(
            project=self.project,
            file=SimpleUploadedFile("internal_nexpose_xml.xml", NEXPOSE_XML, content_type="text/xml"),
            requirement_label="internal_nexpose_xml.xml",
            requirement_slug="required_internal_nexpose_xml-xml",
        )
        self.addCleanup(lambda: ProjectDataFile.objects.filter(pk=upload.pk).delete())
        self.project.rebuild_data_artifacts()
        self.http = Client()
        self.assertTrue(self.http.login(username=self.manager.username, password=LOGIN))
        self.link = (
            reverse("rolodex:project_nexpose_data_download", kwargs={"pk": self.project.pk})
            + "?artifact=internal_nexpose_metrics"
        )

    def card(self):
        response = self.http.get(reverse("rolodex:project_detail", kwargs={"pk": self.project.pk}))
        self.assertEqual(response.status_code, 200)
        (card,) = [
            card
            for card in response.context["processed_data_cards"]
            if card["metrics_key"] == "internal_nexpose_metrics"
        ]
        return card, response.content.decode()

    def change_metrics(self, change):
        project = Project.objects.get(pk=self.project.pk)
        artifacts = dict(project.data_artifacts)
        metrics = dict(artifacts["internal_nexpose_metrics"])
        change(metrics)
        artifacts["internal_nexpose_metrics"] = metrics
        Project.objects.filter(pk=self.project.pk).update(data_artifacts=artifacts)

    def rebuild(self, **patches):
        project = Project.objects.get(pk=self.project.pk)
        if patches:
            ((name, value),) = patches.items()
            with mock.patch.object(data_parsers, name, return_value=value):
                project.rebuild_data_artifacts(changed_file_ids=set())
        else:
            project.rebuild_data_artifacts(changed_file_ids=set())

    def assert_offered(self):
        card, html = self.card()
        self.assertTrue(card["has_file"])
        self.assertIsNone(card["workbook_note"])
        self.assertIn(self.link, html)
        # No card says a workbook failed: the Nexpose scans never uploaded have nothing to say.
        self.assertNotIn("processed-workbook-note", html)

    def assert_explained(self, words):
        # Django Imports
        from django.utils.html import escape

        card, html = self.card()
        self.assertFalse(card["has_file"])
        self.assertIn(words, card["workbook_note"])
        self.assertIn(escape(card["workbook_note"]), html)
        self.assertIn("save the workbook tab", card["workbook_note"].lower())
        self.assertNotIn(self.link, html)
        # The updated Nexpose deliverable is still uploaded here.
        self.assertIn('name="requirement_slug" value="internal_nexpose_xlsx"', html)
        self.assertIn("Upload Updated", html)

    def test_a_healthy_workbook_is_offered(self):
        self.assert_offered()

    def test_a_scan_never_uploaded_is_not_said_to_have_failed(self):
        response = self.http.get(reverse("rolodex:project_detail", kwargs={"pk": self.project.pk}))
        cards = {card["metrics_key"]: card for card in response.context["processed_data_cards"]}
        self.assertEqual(
            (cards["external_nexpose_metrics"]["has_file"], cards["external_nexpose_metrics"]["workbook_note"]),
            (False, None),
        )

    def test_one_that_could_not_be_made_says_to_save_again_and_is_offered_once_made(self):
        self.change_metrics(lambda metrics: metrics.pop("xlsx_renderer"))
        self.rebuild(_render_nexpose_metrics_workbook_to_tempfile=None)
        self.assert_explained("could not be made or stored")
        self.rebuild()
        self.assert_offered()

    def test_one_that_could_not_be_stored_says_the_same(self):
        self.change_metrics(lambda metrics: metrics.pop("xlsx_renderer"))
        self.rebuild(_persist_generated_workbook=None)
        self.assert_explained("could not be made or stored")

    def test_the_earlier_marked_but_never_stored_state_is_explained(self):
        self.change_metrics(lambda metrics: metrics.pop("xlsx"))
        self.assert_explained("cannot be found")

    def test_a_file_gone_from_storage_is_explained(self):
        metrics = Project.objects.get(pk=self.project.pk).data_artifacts["internal_nexpose_metrics"]
        artifact_file = ProjectArtifactFile.objects.get(pk=metrics["xlsx"]["artifact_file_id"])
        artifact_file.file.storage.delete(artifact_file.file.name)
        self.assert_explained("cannot be found")
        # Drawing the page makes nothing: the next save does.
        self.assertFalse(artifact_file.file.storage.exists(artifact_file.file.name))

    def test_an_older_workbook_is_explained(self):
        self.change_metrics(lambda metrics: metrics.pop("xlsx_renderer"))
        self.assert_explained("made before every cell was written as plain text")

    def test_the_firewall_and_web_cards_explain_theirs_too(self):
        project = Project.objects.get(pk=self.project.pk)
        artifacts = dict(project.data_artifacts)
        artifacts["firewall_metrics"] = {"summary": {"rule_count": 1}, "xlsx_pending": True}
        with mock.patch.object(data_parsers, "_render_web_metrics_workbook", return_value=None):
            artifacts["web_metrics"] = data_parsers._build_web_metrics_payload(WEB_FINDINGS)
        Project.objects.filter(pk=project.pk).update(data_artifacts=artifacts)
        response = self.http.get(reverse("rolodex:project_detail", kwargs={"pk": self.project.pk}))
        cards = {card["type"]: card for card in response.context["processed_data_cards"]}
        html = response.content.decode()
        for kind, label in (("firewall", "firewall"), ("web", "web application")):
            with self.subTest(card=kind):
                self.assertFalse(cards[kind]["has_file"])
                self.assertEqual(cards[kind]["workbook_problem"], data_parsers.SCANNER_WORKBOOK_PENDING)
                self.assertIn(f"The {label} workbook could not be made or stored.", html)
        self.assertNotIn(reverse("rolodex:project_firewall_data_download", kwargs={"pk": self.project.pk}), html)
        self.assertNotIn(reverse("rolodex:project_web_data_download", kwargs={"pk": self.project.pk}), html)
