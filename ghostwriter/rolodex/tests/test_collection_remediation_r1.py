"""Tests for the second review of the collection additions (CW-CC-02-R1, CW-CC-03-R1, CW-CC-04-R1, CW-CC-06-R1).

Every value here is made up.
"""

# Standard Libraries
import hashlib
import io
import json
import os
import shutil
import tempfile
from dataclasses import replace
from datetime import timedelta
from unittest import mock

# Django Imports
from django.core.files.base import ContentFile
from django.core.files.storage import FileSystemStorage, default_storage
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.test import Client, SimpleTestCase, TestCase, TransactionTestCase, override_settings
from django.urls import reverse
from django.utils import timezone

# Ghostwriter Libraries
from ghostwriter.factories import MgrFactory, ProjectFactory, ReportFactory
from ghostwriter.modules.custom_serializers import FullProjectSerializer, ReportDataSerializer
from ghostwriter.reporting.supplemental_export import SupplementalDocumentBuilder
from ghostwriter.rolodex import artifact_storage, benchmark_results, option_cards
from ghostwriter.rolodex.ca_report_context import build_ca_report_context
from ghostwriter.rolodex.models import Project, ProjectDataFile, RetiredSourceFile
from ghostwriter.rolodex.scoring import internal_scan, registry, report_scope, wireless_extra
from ghostwriter.rolodex.scoring.apply import definitions_in_scope
from ghostwriter.rolodex.scoring.context import build_scoring_context, option_flag
from ghostwriter.rolodex.tests import test_ad_comparison as ad_tests
from ghostwriter.rolodex.tests.ca_helpers import apply_scope
from ghostwriter.rolodex.tests.test_ca_remediation import answers_for
from ghostwriter.rolodex.tests.test_collection_remediation import (
    BUILD_ROWS,
    COUNT_KEYS,
    FULL_SUMMARY,
    LEGACY_ROWS,
    PASSWORD,
    csv_upload,
    every_cell,
    legacy_context,
    logged_in,
    workbook_url,
)
from ghostwriter.rolodex.tests.test_scoring_registry import ca_project
from ghostwriter.rolodex.tests.test_wireless_facilities import ca_project as wireless_project
from ghostwriter.rolodex.tests.test_wireless_facilities import survey_bytes
from ghostwriter.rolodex.workbook import WIRELESS_DATA_REQUIREMENT_SLUG

BUILD_MARKER = "BUILD_PRIVATE_HOST"
VSPHERE_MARKER = "VSPHERE_PRIVATE_HOST"
INTERNAL_ITEMS = ("int-discovery", "int-full", "int-sample", "int-validation")


def serialized(project):
    """What a report reads: the project's serializer, a report's and its JSON, as text, with the project's part."""

    full = FullProjectSerializer(project).data
    report = ReportDataSerializer(ReportFactory(project=project), exclude=["id"]).data
    return json.dumps(full, default=str) + json.dumps(report, default=str), full["project"], report["project"]


def delivered_cells(project):
    cells = []
    for name, content in SupplementalDocumentBuilder(project).build():
        if name.endswith(".xlsx"):
            cells.extend(every_cell(content))
    return cells


# ---------------------------------------------------------------------------
# CW-CC-03-R1: a report reads the files, and the values from them, of the scope as it is now
# ---------------------------------------------------------------------------


class ReportScopeTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = logged_in(self.user)
        self.project = ca_project()
        self.url = workbook_url(self.project)
        for upload_key, name, text in (
            ("build_selection", "HQ_Build-Selection.csv", BUILD_ROWS),
            ("full_summary", "HQ_Full-Summary.txt", FULL_SUMMARY),
            ("ad_comparison", "HQ_Nexpose-AD-Diff.csv", ad_tests.NINE_ROWS),
        ):
            data = {
                "option_upload": csv_upload(name, text),
                "option": "internal.nexpose",
                "upload_key": upload_key,
                "scope": "HQ",
            }
            response = self.client_auth.post(self.url, data)
            self.assertEqual(response.status_code, 200, response.content)

    def rescope(self, depth="comprehensive", removed=()):
        """The scope changed as the scope form changes it: no rebuild follows."""

        project = Project.objects.get(pk=self.project.pk)
        adjustments = {item: {"state": "removed", "reason": "Client asked"} for item in removed}
        apply_scope(project, {"form": answers_for("Hybrid", depth), "adjustments": adjustments})
        project.save()
        return Project.objects.get(pk=self.project.pk)

    def assert_reported(self, project):
        text, project_data, _report = serialized(project)
        self.assertIn(BUILD_MARKER, text)
        self.assertEqual(project_data["workbook_data"]["internal_nexpose"]["full_scan"]["builds"], 2)
        self.assertIsNotNone(project_data["internal_coverage"]["full_scan"])
        self.assertIn(BUILD_MARKER, delivered_cells(project))

    def assert_no_build_selection(self, project):
        text, *parts = serialized(project)
        self.assertNotIn(BUILD_MARKER, text)
        for project_data in parts:
            artifacts = project_data["data_artifacts"]
            self.assertNotIn("internal_full_selection", artifacts)
            records = (artifacts.get("option_upload_files") or {}).get("internal.nexpose") or {}
            self.assertNotIn("build_selection", records)
            self.assertNotIn("full_summary", records)
            area = project_data["workbook_data"].get("internal_nexpose") or {}
            self.assertEqual(area.get("full_scan"), internal_scan.empty_full_scan())
            warnings = area.get("warnings") or []
            self.assertFalse([w for w in warnings if w.startswith(internal_scan.FULL_SCAN_WARNING_PREFIX)])
            self.assertIsNone(project_data["internal_coverage"]["full_scan"])
        self.assertNotIn(BUILD_MARKER, delivered_cells(project))
        # The evidence stays with the project.
        self.assertIn("internal_full_selection", Project.objects.get(pk=self.project.pk).data_artifacts)

    def test_an_express_reports_no_build_selection_whatever_was_stored(self):
        self.assert_reported(Project.objects.get(pk=self.project.pk))
        express = self.rescope("express")
        stored = express.workbook_data["internal_nexpose"]["full_scan"]
        self.assertEqual(stored["builds"], 2, "the rebuild of the earlier scope is still what is stored")
        self.assert_no_build_selection(express)
        self.assert_reported(self.rescope("comprehensive"))

    def test_a_comprehensive_sample_reports_no_build_selection(self):
        sample = self.rescope("comprehensive", removed=("int-full",))
        context = build_scoring_context(sample, {}, {})
        self.assertEqual(option_flag(context, "internal.nexpose", "selection"), "sample")
        self.assert_no_build_selection(sample)
        self.assert_reported(self.rescope("comprehensive"))

    def test_an_option_out_of_scope_reports_none_of_its_files_or_values(self):
        removed = self.rescope("comprehensive", removed=INTERNAL_ITEMS)
        self.assertNotIn("internal.nexpose", [d.option_id for d in definitions_in_scope(removed)])
        stored = removed.workbook_data["internal_nexpose"]
        self.assertEqual(stored["ad_comparison"]["matched"], 3, "what the earlier scope's rebuild stored")
        self.assert_no_build_selection(removed)
        _text, *parts = serialized(removed)
        for project_data in parts:
            artifacts = project_data["data_artifacts"]
            self.assertNotIn("internal.nexpose", artifacts.get("option_upload_files") or {})
            self.assertNotIn("internal_ad_comparison", artifacts)
            area = project_data["workbook_data"]["internal_nexpose"]
            self.assertIsNone(area["ad_comparison"]["matched"])
            self.assertEqual(area["ad_comparison"]["sites"], [])
            self.assertNotIn("warnings", area)

        back = self.rescope("comprehensive")
        self.assert_reported(back)
        self.assertEqual(serialized(back)[1]["internal_coverage"]["ad_comparison"]["matched"], 3)

    def test_a_refresh_that_fails_still_holds_the_report_to_the_scope(self):
        express = self.rescope("express")
        failed = benchmark_results.ProjectionStatus(benchmark=False, attack_paths=False)
        with mock.patch.object(benchmark_results, "refresh_projections", return_value=failed):
            text, project_data, _report = serialized(express)
        self.assertNotIn(BUILD_MARKER, text)
        self.assertEqual(
            project_data["workbook_data"]["internal_nexpose"]["full_scan"], internal_scan.empty_full_scan()
        )

    def test_a_values_function_that_fails_withholds_its_area(self):
        express = self.rescope("express")
        failing = [
            (
                replace(d, derive=mock.Mock(side_effect=RuntimeError(BUILD_MARKER)))
                if d.option_id == "internal.nexpose"
                else d
            )
            for d in registry.all_definitions()
        ]
        with mock.patch.object(registry, "all_definitions", return_value=failing), mock.patch.object(
            report_scope, "logger"
        ) as logger:
            values, _artifacts = report_scope.report_projection(express, express.workbook_data, {})
        self.assertEqual(values["internal_nexpose"], {})
        self.assertTrue(logger.error.called)
        self.assertNotIn(BUILD_MARKER, json.dumps([str(call) for call in logger.mock_calls]))

    def test_other_files_under_the_same_key_or_record_map_stay(self):
        data = {
            "option_upload": csv_upload("HQ_Sample-Selection.csv", "IP,Bucket\n10.20.0.5,Required\n"),
            "option": "internal.nexpose",
            "upload_key": "sample_selection",
            "scope": "HQ",
        }
        self.assertEqual(self.client_auth.post(self.url, data).status_code, 200)
        project = Project.objects.get(pk=self.project.pk)
        artifacts = dict(project.data_artifacts)
        artifacts["virt_backup"] = {
            "inventory": [{"Host": "esx-inventory"}],
            "vsphere_audit": [{"Host": VSPHERE_MARKER}],
        }
        records = json.loads(json.dumps(artifacts.get("option_upload_files") or {}))
        records["internal.virt_backup"] = {
            "inventory": {"file_name": "inventory.csv", "rows": 1, "upload_id": "u-inv"},
            "vsphere_audit": {"file_name": "audit.csv", "rows": 1, "upload_id": "u-audit"},
        }
        artifacts["option_upload_files"] = records
        Project.objects.filter(pk=project.pk).update(data_artifacts=artifacts)
        before = json.dumps(Project.objects.get(pk=project.pk).data_artifacts, sort_keys=True)

        express = self.rescope("express")
        text, project_data, _report = serialized(express)
        self.assertNotIn(VSPHERE_MARKER, text)
        reported = project_data["data_artifacts"]
        self.assertEqual(reported["virt_backup"], {"inventory": [{"Host": "esx-inventory"}]})
        self.assertEqual(list(reported["option_upload_files"]["internal.virt_backup"]), ["inventory"])
        # The sample's file shares the scan's record map with the build selection, and stays.
        self.assertEqual(list(reported["option_upload_files"]["internal.nexpose"]), ["sample_selection"])
        self.assertIn("internal_sample_selection", reported)
        # Nothing stored changed, in the database or on the instance the serializer read.
        self.assertEqual(json.dumps(express.data_artifacts, sort_keys=True), before)
        self.assertEqual(json.dumps(Project.objects.get(pk=project.pk).data_artifacts, sort_keys=True), before)

    def test_the_analyst_page_keeps_every_file(self):
        self.rescope("express")
        response = self.client_auth.get(self.url)
        self.assertEqual(response.status_code, 200)
        # The page is sent the records of the files, not their rows, whatever the scope.
        records = response.json()["data_artifacts"]["option_upload_files"]["internal.nexpose"]
        self.assertIn("build_selection", records)
        self.assertIn("full_summary", records)

    def test_the_samples_tags_of_an_option_out_of_scope_are_not_reported(self):
        data = {
            "option_upload": csv_upload("HQ_Sample-Selection.csv", "IP,Bucket\n10.20.0.5,Required\n"),
            "option": "internal.nexpose",
            "upload_key": "sample_selection",
            "scope": "HQ",
        }
        self.assertEqual(self.client_auth.post(self.url, data).status_code, 200)
        project = Project.objects.get(pk=self.project.pk)
        workbook = json.loads(json.dumps(project.workbook_data))
        workbook["internal_nexpose"]["top_hosts"] = [{"host": "10.20.0.5", "bucket": "Required"}]
        artifacts = dict(project.data_artifacts, internal_nexpose_metrics={"top_hosts": [{"host": "10.20.0.5"}]})
        Project.objects.filter(pk=project.pk).update(workbook_data=workbook, data_artifacts=artifacts)
        in_scope = serialized(Project.objects.get(pk=project.pk))[1]
        tagged = in_scope["data_artifacts"]["internal_nexpose_metrics"]["top_hosts"][0]
        self.assertEqual(tagged["bucket"], "required")

        removed = self.rescope("comprehensive", removed=INTERNAL_ITEMS)
        _text, *parts = serialized(removed)
        for project_data in parts:
            self.assertIsNone(project_data["workbook_data"]["internal_nexpose"]["top_hosts"][0]["bucket"])
            metrics = project_data["data_artifacts"]["internal_nexpose_metrics"]["top_hosts"][0]
            self.assertIsNone(metrics.get("bucket"))
            self.assertNotIn("internal_sample_selection", project_data["data_artifacts"])

    def test_a_walkthrough_out_of_scope_reports_none_of_its_surveys(self):
        project = wireless_project(facilities=1, wifi_sites=1)
        url = workbook_url(project)
        payload = {"areas": {"wireless": {"facilities": [{"name": "HQ", "open_count_typed": 4}]}}}
        response = self.client_auth.post(url, json.dumps(payload), content_type="application/json")
        self.assertEqual(response.status_code, 200, response.content)
        data = {"wireless_xlsx": SimpleUploadedFile("HQ.xlsx", survey_bytes(open_rows=1)), "facility": "HQ"}
        self.assertEqual(self.client_auth.post(url, data).status_code, 200)
        self.assertEqual(
            serialized(Project.objects.get(pk=project.pk))[1]["workbook_data"]["wireless"]["open_count"], 1
        )

        scoping = json.loads(json.dumps(Project.objects.get(pk=project.pk).scoping))
        scoping["wireless"] = dict(scoping.get("wireless") or {}, walkthru=False, segmentation=False)
        Project.objects.filter(pk=project.pk).update(scoping=scoping)
        _text, *parts = serialized(Project.objects.get(pk=project.pk))
        for project_data in parts:
            artifacts = project_data["data_artifacts"]
            for key in ("wireless_survey", "wireless_data_files", "wireless_data_file_name"):
                self.assertNotIn(key, artifacts)
            row = project_data["workbook_data"]["wireless"]["facilities"][0]
            self.assertEqual((row["open_count"], row["survey_file"]), (4, ""))
        self.assertTrue(Project.objects.get(pk=project.pk).data_artifacts.get("wireless_survey"))

    def test_a_project_scoped_by_tier_is_unchanged(self):
        project = ProjectFactory()
        self.assertFalse(project.is_ca_model)
        workbook = {"internal_nexpose": {"full_scan": {"builds": 7}}}
        artifacts = {"internal_full_selection": {"selection": {"HQ": [{"Hostname": BUILD_MARKER}]}}}
        values, held = report_scope.report_projection(project, workbook, artifacts)
        self.assertIs(values, workbook)
        self.assertIs(held, artifacts)


# ---------------------------------------------------------------------------
# CW-CC-06-R1: counts stored by earlier rules are worked out again wherever they are read
# ---------------------------------------------------------------------------


class StoredFullScanTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = logged_in(self.user)
        self.project = ca_project()
        self.url = workbook_url(self.project)
        for upload_key, name, text in (
            ("build_selection", "HQ_Build-Selection.csv", BUILD_ROWS),
            ("full_summary", "HQ_Full-Summary.txt", FULL_SUMMARY),
        ):
            data = {
                "option_upload": csv_upload(name, text),
                "option": "internal.nexpose",
                "upload_key": upload_key,
                "scope": "HQ",
            }
            self.assertEqual(self.client_auth.post(self.url, data).status_code, 200)

    def store_as_earlier_rules_did(self, invalid_row=True):
        """Counts an earlier version stored, and (``invalid_row``) a row the upload refuses now."""

        project = Project.objects.get(pk=self.project.pk)
        artifacts = json.loads(json.dumps(project.data_artifacts))
        rows = artifacts["internal_full_selection"]["selection"]["HQ"]
        self.assertIsInstance(rows, list)
        if invalid_row:
            rows.append({"Build": "Clinical", "IP": "", "Hostname": "ws99", "Basis": "Selected", "InPool": "Yes"})
        workbook = json.loads(json.dumps(project.workbook_data))
        workbook["internal_nexpose"]["full_scan"] = dict(
            workbook["internal_nexpose"]["full_scan"], builds=99, workstations_selected=50, sites=[]
        )
        workbook["internal_nexpose"]["warnings"] = ["A warning of its own."]
        Project.objects.filter(pk=project.pk).update(data_artifacts=artifacts, workbook_data=workbook)
        return Project.objects.get(pk=project.pk)

    def read_everywhere(self, project):
        page = self.client_auth.get(reverse("rolodex:project_detail", kwargs={"pk": project.pk}))
        self.assertEqual(page.status_code, 200)
        answer = self.client_auth.get(self.url).json()
        _text, project_data, report_data = serialized(project)
        return {
            "page": page.context["workbook_data_json"]["internal_nexpose"],
            "answer": answer["workbook_data"]["internal_nexpose"],
            "report": project_data["workbook_data"]["internal_nexpose"],
            "report data": report_data["workbook_data"]["internal_nexpose"],
        }

    def test_counts_from_rows_refused_now_are_withheld_and_said_to_be(self):
        project = self.store_as_earlier_rules_did()
        coverage = build_ca_report_context(project)["internal_coverage"]
        self.assertIsNone(coverage["full_scan"])
        self.assertEqual(coverage["full_scan_text"], "")
        # The summary's figures do not rest on the rows, and stand.
        self.assertEqual(coverage["hosts_discovered"], 120)
        read = self.read_everywhere(project)
        for reader, area in read.items():
            with self.subTest(reader=reader):
                self.assertIsNone(area["full_scan"]["builds"])
                self.assertIsNone(area["full_scan"]["workstations_selected"])
                self.assertEqual(area["full_scan"]["hosts_discovered"], 120)
                self.assertTrue(area["full_scan"]["sites"][0]["invalid"])
        for reader in ("page", "answer"):
            warnings = read[reader]["warnings"]
            self.assertIn("A warning of its own.", warnings)
            self.assertTrue([w for w in warnings if w.startswith(internal_scan.FULL_SCAN_WARNING_PREFIX)])
        # The rows are kept, the refused one with them.
        stored = Project.objects.get(pk=project.pk).data_artifacts["internal_full_selection"]["selection"]["HQ"]
        self.assertEqual(stored[-1]["Hostname"], "ws99")

    def test_counts_an_earlier_version_stored_are_not_shown(self):
        project = self.store_as_earlier_rules_did(invalid_row=False)
        coverage = build_ca_report_context(project)["internal_coverage"]
        self.assertEqual(coverage["full_scan"]["builds"], 2)
        for reader, area in self.read_everywhere(project).items():
            with self.subTest(reader=reader):
                self.assertEqual(area["full_scan"]["builds"], 2)
                self.assertNotIn(99, [area["full_scan"].get(key) for key in internal_scan.FULL_SCAN_COUNT_KEYS])

    def test_a_selection_that_cannot_be_read_again_is_withheld_with_a_warning(self):
        project = self.store_as_earlier_rules_did(invalid_row=False)
        with mock.patch.object(
            internal_scan, "build_full_scan", side_effect=RuntimeError(BUILD_MARKER)
        ), mock.patch.object(internal_scan, "logger") as logger:
            values = internal_scan.read_full_scan(
                project.workbook_data["internal_nexpose"],
                project.data_artifacts,
                build_scoring_context(project, {}, {}),
            )
        self.assertEqual(values["full_scan"], internal_scan.empty_full_scan())
        self.assertIn(internal_scan.FULL_SCAN_UNREAD_WARNING, values["warnings"])
        self.assertNotIn(BUILD_MARKER, json.dumps([str(call) for call in logger.mock_calls]))


class SampleTagTests(SimpleTestCase):
    def test_a_tag_left_by_a_selection_that_is_gone_is_cleared(self):
        area = {"top_hosts": [{"host": "10.0.0.1", "bucket": "Random"}], "host_counts": [{"host": "10.0.0.2"}]}
        self.assertEqual(
            internal_scan.late_derive(area, {}, {}), {"top_hosts": [{"host": "10.0.0.1", "bucket": None}]}
        )
        self.assertEqual(internal_scan.late_derive({"top_hosts": [{"host": "10.0.0.1"}]}, {}, {}), {})


# ---------------------------------------------------------------------------
# CW-CC-04-R1: each facility row keeps its own answers; a blank the page showed is a blank
# ---------------------------------------------------------------------------


class RowIdentityCardTests(SimpleTestCase):
    def normalize(self, posted, stored, rogue_validation=True):
        return option_cards.normalize_card_payload(
            wireless_extra.WIRELESS_WALKTHRU, {"facilities": posted}, stored, legacy_context(rogue_validation)
        )["facilities"]

    def drawn(self, stored, rogue_validation=True):
        """What the page posts back unchanged: every field it drew, with each row's identity."""

        sections = option_cards.filtered_sections(wireless_extra.WIRELESS_WALKTHRU, legacy_context(rogue_validation))
        fields = next(s for s in sections if s.get("path") == "facilities")["fields"]
        rows = wireless_extra.adapt_stored_area(stored)["facilities"]
        return [dict({f["path"]: row.get(f["path"]) for f in fields}, row_id=row["row_id"]) for row in rows]

    def test_a_deliberate_clear_on_the_first_save_is_kept(self):
        stored = {"facilities": [dict(row) for row in LEGACY_ROWS], "rogue_not_windows_dhcp": True}
        posted = self.drawn(stored)
        self.assertEqual([row["rogue_not_windows_dhcp"] for row in posted], [True, True])
        posted[0]["open_count_typed"] = None
        for row in posted:
            row["rogue_not_windows_dhcp"] = False
        saved = self.normalize(posted, stored)
        self.assertIsNone(saved[0]["open_count_typed"])
        self.assertEqual(saved[0]["psk_count_typed"], 2)
        self.assertEqual([row["rogue_not_windows_dhcp"] for row in saved], [False, False])
        self.assertEqual([row["row_id"] for row in saved], [row["row_id"] for row in posted])

    def test_a_row_added_where_one_was_removed_takes_nothing(self):
        stored = {
            "facilities": [
                {"name": "HQ", "rogue_not_windows_dhcp": True, "open_count_typed": 4, "row_id": "r-hq"},
                {"name": "Annex", "open_count_typed": 1, "row_id": "r-annex"},
            ]
        }
        posted = [{"name": "Clinic", "row_id": None}, {"name": "Annex", "open_count_typed": 1, "row_id": "r-annex"}]
        saved = self.normalize(posted, stored, rogue_validation=False)
        self.assertNotIn("rogue_not_windows_dhcp", saved[0])
        self.assertIsNone(saved[0]["open_count_typed"])
        self.assertNotIn(saved[0]["row_id"], ("r-hq", "r-annex"))
        self.assertEqual(saved[1]["row_id"], "r-annex")
        # Without the identity key the rows are a page's from before: refused, not matched by name.
        with self.assertRaises(option_cards.CardConflictError):
            self.normalize([{"name": "Clinic"}, {"name": "Annex", "open_count_typed": 1}], stored)

    def test_a_rename_or_a_reorder_keeps_each_rows_own_answers(self):
        stored = {
            "facilities": [
                {"name": "HQ", "rogue_not_windows_dhcp": True, "open_count_typed": 4, "row_id": "r-hq"},
                {"name": "Annex", "rogue_not_windows_dhcp": False, "open_count_typed": 1, "row_id": "r-annex"},
            ]
        }
        posted = [{"name": "Annex", "row_id": "r-annex"}, {"name": "Head Office", "row_id": "r-hq"}]
        saved = self.normalize(posted, stored, rogue_validation=False)
        self.assertEqual([row["name"] for row in saved], ["Annex", "Head Office"])
        self.assertEqual([row["rogue_not_windows_dhcp"] for row in saved], [False, True])
        self.assertEqual([row["open_count_typed"] for row in saved], [1, 4])

    def test_an_identity_the_server_did_not_issue_is_not_kept(self):
        stored = {"facilities": [{"name": "HQ", "open_count_typed": 4, "row_id": "r-hq"}]}
        posted = [
            {"name": "HQ", "row_id": "r-hq"},
            {"name": "Clinic", "row_id": "r-hq"},
            {"name": "South", "row_id": "made-up"},
            {"name": "North", "row_id": "../../x"},
        ]
        saved = self.normalize(posted, stored)
        self.assertEqual(saved[0]["row_id"], "r-hq")
        self.assertEqual(saved[0]["open_count_typed"], 4)
        self.assertEqual(len({row["row_id"] for row in saved}), 4)
        self.assertFalse({"made-up", "../../x"} & {row["row_id"] for row in saved})
        self.assertEqual([row["open_count_typed"] for row in saved[1:]], [None, None, None])

    def test_a_zero_and_a_case_only_rename_are_kept(self):
        stored = {"facilities": [{"name": "HQ", "open_count_typed": 0, "psk_count_typed": 3, "row_id": "r-hq"}]}
        saved = self.normalize([{"name": "hq", "row_id": "r-hq"}], stored)
        self.assertEqual(saved[0]["name"], "hq")
        self.assertEqual(saved[0]["open_count_typed"], 0)
        self.assertEqual(saved[0]["psk_count_typed"], 3)
        self.assertEqual(saved[0]["row_id"], "r-hq")

    def test_each_read_gives_a_stored_row_the_same_identity(self):
        stored = {"facilities": [dict(row) for row in LEGACY_ROWS]}
        first = [row["row_id"] for row in wireless_extra.adapt_stored_area(stored)["facilities"]]
        again = [
            row["row_id"] for row in wireless_extra.adapt_stored_area(json.loads(json.dumps(stored)))["facilities"]
        ]
        self.assertEqual(first, again)
        self.assertEqual(len(set(first)), 2)
        rows, _project = wireless_extra.facility_values(stored, {}, legacy_context())
        self.assertEqual([row["row_id"] for row in rows], first)
        self.assertNotIn("row_id", stored["facilities"][0])

    def test_a_list_without_identities_takes_nothing_by_place(self):
        section = {"type": "list", "path": "rows", "fields": [{"path": "a", "type": "number"}]}
        self.assertEqual(option_cards._normalize_list(section, [{"b": 1}], [{"a": 5}]), [])
        self.assertEqual(option_cards._normalize_list(section, [{"a": 2}], [{"a": 5}]), [{"a": 2}])


class RowIdentityViewTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = logged_in(self.user)
        self.project = wireless_project(facilities=2, wifi_sites=2)
        self.url = workbook_url(self.project)
        self.dhcp = option_flag(build_scoring_context(self.project, {}, {}), "wireless.walkthru", "rogue_validation")

    def post_json(self, payload):
        return self.client_auth.post(self.url, json.dumps(payload), content_type="application/json")

    def store_legacy(self):
        workbook = dict(self.project.workbook_data or {})
        workbook["wireless"] = dict(
            workbook.get("wireless") or {}, facilities=[dict(row) for row in LEGACY_ROWS], rogue_not_windows_dhcp=True
        )
        Project.objects.filter(pk=self.project.pk).update(workbook_data=workbook)

    def page_rows(self):
        page = self.client_auth.get(reverse("rolodex:project_detail", kwargs={"pk": self.project.pk}))
        self.assertEqual(page.status_code, 200)
        return page.context["workbook_data_json"]["wireless"]["facilities"]

    def stored_rows(self):
        return Project.objects.get(pk=self.project.pk).workbook_data["wireless"]["facilities"]

    def test_the_page_the_answers_and_the_rebuild_agree_on_each_row(self):
        self.store_legacy()
        shown = self.page_rows()
        ids = [row["row_id"] for row in shown]
        self.assertEqual(len(set(ids)), 2)
        answered = self.client_auth.get(self.url).json()["workbook_data"]["wireless"]["facilities"]
        self.assertEqual([row["row_id"] for row in answered], ids)
        self.assertEqual([answered[0][f"{key}_typed"] for key in COUNT_KEYS], [6, 2, 0, 1])

        posted = [{"row_id": row["row_id"], "name": row["name"], "address": row["address"]} for row in shown]
        response = self.post_json({"areas": {"wireless": {"facilities": posted}}})
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual([row["row_id"] for row in response.json()["workbook_data"]["wireless"]["facilities"]], ids)
        self.assertEqual([row["row_id"] for row in self.stored_rows()], ids)
        Project.objects.get(pk=self.project.pk).rebuild_data_artifacts(changed_file_ids=set())
        self.assertEqual([row["row_id"] for row in self.stored_rows()], ids)
        self.assertEqual([row["row_id"] for row in self.page_rows()], ids)

    def test_a_clear_made_on_the_first_save_from_the_page_is_kept(self):
        self.store_legacy()
        shown = self.page_rows()
        posted = []
        for row in shown:
            entry = {"row_id": row["row_id"], "name": row["name"], "address": row["address"]}
            entry.update({f"{key}_typed": row[f"{key}_typed"] for key in COUNT_KEYS})
            if self.dhcp:
                entry["rogue_not_windows_dhcp"] = False
            posted.append(entry)
        posted[0]["open_count_typed"] = None
        response = self.post_json({"areas": {"wireless": {"facilities": posted}}})
        self.assertEqual(response.status_code, 200, response.content)
        rows = self.stored_rows()
        self.assertIsNone(rows[0]["open_count_typed"])
        self.assertEqual(rows[0]["psk_count_typed"], 2)
        if self.dhcp:
            self.assertEqual([row["rogue_not_windows_dhcp"] for row in rows], [False, False])

    def test_add_remove_and_rename_follow_each_row(self):
        response = self.post_json(
            {"areas": {"wireless": {"facilities": [{"name": "HQ", "open_count_typed": 6}, {"name": "Annex"}]}}}
        )
        self.assertEqual(response.status_code, 200, response.content)
        hq, annex = self.page_rows()
        # HQ removed, a facility added in its place, Annex renamed.
        posted = [{"name": "Clinic", "row_id": None}, {"row_id": annex["row_id"], "name": "Annex Two"}]
        response = self.post_json({"areas": {"wireless": {"facilities": posted}}})
        self.assertEqual(response.status_code, 200, response.content)
        clinic, renamed = self.stored_rows()
        self.assertEqual(renamed["row_id"], annex["row_id"])
        self.assertIsNone(clinic["open_count_typed"])
        self.assertNotIn(clinic["row_id"], (hq["row_id"], annex["row_id"]))
        # HQ's count went with HQ: re-adding it starts empty.
        response = self.post_json(
            {
                "areas": {
                    "wireless": {
                        "facilities": [
                            {"row_id": clinic["row_id"], "name": "Clinic"},
                            {"row_id": renamed["row_id"], "name": "Annex Two"},
                            {"name": "HQ", "row_id": None},
                        ]
                    }
                }
            }
        )
        self.assertEqual(response.status_code, 200, response.content)
        self.assertIsNone(self.stored_rows()[2]["open_count_typed"])


# ---------------------------------------------------------------------------
# CW-CC-02-R1: a retired file is deleted by its record, from any process, and only it
# ---------------------------------------------------------------------------


LEGACY_NAME = "project_data/legacy-original.xlsx"


class RetirementFixture(TransactionTestCase):
    """Real transactions, so a failed request rolls back as it does in production (ATOMIC_REQUESTS).

    A project with two facilities whose HQ survey is held at a name from before files were staged
    (``LEGACY_NAME``, in the shared upload folder). No tests of its own.
    """

    def setUp(self):
        self.media = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.media, ignore_errors=True)
        override = override_settings(MEDIA_ROOT=self.media)
        override.enable()
        self.addCleanup(override.disable)
        self.addCleanup(artifact_storage._state.__dict__.clear)
        self.user = MgrFactory(password=PASSWORD)
        self.client_auth = logged_in(self.user)
        self.failing_client = Client(raise_request_exception=False)
        self.assertTrue(self.failing_client.login(username=self.user.username, password=PASSWORD))
        self.project = wireless_project(facilities=2, wifi_sites=2)
        self.url = workbook_url(self.project)
        response = self.post_json({"areas": {"wireless": {"facilities": [{"name": "HQ"}, {"name": "Annex"}]}}})
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(self.upload("HQ", open_rows=1).status_code, 200)
        # As uploaded before files were staged: in the shared upload folder.
        row = self.hq_row()
        staged = row.file.name
        with default_storage.open(staged, "rb") as handle:
            self.legacy_bytes = handle.read()
        self.legacy = default_storage.save(LEGACY_NAME, ContentFile(self.legacy_bytes))
        ProjectDataFile.objects.filter(pk=row.pk).update(file=self.legacy)
        default_storage.delete(staged)

    def post_json(self, payload, client=None):
        return (client or self.client_auth).post(self.url, json.dumps(payload), content_type="application/json")

    def upload(self, facility, client=None, **counts):
        data = {"wireless_xlsx": SimpleUploadedFile(f"{facility}.xlsx", survey_bytes(**counts)), "facility": facility}
        return (client or self.client_auth).post(self.url, data)

    def hq_row(self):
        return ProjectDataFile.objects.get(
            project=self.project,
            requirement_slug=WIRELESS_DATA_REQUIREMENT_SLUG,
            requirement_context=wireless_extra.survey_context("HQ"),
        )

    def restart(self):
        """A new process: nothing of the request is remembered."""

        artifact_storage._state.__dict__.clear()

    def assert_left_for_later(self, error):
        self.assertTrue(default_storage.exists(self.legacy))
        record = RetiredSourceFile.objects.get(name=self.legacy)
        self.assertEqual((record.project_id, record.attempts, record.last_error), (self.project.pk, 1, error))
        replacement = self.hq_row().file.name
        self.assertNotEqual(replacement, self.legacy)
        return replacement


class RetirementRecordTests(RetirementFixture):
    def test_a_file_storage_could_not_delete_is_deleted_by_a_later_process(self):
        with mock.patch.object(FileSystemStorage, "delete", side_effect=OSError("read only")):
            response = self.upload("HQ", open_rows=0, psk_rows=1)
        self.assertEqual(response.status_code, 200, response.content)
        replacement = self.assert_left_for_later("OSError")
        self.restart()
        self.assertEqual(artifact_storage.retry_retired()[artifact_storage.DELETED], 1)
        self.assertFalse(default_storage.exists(self.legacy))
        self.assertTrue(default_storage.exists(replacement))
        self.assertFalse(RetiredSourceFile.objects.exists())

    def test_a_reference_check_that_fails_is_tried_again(self):
        with mock.patch.object(artifact_storage, "_referenced", side_effect=RuntimeError("database gone")):
            response = self.upload("HQ", open_rows=0)
        self.assertEqual(response.status_code, 200, response.content)
        replacement = self.assert_left_for_later("RuntimeError")
        self.restart()
        # The next settle of the project tries again: here, the one after the other facility's file goes.
        self.assertEqual(self.upload("Annex", open_rows=2).status_code, 200)
        self.assertTrue(default_storage.exists(self.legacy), "an upload that retires nothing settles nothing")
        response = self.post_json({"remove_wireless_walkthru": True, "facility": "Annex"})
        self.assertEqual(response.status_code, 200, response.content)
        self.assertFalse(default_storage.exists(self.legacy))
        self.assertTrue(default_storage.exists(replacement))
        self.assertFalse(RetiredSourceFile.objects.exists())

    def test_a_request_rolled_back_writes_no_record_and_deletes_nothing(self):
        with mock.patch.object(Project, "rebuild_data_artifacts", side_effect=RuntimeError("stopped")):
            response = self.upload("HQ", client=self.failing_client, open_rows=0)
        self.assertEqual(response.status_code, 500)
        self.assertFalse(RetiredSourceFile.objects.exists())
        self.assertEqual(self.hq_row().file.name, self.legacy)
        self.assertTrue(default_storage.exists(self.legacy))
        self.assertEqual(artifact_storage.retry_retired(), {})
        self.assertTrue(default_storage.exists(self.legacy))

    def test_a_file_another_row_names_is_kept(self):
        other = wireless_project()
        ProjectDataFile.objects.bulk_create([ProjectDataFile(project=other, file=self.legacy)])
        self.assertEqual(self.upload("HQ", open_rows=0).status_code, 200)
        self.assertTrue(default_storage.exists(self.legacy))
        self.assertFalse(RetiredSourceFile.objects.exists())

    def test_a_file_already_gone_counts_as_deleted(self):
        RetiredSourceFile.objects.create(project=self.project, name="project_data/gone.xlsx", sha256="0" * 64)
        self.assertEqual(artifact_storage.retry_retired()[artifact_storage.GONE], 1)
        self.assertEqual(artifact_storage.retry_retired(), {})
        self.assertFalse(RetiredSourceFile.objects.exists())

    def test_a_file_found_at_the_name_with_another_size_or_content_is_kept(self):
        # A name no row names (HQ's row still names ``self.legacy``: that file is the row's).
        # One file each: two records of one name decide together (review CW-CC-02-R4).
        found = default_storage.save("project_data/found-later.xlsx", ContentFile(self.legacy_bytes))
        found_too = default_storage.save("project_data/found-later-too.xlsx", ContentFile(self.legacy_bytes))
        digest = hashlib.sha256(self.legacy_bytes).hexdigest()
        RetiredSourceFile.objects.create(project=self.project, name=found, byte_size=1, sha256=digest)
        RetiredSourceFile.objects.create(
            project=self.project,
            name=found_too,
            byte_size=len(self.legacy_bytes),
            sha256=hashlib.sha256(b"other bytes").hexdigest(),
        )
        self.assertEqual(artifact_storage.retry_retired()[artifact_storage.DIFFERENT], 2)
        self.assertTrue(default_storage.exists(found))
        self.assertTrue(default_storage.exists(found_too))
        # Held, not closed: the records keep every cleanup from the file (review CW-CC-02-R3).
        self.assertEqual(
            set(RetiredSourceFile.objects.values_list("state", "last_error")),
            {(RetiredSourceFile.HELD, artifact_storage.ANOTHER_FILE)},
        )
        RetiredSourceFile.objects.create(project=self.project, name=self.legacy, sha256=digest)
        self.assertEqual(artifact_storage.retry_retired()[artifact_storage.IN_USE], 1)
        self.assertTrue(default_storage.exists(self.legacy))

    def test_another_projects_records_and_the_shared_folder_are_left_alone(self):
        other = wireless_project()
        theirs = default_storage.save("project_data/theirs.xlsx", ContentFile(b"theirs"))
        RetiredSourceFile.objects.create(project=other, name=theirs, byte_size=6)
        unnamed = default_storage.save("project_data/unnamed-old.xlsx", ContentFile(b"old"))
        old = timezone.now() - artifact_storage.ORPHAN_GRACE - timedelta(hours=1)
        os.utime(os.path.join(self.media, unnamed), (old.timestamp(), old.timestamp()))
        self.assertEqual(self.upload("HQ", open_rows=0).status_code, 200)
        self.assertFalse(default_storage.exists(self.legacy))
        self.assertTrue(default_storage.exists(theirs))
        self.assertTrue(RetiredSourceFile.objects.filter(project=other).exists())
        self.assertTrue(default_storage.exists(unnamed))

    def test_settles_stop_at_the_limit_and_the_command_tries_any_record(self):
        name = default_storage.save("project_data/stubborn.xlsx", ContentFile(b"stubborn"))
        RetiredSourceFile.objects.create(
            project=self.project,
            name=name,
            byte_size=8,
            sha256=hashlib.sha256(b"stubborn").hexdigest(),
            attempts=artifact_storage.RETIRE_ATTEMPTS,
            last_error="OSError",
        )
        self.assertEqual(artifact_storage.retry_retired([self.project.pk]), {})
        self.assertTrue(default_storage.exists(name))
        out = io.StringIO()
        call_command("retry_retired_uploads", stdout=out)
        self.assertIn("deleted: 1", out.getvalue())
        self.assertIn("left: 0", out.getvalue())
        self.assertNotIn("stubborn", out.getvalue())
        self.assertFalse(default_storage.exists(name))

    def test_the_command_names_what_is_left_by_record_only(self):
        with mock.patch.object(FileSystemStorage, "delete", side_effect=OSError("read only")):
            self.assertEqual(self.upload("HQ", open_rows=0).status_code, 200)
            out = io.StringIO()
            call_command("retry_retired_uploads", stdout=out)
        record = RetiredSourceFile.objects.get()
        self.assertEqual(record.attempts, 2)
        self.assertIn(f"record {record.pk}: 2 failed attempts, last OSError", out.getvalue())
        self.assertNotIn("legacy-original", out.getvalue())

    def test_failures_are_logged_without_the_file_name(self):
        with mock.patch.object(FileSystemStorage, "delete", side_effect=OSError(LEGACY_NAME)), mock.patch.object(
            artifact_storage, "logger"
        ) as logger:
            self.assertEqual(self.upload("HQ", open_rows=0).status_code, 200)
        self.assertTrue(logger.warning.called)
        self.assertNotIn("legacy-original", json.dumps([str(call) for call in logger.mock_calls]))
