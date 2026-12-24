"""Tests for the third review of the collection additions (CW-CC-02-R2, CW-CC-03-R2, CW-CC-04-R2, CW-CC-06-R2).

Every value here is made up.
"""

# Standard Libraries
import copy
import hashlib
import io
import json
import os
import shutil
import subprocess
import tempfile
from datetime import timedelta
from types import SimpleNamespace
from unittest import mock, skipUnless

# Django Imports
from django.core.files.base import ContentFile
from django.core.files.storage import FileSystemStorage, default_storage
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.core.serializers.json import DjangoJSONEncoder
from django.test import SimpleTestCase, TestCase
from django.urls import reverse
from django.utils import timezone

# Ghostwriter Libraries
from ghostwriter.factories import MgrFactory
from ghostwriter.reporting.supplemental_export import SupplementalDocumentBuilder
from ghostwriter.rolodex import artifact_storage, option_cards
from ghostwriter.rolodex.ca_report_context import build_ca_report_context
from ghostwriter.rolodex.constants import WIRELESS_DATA_FILE_NAME_KEY
from ghostwriter.rolodex.models import Project, ProjectDataFile, RetiredSourceFile
from ghostwriter.rolodex.scoring import internal_scan, wireless_extra
from ghostwriter.rolodex.scoring.context import build_scoring_context, option_flag
from ghostwriter.rolodex.tests import test_ad_comparison as ad_tests
from ghostwriter.rolodex.tests.test_collection_remediation import (
    BUILD_ROWS,
    COUNT_KEYS,
    FULL_SUMMARY,
    PASSWORD,
    csv_upload,
    legacy_context,
    logged_in,
    workbook_url,
)
from ghostwriter.rolodex.tests.test_collection_remediation_r1 import (
    BUILD_MARKER,
    INTERNAL_ITEMS,
    LEGACY_NAME,
    RetirementFixture,
    serialized,
)
from ghostwriter.rolodex.tests.test_scoring_registry import ca_project
from ghostwriter.rolodex.tests.test_wireless_facilities import ca_project as wireless_project
from ghostwriter.rolodex.tests.test_wireless_facilities import page_rows, survey_bytes
from ghostwriter.rolodex.workbook import WIRELESS_DATA_REQUIREMENT_SLUG

FACILITY_MARKER = "RETIRED_FACILITY_MARKER.xlsx"
CARD_SCRIPT = os.path.join(os.path.dirname(__file__), "js", "facility_card_payload.js")
SURVEY_KEYS = (wireless_extra.SURVEY_KEY, wireless_extra.SURVEY_FILES_KEY, WIRELESS_DATA_FILE_NAME_KEY)


def report_parts(project):
    """The serialized text and the project parts of a project's and a report's serializers."""

    text, full, report = serialized(Project.objects.get(pk=project.pk))
    return text, (full, report)


def delivered_surveys(project):
    """The survey workbooks the client's ZIP holds: their names and bytes."""

    builder = SupplementalDocumentBuilder(Project.objects.get(pk=project.pk))
    return [(name, content) for name, content in builder.build() if "Wireless Findings" in name]


# ---------------------------------------------------------------------------
# CW-CC-03-R2: a report reads the survey workbooks of the facilities listed now
# ---------------------------------------------------------------------------


class ReportFacilityTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = logged_in(self.user)
        self.project = wireless_project(facilities=2, wifi_sites=2)
        self.url = workbook_url(self.project)
        self.name_facilities({"name": "HQ"}, {"name": "Annex"})
        self.hq_bytes = survey_bytes(open_rows=1, psk_rows=0, rogue_rows=0)
        self.annex_bytes = survey_bytes(open_rows=99, psk_rows=0, rogue_rows=0)
        self.upload("HQ", "HQ.xlsx", self.hq_bytes)
        self.upload("Annex", FACILITY_MARKER, self.annex_bytes)

    def post_json(self, payload):
        return self.client_auth.post(self.url, json.dumps(payload), content_type="application/json")

    def name_facilities(self, *rows):
        response = self.post_json({"areas": {"wireless": {"facilities": page_rows(self.project, rows)}}})
        self.assertEqual(response.status_code, 200, response.content)

    def upload(self, facility, name, content):
        data = {"wireless_xlsx": SimpleUploadedFile(name, content), "facility": facility}
        self.assertEqual(self.client_auth.post(self.url, data).status_code, 200)

    def stored(self):
        return Project.objects.get(pk=self.project.pk)

    def assert_reports_only(self, facilities, open_count):
        """The report's survey keys, its values and the ZIP hold ``facilities`` (display names) and nothing else."""

        project = self.stored()
        before = copy.deepcopy(project.data_artifacts)
        text, parts = report_parts(project)
        for part in parts:
            artifacts = part["data_artifacts"]
            survey = artifacts.get(wireless_extra.SURVEY_KEY) or {}
            self.assertEqual([entry["facility"] for entry in survey.values()], facilities)
            self.assertEqual(list(artifacts.get(wireless_extra.SURVEY_FILES_KEY) or {}), facilities)
            if facilities:
                self.assertEqual(artifacts[WIRELESS_DATA_FILE_NAME_KEY], survey[next(iter(survey))]["file_name"])
            else:
                self.assertFalse(set(SURVEY_KEYS) & set(artifacts))
            area = part["workbook_data"]["wireless"]
            self.assertEqual(area["open_count"], open_count)
            self.assertNotIn("no longer has", json.dumps(area.get("warnings") or []))
        if "Annex" not in facilities:
            self.assertNotIn(FACILITY_MARKER, text)
            self.assertNotIn('"annex"', text)
        delivered = delivered_surveys(project)
        self.assertEqual(len(delivered), len(facilities))
        if "Annex" not in facilities:
            self.assertNotIn(self.annex_bytes, [content for _name, content in delivered])
        # Nothing stored changes: the evidence stays with the project for the analyst.
        self.assertEqual(self.stored().data_artifacts, before)
        return delivered

    def test_a_removed_facility_reaches_no_report_input(self):
        self.assert_reports_only(["HQ", "Annex"], 100)
        self.name_facilities({"name": "HQ"})
        delivered = self.assert_reports_only(["HQ"], 1)
        self.assertEqual(delivered[0][1], self.hq_bytes)
        stored = self.stored().data_artifacts
        self.assertIn("annex", stored[wireless_extra.SURVEY_KEY])
        self.assertEqual(stored[wireless_extra.SURVEY_FILES_KEY]["Annex"], FACILITY_MARKER)
        # The analyst's card still says what is held for no listed facility.
        warnings = self.stored().workbook_data["wireless"]["warnings"]
        self.assertTrue([warning for warning in warnings if "Annex" in warning])

    def test_a_rename_a_case_only_edit_removing_all_and_restoring(self):
        rows = page_rows(self.project, [{"name": "HQ"}, {"name": "Annex"}])
        with self.subTest("rename"):
            self.name_facilities(rows[0], dict(rows[1], name="Annex West"))
            self.assert_reports_only(["HQ"], None)
        with self.subTest("case only"):
            self.name_facilities(dict(rows[0], name="hq"))
            self.assert_reports_only(["HQ"], 1)
        with self.subTest("none listed"):
            self.name_facilities()
            self.assert_reports_only([], None)
        with self.subTest("restored"):
            self.name_facilities({"name": "HQ"}, {"name": "Annex"})
            self.assert_reports_only(["HQ", "Annex"], 100)

    def test_the_walkthrough_out_of_scope_reports_no_survey(self):
        scoping = json.loads(json.dumps(self.project.scoping))
        scoping["wireless"] = dict(scoping.get("wireless") or {}, walkthru=False)
        Project.objects.filter(pk=self.project.pk).update(scoping=scoping)
        text, parts = report_parts(self.project)
        for part in parts:
            self.assertFalse(set(SURVEY_KEYS) & set(part["data_artifacts"]))
        self.assertNotIn(FACILITY_MARKER, text)
        self.assertEqual(delivered_surveys(self.project), [])

    def test_the_report_and_the_zip_take_the_same_facilities(self):
        self.name_facilities({"name": "Annex"}, {"name": "South"})
        _text, parts = report_parts(self.project)
        survey = parts[0]["data_artifacts"][wireless_extra.SURVEY_KEY]
        delivered = delivered_surveys(self.project)
        self.assertEqual(list(survey), ["annex"])
        self.assertEqual([content for _name, content in delivered], [self.annex_bytes])
        project = self.stored()
        listed = wireless_extra.listed_surveys(project.data_artifacts, project.workbook_data["wireless"])
        self.assertEqual(list(listed), list(survey))


def held_file(pk, name, facility=None):
    """A survey workbook row as the helpers read it: its number, its facility and its stored name."""

    context = wireless_extra.survey_context(facility) if facility else wireless_extra.SURVEY_CONTEXT
    file = SimpleNamespace(name=name, storage=FileSystemStorage(), field=SimpleNamespace(max_length=255))
    return SimpleNamespace(pk=pk, requirement_context=context, file=file)


class ReportSurveyKeyTests(SimpleTestCase):
    """The single-file key of the report's copy, on each kind of stored survey (reviews CW-CC-03-R2, -R3)."""

    def survey(self, *keys):
        return {
            key: {"facility": key.title(), "file_name": f"{key}.xlsx", "data_file_id": index}
            for index, key in enumerate(keys, start=1)
        }

    def files(self, *keys):
        return [
            held_file(index, f"project_data/staged/1/{index:012d}/{key}.xlsx", key.title())
            for index, key in enumerate(keys, start=1)
        ]

    def test_the_single_file_key_names_a_listed_facilitys_file_only(self):
        artifacts = {
            wireless_extra.SURVEY_KEY: self.survey("annex", "hq"),
            wireless_extra.SURVEY_FILES_KEY: {"Annex": "annex.xlsx", "Hq": "hq.xlsx"},
            WIRELESS_DATA_FILE_NAME_KEY: "annex.xlsx",
        }
        wireless_extra.report_survey(artifacts, {"facilities": [{"name": "HQ"}]}, self.files("annex", "hq"))
        self.assertEqual(list(artifacts[wireless_extra.SURVEY_KEY]), ["hq"])
        self.assertEqual(artifacts[wireless_extra.SURVEY_FILES_KEY], {"Hq": "hq.xlsx"})
        self.assertEqual(artifacts[WIRELESS_DATA_FILE_NAME_KEY], "hq.xlsx")

    def test_with_no_listed_facilitys_survey_no_key_names_a_file(self):
        artifacts = {
            wireless_extra.SURVEY_KEY: self.survey("annex"),
            wireless_extra.SURVEY_FILES_KEY: {"Annex": "annex.xlsx"},
            WIRELESS_DATA_FILE_NAME_KEY: "annex.xlsx",
        }
        for area in ({"facilities": [{"name": "HQ"}]}, {"facilities": []}, None):
            with self.subTest(area=area):
                kept = copy.deepcopy(artifacts)
                wireless_extra.report_survey(kept, area, self.files("annex"))
                self.assertFalse(set(SURVEY_KEYS) & set(kept))

    def test_a_survey_from_before_facilities_keeps_its_key_while_it_is_that_files_name(self):
        # One survey, uploaded before surveys were kept per facility: the project's, as the ZIP delivers it.
        area = {"facilities": [{"name": "HQ"}]}
        artifacts = {WIRELESS_DATA_FILE_NAME_KEY: "survey.xlsx"}
        wireless_extra.report_survey(artifacts, area, [held_file(5, "project_data/survey.xlsx")])
        self.assertEqual(artifacts, {WIRELESS_DATA_FILE_NAME_KEY: "survey.xlsx"})
        # Not the name of the file held, no file held, or only a facility's file: no name (review CW-CC-03-R3).
        for files in ([held_file(5, "project_data/other.xlsx")], [], [held_file(5, "project_data/survey.xlsx", "HQ")]):
            with self.subTest(files=files):
                artifacts = {WIRELESS_DATA_FILE_NAME_KEY: "survey.xlsx"}
                wireless_extra.report_survey(artifacts, area, files)
                self.assertEqual(artifacts, {})


class UnassignedSurveyTests(TestCase):
    """A survey from before beside per-facility surveys: delivered unnamed, never under a removed facility."""

    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def test_an_unassigned_survey_is_delivered_and_no_orphan_is_reported(self):
        client = logged_in(self.user)
        project = wireless_project(facilities=2, wifi_sites=2)
        url = workbook_url(project)
        rows = [{"name": "HQ"}, {"name": "Annex"}]
        payload = {"areas": {"wireless": {"facilities": rows}}}
        self.assertEqual(client.post(url, json.dumps(payload), content_type="application/json").status_code, 200)
        for facility, name in (("HQ", "HQ.xlsx"), ("Annex", FACILITY_MARKER)):
            data = {"wireless_xlsx": SimpleUploadedFile(name, survey_bytes()), "facility": facility}
            self.assertEqual(client.post(url, data).status_code, 200)
        unassigned = ProjectDataFile.objects.create(
            project=project,
            requirement_slug=WIRELESS_DATA_REQUIREMENT_SLUG,
            requirement_context=wireless_extra.SURVEY_CONTEXT,
            file=ContentFile(b"before", name="before.xlsx"),
        )
        payload = {"areas": {"wireless": {"facilities": page_rows(project, [{"name": "HQ"}])}}}
        self.assertEqual(client.post(url, json.dumps(payload), content_type="application/json").status_code, 200)
        text, parts = report_parts(project)
        self.assertNotIn(FACILITY_MARKER, text)
        for part in parts:
            self.assertEqual(part["data_artifacts"][WIRELESS_DATA_FILE_NAME_KEY], "HQ.xlsx")
        names = [name for name, _content in delivered_surveys(project)]
        self.assertEqual(len(names), 2)
        self.assertTrue(unassigned.file.name)


# ---------------------------------------------------------------------------
# CW-CC-04-R2: a save from a page that predates identities is refused; a new row is new
# ---------------------------------------------------------------------------

OLD_CLIENT_ROW = {
    "name": "HQ",
    "address": None,
    "open_count_typed": None,
    "psk_count_typed": None,
    "hidden_count_typed": None,
    "rogue_count_typed": None,
    "rogue_not_windows_dhcp": False,
}
LEGACY_HQ = {"name": "HQ", "address": "1 Example Way", "open_count": 6, "psk_count": 2, "hidden_count": 0}


class FacilitySaveContractTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = logged_in(self.user)
        self.project = wireless_project(facilities=1, wifi_sites=1)
        self.url = workbook_url(self.project)
        workbook = dict(self.project.workbook_data or {})
        workbook["wireless"] = dict(
            workbook.get("wireless") or {},
            facilities=[dict(LEGACY_HQ, rogue_count=1)],
            rogue_not_windows_dhcp=True,
        )
        Project.objects.filter(pk=self.project.pk).update(workbook_data=workbook)
        self.dhcp = option_flag(build_scoring_context(self.project, {}, {}), "wireless.walkthru", "rogue_validation")

    def post_json(self, payload):
        return self.client_auth.post(self.url, json.dumps(payload), content_type="application/json")

    def page(self):
        page = self.client_auth.get(reverse("rolodex:project_detail", kwargs={"pk": self.project.pk}))
        self.assertEqual(page.status_code, 200)
        return page.context

    def stored(self):
        return Project.objects.get(pk=self.project.pk)

    def snapshot(self):
        project = self.stored()
        return copy.deepcopy(project.workbook_data), copy.deepcopy(project.data_artifacts)

    def test_the_old_client_payload_is_refused_with_nothing_saved(self):
        before = self.snapshot()
        payload = {
            "areas": {
                "wireless": {"facilities": [OLD_CLIENT_ROW], "rogue_raised": [{"bssid": "AA:BB:CC:00:00:01"}]},
                "firewall": {"rules_total": 77},
            }
        }
        response = self.post_json(payload)
        self.assertEqual(response.status_code, 409, response.content)
        self.assertIn("Reload the page", response.json()["error"])
        self.assertEqual(response.json()["field"], "facilities")
        self.assertEqual(self.snapshot(), before)
        # What was stored still reads as it was typed.
        shown = self.page()["workbook_data_json"]["wireless"]["facilities"][0]
        self.assertEqual([shown[f"{key}_typed"] for key in COUNT_KEYS], [6, 2, 0, 1])
        if self.dhcp:
            self.assertTrue(shown["rogue_not_windows_dhcp"])

    def test_the_page_drawn_now_clears_and_keeps_a_zero(self):
        shown = self.page()["workbook_data_json"]["wireless"]["facilities"][0]
        entry = {"row_id": shown["row_id"], "name": "HQ", "address": shown["address"]}
        entry.update({f"{key}_typed": shown[f"{key}_typed"] for key in COUNT_KEYS})
        entry["open_count_typed"] = None
        if self.dhcp:
            entry["rogue_not_windows_dhcp"] = False
        response = self.post_json({"areas": {"wireless": {"facilities": [entry]}}})
        self.assertEqual(response.status_code, 200, response.content)
        row = self.stored().workbook_data["wireless"]["facilities"][0]
        self.assertEqual([row[f"{key}_typed"] for key in COUNT_KEYS], [None, 2, 0, 1])
        self.assertEqual(row["row_id"], shown["row_id"])
        if self.dhcp:
            self.assertFalse(row["rogue_not_windows_dhcp"])

    def test_a_second_row_of_a_listed_name_is_refused(self):
        shown = self.page()["workbook_data_json"]["wireless"]["facilities"][0]
        before = self.snapshot()
        posted = [{"row_id": shown["row_id"], "name": "HQ"}, {"row_id": None, "name": "hq"}]
        response = self.post_json({"areas": {"wireless": {"facilities": posted}}})
        self.assertEqual(response.status_code, 400, response.content)
        self.assertEqual(response.json()["field"], "facilities.name")
        self.assertEqual(self.snapshot(), before)

    def test_a_stale_identity_takes_nothing(self):
        shown = self.page()["workbook_data_json"]["wireless"]["facilities"][0]
        # Another page removed HQ and named a new facility.
        response = self.post_json({"areas": {"wireless": {"facilities": [{"row_id": None, "name": "Clinic"}]}}})
        self.assertEqual(response.status_code, 200, response.content)
        # This page still holds HQ, with the identity it was drawn with.
        stale = {"row_id": shown["row_id"], "name": "HQ"}
        clinic = self.stored().workbook_data["wireless"]["facilities"][0]
        posted = [{"row_id": clinic["row_id"], "name": "Clinic"}, stale]
        response = self.post_json({"areas": {"wireless": {"facilities": posted}}})
        self.assertEqual(response.status_code, 200, response.content)
        rows = self.stored().workbook_data["wireless"]["facilities"]
        self.assertEqual([row["name"] for row in rows], ["Clinic", "HQ"])
        self.assertEqual(rows[0]["row_id"], clinic["row_id"])
        self.assertNotIn(rows[1]["row_id"], (shown["row_id"], clinic["row_id"]))
        self.assertEqual([rows[1][f"{key}_typed"] for key in COUNT_KEYS], [None] * 4)

    @skipUnless(shutil.which("node"), "node is not installed")
    def test_the_card_script_and_the_save_treat_a_facility_added_again_as_new(self):
        context = self.page()
        card = context["option_cards_json"]["wireless.walkthru"]
        area = context["workbook_data_json"]["wireless"]
        old_id = area["facilities"][0]["row_id"]
        steps = [{"remove": 0}, {"add": {"name": "HQ", "address": "99 New Road"}}]
        values = self.run_card(card, area, steps)
        self.assertEqual(values["facilities"][0]["row_id"], None)
        response = self.post_json({"areas": {"wireless": values}})
        self.assertEqual(response.status_code, 200, response.content)
        row = self.stored().workbook_data["wireless"]["facilities"][0]
        self.assertEqual((row["name"], row["address"]), ("HQ", "99 New Road"))
        self.assertNotEqual(row["row_id"], old_id)
        self.assertEqual([row[f"{key}_typed"] for key in COUNT_KEYS], [None] * 4)
        self.assertFalse(row.get("rogue_not_windows_dhcp"))
        # The answer draws the row with its new identity, and the card posts it back.
        answered = response.json()["workbook_data"]["wireless"]
        again = self.run_card(card, answered, [{"set": 0, "values": {"address": "100 New Road"}}])
        self.assertEqual(again["facilities"][0]["row_id"], row["row_id"])
        response = self.post_json({"areas": {"wireless": again}})
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(self.stored().workbook_data["wireless"]["facilities"][0]["row_id"], row["row_id"])

    def run_card(self, card, area, steps):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "card.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump({"card": card, "area": area, "steps": steps}, handle, cls=DjangoJSONEncoder)
            result = subprocess.run(
                ["node", CARD_SCRIPT, path], capture_output=True, text=True, timeout=60, check=False
            )
        if result.returncode:
            raise AssertionError(f"the card script failed: {result.stderr[-2000:]}")
        return json.loads(result.stdout)


class HiddenAnswerTests(SimpleTestCase):
    def normalize(self, posted, stored):
        return option_cards.normalize_card_payload(
            wireless_extra.WIRELESS_WALKTHRU, {"facilities": posted}, stored, legacy_context(False)
        )["facilities"]

    def test_a_facility_added_again_under_its_name_takes_no_hidden_answer(self):
        stored = {
            "facilities": [{"name": "HQ", "rogue_not_windows_dhcp": True, "open_count_typed": 4, "row_id": "r-hq"}]
        }
        saved = self.normalize([{"name": "HQ", "address": "99 New Road", "row_id": None}], stored)
        self.assertNotIn("rogue_not_windows_dhcp", saved[0])
        self.assertIsNone(saved[0]["open_count_typed"])
        self.assertNotEqual(saved[0]["row_id"], "r-hq")
        # The row that keeps its identity keeps its hidden answer.
        saved = self.normalize([{"name": "HQ", "address": "99 New Road", "row_id": "r-hq"}], stored)
        self.assertTrue(saved[0]["rogue_not_windows_dhcp"])

    def test_with_no_row_stored_rows_without_identities_are_new(self):
        saved = self.normalize([{"name": "HQ"}, {"name": "Annex"}], {"facilities": []})
        self.assertEqual([row["name"] for row in saved], ["HQ", "Annex"])
        self.assertEqual(len({row["row_id"] for row in saved}), 2)


# ---------------------------------------------------------------------------
# CW-CC-06-R2: the report context reads the build selection through the one guarded projection
# ---------------------------------------------------------------------------

OVERSIZED_SUMMARY = "Hosts in the pool: " + "9" * 4400 + "\nServers and devices: 11\n"


class ReportBuildReadTests(TestCase):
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
            self.assertEqual(self.client_auth.post(self.url, data).status_code, 200)

    def stored(self):
        return Project.objects.get(pk=self.project.pk)

    def store_summary(self, text, invalid_row=False):
        project = self.stored()
        artifacts = json.loads(json.dumps(project.data_artifacts))
        selection = artifacts[internal_scan.BUILD_SELECTION.artifact_key]
        selection[internal_scan.FULL_SUMMARY.artifact_subkey]["HQ"] = text
        if invalid_row:
            selection[internal_scan.BUILD_SELECTION.artifact_subkey]["HQ"].append(
                {"Build": "Clinical", "IP": "", "Hostname": "ws99", "Basis": "Selected", "InPool": "Yes"}
            )
        Project.objects.filter(pk=project.pk).update(data_artifacts=artifacts)
        return self.stored()

    def reads(self, project):
        """The coverage keys and the report's Internal Nexpose values, from each report path."""

        _text, parts = report_parts(project)
        return [build_ca_report_context(project)["internal_coverage"]] + [
            part["internal_coverage"] for part in parts
        ], [part["workbook_data"]["internal_nexpose"] for part in parts]

    def test_a_build_read_that_fails_withholds_its_values_and_the_report_completes(self):
        with mock.patch.object(
            internal_scan, "build_full_scan", side_effect=RuntimeError(BUILD_MARKER)
        ), mock.patch.object(internal_scan, "logger") as logger:
            coverages, areas = self.reads(self.stored())
        for coverage in coverages:
            self.assertIsNone(coverage["full_scan"])
            self.assertEqual(coverage["full_scan_text"], "")
        for area in areas:
            self.assertEqual(area["full_scan"], internal_scan.empty_full_scan())
            self.assertIn(internal_scan.FULL_SCAN_UNREAD_WARNING, area["warnings"])
            # The card's other values stand.
            self.assertEqual(area["ad_comparison"]["matched"], 3)
        self.assertNotIn(BUILD_MARKER, json.dumps([str(call) for call in logger.mock_calls]))

    def test_a_comparison_read_that_fails_withholds_it_and_the_report_completes(self):
        with mock.patch.object(internal_scan, "ad_comparison", side_effect=RuntimeError("AD_PRIVATE")):
            coverages, areas = self.reads(self.stored())
        for coverage in coverages:
            self.assertIsNone(coverage["ad_comparison"])
            self.assertEqual(coverage["full_scan"]["builds"], 2)
        for area in areas:
            self.assertIn(internal_scan.AD_COMPARISON_UNREAD_WARNING, area["warnings"])
            self.assertIsNone(area["ad_comparison"]["matched"])

    def test_an_oversized_stored_figure_is_withheld_and_the_rest_stands(self):
        project = self.store_summary(OVERSIZED_SUMMARY)
        self.assertEqual(
            internal_scan.parse_full_summary(OVERSIZED_SUMMARY), {"hosts_discovered": None, "servers_and_devices": 11}
        )
        coverages, areas = self.reads(project)
        for coverage in coverages:
            self.assertIsNone(coverage["hosts_discovered"])
            # The coverage sentence needs every figure.
            self.assertIsNone(coverage["full_scan"])
        for area in areas:
            self.assertIsNone(area["full_scan"]["hosts_discovered"])
            self.assertEqual(area["full_scan"]["servers_and_devices"], 11)
            self.assertEqual(area["full_scan"]["builds"], 2)
        # The page reads the same.
        page = self.client_auth.get(reverse("rolodex:project_detail", kwargs={"pk": project.pk}))
        self.assertEqual(
            page.context["workbook_data_json"]["internal_nexpose"]["full_scan"]["servers_and_devices"], 11
        )

    def test_a_sound_summary_stands_beside_rows_refused_now(self):
        project = self.store_summary(FULL_SUMMARY, invalid_row=True)
        coverages, areas = self.reads(project)
        for coverage in coverages:
            self.assertEqual(coverage["hosts_discovered"], 120)
            self.assertIsNone(coverage["full_scan"])
        for area in areas:
            self.assertEqual(area["full_scan"]["hosts_discovered"], 120)
            self.assertIsNone(area["full_scan"]["builds"])

    def test_every_projection_agrees_with_the_scan_in_and_out_of_scope(self):
        coverages, areas = self.reads(self.stored())
        for coverage in coverages:
            self.assertEqual(coverage["full_scan"]["builds"], 2)
            self.assertEqual(coverage["ad_comparison"]["matched"], 3)
        for area in areas:
            self.assertEqual(area["full_scan"]["builds"], 2)
        from ghostwriter.rolodex.tests.ca_helpers import apply_scope
        from ghostwriter.rolodex.tests.test_ca_remediation import answers_for

        project = self.stored()
        adjustments = {item: {"state": "removed", "reason": "Client asked"} for item in INTERNAL_ITEMS}
        apply_scope(project, {"form": answers_for("Hybrid", "comprehensive"), "adjustments": adjustments})
        project.save()
        coverages, areas = self.reads(self.stored())
        for coverage in coverages:
            self.assertIsNone(coverage["full_scan"])
            self.assertIsNone(coverage["ad_comparison"])
        for area in areas:
            self.assertEqual(area["full_scan"], internal_scan.empty_full_scan())
            self.assertIsNone(area["ad_comparison"]["matched"])


class SummaryFigureTests(SimpleTestCase):
    def test_a_figure_past_any_count_is_not_read(self):
        self.assertIsNone(internal_scan._whole_number("9" * 4400))
        self.assertIsNone(internal_scan._whole_number("1" + "0" * 13))
        self.assertEqual(internal_scan._whole_number("1,000,000,000,000"), 10**12)
        self.assertEqual(internal_scan._whole_number("0007"), 7)
        self.assertEqual(internal_scan._whole_number("0"), 0)
        self.assertIsNone(internal_scan.parse_sample_summary("Hosts discovered: " + "9" * 5000)["hosts_discovered"])


# ---------------------------------------------------------------------------
# CW-CC-02-R2: a retired file is deleted only when it can be shown to be the file retired
# ---------------------------------------------------------------------------


class RetirementIdentityTests(RetirementFixture):
    def retire_without_reading(self):
        """Replace HQ's survey while its file can be neither read nor deleted, as a storage fault would."""

        with mock.patch.object(FileSystemStorage, "get_modified_time", side_effect=OSError("busy")), mock.patch.object(
            FileSystemStorage, "delete", side_effect=OSError("read only")
        ), mock.patch.object(artifact_storage, "logger") as logger:
            response = self.upload("HQ", open_rows=0, psk_rows=1)
        self.assertEqual(response.status_code, 200, response.content)
        record = RetiredSourceFile.objects.get(name=self.legacy)
        self.assertEqual(record.sha256, "")
        self.assertNotIn("legacy-original", json.dumps([str(call) for call in logger.mock_calls]))
        return record

    def write_other_bytes(self, content, when):
        path = os.path.join(self.media, LEGACY_NAME)
        with open(path, "wb") as handle:
            handle.write(content)
        os.utime(path, (when.timestamp(), when.timestamp()))

    def command(self, *args):
        out = io.StringIO()
        call_command("retry_retired_uploads", *args, stdout=out)
        return out.getvalue()

    def test_a_file_not_read_as_it_was_retired_is_never_deleted_by_its_record(self):
        record = self.retire_without_reading()
        other = b"other bytes, restored with an old time"
        self.write_other_bytes(other, timezone.now() - timedelta(days=30))
        self.restart()
        self.assertEqual(artifact_storage.retry_retired(), {})
        for _attempt in range(2):
            out = self.command()
            self.assertIn("unverified: 1", out)
            self.assertIn(f"record {record.pk}: held, its file could not be read", out)
            self.assertNotIn("legacy-original", out)
            with default_storage.open(self.legacy, "rb") as handle:
                self.assertEqual(handle.read(), other)
        record.refresh_from_db()
        self.assertEqual(
            (record.state, record.last_error), (RetiredSourceFile.HELD, artifact_storage.IDENTITY_UNKNOWN)
        )
        # Its earlier name keeps the file, and now the record with it (review CW-CC-02-R3).
        self.assertIn("kept: 1", self.command("--forget", str(record.pk)))
        record.refresh_from_db()
        self.assertEqual(record.state, RetiredSourceFile.KEPT)
        self.assertTrue(default_storage.exists(self.legacy))

    def test_a_retired_file_is_known_by_its_bytes_and_deleted_after_a_failure(self):
        with mock.patch.object(FileSystemStorage, "delete", side_effect=OSError("read only")):
            self.assertEqual(self.upload("HQ", open_rows=0, psk_rows=1).status_code, 200)
        record = RetiredSourceFile.objects.get(name=self.legacy)
        self.assertEqual(record.sha256, hashlib.sha256(self.legacy_bytes).hexdigest())
        replacement = self.hq_row().file.name
        self.restart()
        self.assertEqual(artifact_storage.retry_retired()[artifact_storage.DELETED], 1)
        self.assertFalse(default_storage.exists(self.legacy))
        self.assertTrue(default_storage.exists(replacement))

    def test_other_bytes_of_the_same_size_and_time_are_kept(self):
        modified = default_storage.get_modified_time(self.legacy)
        with mock.patch.object(FileSystemStorage, "delete", side_effect=OSError("read only")):
            self.assertEqual(self.upload("HQ", open_rows=0, psk_rows=1).status_code, 200)
        other = bytes(reversed(self.legacy_bytes))
        self.assertEqual(len(other), len(self.legacy_bytes))
        self.assertNotEqual(other, self.legacy_bytes)
        self.write_other_bytes(other, modified)
        self.restart()
        self.assertEqual(artifact_storage.retry_retired()[artifact_storage.DIFFERENT], 1)
        with default_storage.open(self.legacy, "rb") as handle:
            self.assertEqual(handle.read(), other)
        record = RetiredSourceFile.objects.get(name=self.legacy)
        self.assertEqual((record.state, record.last_error), (RetiredSourceFile.HELD, artifact_storage.ANOTHER_FILE))

    def test_a_record_without_identity_still_settles_a_named_or_missing_file(self):
        other = wireless_project()
        named = default_storage.save("project_data/named.xlsx", ContentFile(b"named"))
        ProjectDataFile.objects.bulk_create([ProjectDataFile(project=other, file=named)])
        RetiredSourceFile.objects.create(project=self.project, name=named)
        RetiredSourceFile.objects.create(project=self.project, name="project_data/missing.xlsx")
        out = self.command()
        self.assertIn("in use: 1", out)
        self.assertIn("gone: 1", out)
        self.assertIn("left: 0", out)
        self.assertTrue(default_storage.exists(named))

    def test_a_rollback_retires_nothing_and_a_repeat_changes_nothing(self):
        with mock.patch.object(Project, "rebuild_data_artifacts", side_effect=RuntimeError("stopped")):
            response = self.upload("HQ", client=self.failing_client, open_rows=0)
        self.assertEqual(response.status_code, 500)
        self.assertFalse(RetiredSourceFile.objects.exists())
        self.restart()
        self.assertEqual(artifact_storage.retry_retired(), {})
        self.assertIn("left: 0", self.command())
        self.assertTrue(default_storage.exists(self.legacy))
        self.assertEqual(self.hq_row().file.name, self.legacy)
