"""Tests for the review of the collection additions (findings CW-CC-01 to CW-CC-06).

Every value here is made up.
"""

# Standard Libraries
import io
import json
import os
import shutil
import tempfile
from datetime import timedelta
from unittest import mock

# Django Imports
from django.core.files.base import ContentFile
from django.core.files.storage import FileSystemStorage, default_storage
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, SimpleTestCase, TestCase, TransactionTestCase, override_settings
from django.urls import reverse
from django.utils import timezone

# 3rd Party Libraries
from openpyxl import load_workbook

# Ghostwriter Libraries
from ghostwriter.factories import MgrFactory, ReportFactory
from ghostwriter.modules.custom_serializers import FullProjectSerializer, ReportDataSerializer
from ghostwriter.reporting.supplemental_export import SupplementalDocumentBuilder
from ghostwriter.rolodex import artifact_storage, option_cards, option_uploads, views
from ghostwriter.rolodex.ca_report_context import build_ca_report_context
from ghostwriter.rolodex.models import Project, ProjectDataFile
from ghostwriter.rolodex.scoring import internal_scan, wireless_extra
from ghostwriter.rolodex.scoring.context import build_scoring_context, option_flag
from ghostwriter.rolodex.tests import test_ad_comparison as ad_tests
from ghostwriter.rolodex.tests import test_firewall_rule_review as firewall_tests
from ghostwriter.rolodex.tests import test_validation_results as validation_tests
from ghostwriter.rolodex.tests.ca_helpers import apply_scope
from ghostwriter.rolodex.tests.test_ca_remediation import answers_for
from ghostwriter.rolodex.tests.test_scoring_registry import ca_project
from ghostwriter.rolodex.tests.test_wireless_facilities import ca_project as wireless_project
from ghostwriter.rolodex.tests.test_wireless_facilities import page_rows, survey_bytes
from ghostwriter.rolodex.workbook import WIRELESS_DATA_REQUIREMENT_SLUG

PASSWORD = "SuperNaturalReporting!"
COUNT_KEYS = ("open_count", "psk_count", "hidden_count", "rogue_count")
ANALYST_KEYS = ("external_validation", "internal_validation", "firewall_rule_review", "internal_ad_comparison")


def logged_in(user):
    client = Client()
    assert client.login(username=user.username, password=PASSWORD)
    return client


def workbook_url(project):
    return reverse("rolodex:project_workbook_data_update", kwargs={"pk": project.pk})


def csv_upload(name, text):
    return SimpleUploadedFile(name, text.encode(), content_type="text/csv")


def every_cell(content):
    for sheet in load_workbook(io.BytesIO(content)).worksheets:
        for row in sheet.iter_rows(values_only=True):
            for value in row:
                yield str(value or "")


# ---------------------------------------------------------------------------
# CW-CC-01: the analyst's working evidence never reaches what a report reads
# ---------------------------------------------------------------------------


class ReportBoundaryTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = logged_in(self.user)
        self.project = ca_project()
        self.url = workbook_url(self.project)

    def upload(self, option, upload_key, name, text, scope=None):
        data = {"option_upload": csv_upload(name, text), "option": option, "upload_key": upload_key}
        if scope:
            data["scope"] = scope
        response = self.client_auth.post(self.url, data)
        self.assertEqual(response.status_code, 200, response.content)

    def upload_everything(self):
        self.upload("external.nexpose", "validation_results", "x_Validation.csv", validation_tests.FIVE_ROWS)
        self.upload("internal.nexpose", "validation_results", "HQ_Validation.csv", validation_tests.FIVE_ROWS, "HQ")
        self.upload("firewall.rules", "rule_review", "x_FW-Rule-Review.csv", firewall_tests.SEVEN_RULES)
        self.upload("internal.nexpose", "ad_comparison", "HQ_Nexpose-AD-Diff.csv", ad_tests.NINE_ROWS, "HQ")
        self.project.refresh_from_db()

    def assert_withheld(self, data, project_data):
        text = json.dumps(data, default=str)
        for marker in (
            validation_tests.EVIDENCE,
            validation_tests.NOTES,
            firewall_tests.REASON,
            firewall_tests.NOTE,
            ad_tests.NOTE,
            "ws09",
            "x_Validation.csv",
            "HQ_Nexpose-AD-Diff.csv",
        ):
            self.assertNotIn(marker, text)
        artifacts = project_data["data_artifacts"]
        for key in ANALYST_KEYS:
            self.assertNotIn(key, artifacts)
        records = artifacts.get("option_upload_files") or {}
        self.assertNotIn("validation_results", records.get("external.nexpose") or {})
        self.assertNotIn("validation_results", records.get("internal.nexpose") or {})
        self.assertNotIn("ad_comparison", records.get("internal.nexpose") or {})
        self.assertNotIn("rule_review", records.get("firewall.rules") or {})

    def test_the_report_serializers_hold_the_summaries_and_none_of_the_rows(self):
        self.upload_everything()
        # The analyst's copies are all still stored.
        stored = json.dumps(self.project.data_artifacts)
        for marker in (validation_tests.EVIDENCE, firewall_tests.REASON, ad_tests.NOTE):
            self.assertIn(marker, stored)
        for key in ANALYST_KEYS:
            self.assertIn(key, self.project.data_artifacts)

        data = FullProjectSerializer(self.project).data
        self.assert_withheld(data, data["project"])
        workbook = data["project"]["workbook_data"]
        self.assertEqual(workbook["external_nexpose"]["validated_exploitable"], 2)
        self.assertEqual(
            [row["host"] for row in workbook["internal_nexpose"]["validated_exploitable_rows"]],
            ["10.20.0.1", "10.20.0.30"],
        )
        self.assertEqual(data["project"]["internal_coverage"]["ad_comparison"]["matched"], 3)
        self.assertTrue(data["project"]["internal_coverage"]["ad_comparison_text"])
        self.assertIsNotNone(workbook["firewall"]["rules_total"])

        report = ReportFactory(project=self.project)
        report_data = ReportDataSerializer(report, exclude=["id"]).data
        self.assert_withheld(report_data, report_data["project"])

    def test_files_kept_from_an_earlier_scope_are_withheld_too(self):
        self.upload_everything()
        scoping = dict(self.project.scoping)
        scoping["iam"] = dict(scoping.get("iam") or {}, ad=False)
        Project.objects.filter(pk=self.project.pk).update(scoping=scoping)
        project = Project.objects.get(pk=self.project.pk)
        self.assertIn("internal_ad_comparison", project.data_artifacts)
        data = FullProjectSerializer(project).data
        self.assert_withheld(data, data["project"])

    def test_the_client_files_hold_the_action_list_and_no_working_evidence(self):
        self.upload_everything()
        files = dict(SupplementalDocumentBuilder(Project.objects.get(pk=self.project.pk)).build())
        review = next(content for name, content in files.items() if name.endswith("Firewall Rule Review.xlsx"))
        self.assertIn("FW-A", list(every_cell(review)))
        for name, content in files.items():
            if not name.endswith(".xlsx"):
                continue
            for value in every_cell(content):
                for marker in (validation_tests.EVIDENCE, firewall_tests.REASON, ad_tests.NOTE, "ws09"):
                    self.assertNotIn(marker, value, name)


# ---------------------------------------------------------------------------
# CW-CC-02: an uploaded survey is never lost to a request that fails
# ---------------------------------------------------------------------------


class SurveyStorageTests(TransactionTestCase):
    """Real transactions, so a failed request rolls back as it does in production (ATOMIC_REQUESTS)."""

    def setUp(self):
        self.media = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.media, ignore_errors=True)
        override = override_settings(MEDIA_ROOT=self.media)
        override.enable()
        self.addCleanup(override.disable)
        self.user = MgrFactory(password=PASSWORD)
        self.client_auth = logged_in(self.user)
        self.failing_client = Client(raise_request_exception=False)
        self.assertTrue(self.failing_client.login(username=self.user.username, password=PASSWORD))
        self.project = wireless_project(facilities=2, wifi_sites=2)
        self.url = workbook_url(self.project)
        response = self.post_json({"areas": {"wireless": {"facilities": [{"name": "HQ"}, {"name": "Annex"}]}}})
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(self.upload("HQ", open_rows=1).status_code, 200)
        self.assertEqual(self.upload("Annex", open_rows=2).status_code, 200)
        self.hq = self.held("HQ")
        self.annex = self.held("Annex")

    def post_json(self, payload, client=None):
        return (client or self.client_auth).post(self.url, json.dumps(payload), content_type="application/json")

    def upload(self, facility, client=None, **counts):
        data = {"wireless_xlsx": SimpleUploadedFile(f"{facility}.xlsx", survey_bytes(**counts)), "facility": facility}
        return (client or self.client_auth).post(self.url, data)

    def held(self, facility):
        """The stored row of a facility's survey: its name, and the bytes in storage under it."""

        row = ProjectDataFile.objects.get(
            project=self.project,
            requirement_slug=WIRELESS_DATA_REQUIREMENT_SLUG,
            requirement_context=wireless_extra.survey_context(facility),
        )
        with default_storage.open(row.file.name, "rb") as handle:
            return {"pk": row.pk, "name": row.file.name, "bytes": handle.read()}

    def survey_map(self):
        return Project.objects.get(pk=self.project.pk).data_artifacts.get("wireless_survey")

    def staged_names(self):
        folder = artifact_storage.project_source_folder(self.project.pk)
        names = []
        for root, _dirs, files in os.walk(os.path.join(self.media, folder)):
            names.extend(os.path.relpath(os.path.join(root, name), self.media) for name in files)
        return sorted(names)

    def assert_unchanged(self, before_map):
        self.assertEqual(self.held("HQ"), self.hq)
        self.assertEqual(self.held("Annex"), self.annex)
        self.assertEqual(self.survey_map(), before_map)
        # Only the two stored files are left: the staged replacement is gone.
        self.assertEqual(self.staged_names(), sorted([self.hq["name"], self.annex["name"]]))

    def test_a_replacement_keeps_the_old_file_until_the_change_is_kept(self):
        response = self.upload("HQ", open_rows=0, psk_rows=1)
        self.assertEqual(response.status_code, 200, response.content)
        new = self.held("HQ")
        self.assertNotEqual(new["name"], self.hq["name"])
        self.assertFalse(default_storage.exists(self.hq["name"]))
        self.assertEqual(self.held("Annex"), self.annex)
        self.assertEqual(self.staged_names(), sorted([new["name"], self.annex["name"]]))

    def test_a_replacement_that_fails_while_the_project_is_worked_out_again_loses_nothing(self):
        before = self.survey_map()
        with mock.patch.object(Project, "rebuild_data_artifacts", side_effect=RuntimeError("stopped")):
            response = self.upload("HQ", client=self.failing_client, open_rows=0)
        self.assertEqual(response.status_code, 500)
        self.assert_unchanged(before)

    def test_a_replacement_that_fails_before_its_row_is_saved_leaves_no_file(self):
        before = self.survey_map()
        real_save = ProjectDataFile.save

        def refuse_new_rows(instance, *args, **kwargs):
            if instance.pk is None:
                raise RuntimeError("stopped")
            return real_save(instance, *args, **kwargs)

        with mock.patch.object(ProjectDataFile, "save", refuse_new_rows):
            response = self.upload("HQ", client=self.failing_client, open_rows=0)
        self.assertEqual(response.status_code, 500)
        self.assert_unchanged(before)

    def test_a_request_rolled_back_after_the_upload_succeeded_loses_nothing(self):
        before = self.survey_map()
        with mock.patch.object(views, "_answer_by_read_contract", side_effect=RuntimeError("stopped")):
            response = self.upload("HQ", client=self.failing_client, open_rows=0)
        self.assertEqual(response.status_code, 500)
        self.assert_unchanged(before)

    def test_a_removal_that_fails_loses_nothing(self):
        before = self.survey_map()
        for payload in ({"remove_wireless_walkthru": True, "facility": "HQ"}, {"remove_wireless_walkthru": True}):
            with self.subTest(payload=payload):
                with mock.patch.object(Project, "rebuild_data_artifacts", side_effect=RuntimeError("stopped")):
                    response = self.post_json(payload, client=self.failing_client)
                self.assertEqual(response.status_code, 500)
                self.assert_unchanged(before)

    def test_removing_one_facility_deletes_its_file_once_kept_and_leaves_the_other(self):
        response = self.post_json({"remove_wireless_walkthru": True, "facility": "HQ"})
        self.assertEqual(response.status_code, 200, response.content)
        self.assertFalse(default_storage.exists(self.hq["name"]))
        self.assertEqual(self.held("Annex"), self.annex)
        self.assertEqual(list(self.survey_map()), ["annex"])

    def test_a_storage_that_cannot_delete_does_not_fail_the_request(self):
        with mock.patch.object(FileSystemStorage, "delete", side_effect=OSError("read only")):
            response = self.upload("HQ", open_rows=0)
        self.assertEqual(response.status_code, 200, response.content)
        self.assertNotEqual(self.held("HQ")["name"], self.hq["name"])

    def test_the_sweep_deletes_only_this_projects_old_files_that_no_row_names(self):
        other = wireless_project()
        old = timezone.now() - artifact_storage.ORPHAN_GRACE - timedelta(hours=1)
        orphan = default_storage.save(
            f"{artifact_storage.project_source_folder(self.project.pk)}/x/o.xlsx", ContentFile(b"o")
        )
        young = default_storage.save(
            f"{artifact_storage.project_source_folder(self.project.pk)}/y/y.xlsx", ContentFile(b"y")
        )
        theirs = default_storage.save(
            f"{artifact_storage.project_source_folder(other.pk)}/z/t.xlsx", ContentFile(b"t")
        )
        for name in (orphan, theirs, self.hq["name"]):
            os.utime(os.path.join(self.media, name), (old.timestamp(), old.timestamp()))
        artifact_storage.sweep_source_folder(self.project.pk, default_storage)
        self.assertFalse(default_storage.exists(orphan))
        self.assertTrue(default_storage.exists(young))
        self.assertTrue(default_storage.exists(theirs))
        self.assertTrue(default_storage.exists(self.hq["name"]))

    def test_an_ordinary_deletion_still_deletes_the_file_at_once(self):
        row = ProjectDataFile.objects.get(pk=self.annex["pk"])
        row.delete()
        self.assertFalse(default_storage.exists(self.annex["name"]))


# ---------------------------------------------------------------------------
# CW-CC-03: what the report and the client's files read follows the scope as it is now
# ---------------------------------------------------------------------------

BUILD_ROWS = (
    "Build,IP,Hostname,Basis,InPool\n"
    "Clinical,10.40.0.10,BUILD_PRIVATE_HOST,Reference,Yes\n"
    "Clinical,10.40.0.11,ws11,Selected,Yes\n"
    "Admin,,,Reference,No\n"
)
FULL_SUMMARY = "Hosts in the pool: 120\nServers and devices: 11\n"


class ScopeOutputTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = logged_in(self.user)
        self.project = ca_project()
        self.url = workbook_url(self.project)

    def upload(self, upload_key, name, text, scope="HQ"):
        data = {
            "option_upload": csv_upload(name, text),
            "option": "internal.nexpose",
            "upload_key": upload_key,
            "scope": scope,
        }
        return self.client_auth.post(self.url, data)

    def rescope(self, depth):
        project = Project.objects.get(pk=self.project.pk)
        apply_scope(project, {"form": answers_for("Hybrid", depth), "adjustments": {}})
        project.save()
        return Project.objects.get(pk=self.project.pk)

    def nexpose_workbook(self, project):
        for name, content in SupplementalDocumentBuilder(project).build():
            if name.endswith("Internal Nexpose.xlsx"):
                return content
        return None

    def test_a_build_selection_is_not_delivered_or_reported_on_an_express(self):
        self.assertEqual(self.upload("build_selection", "HQ_Build-Selection.csv", BUILD_ROWS).status_code, 200)
        self.assertEqual(self.upload("full_summary", "HQ_Full-Summary.txt", FULL_SUMMARY).status_code, 200)
        project = Project.objects.get(pk=self.project.pk)
        self.assertIn("BUILD_PRIVATE_HOST", list(every_cell(self.nexpose_workbook(project))))
        self.assertIsNotNone(build_ca_report_context(project)["internal_coverage"]["full_scan"])

        express = self.rescope("express")
        self.assertIn("internal_full_selection", express.data_artifacts)
        workbook = self.nexpose_workbook(express)
        self.assertNotIn("BUILD_PRIVATE_HOST", list(every_cell(workbook)) if workbook else [])
        self.assertIsNone(build_ca_report_context(express)["internal_coverage"]["full_scan"])

        back = self.rescope("comprehensive")
        self.assertIn("BUILD_PRIVATE_HOST", list(every_cell(self.nexpose_workbook(back))))

    def test_the_build_selection_needs_a_full_scan(self):
        context = build_scoring_context(self.project, {}, {})
        self.assertEqual(option_flag(context, "internal.nexpose", "selection"), "full")
        self.assertTrue(option_flag(context, "internal.nexpose", "full_selection"))
        sample = dict(context, option_flags={"internal.nexpose": {"selection": "sample", "full_selection": False}})
        self.assertFalse(internal_scan.full_scan_allowed(sample))
        definition = internal_scan.DEFINITIONS[0]
        allowed = [spec.key for spec in definition.uploads if option_cards.upload_allowed(spec, definition, sample)]
        self.assertNotIn("build_selection", allowed)
        self.assertIn("sample_selection", allowed)

    def test_the_comparison_is_reported_only_while_the_scan_and_the_domain_are_in_scope(self):
        self.assertEqual(self.upload("ad_comparison", "HQ_Nexpose-AD-Diff.csv", ad_tests.NINE_ROWS).status_code, 200)
        project = Project.objects.get(pk=self.project.pk)
        self.assertEqual(build_ca_report_context(project)["internal_coverage"]["ad_comparison"]["matched"], 3)

        # The internal scan taken out of the scope: the file is kept, and the report says nothing of it.
        removed = {"int-full": {"state": "removed", "reason": "Client asked"}}
        apply_scope(project, {"form": answers_for("Hybrid", "comprehensive"), "adjustments": removed})
        project.save()
        project = Project.objects.get(pk=self.project.pk)
        self.assertFalse(project.ca_item_in_scope("int-full") or project.ca_item_in_scope("int-sample"))
        self.assertIn("internal_ad_comparison", project.data_artifacts)
        coverage = build_ca_report_context(project)["internal_coverage"]
        self.assertIsNone(coverage["ad_comparison"])
        self.assertEqual(coverage["ad_comparison_text"], "")

        project = self.rescope("comprehensive")
        self.assertEqual(build_ca_report_context(project)["internal_coverage"]["ad_comparison"]["matched"], 3)

        # Active Directory taken out of the scope.
        scoping = json.loads(json.dumps(project.scoping))
        scoping["iam"] = dict(scoping.get("iam") or {}, ad=False)
        Project.objects.filter(pk=self.project.pk).update(scoping=scoping)
        coverage = build_ca_report_context(Project.objects.get(pk=self.project.pk))["internal_coverage"]
        self.assertIsNone(coverage["ad_comparison"])
        self.assertEqual(coverage["ad_comparison_text"], "")


class WirelessDeliveryTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = logged_in(self.user)
        self.project = wireless_project(facilities=2, wifi_sites=2)
        self.url = workbook_url(self.project)
        self.name_facilities("HQ", "Annex")
        for facility in ("HQ", "Annex"):
            data = {"wireless_xlsx": SimpleUploadedFile(f"{facility}.xlsx", survey_bytes()), "facility": facility}
            self.assertEqual(self.client_auth.post(self.url, data).status_code, 200)

    def name_facilities(self, *names):
        rows = page_rows(self.project, [{"name": name} for name in names])
        payload = {"areas": {"wireless": {"facilities": rows}}}
        response = self.client_auth.post(self.url, json.dumps(payload), content_type="application/json")
        self.assertEqual(response.status_code, 200, response.content)

    def delivered(self):
        builder = SupplementalDocumentBuilder(Project.objects.get(pk=self.project.pk))
        return [name for name, _content in builder.build() if "Wireless Findings" in name]

    def test_a_survey_of_a_facility_no_longer_listed_is_not_delivered(self):
        self.assertEqual(len(self.delivered()), 2)
        self.name_facilities("HQ")
        self.assertEqual(
            self.delivered(),
            [f"{SupplementalDocumentBuilder(self.project).client_name} Detailed Wireless Findings.xlsx"],
        )

    def test_nothing_is_delivered_while_the_walkthrough_is_out_of_scope(self):
        scoping = json.loads(json.dumps(self.project.scoping))
        scoping["wireless"] = dict(scoping.get("wireless") or {}, walkthru=False)
        Project.objects.filter(pk=self.project.pk).update(scoping=scoping)
        self.assertEqual(self.delivered(), [])


# ---------------------------------------------------------------------------
# CW-CC-04: typed wireless counts survive the first save and a file's removal
# ---------------------------------------------------------------------------

LEGACY_ROWS = [
    {"name": "HQ", "address": "1 Example Way", "open_count": 6, "psk_count": 2, "hidden_count": 0, "rogue_count": 1},
    {
        "name": "Annex",
        "address": "2 Example Way",
        "open_count": 0,
        "psk_count": None,
        "hidden_count": 3,
        "rogue_count": 0,
    },
]


def legacy_context(rogue_validation=True):
    return {
        "is_ca_model": True,
        "depth": "comprehensive",
        "is_express": False,
        "option_flags": {"wireless.walkthru": {"rogue_validation": rogue_validation}},
    }


class LegacyFacilityCardTests(SimpleTestCase):
    """The save path itself, with the payload a page that did or did not show the counts sends."""

    def normalize(self, posted, stored, rogue_validation=True):
        return option_cards.normalize_card_payload(
            wireless_extra.WIRELESS_WALKTHRU, {"facilities": posted}, stored, legacy_context(rogue_validation)
        )["facilities"]

    def old_page_post(self, rows, **changes):
        """What a page drawn before the typed counts and the answer were offered sends: neither, and no identity."""

        posted = []
        for row in rows:
            entry = {"name": row["name"], "address": row.get("address")}
            entry.update({key: row.get(key) for key in COUNT_KEYS})
            posted.append(dict(entry, **changes.get(row["name"], {})))
        return posted

    def shown(self, stored):
        """The rows as the page draws them now: typed counts, the answer and each row's identity."""

        return wireless_extra.adapt_stored_area(stored)["facilities"]

    def test_a_page_drawn_before_identities_is_refused(self):
        # It cannot say which stored row each of its rows is (review CW-CC-04-R2).
        stored = {"facilities": [dict(row) for row in LEGACY_ROWS], "rogue_not_windows_dhcp": True}
        with self.assertRaises(option_cards.CardConflictError) as caught:
            self.normalize(self.old_page_post(LEGACY_ROWS, HQ={"address": "9 New Road"}), stored)
        self.assertEqual(caught.exception.status, 409)
        self.assertIn("Reload the page", str(caught.exception))

    def test_a_page_that_did_not_show_the_counts_keeps_them_and_the_answer(self):
        # A page that posts identities and leaves the new fields out keeps their stored values.
        stored = {"facilities": [dict(row) for row in LEGACY_ROWS], "rogue_not_windows_dhcp": True}
        posted = self.old_page_post(LEGACY_ROWS, HQ={"address": "9 New Road"})
        for entry, row in zip(posted, self.shown(stored)):
            entry["row_id"] = row["row_id"]
            for key in COUNT_KEYS:
                entry.pop(key)
        saved = self.normalize(posted, stored)
        self.assertEqual(saved[0]["address"], "9 New Road")
        self.assertEqual([saved[0][f"{key}_typed"] for key in COUNT_KEYS], [6, 2, 0, 1])
        self.assertEqual([saved[1][f"{key}_typed"] for key in COUNT_KEYS], [0, None, 3, 0])
        self.assertEqual([row["rogue_not_windows_dhcp"] for row in saved], [True, True])

    def test_a_typed_change_on_the_first_save_wins(self):
        stored = {"facilities": [dict(row) for row in LEGACY_ROWS]}
        posted = [{"row_id": row["row_id"], "name": row["name"]} for row in self.shown(stored)]
        posted[0]["open_count_typed"] = 4
        saved = self.normalize(posted, stored)
        self.assertEqual(saved[0]["open_count_typed"], 4)
        self.assertEqual(saved[0]["psk_count_typed"], 2)

    def test_once_saved_in_the_new_shape_a_count_can_be_emptied(self):
        stored = {"facilities": [dict(LEGACY_ROWS[0], **{f"{key}_typed": 5 for key in COUNT_KEYS})]}
        row_id = self.shown(stored)[0]["row_id"]
        posted = [dict({"name": "HQ", "row_id": row_id}, **{f"{key}_typed": None for key in COUNT_KEYS})]
        saved = self.normalize(posted, stored)
        self.assertEqual([saved[0][f"{key}_typed"] for key in COUNT_KEYS], [None] * 4)

    def test_a_renamed_row_keeps_its_counts(self):
        stored = {"facilities": [dict(LEGACY_ROWS[0])]}
        row_id = self.shown(stored)[0]["row_id"]
        saved = self.normalize([{"row_id": row_id, "name": "Head Office"}], stored)
        self.assertEqual(saved[0]["name"], "Head Office")
        self.assertEqual(saved[0]["open_count_typed"], 6)
        self.assertEqual(saved[0]["row_id"], row_id)

    def test_an_answer_the_scope_does_not_offer_now_is_kept(self):
        stored = {"facilities": [{"name": "HQ", "rogue_not_windows_dhcp": True, "open_count_typed": 1}]}
        posted = [{"name": "HQ", "open_count_typed": 1, "row_id": self.shown(stored)[0]["row_id"]}]
        saved = self.normalize(posted, stored, rogue_validation=False)
        self.assertTrue(saved[0]["rogue_not_windows_dhcp"])

    def test_the_page_shows_the_counts_in_the_new_shape(self):
        adapted = wireless_extra.adapt_stored_area({"facilities": LEGACY_ROWS, "rogue_not_windows_dhcp": True})
        self.assertEqual(adapted["facilities"][0]["open_count_typed"], 6)
        self.assertEqual(adapted["facilities"][1]["hidden_count_typed"], 3)
        self.assertTrue(all(row["rogue_not_windows_dhcp"] for row in adapted["facilities"]))
        self.assertNotIn("open_count_typed", LEGACY_ROWS[0])


class LegacyFacilityViewTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = logged_in(self.user)
        self.project = wireless_project(facilities=2, wifi_sites=2)
        self.url = workbook_url(self.project)

    def post_json(self, payload):
        return self.client_auth.post(self.url, json.dumps(payload), content_type="application/json")

    def wireless(self):
        self.project.refresh_from_db()
        return self.project.workbook_data.get("wireless") or {}

    def store_legacy(self):
        workbook = dict(self.project.workbook_data or {})
        workbook["wireless"] = dict(
            workbook.get("wireless") or {}, facilities=[dict(row) for row in LEGACY_ROWS], rogue_not_windows_dhcp=True
        )
        Project.objects.filter(pk=self.project.pk).update(workbook_data=workbook)

    def test_the_page_and_a_save_keep_what_was_typed_before(self):
        self.store_legacy()
        page = self.client_auth.get(reverse("rolodex:project_detail", kwargs={"pk": self.project.pk}))
        self.assertEqual(page.status_code, 200)
        shown = page.context["workbook_data_json"]["wireless"]["facilities"]
        self.assertEqual([shown[0][f"{key}_typed"] for key in COUNT_KEYS], [6, 2, 0, 1])
        # What a page drawn before the counts were shown sends back: the fields it had, and no identity.
        # It is refused, with nothing saved (review CW-CC-04-R2).
        posted = [
            dict({"name": row["name"], "address": row["address"]}, **{key: None for key in COUNT_KEYS})
            for row in LEGACY_ROWS
        ]
        posted[1] = {"name": LEGACY_ROWS[1]["name"], "address": LEGACY_ROWS[1]["address"]}
        posted[0]["address"] = "9 New Road"
        before = self.wireless()
        response = self.post_json({"areas": {"wireless": {"facilities": posted}}})
        self.assertEqual(response.status_code, 409, response.content)
        self.assertEqual(self.wireless(), before)
        # The page drawn now posts each row's identity, and what it did not change is kept.
        posted = [dict(entry, row_id=row["row_id"]) for entry, row in zip(posted, shown)]
        for key in COUNT_KEYS:
            posted[0].pop(key)
        response = self.post_json({"areas": {"wireless": {"facilities": posted}}})
        self.assertEqual(response.status_code, 200, response.content)
        rows = self.wireless()["facilities"]
        self.assertEqual(rows[0]["address"], "9 New Road")
        self.assertEqual([rows[0][key] for key in COUNT_KEYS], [6, 2, 0, 1])
        self.assertEqual([rows[1][f"{key}_typed"] for key in COUNT_KEYS], [0, None, 3, 0])
        flag = option_flag(build_scoring_context(self.project, {}, {}), "wireless.walkthru", "rogue_validation")
        if flag:
            self.assertEqual([row["rogue_not_windows_dhcp"] for row in rows], [True, True])

    def test_removing_one_facility_workbook_brings_its_typed_counts_back(self):
        response = self.post_json(
            {
                "areas": {
                    "wireless": {
                        "open_count": 9,
                        "facilities": [
                            {"name": "HQ", "open_count_typed": 6},
                            {"name": "Annex", "open_count_typed": 2},
                        ],
                    }
                }
            }
        )
        self.assertEqual(response.status_code, 200, response.content)
        data = {"wireless_xlsx": SimpleUploadedFile("hq.xlsx", survey_bytes(open_rows=1)), "facility": "HQ"}
        self.assertEqual(self.client_auth.post(self.url, data).status_code, 200)
        area = self.wireless()
        self.assertEqual([row["open_count"] for row in area["facilities"]], [1, 2])

        response = self.post_json({"remove_wireless_walkthru": True, "facility": "HQ"})
        self.assertEqual(response.status_code, 200, response.content)
        area = self.wireless()
        self.assertEqual([row["open_count"] for row in area["facilities"]], [6, 2])
        self.assertEqual([row["open_count_typed"] for row in area["facilities"]], [6, 2])
        # The last workbook gone, the project's own typed count is back.
        self.assertEqual(area["open_count"], 9)


# ---------------------------------------------------------------------------
# CW-CC-05: a file from before is assigned to its facility, never counted twice
# ---------------------------------------------------------------------------


class LegacyAssignmentTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = logged_in(self.user)
        self.project = wireless_project(facilities=2, wifi_sites=2)
        self.url = workbook_url(self.project)
        self.spec = wireless_extra.ROGUE_VALIDATION
        if not option_flag(build_scoring_context(self.project, {}, {}), "wireless.walkthru", "rogue_validation"):
            self.skipTest("rogue validation is not in this scope")
        self.name_facilities("HQ", "Annex")

    def post_json(self, payload):
        return self.client_auth.post(self.url, json.dumps(payload), content_type="application/json")

    def name_facilities(self, *names):
        rows = page_rows(self.project, [{"name": name} for name in names])
        return self.post_json({"areas": {"wireless": {"facilities": rows}}})

    def store_legacy(self, bssid="AA:BB:CC:00:00:09", rebuild=True):
        artifacts = dict(self.project.data_artifacts or {})
        artifacts[self.spec.artifact_key] = [{"BSSID": bssid, "SSID": "Old", "Result": "Confirmed"}]
        artifacts["option_upload_files"] = {
            "wireless.walkthru": {"rogue_validation": {"file_name": "old.csv", "rows": 1, "upload_id": "u-old"}}
        }
        Project.objects.filter(pk=self.project.pk).update(data_artifacts=artifacts)
        self.project.refresh_from_db()
        if rebuild:
            self.project.rebuild_data_artifacts(changed_file_ids=set())
            self.project.refresh_from_db()

    def upload(self, facility, bssid):
        data = {
            "option_upload": csv_upload("x_Rogue-Validation.csv", f"BSSID,SSID,Result\n{bssid},Lobby,Confirmed\n"),
            "option": "wireless.walkthru",
            "upload_key": "rogue_validation",
            "scope": facility,
        }
        return self.client_auth.post(self.url, data)

    def assign(self, facility="HQ", upload_id="u-old", from_scope="not stated"):
        return self.post_json(
            {
                "assign_option_upload": {
                    "option": "wireless.walkthru",
                    "upload_key": "rogue_validation",
                    "from_scope": from_scope,
                    "upload_id": upload_id,
                    "facility": facility,
                }
            }
        )

    def stored(self):
        self.project.refresh_from_db()
        return self.project.data_artifacts.get(self.spec.artifact_key)

    def wireless(self):
        self.project.refresh_from_db()
        return self.project.workbook_data["wireless"]

    def test_assigning_moves_the_file_so_it_is_counted_once(self):
        self.store_legacy()
        self.assertEqual(list(self.stored()), ["not stated"])
        self.assertTrue(any("Assign it to its facility" in warning for warning in self.wireless()["warnings"]))
        response = self.assign()
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(list(self.stored()), ["HQ"])
        area = self.wireless()
        self.assertEqual(area["rogue_confirmed"], 1)
        self.assertEqual(area["rogue_confirmed_rows"][0]["facility"], "HQ")
        self.assertFalse(any("before files were kept per facility" in warning for warning in area["warnings"]))
        record = self.project.data_artifacts["option_upload_files"]["wireless.walkthru"]["rogue_validation"]
        self.assertEqual(list(record), ["HQ"])
        self.assertEqual(record["HQ"]["upload_id"], "u-old")

    def test_the_page_is_given_the_record_it_names_when_it_assigns(self):
        self.store_legacy()
        page = self.client_auth.get(reverse("rolodex:project_detail", kwargs={"pk": self.project.pk}))
        self.assertEqual(page.status_code, 200)
        records = page.context["project_data_artifacts_json"]["option_upload_files"]["wireless.walkthru"]
        self.assertEqual(records["rogue_validation"]["not stated"]["upload_id"], "u-old")

    def test_a_file_not_yet_moved_under_not_stated_is_assigned_by_no_facility_name(self):
        self.store_legacy(rebuild=False)
        self.assertIsInstance(self.stored(), list)
        response = self.assign(facility="Annex", from_scope="")
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(list(self.stored()), ["Annex"])
        self.assertEqual(self.wireless()["rogue_confirmed_rows"][0]["facility"], "Annex")

    def test_a_file_is_moved_to_the_key_its_facility_stores_under(self):
        self.assertEqual(self.name_facilities("Main/Campus", "Annex").status_code, 200)
        self.store_legacy()
        response = self.assign(facility="main/campus")
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(list(self.stored()), ["MainCampus"])
        # Rows name a facility by its cleaned name, as for a file uploaded for it (facilities.facility_index).
        area = self.wireless()
        self.assertEqual(area["rogue_confirmed_rows"][0]["facility"], "MainCampus")
        self.assertFalse(any("Main/Campus: Rogue" in warning for warning in area["warnings"]))
        # An upload for the facility now replaces the assigned file rather than standing beside it.
        self.assertEqual(self.upload("Main/Campus", "AA:BB:CC:00:00:01").status_code, 200)
        self.assertEqual(list(self.stored()), ["MainCampus"])

    def test_an_assignment_that_cannot_be_made_changes_nothing(self):
        self.store_legacy()
        before = json.dumps(self.project.data_artifacts, sort_keys=True)
        for kwargs, status in (
            ({"upload_id": "u-stale"}, 409),
            ({"facility": "South"}, 400),
            ({"from_scope": "HQ"}, 409),
        ):
            with self.subTest(**kwargs):
                self.assertEqual(self.assign(**kwargs).status_code, status)
                self.project.refresh_from_db()
                self.assertEqual(json.dumps(self.project.data_artifacts, sort_keys=True), before)

    def test_a_facility_with_its_own_file_is_not_given_another(self):
        self.store_legacy(bssid="AA:BB:CC:00:00:01")
        self.assertEqual(self.upload("HQ", "AA:BB:CC:00:00:01").status_code, 200)
        warnings = self.wireless()["warnings"]
        self.assertTrue(any("also in the file of HQ" in warning for warning in warnings), warnings)
        response = self.assign()
        self.assertEqual(response.status_code, 400)
        self.assertIn("Remove one of the two files", response.json()["error"])
        self.assertEqual(sorted(self.stored()), ["HQ", "not stated"])

    def test_one_network_seen_at_two_listed_facilities_is_two_results(self):
        self.assertEqual(self.upload("HQ", "AA:BB:CC:00:00:01").status_code, 200)
        self.assertEqual(self.upload("Annex", "AA:BB:CC:00:00:01").status_code, 200)
        area = self.wireless()
        self.assertEqual(area["rogue_confirmed"], 2)
        self.assertFalse(any("also in the file of" in warning for warning in area["warnings"]))

    def test_no_facility_may_take_the_name_kept_for_files_from_before(self):
        response = self.name_facilities("HQ", "Not Stated")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["field"], "facilities.name")


# ---------------------------------------------------------------------------
# CW-CC-06: a build selection row that contradicts itself is refused
# ---------------------------------------------------------------------------


def read_selection(text):
    return option_uploads.read_upload(csv_upload("HQ_Build-Selection.csv", text), internal_scan.BUILD_SELECTION)


class BuildSelectionRowTests(SimpleTestCase):
    def test_every_kind_of_sound_row_is_read_and_counted(self):
        rows = read_selection(
            "Build,IP,Basis,InPool\n"
            "Clinical,10.40.0.10,Reference,Yes\n"
            "Clinical,10.40.0.11,Selected,Yes\n"
            "Admin,,Reference,No\n"
            "(unassigned),10.40.0.12,Selected,Yes\n"
            "Lab,fd00::12,Selected,Yes\n"
        )["rows"]
        counts = internal_scan._selection_counts(rows)
        self.assertEqual(
            counts, {"builds": 3, "workstations_selected": 4, "reference_missing": 1, "unassigned_selected": 1}
        )

    def test_a_file_without_inpool_is_read_where_it_can_be_told_apart(self):
        rows = read_selection(
            "Build,IP,Basis\nClinical,10.40.0.10,Reference\nAdmin,,Reference\nClinical,10.40.0.11,Selected\n"
        )["rows"]
        counts = internal_scan._selection_counts(rows)
        self.assertEqual((counts["workstations_selected"], counts["reference_missing"]), (2, 1))

    def test_rows_that_contradict_themselves_are_refused_without_their_cells(self):
        for body in (
            "Build,,Selected,Yes\nBuild,192.0.2.3,Selected,No\n",
            "Build,,Selected,\n",
            "Build,,Selected,Yes\n",
            "Build,not-an-address,Selected,Yes\n",
            "Build,192.0.2.4,Reference,No\n",
        ):
            with self.subTest(body=body), self.assertRaises(option_uploads.UploadError) as raised:
                read_selection("Build,IP,Basis,InPool\n" + body)
            self.assertIn("line 2", str(raised.exception))
            self.assertNotIn("not-an-address", str(raised.exception))
            self.assertNotIn("192.0.2", str(raised.exception))

    def test_rows_kept_from_before_the_check_leave_the_site_empty_and_say_so(self):
        artifacts = {
            "internal_full_selection": {
                "selection": {
                    "HQ": [{"Build": "Build", "IP": "", "Basis": "Selected", "InPool": "Yes"}],
                    "Annex": [{"Build": "Build", "IP": "10.0.0.1", "Basis": "Selected", "InPool": "Yes"}],
                },
                "summary": {"HQ": FULL_SUMMARY, "Annex": FULL_SUMMARY},
            }
        }
        full_scan = internal_scan.build_full_scan(artifacts)
        hq = next(site for site in full_scan["sites"] if site["site"] == "HQ")
        self.assertIsNone(hq["workstations_selected"])
        self.assertEqual(hq["invalid"], 1)
        self.assertIsNone(full_scan["workstations_selected"])
        context = {
            "is_ca_model": True,
            "is_express": False,
            "option_flags": {"internal.nexpose": {"selection": "full", "full_selection": True}},
        }
        warnings = internal_scan.derive({}, artifacts, context)["warnings"]
        self.assertTrue(any("The build selection of HQ (1)" in warning for warning in warnings), warnings)


class BuildSelectionUploadTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def test_a_refused_replacement_leaves_the_stored_file(self):
        client = logged_in(self.user)
        project = ca_project()
        url = workbook_url(project)

        def upload(text):
            data = {
                "option_upload": csv_upload("HQ_Build-Selection.csv", text),
                "option": "internal.nexpose",
                "upload_key": "build_selection",
                "scope": "HQ",
            }
            return client.post(url, data)

        self.assertEqual(upload(BUILD_ROWS).status_code, 200)
        project.refresh_from_db()
        before = json.dumps(project.data_artifacts["internal_full_selection"], sort_keys=True)
        response = upload("Build,IP,Basis,InPool\nBuild,,Selected,Yes\n")
        self.assertEqual(response.status_code, 400)
        project.refresh_from_db()
        self.assertEqual(json.dumps(project.data_artifacts["internal_full_selection"], sort_keys=True), before)
