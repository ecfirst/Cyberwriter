"""Tests for Nexpose hosts against Active Directory, CA collection additions spec Part C.

The assessor's ``<site>_Nexpose-AD-Diff.csv`` gives the Internal Nexpose card
counts of the computers discovery found and did not find, and one sentence
for the report's coverage statement. Every value here is made up.
"""

# Standard Libraries
import io
import json

# Django Imports
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, SimpleTestCase, TestCase
from django.urls import reverse

# 3rd Party Libraries
from openpyxl import load_workbook

# Ghostwriter Libraries
from ghostwriter.factories import MgrFactory
from ghostwriter.reporting.supplemental_export import SupplementalDocumentBuilder
from ghostwriter.rolodex import option_cards, option_uploads
from ghostwriter.rolodex.ca_report_context import ad_comparison_sentence, build_ca_report_context
from ghostwriter.rolodex.models import Project
from ghostwriter.rolodex.scoring import internal_scan
from ghostwriter.rolodex.scoring.context import build_scoring_context, option_flag
from ghostwriter.rolodex.tests.test_scoring_registry import ca_project

PASSWORD = "SuperNaturalReporting!"

HEADER = "Name,Group,IP,OS,ADEnabled,ADLastLogon,HostClass,Note\n"
NOTE = "Asked the client about this one on the call"

# Three matched, one active computer not found, two stale, one Windows host not in the domain,
# one other host not in the domain and one with no name.
NINE_ROWS = HEADER + (
    "ws01,Matched,10.30.0.11,Windows 11,True,2026-12-01,Workstation,\n"
    "ws02,Matched,10.30.0.12,Windows 11,True,2026-12-01,Workstation,\n"
    "srv01,Matched,10.30.1.5,Windows Server 2022,True,2026-12-01,Server,\n"
    f'ws09,"AD only, active",,Windows 10,True,2026-11-30,,{NOTE}\n'
    'ws90,"AD only, stale",,Windows 7,True,2024-01-02,,\n'
    'ws91,"ad only,STALE",,Windows 7,False,2023-05-06,,\n'
    'kiosk1,"Nexpose only, Windows",10.30.2.9,Windows 10,,,Workstation,\n'
    'printer1,"Nexpose only, other",10.30.2.20,,,,Device,\n'
    ",No name,10.30.2.30,,,,Unknown,\n"
)


def context(ad=True, depth="comprehensive"):
    return {
        "is_ca_model": True,
        "depth": depth,
        "is_express": depth == "express",
        "option_flags": {"internal.nexpose": {"ad_in_scope": ad}},
    }


def put(artifacts, text, scope):
    upload = SimpleUploadedFile("x_Nexpose-AD-Diff.csv", text.encode(), content_type="text/csv")
    parsed = option_uploads.read_upload(upload, internal_scan.AD_COMPARISON)
    option_uploads.store_upload(
        artifacts, "internal.nexpose", internal_scan.AD_COMPARISON, parsed, file_name="x.csv", scope=scope
    )
    return artifacts


def totals(matched, missed):
    rows = ["ws{},Matched,,,,,,".format(index) for index in range(matched)]
    rows += ['ad{},"AD only, active",,,,,,'.format(index) for index in range(missed)]
    return HEADER + "\n".join(rows) + "\n"


class AdComparisonCountTests(SimpleTestCase):
    def test_the_four_groups_are_counted_and_the_share_worked_out(self):
        comparison = internal_scan.ad_comparison(put({}, NINE_ROWS, "HQ"), context())
        self.assertEqual(
            {key: comparison[key] for key in ("matched", "ad_only_active", "nexpose_only_windows", "no_name")},
            {"matched": 3, "ad_only_active": 1, "nexpose_only_windows": 1, "no_name": 1},
        )
        self.assertEqual(comparison["ad_only_active_pct"], 25.0)
        self.assertEqual([site["site"] for site in comparison["sites"]], ["HQ"])

    def test_two_sites_are_added_up_and_each_kept(self):
        artifacts = put(put({}, NINE_ROWS, "HQ"), totals(5, 0), "Clinic")
        comparison = internal_scan.ad_comparison(artifacts, context())
        self.assertEqual((comparison["matched"], comparison["ad_only_active"]), (8, 1))
        self.assertEqual(comparison["ad_only_active_pct"], 11.1)
        self.assertEqual(
            [(site["site"], site["matched"], site["ad_only_active_pct"]) for site in comparison["sites"]],
            [("Clinic", 5, 0.0), ("HQ", 3, 25.0)],
        )

    def test_a_file_with_only_its_header_counts_zero(self):
        comparison = internal_scan.ad_comparison(put({}, HEADER, "HQ"), context())
        self.assertEqual((comparison["matched"], comparison["no_name"]), (0, 0))
        self.assertIsNone(comparison["ad_only_active_pct"])

    def test_nothing_is_counted_without_a_file_or_with_active_directory_out_of_scope(self):
        for artifacts, ad in (({}, True), (put({}, NINE_ROWS, "HQ"), False)):
            comparison = internal_scan.ad_comparison(artifacts, context(ad=ad))
            self.assertEqual(comparison["sites"], [])
            self.assertIsNone(comparison["matched"])
            self.assertIsNone(comparison["ad_only_active_pct"])

    def test_a_group_the_file_does_not_use_refuses_the_file(self):
        with self.assertRaises(option_uploads.UploadError):
            put({}, HEADER + "ws1,Found,,,,,,\n", "HQ")

    def test_a_row_with_no_group_refuses_the_file(self):
        with self.assertRaises(option_uploads.UploadError):
            put({}, HEADER + "ws1,,,,,,,\n", "HQ")


class AdComparisonWarningTests(SimpleTestCase):
    def warnings(self, matched, missed):
        area = internal_scan.derive({}, put({}, totals(matched, missed), "HQ"), context())
        return [warning for warning in area["warnings"] if "Active Directory" in warning]

    def test_more_than_a_tenth_not_found_warns(self):
        self.assertEqual(
            self.warnings(89, 11),
            [
                "Discovery did not find 11 of the 100 active computers in Active Directory. "
                "Part of the network may not have been reached."
            ],
        )

    def test_a_tenth_or_less_does_not(self):
        self.assertEqual(self.warnings(90, 10), [])
        self.assertEqual(self.warnings(5, 0), [])

    def test_the_warning_repeats_no_note(self):
        area = internal_scan.derive({}, put({}, totals(1, 3) + f'x,"AD only, active",,,,,,{NOTE}\n', "HQ"), context())
        self.assertTrue(any("Active Directory" in warning for warning in area["warnings"]))
        self.assertNotIn(NOTE, json.dumps(area))


class AdComparisonCardTests(SimpleTestCase):
    def test_the_file_is_offered_at_both_depths_only_while_active_directory_is_in_scope(self):
        definition = internal_scan.DEFINITIONS[0]
        spec = internal_scan.AD_COMPARISON
        self.assertTrue(option_cards.upload_allowed(spec, definition, context()))
        self.assertTrue(option_cards.upload_allowed(spec, definition, context(depth="express")))
        self.assertFalse(option_cards.upload_allowed(spec, definition, context(ad=False)))
        titles = [section.get("title") for section in option_cards.filtered_sections(definition, context(ad=False))]
        self.assertFalse(any("Active Directory" in str(title) for title in titles))
        titles = [section.get("title") for section in option_cards.filtered_sections(definition, context())]
        self.assertIn("Hosts against Active Directory, all sites", titles)

    def test_the_spec_keeps_the_file_from_the_client(self):
        spec = internal_scan.AD_COMPARISON
        self.assertFalse(spec.client_export)
        self.assertEqual((spec.scope, spec.flag, spec.free_text_headers), ("site", "ad_in_scope", ("Note",)))
        self.assertFalse(spec.comprehensive_only)
        self.assertEqual(spec.artifact_key, "internal_ad_comparison")


class AdComparisonSentenceTests(SimpleTestCase):
    def counts(self, matched, missed, windows):
        return {"matched": matched, "ad_only_active": missed, "nexpose_only_windows": windows, "no_name": 0}

    def test_the_sentence_says_what_was_found_and_what_was_not(self):
        self.assertEqual(
            ad_comparison_sentence(self.counts(180, 12, 3)),
            "Discovery found 180 of the 192 active computers in Active Directory, and did not find 12. "
            "Of the Windows hosts discovery found, 3 are not in Active Directory.",
        )
        self.assertTrue(
            ad_comparison_sentence(self.counts(1, 0, 1)).endswith(
                "the 1 active computer in Active Directory, and did not find 0. "
                "Of the Windows hosts discovery found, one is not in Active Directory."
            )
        )
        self.assertEqual(
            ad_comparison_sentence(self.counts(0, 0, 0)),
            "Active Directory listed no active computers to compare with discovery. "
            "Every Windows host discovery found is in Active Directory.",
        )


class AdComparisonProjectTests(TestCase):
    """The file on a real project: the card's values, the report's sentence and the client's files."""

    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.project = ca_project()
        self.url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})

    def upload(self, text, scope="HQ"):
        data = {
            "option_upload": SimpleUploadedFile("HQ_Nexpose-AD-Diff.csv", text.encode(), content_type="text/csv"),
            "option": "internal.nexpose",
            "upload_key": "ad_comparison",
            "scope": scope,
        }
        return self.client_auth.post(self.url, data)

    def without_active_directory(self):
        scoping = dict(self.project.scoping)
        scoping["iam"] = dict(scoping.get("iam") or {}, ad=False)
        Project.objects.filter(pk=self.project.pk).update(scoping=scoping)
        self.project.refresh_from_db()

    def test_the_flag_follows_active_directory_in_the_scope(self):
        self.assertTrue(self.project.scoping["iam"]["ad"])
        self.assertTrue(option_flag(build_scoring_context(self.project, {}, {}), "internal.nexpose", "ad_in_scope"))
        self.without_active_directory()
        self.assertFalse(option_flag(build_scoring_context(self.project, {}, {}), "internal.nexpose", "ad_in_scope"))

    def test_the_file_fills_the_card_and_the_report_and_its_rows_go_nowhere(self):
        response = self.upload(NINE_ROWS)
        self.assertEqual(response.status_code, 200, response.content)
        self.assertNotIn(NOTE, response.content.decode())
        self.assertNotIn("internal_ad_comparison", response.json()["data_artifacts"])
        self.project.refresh_from_db()
        area = self.project.workbook_data["internal_nexpose"]
        self.assertEqual((area["ad_comparison"]["matched"], area["ad_comparison"]["ad_only_active"]), (3, 1))
        self.assertTrue(any("did not find 1 of the 4" in warning for warning in area["warnings"]))

        coverage = build_ca_report_context(self.project)["internal_coverage"]
        self.assertEqual(coverage["ad_comparison"]["nexpose_only_windows"], 1)
        self.assertEqual(coverage["ad_comparison"]["ad_only_active_pct"], 25.0)
        self.assertTrue(coverage["ad_comparison_text"].startswith("Discovery found 3 of the 4 active computers"))
        self.assertNotIn("sites", coverage["ad_comparison"])
        everything = json.dumps(build_ca_report_context(self.project), default=str)
        self.assertNotIn(NOTE, everything)
        self.assertNotIn("ws09", everything)

        page = self.client_auth.get(reverse("rolodex:project_detail", kwargs={"pk": self.project.pk}))
        self.assertEqual(page.status_code, 200)
        self.assertNotIn(NOTE, page.content.decode())

        for name, content in SupplementalDocumentBuilder(self.project).build():
            self.assertNotIn("AD-Diff", name)
            if not name.endswith(".xlsx"):
                continue
            for sheet in load_workbook(io.BytesIO(content)).worksheets:
                for row in sheet.iter_rows(values_only=True):
                    for value in row:
                        self.assertNotIn(NOTE, str(value or ""))
                        self.assertNotIn("ws09", str(value or ""), name)

    def test_without_active_directory_the_file_is_refused_and_the_report_says_nothing(self):
        self.without_active_directory()
        response = self.upload(NINE_ROWS)
        self.assertEqual(response.status_code, 400)
        self.project.refresh_from_db()
        self.assertNotIn("internal_ad_comparison", self.project.data_artifacts or {})
        coverage = build_ca_report_context(self.project)["internal_coverage"]
        self.assertIsNone(coverage["ad_comparison"])
        self.assertEqual(coverage["ad_comparison_text"], "")
