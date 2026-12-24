"""Tests for the Comprehensive scan selection, CA collection additions spec Part E.

The sampler's ``<site>_Build-Selection.csv`` and ``<site>_Full-Summary.txt``
fill the Internal Nexpose card's Comprehensive counts and one sentence for the
report's coverage statement. Every value here is made up.
"""

# Standard Libraries
import io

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
from ghostwriter.rolodex.ca_report_context import build_ca_report_context, full_scan_sentence
from ghostwriter.rolodex.scoring import internal_scan
from ghostwriter.rolodex.tests.test_scoring_registry import ca_project

PASSWORD = "SuperNaturalReporting!"

HEADER = "Order,Build,IP,Hostname,OS,OSVersion,Subnet,Basis,InPool,Ambiguous,Notes\n"
# Two builds: the first's reference machine found, the second's not; one workstation matching no build.
SELECTION = HEADER + (
    "1,Clinic Workstations,10.40.1.10,clinic-ref,Windows 11,23H2,10.40.1.0/24,Reference,Yes,No,\n"
    "2,Clinic Workstations,10.40.1.21,clinic-21,Windows 11,23H2,10.40.1.0/24,Selected,Yes,No,\n"
    "3,Clinic Workstations,10.40.2.22,clinic-22,Windows 11,23H2,10.40.2.0/24,Selected,Yes,No,\n"
    "4,Office Laptops,,office-ref,,,,Reference,No,No,Not found by discovery\n"
    "5,Office Laptops,10.40.3.31,office-31,Windows 10,22H2,10.40.3.0/24,Selected,Yes,No,\n"
    "6,Office Laptops,10.40.3.32,office-32,Windows 10,22H2,10.40.3.0/24,Selected,Yes,Yes,\n"
    "7,(unassigned),10.40.4.41,odd-41,Windows 10,21H2,10.40.4.0/24,Selected,Yes,No,\n"
)
SUMMARY = (
    "nexpose_sampler.py 3.0\n"
    "Engagement ID:    ENG-0001\n"
    "Depth:            comprehensive\n"
    "\n"
    "Pool\n"
    "  Assets in the site:   450\n"
    "  Hosts in the pool:    412\n"
    "  Eligible hosts:       400 (300 Workstation, 100 Server)\n"
    "\n"
    "Targets\n"
    "  Total:                44\n"
    "  Servers and devices:  38 (30 Server, 8 Device)\n"
    "  Reference machines:   1 of 2 build(s)\n"
)


def context(depth="comprehensive", selection="full"):
    return {
        "is_ca_model": True,
        "depth": depth,
        "is_express": depth == "express",
        "option_flags": {"internal.nexpose": {"selection": selection, "full_selection": selection == "full"}},
    }


def put(artifacts, spec, text, scope, name="x.csv"):
    upload = SimpleUploadedFile(name, text.encode(), content_type="text/plain")
    parsed = option_uploads.read_upload(upload, spec)
    option_uploads.store_upload(artifacts, "internal.nexpose", spec, parsed, file_name=name, scope=scope)
    return artifacts


class FullScanCountTests(SimpleTestCase):
    def test_the_selection_and_summary_are_counted(self):
        artifacts = put(
            put({}, internal_scan.BUILD_SELECTION, SELECTION, "HQ"), internal_scan.FULL_SUMMARY, SUMMARY, "HQ"
        )
        full_scan = internal_scan.build_full_scan(artifacts)
        expected = {
            "builds": 2,
            "workstations_selected": 6,
            "reference_missing": 1,
            "unassigned_selected": 1,
            "hosts_discovered": 412,
            "servers_and_devices": 38,
        }
        self.assertEqual({key: full_scan[key] for key in expected}, expected)
        self.assertEqual(full_scan["sites"], [{"site": "HQ", **expected}])

    def test_two_sites_are_added_up_and_a_missing_file_leaves_the_total_empty(self):
        artifacts = put({}, internal_scan.BUILD_SELECTION, SELECTION, "HQ")
        put(
            artifacts,
            internal_scan.BUILD_SELECTION,
            HEADER + "1,Clinic Workstations,10.9.0.1,,,,,Selected,Yes,,\n",
            "Annex",
        )
        put(artifacts, internal_scan.FULL_SUMMARY, SUMMARY, "HQ")
        full_scan = internal_scan.build_full_scan(artifacts)
        self.assertEqual((full_scan["workstations_selected"], full_scan["builds"]), (7, 3))
        self.assertIsNone(full_scan["hosts_discovered"])
        self.assertEqual([site["site"] for site in full_scan["sites"]], ["Annex", "HQ"])
        put(artifacts, internal_scan.FULL_SUMMARY, SUMMARY.replace("412", "20").replace("38 (", "4 ("), "Annex")
        full_scan = internal_scan.build_full_scan(artifacts)
        self.assertEqual((full_scan["hosts_discovered"], full_scan["servers_and_devices"]), (432, 42))

    def test_nothing_uploaded_gives_empty_figures(self):
        full_scan = internal_scan.build_full_scan({})
        self.assertEqual(full_scan["sites"], [])
        self.assertIsNone(full_scan["workstations_selected"])

    def test_the_summary_lines_are_read_as_the_sample_summary_is(self):
        self.assertEqual(
            internal_scan.parse_full_summary(SUMMARY), {"hosts_discovered": 412, "servers_and_devices": 38}
        )
        self.assertEqual(
            internal_scan.parse_full_summary("nothing here"), {"hosts_discovered": None, "servers_and_devices": None}
        )

    def test_a_basis_or_pool_answer_the_tool_does_not_write_refuses_the_file(self):
        for row in (
            "1,A,10.0.0.1,,,,,Chosen,Yes,,\n",
            "1,A,10.0.0.1,,,,,Selected,Maybe,,\n",
            "1,,10.0.0.1,,,,,Selected,Yes,,\n",
        ):
            with self.subTest(row=row), self.assertRaises(option_uploads.UploadError):
                put({}, internal_scan.BUILD_SELECTION, HEADER + row, "HQ")

    def test_the_notes_column_is_not_kept(self):
        artifacts = put({}, internal_scan.BUILD_SELECTION, SELECTION, "HQ")
        self.assertNotIn("Not found by discovery", str(artifacts))


class FullScanCardTests(SimpleTestCase):
    def test_the_files_are_offered_on_a_comprehensive_only(self):
        definition = internal_scan.DEFINITIONS[0]
        for spec in (internal_scan.BUILD_SELECTION, internal_scan.FULL_SUMMARY):
            self.assertTrue(option_cards.upload_allowed(spec, definition, context()))
            self.assertFalse(option_cards.upload_allowed(spec, definition, context(depth="express")))
        titles = [section.get("title") for section in option_cards.filtered_sections(definition, context("express"))]
        self.assertFalse(any("Comprehensive" in str(title) for title in titles))
        titles = [section.get("title") for section in option_cards.filtered_sections(definition, context())]
        self.assertIn("Comprehensive selection, all sites", titles)

    def test_the_selection_goes_to_the_client_and_the_summary_does_not(self):
        self.assertTrue(internal_scan.BUILD_SELECTION.client_export)
        self.assertEqual(internal_scan.FULL_SUMMARY.fmt, "text")
        self.assertEqual((internal_scan.BUILD_SELECTION.scope, internal_scan.FULL_SUMMARY.scope), ("site", "site"))

    def test_a_comprehensive_is_not_asked_for_the_express_sample_files(self):
        area = internal_scan.derive({}, {}, context(selection="full"))
        self.assertFalse(any("sample" in warning.lower() for warning in area["warnings"]))
        area = internal_scan.derive({}, {}, context(depth="express", selection="sample"))
        self.assertTrue(any("no sample selection file" in warning for warning in area["warnings"]))


class FullScanSentenceTests(SimpleTestCase):
    def counts(self, **changes):
        counts = {
            "hosts_discovered": 412,
            "servers_and_devices": 38,
            "builds": 2,
            "workstations_selected": 6,
            "unassigned_selected": 1,
            "reference_missing": 1,
        }
        counts.update(changes)
        return counts

    def test_the_sentence_names_the_builds_and_what_matched_none(self):
        self.assertEqual(
            full_scan_sentence(self.counts()),
            "Of the 412 hosts discovery identified, 38 servers and infrastructure devices were selected for "
            "credentialed scanning, and 5 workstations across the 2 workstation builds the client described, "
            "with 1 more from workstations that matched none of those builds. Discovery did not find the "
            "reference machine of 1 build.",
        )

    def test_without_builds_or_workstations(self):
        self.assertTrue(
            full_scan_sentence(self.counts(builds=0, workstations_selected=0, unassigned_selected=0)).endswith(
                "selected for credentialed scanning. No workstations were selected. "
                "Discovery did not find the reference machine of 1 build."
            )
        )
        self.assertIn(
            "1 server or infrastructure device was selected",
            full_scan_sentence(self.counts(servers_and_devices=1, reference_missing=0)),
        )


class FullScanProjectTests(TestCase):
    """The files on a real project: the card's values, the report's sentence and the client's files."""

    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))

    def upload(self, project, key, text, name):
        url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": project.pk})
        data = {
            "option_upload": SimpleUploadedFile(name, text.encode(), content_type="text/plain"),
            "option": "internal.nexpose",
            "upload_key": key,
            "scope": "HQ",
        }
        return self.client_auth.post(url, data)

    def test_the_files_fill_the_card_the_report_and_the_clients_workbook(self):
        project = ca_project()
        self.assertEqual(self.upload(project, "build_selection", SELECTION, "HQ_Build-Selection.csv").status_code, 200)
        coverage = build_ca_report_context(project.__class__.objects.get(pk=project.pk))["internal_coverage"]
        self.assertIsNone(coverage["full_scan"])
        self.assertEqual(coverage["full_scan_text"], "")
        response = self.upload(project, "full_summary", SUMMARY, "HQ_Full-Summary.txt")
        self.assertEqual(response.status_code, 200, response.content)
        project.refresh_from_db()
        self.assertEqual(project.workbook_data["internal_nexpose"]["full_scan"]["workstations_selected"], 6)

        coverage = build_ca_report_context(project)["internal_coverage"]
        self.assertEqual(coverage["selection"], "full")
        self.assertEqual(coverage["hosts_discovered"], 412)
        self.assertEqual(coverage["full_scan"]["reference_missing"], 1)
        self.assertTrue(coverage["full_scan_text"].startswith("Of the 412 hosts discovery identified, 38 servers"))
        self.assertNotIn("sites", coverage["full_scan"])

        found = False
        for name, content in SupplementalDocumentBuilder(project).build():
            if not name.endswith(".xlsx"):
                continue
            for sheet in load_workbook(io.BytesIO(content)).worksheets:
                for row in sheet.iter_rows(values_only=True):
                    found = found or "clinic-21" in [str(value or "") for value in row]
                    self.assertNotIn("Engagement ID", " ".join(str(value or "") for value in row))
        self.assertTrue(found)

    def test_an_express_refuses_the_files(self):
        express = ca_project(depth="express")
        self.assertEqual(self.upload(express, "build_selection", SELECTION, "x.csv").status_code, 400)
        express.refresh_from_db()
        self.assertNotIn("internal_full_selection", express.data_artifacts or {})
