"""Tests for the manual validation results of CA collection additions spec, Part A.

The assessor's ``<site>_Validation.csv`` fills the validation counts and the
confirmed rows on the External and Internal Nexpose cards. Every value here
is made up.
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
from ghostwriter.rolodex.scoring import internal_scan, rule_inputs, typed_fields, validation_results
from ghostwriter.rolodex.tests.test_scoring_registry import ca_project

PASSWORD = "SuperNaturalReporting!"

HEADER = "IP,Hostname,VulnID,Title,CVEs,Source,Tested,Result,Method,Date,Assessor,Evidence,Notes\n"
EVIDENCE = "Banner read back as build 9.9.9 on port 8443"
NOTES = "Fragile device; held back on the request of the client"

# Five candidates: three tested, two confirmed, two not tested.
FIVE_ROWS = HEADER + (
    f"10.20.0.1,dc1.example.test,v-1,Default login,,Nexpose,Yes,Confirmed,Exploit module,2026-12-01,AB,{EVIDENCE},\n"
    "10.20.0.30,old1.example.test,v-2,Telnet enabled,,Nexpose,Yes,Confirmed,Manual check,2026-12-01,AB,,\n"
    "10.20.1.40,pc40.example.test,v-3,Old TLS,,Nexpose,Yes,Not exploitable,,2026-12-01,AB,,\n"
    f"10.20.1.41,pc41.example.test,v-4,Weak cipher,,Nexpose,No,Not tested,,,AB,,{NOTES}\n"
    "10.20.1.42,pc42.example.test,v-5,Weak cipher,,Nexpose,No,Not tested,,,AB,,Out of the test window\n"
)


def context(validation=True, depth="comprehensive"):
    return {
        "is_ca_model": True,
        "depth": depth,
        "is_express": depth == "express",
        "option_flags": {
            "external.nexpose": {"validation": validation},
            "internal.nexpose": {"validation": validation},
        },
    }


def put(artifacts, option_id, spec, text, scope=None):
    upload = SimpleUploadedFile("x_Validation.csv", text.encode(), content_type="text/csv")
    parsed = option_uploads.read_upload(upload, spec)
    option_uploads.store_upload(artifacts, option_id, spec, parsed, file_name="x_Validation.csv", scope=scope)
    return artifacts


def external(text):
    return put({}, "external.nexpose", typed_fields.EXTERNAL_VALIDATION, text)


class ValidationCountTests(SimpleTestCase):
    def test_five_rows_give_three_tested_two_confirmed_and_two_not_tested(self):
        values = typed_fields.derive_validated({}, external(FIVE_ROWS), context())
        self.assertEqual(
            (values["validated_tested"], values["validated_exploitable"], values["validated_not_tested"]), (3, 2, 2)
        )
        self.assertEqual(values["validation_source"], "file")
        self.assertEqual(
            values["validated_exploitable_rows"],
            [
                {
                    "host": "10.20.0.1",
                    "vulnerability": "Default login",
                    "how_confirmed": "Exploit module",
                    "host_name": "dc1.example.test",
                },
                {
                    "host": "10.20.0.30",
                    "vulnerability": "Telnet enabled",
                    "how_confirmed": "Manual check",
                    "host_name": "old1.example.test",
                },
            ],
        )
        self.assertEqual(values["warnings"], [])

    def test_a_result_the_file_does_not_use_refuses_the_file(self):
        text = HEADER + "10.20.0.1,,,Default login,,,Yes,maybe,,,,,\n"
        upload = SimpleUploadedFile("x.csv", text.encode(), content_type="text/csv")
        with self.assertRaises(option_uploads.UploadError) as raised:
            option_uploads.read_upload(upload, typed_fields.EXTERNAL_VALIDATION)
        self.assertIn("Result", str(raised.exception))
        self.assertNotIn("maybe", str(raised.exception))

    def test_a_method_the_report_does_not_use_refuses_the_file(self):
        text = HEADER + "10.20.0.1,,,Default login,,,Yes,Confirmed,Guessed,,,,\n"
        upload = SimpleUploadedFile("x.csv", text.encode(), content_type="text/csv")
        with self.assertRaises(option_uploads.UploadError):
            option_uploads.read_upload(upload, typed_fields.EXTERNAL_VALIDATION)

    def test_a_file_with_only_its_header_counts_zero(self):
        values = typed_fields.derive_validated({"validated_tested": 4}, external(HEADER), context())
        self.assertEqual(
            (values["validated_tested"], values["validated_exploitable"], values["validated_not_tested"]), (0, 0, 0)
        )
        self.assertEqual(values["validated_exploitable_rows"], [])
        self.assertEqual(values["validated_tested_typed"], 4)

    def test_removing_the_file_puts_back_what_was_typed(self):
        typed_rows = [{"host": "203.0.113.5", "vulnerability": "Open relay", "how_confirmed": "Sent a test"}]
        area = {"validated_tested": 7, "validated_exploitable": 1, "validated_exploitable_rows": typed_rows}
        artifacts = external(FIVE_ROWS)
        area.update(typed_fields.derive_validated(area, artifacts, context()))
        self.assertEqual(area["validated_tested"], 3)
        # A save made while the file is there does not change what was typed.
        area["validated_tested"] = 99
        area.update(typed_fields.derive_validated(area, artifacts, context()))
        self.assertEqual((area["validated_tested"], area["validated_tested_typed"]), (3, 7))

        option_uploads.remove_upload(artifacts, "external.nexpose", typed_fields.EXTERNAL_VALIDATION)
        area.update(typed_fields.derive_validated(area, artifacts, context()))
        self.assertEqual(area["validation_source"], "typed")
        self.assertEqual((area["validated_tested"], area["validated_exploitable"]), (7, 1))
        self.assertEqual(area["validated_exploitable_rows"], typed_rows)
        self.assertIsNone(area["validated_not_tested"])

    def test_a_file_out_of_scope_is_not_read(self):
        artifacts = external(FIVE_ROWS)
        area = {"validated_tested": 7}
        for scope in (context(validation=False), context(depth="express")):
            values = typed_fields.derive_validated(area, artifacts, scope)
            self.assertEqual(values["validation_source"], "typed")
            self.assertEqual(values["validated_tested"], 7)

    def test_internal_sites_are_added_up_and_each_row_names_its_site(self):
        artifacts = {}
        put(artifacts, internal_scan.OPTION_ID, internal_scan.VALIDATION, FIVE_ROWS, scope="HQ")
        put(
            artifacts,
            internal_scan.OPTION_ID,
            internal_scan.VALIDATION,
            HEADER + "10.30.0.9,fs9.example.test,v-9,SMB signing off,,,Yes,Confirmed,Public exploit,,,,\n",
            scope="Clinic",
        )
        values = internal_scan.derive({}, artifacts, context())
        self.assertEqual(
            (values["validated_tested"], values["validated_exploitable"], values["validated_not_tested"]), (4, 3, 2)
        )
        self.assertEqual(
            sorted((row["site"], row["host"]) for row in values["validated_exploitable_rows"]),
            [("Clinic", "10.30.0.9"), ("HQ", "10.20.0.1"), ("HQ", "10.20.0.30")],
        )

    def test_a_confirmed_host_in_the_required_bucket_is_validated_on_required(self):
        selection = (
            "Order,IP,Hostname,HostClass,Subnet,Bucket,Basis,RiskReasons\n"
            "1,10.20.0.1,dc1.example.test,Server,10.20.0.0/24,Required,DC: AD inventory,\n"
            "2,10.20.1.40,pc40.example.test,Workstation,10.20.1.0/24,Random,Workstation,\n"
        )
        artifacts = {"internal_nexpose_metrics": {"summary": {"unique_high": 2, "unique_med": 1, "unique_low": 0}}}
        put(artifacts, internal_scan.OPTION_ID, internal_scan.SAMPLE_SELECTION, selection, scope="HQ")
        put(artifacts, internal_scan.OPTION_ID, internal_scan.VALIDATION, FIVE_ROWS, scope="HQ")
        area = internal_scan.derive({"hosts_scanned": 40}, artifacts, context())
        area["hosts_scanned"] = 40
        inputs = rule_inputs.internal_nexpose_inputs(area, artifacts, context())
        self.assertEqual(inputs["validated_exploitable"], 2)
        self.assertIs(inputs["validated_on_required"], True)

    def test_the_external_rule_input_reads_the_file_count(self):
        artifacts = external(FIVE_ROWS)
        artifacts["external_nexpose_metrics"] = {"summary": {"unique_high": 1, "unique_med": 0, "unique_low": 0}}
        area = typed_fields.derive_validated({"validated_exploitable": 9}, artifacts, context())
        self.assertEqual(rule_inputs.external_nexpose_inputs(area, artifacts, context())["validated_exploitable"], 2)


class ValidationWarningTests(SimpleTestCase):
    def warnings(self, rows, area=None):
        return typed_fields.derive_validated(area or {}, external(HEADER + rows), context())["warnings"]

    def test_confirmed_but_not_tested(self):
        found = self.warnings("10.0.0.1,,,A,,,No,Confirmed,Manual check,,,,Why\n")
        self.assertEqual(len(found), 1)
        self.assertIn("Confirmed with Tested = No", found[0])
        self.assertIn("10.0.0.1", found[0])

    def test_tested_but_not_tested(self):
        found = self.warnings("10.0.0.2,,,A,,,Yes,Not tested,,,,,\n")
        self.assertEqual(len(found), 1)
        self.assertIn("Tested = Yes with a result of Not tested", found[0])

    def test_confirmed_with_no_method(self):
        found = self.warnings("10.0.0.3,,,A,,,Yes,Confirmed,,,,,\n")
        self.assertEqual(len(found), 1)
        self.assertIn("no Method", found[0])

    def test_not_tested_with_no_reason(self):
        found = self.warnings("10.0.0.4,,,A,,,No,Not tested,,,,,\n10.0.0.5,,,A,,,No,Not tested,,,,,Reason\n")
        self.assertEqual(len(found), 1)
        self.assertIn("1 row of the validation file", found[0])
        self.assertIn("10.0.0.4", found[0])
        self.assertNotIn("10.0.0.5", found[0])

    def test_a_warning_names_five_rows_and_counts_the_rest(self):
        rows = "".join(f"10.0.1.{number},,,A,,,No,Not tested,,,,,\n" for number in range(1, 8))
        found = self.warnings(rows)
        self.assertIn("7 rows", found[0])
        self.assertIn("and 2 more", found[0])

    def test_in_scope_with_neither_a_file_nor_typed_counts(self):
        values = typed_fields.derive_validated({}, {}, context())
        self.assertEqual(len(values["warnings"]), 1)
        self.assertIn("neither a validation file nor typed counts", values["warnings"][0])
        self.assertEqual(typed_fields.derive_validated({"validated_tested": 0}, {}, context())["warnings"], [])
        self.assertEqual(typed_fields.derive_validated({}, {}, context(validation=False))["warnings"], [])

    def test_no_warning_repeats_free_text(self):
        found = self.warnings(f"10.0.0.6,,,A,,,No,Confirmed,,,,{EVIDENCE},{NOTES}\n")
        self.assertTrue(found)
        for warning in found:
            self.assertNotIn(EVIDENCE, warning)
            self.assertNotIn(NOTES, warning)


class ValidationCardTests(SimpleTestCase):
    def test_the_card_offers_the_file_only_when_validation_is_in_scope_at_comprehensive(self):
        definition = typed_fields.EXTERNAL_NEXPOSE
        spec = typed_fields.EXTERNAL_VALIDATION
        self.assertTrue(option_cards.upload_allowed(spec, definition, context()))
        self.assertFalse(option_cards.upload_allowed(spec, definition, context(validation=False)))
        self.assertFalse(option_cards.upload_allowed(spec, definition, context(depth="express")))
        express_types = [
            section["type"] for section in option_cards.filtered_sections(definition, context(depth="express"))
        ]
        self.assertNotIn("uploads", express_types)
        self.assertIn("fields", express_types)

    def test_the_specs_keep_the_file_from_the_client(self):
        for spec in (typed_fields.EXTERNAL_VALIDATION, internal_scan.VALIDATION):
            self.assertFalse(spec.client_export)
            self.assertEqual(spec.free_text_headers, ("Evidence", "Notes"))
            self.assertEqual(spec.flag, "validation")
            self.assertTrue(spec.comprehensive_only)
        self.assertIsNone(typed_fields.EXTERNAL_VALIDATION.scope)
        self.assertEqual(internal_scan.VALIDATION.scope, "site")
        self.assertEqual(
            (typed_fields.EXTERNAL_VALIDATION.artifact_key, internal_scan.VALIDATION.artifact_key),
            ("external_validation", "internal_validation"),
        )

    def test_typed_sections_show_without_a_file_and_file_sections_with_one(self):
        sections = typed_fields.VALIDATED_CARD["sections"]
        by_type = {section["type"]: section for section in sections}
        self.assertEqual(by_type["fields"]["show_if"], {"path": "validation_source", "not_equals": "file"})
        self.assertEqual(by_type["list"]["show_if"], {"path": "validation_source", "not_equals": "file"})
        self.assertEqual(by_type["metrics"]["show_if"], {"path": "validation_source", "equals": "file"})
        self.assertEqual(by_type["table"]["show_if"], {"path": "validation_source", "equals": "file"})

    def test_the_methods_are_the_three_agreed(self):
        self.assertEqual(validation_results.METHOD_CHOICES, ("Exploit module", "Public exploit", "Manual check"))


class ValidationUploadViewTests(TestCase):
    """The file on a real project: what the page gets back, the report reads and the client is sent."""

    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.project = ca_project()
        self.url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})

    def upload(self, option, text, scope=None):
        data = {
            "option_upload": SimpleUploadedFile("x_Validation.csv", text.encode(), content_type="text/csv"),
            "option": option,
            "upload_key": "validation_results",
        }
        if scope:
            data["scope"] = scope
        return self.client_auth.post(self.url, data)

    def post_json(self, payload):
        return self.client_auth.post(self.url, json.dumps(payload), content_type="application/json")

    def test_the_file_fills_both_cards_and_its_prose_goes_nowhere(self):
        response = self.post_json({"areas": {"external_nexpose": {"validated_tested": 7, "validated_exploitable": 1}}})
        self.assertEqual(response.status_code, 200, response.content)
        response = self.upload("external.nexpose", FIVE_ROWS)
        self.assertEqual(response.status_code, 200, response.content)
        self.assertNotIn(EVIDENCE, response.content.decode())
        self.assertNotIn(NOTES, response.content.decode())
        self.assertNotIn("external_validation", response.json()["data_artifacts"])
        response = self.upload("internal.nexpose", FIVE_ROWS, scope="HQ")
        self.assertEqual(response.status_code, 200, response.content)
        self.assertNotIn(EVIDENCE, response.content.decode())

        self.project.refresh_from_db()
        workbook = self.project.workbook_data
        self.assertEqual(
            (workbook["external_nexpose"]["validated_tested"], workbook["external_nexpose"]["validated_exploitable"]),
            (3, 2),
        )
        self.assertEqual(workbook["external_nexpose"]["validated_tested_typed"], 7)
        self.assertEqual(workbook["internal_nexpose"]["validated_exploitable"], 2)
        self.assertEqual(workbook["internal_nexpose"]["validated_exploitable_rows"][0]["site"], "HQ")
        # What the report reads holds no prose from the file.
        self.assertNotIn(EVIDENCE, json.dumps(workbook))
        self.assertNotIn(NOTES, json.dumps(workbook))

        page = self.client_auth.get(reverse("rolodex:project_detail", kwargs={"pk": self.project.pk}))
        self.assertEqual(page.status_code, 200)
        self.assertNotIn(EVIDENCE, page.content.decode())
        self.assertNotIn(NOTES, page.content.decode())

        for name, content in SupplementalDocumentBuilder(self.project).build():
            self.assertNotIn("Validation", name)
            if not name.endswith(".xlsx"):
                continue
            for sheet in load_workbook(io.BytesIO(content)).worksheets:
                self.assertNotIn("validation", sheet.title.lower())
                for row in sheet.iter_rows(values_only=True):
                    for value in row:
                        self.assertNotIn(EVIDENCE, str(value or ""))
                        self.assertNotIn("Default login", str(value or ""), name)

    def test_removing_the_file_on_the_page_puts_back_what_was_typed(self):
        self.post_json({"areas": {"external_nexpose": {"validated_tested": 7, "validated_exploitable": 1}}})
        self.assertEqual(self.upload("external.nexpose", FIVE_ROWS).status_code, 200)
        response = self.post_json(
            {"remove_option_upload": {"option": "external.nexpose", "upload_key": "validation_results"}}
        )
        self.assertEqual(response.status_code, 200, response.content)
        self.project.refresh_from_db()
        area = self.project.workbook_data["external_nexpose"]
        self.assertEqual((area["validated_tested"], area["validated_exploitable"]), (7, 1))
        self.assertEqual(area["validation_source"], "typed")
        self.assertNotIn("external_validation", self.project.data_artifacts)

    def test_an_express_refuses_the_file(self):
        express = ca_project(depth="express")
        url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": express.pk})
        data = {
            "option_upload": SimpleUploadedFile("x.csv", FIVE_ROWS.encode(), content_type="text/csv"),
            "option": "external.nexpose",
            "upload_key": "validation_results",
        }
        response = self.client_auth.post(url, data)
        self.assertEqual(response.status_code, 400)
        express.refresh_from_db()
        self.assertNotIn("external_validation", express.data_artifacts or {})
