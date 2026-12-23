"""Tests for the firewall rule review of CA collection additions spec, Part B.

The assessor's ``<client>_FW-Rule-Review.csv`` fills the rule counts on the
Firewall Rules card, and the rules that are not Justified are listed for the
client. Every value here is made up.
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
from ghostwriter.rolodex import option_uploads
from ghostwriter.rolodex.models import Project
from ghostwriter.rolodex.scoring import firewall_rule_review, rule_inputs, typed_fields
from ghostwriter.rolodex.tests.test_scoring_registry import ca_project

PASSWORD = "SuperNaturalReporting!"

HEADER = (
    "Firewall,Rule,Source,Destination,Service,Action,Assessment,AnyToAny,Enabled,FromUntrustedZone,"
    "StatedReason,Notes\n"
)
REASON = "Vendor support link for the imaging system"
NOTE = "Asked the network lead; no owner known"

# Two firewalls, seven rules (one firewall written two ways). Five are not Justified.
SEVEN_RULES = HEADER + (
    f"FW-A,10,any,10.0.0.5,443,allow,Justified,No,Yes,No,{REASON},\n"
    f"FW-A,11,any,any,any,allow,No reason given,Yes,Yes,Yes,,{NOTE}\n"
    "FW-A,12,10.1.0.0/16,any,any,allow,Reason does not match the rule,Yes,No,No,Backups,Checked\n"
    "FW-A,=1+1,10.2.0.0/16,10.3.0.9,22,allow,Broader than the reason needs,No,,,,Too wide\n"
    "fw-a ,14,10.4.0.0/16,any,123,allow,Disabled or unused,No,No,,,Unused\n"
    "FW-B,1,any,any,any,allow,No reason given,Yes,,Unknown,,\n"
    "FW-B,2,10.9.0.0/16,10.0.0.5,443,allow,Justified,No,Yes,No,,\n"
)


def context(depth="comprehensive", evidence=None):
    values = {"is_ca_model": True, "depth": depth, "is_express": depth == "express", "option_flags": {}}
    if evidence:
        values["firewall_evidence"] = {"state": evidence}
    return values


def stored(text):
    upload = SimpleUploadedFile("x_FW-Rule-Review.csv", text.encode(), content_type="text/csv")
    parsed = option_uploads.read_upload(upload, firewall_rule_review.RULE_REVIEW)
    artifacts = {}
    option_uploads.store_upload(
        artifacts, "firewall.rules", firewall_rule_review.RULE_REVIEW, parsed, file_name="x.csv"
    )
    return artifacts


class RuleReviewCountTests(SimpleTestCase):
    def test_counts_and_one_line_per_firewall(self):
        values = typed_fields.derive_firewall_rules({}, stored(SEVEN_RULES), context())
        self.assertEqual(
            {key: values[key] for key in (*firewall_rule_review.TYPED_KEYS, *firewall_rule_review.FILE_ONLY_KEYS)},
            {
                "rules_total": 7,
                "rules_no_reason": 2,
                # Rule 12 is any-to-any but disabled, so it is not counted.
                "rules_any_any": 2,
                "rules_any_any_untrusted": 1,
                "rules_reason_mismatch": 1,
                "rules_too_broad": 1,
                "rules_disabled": 1,
            },
        )
        self.assertEqual(values["rule_review_source"], "file")
        self.assertEqual(
            values["rule_review_firewalls"],
            [
                {"name": "FW-A", "rules_total": 5, "rules_no_reason": 1, "rules_any_any": 1},
                {"name": "FW-B", "rules_total": 2, "rules_no_reason": 1, "rules_any_any": 1},
            ],
        )

    def test_an_assessment_the_file_does_not_use_refuses_the_file(self):
        upload = SimpleUploadedFile("x.csv", (HEADER + "FW-A,1,,,,,Looks fine,No,,,,\n").encode())
        with self.assertRaises(option_uploads.UploadError) as raised:
            option_uploads.read_upload(upload, firewall_rule_review.RULE_REVIEW)
        self.assertIn("Assessment", str(raised.exception))
        self.assertNotIn("Looks fine", str(raised.exception))

    def test_a_blank_any_to_any_refuses_the_file(self):
        upload = SimpleUploadedFile("x.csv", (HEADER + "FW-A,1,,,,,Justified,,,,,\n").encode())
        with self.assertRaises(option_uploads.UploadError):
            option_uploads.read_upload(upload, firewall_rule_review.RULE_REVIEW)

    def test_removing_the_file_puts_back_what_was_typed(self):
        area = {"rules_total": 120, "rules_no_reason": 31, "rules_any_any": 2}
        artifacts = stored(SEVEN_RULES)
        area.update(typed_fields.derive_firewall_rules(area, artifacts, context()))
        self.assertEqual(area["rules_total"], 7)
        option_uploads.remove_upload(artifacts, "firewall.rules", firewall_rule_review.RULE_REVIEW)
        area.update(typed_fields.derive_firewall_rules(area, artifacts, context()))
        self.assertEqual((area["rules_total"], area["rules_no_reason"], area["rules_any_any"]), (120, 31, 2))
        self.assertEqual(area["rule_review_source"], "typed")
        self.assertIsNone(area["rules_too_broad"])
        self.assertEqual(area["rule_review_firewalls"], [])

    def test_an_express_does_not_read_a_file_kept_from_a_comprehensive(self):
        values = typed_fields.derive_firewall_rules({"rules_total": 4}, stored(SEVEN_RULES), context("express"))
        self.assertEqual((values["rules_total"], values["rule_review_source"]), (4, "typed"))
        self.assertEqual(values["rule_review_warnings"], [])

    def test_the_rule_inputs_are_the_same_from_the_file_as_from_the_same_numbers_typed(self):
        artifacts = stored(SEVEN_RULES)
        from_file = typed_fields.derive_firewall_rules({}, artifacts, context())
        typed = {"rules_total": 7, "rules_no_reason": 2, "rules_any_any": 2}
        file_inputs = rule_inputs.firewall_rules_inputs(from_file, artifacts, context())
        typed_inputs = rule_inputs.firewall_rules_inputs(typed, {}, context())
        for name in ("rules_total", "any_any", "no_reason", "no_reason_pct", "complexity_count"):
            self.assertEqual(file_inputs[name], typed_inputs[name], name)
        self.assertEqual(file_inputs["rules_too_broad"], 1)
        self.assertIsNone(typed_inputs["rules_too_broad"])
        names = rule_inputs.INPUT_NAMES[("firewall", "rules")]
        for name in firewall_rule_review.FILE_ONLY_KEYS:
            self.assertIn(name, names)
            self.assertEqual(rule_inputs.INPUT_KINDS[("firewall", "rules")][name], "number")


class RuleReviewWarningTests(SimpleTestCase):
    AUDIT = {
        "firewall_metrics": {
            "devices": [{"device": "fw-a"}, {"device": "FW-C"}, {"device": "Unknown Device"}, "not a device"]
        }
    }

    def artifacts(self):
        artifacts = stored(SEVEN_RULES)
        artifacts.update(self.AUDIT)
        return artifacts

    def test_a_firewall_with_audit_findings_and_no_review_rows_is_told_while_the_audit_is_current(self):
        warnings = typed_fields.derive_firewall_rules({}, self.artifacts(), context(evidence="current"))[
            "rule_review_warnings"
        ]
        device = [warning for warning in warnings if "firewall audit" in warning]
        self.assertEqual(len(device), 1)
        self.assertIn("FW-C", device[0])
        self.assertNotIn("fw-a", device[0])
        self.assertNotIn("Unknown Device", device[0])
        for state in ("stale", "parse_error", None):
            warnings = typed_fields.derive_firewall_rules({}, self.artifacts(), context(evidence=state))[
                "rule_review_warnings"
            ]
            self.assertFalse([warning for warning in warnings if "firewall audit" in warning], state)

    def test_a_rule_that_is_not_justified_and_has_no_note(self):
        warnings = typed_fields.derive_firewall_rules({}, stored(SEVEN_RULES), context())["rule_review_warnings"]
        self.assertEqual(len(warnings), 1)
        self.assertIn("1 rule of the review is not Justified and has no note", warnings[0])
        self.assertIn("FW-B rule 1", warnings[0])
        self.assertNotIn(REASON, warnings[0])
        self.assertNotIn(NOTE, warnings[0])


class RuleReviewCardTests(SimpleTestCase):
    def test_the_card_shows_the_file_or_the_typed_counts(self):
        sections = typed_fields.FIREWALL_RULES_CARD["sections"]
        typed = next(section for section in sections if section["type"] == "fields")
        self.assertEqual(typed["show_if"], {"path": "rule_review_source", "not_equals": "file"})
        for section in sections:
            self.assertTrue(section.get("comprehensive_only"), section["title"])
        self.assertEqual(typed_fields.FIREWALL_RULES.uploads, (firewall_rule_review.RULE_REVIEW,))
        spec = firewall_rule_review.RULE_REVIEW
        self.assertEqual((spec.key, spec.artifact_key, spec.scope), ("rule_review", "firewall_rule_review", None))
        self.assertEqual(spec.free_text_headers, ("StatedReason", "Notes"))
        self.assertFalse(spec.client_export)


class RuleReviewWorkbookTests(TestCase):
    """The list the client is sent, and what the page gets back."""

    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.project = ca_project()
        self.url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})

    def upload(self, text, project=None):
        project = project or self.project
        data = {
            "option_upload": SimpleUploadedFile("x_FW-Rule-Review.csv", text.encode(), content_type="text/csv"),
            "option": "firewall.rules",
            "upload_key": "rule_review",
        }
        url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": project.pk})
        return self.client_auth.post(url, data)

    def review_files(self):
        project = Project.objects.get(pk=self.project.pk)
        return [
            (name, content)
            for name, content in SupplementalDocumentBuilder(project).build()
            if name.endswith("Firewall Rule Review.xlsx")
        ]

    def test_the_client_gets_the_rules_that_are_not_justified_and_no_prose(self):
        response = self.upload(SEVEN_RULES)
        self.assertEqual(response.status_code, 200, response.content)
        self.assertNotIn(REASON, response.content.decode())
        self.assertNotIn(NOTE, response.content.decode())
        self.assertNotIn("firewall_rule_review", response.json()["data_artifacts"])
        self.assertEqual(response.json()["workbook_data"]["firewall"]["rules_total"], 7)

        files = self.review_files()
        self.assertEqual(len(files), 1)
        sheet = load_workbook(io.BytesIO(files[0][1])).worksheets[0]
        rows = list(sheet.iter_rows(values_only=True))
        self.assertEqual(
            list(rows[0]),
            ["Firewall", "Rule", "Source", "Destination", "Service", "Action", "Assessment", "Any to any"],
        )
        self.assertEqual(len(rows), 6)
        self.assertEqual([row[1] for row in rows[1:]], ["11", "12", "=1+1", "14", "1"])
        # Rule 12 says any-to-any and is disabled: not in force.
        self.assertEqual([row[7] for row in rows[1:]], ["Yes", "No", "No", "No", "Yes"])
        # A cell that starts with "=" is written as text, not as a formula.
        formula_cell = sheet.cell(row=4, column=2)
        self.assertEqual((formula_cell.value, formula_cell.data_type), ("=1+1", "s"))
        text = json.dumps(rows)
        self.assertNotIn(REASON, text)
        self.assertNotIn(NOTE, text)
        self.assertNotIn("Backups", text)

        # The file itself is not in the option's own supplemental workbook.
        for name, content in SupplementalDocumentBuilder(Project.objects.get(pk=self.project.pk)).build():
            if name.endswith(".xlsx") and "Firewall Rule Review" not in name:
                for book_sheet in load_workbook(io.BytesIO(content)).worksheets:
                    for row in book_sheet.iter_rows(values_only=True):
                        self.assertNotIn("Reason does not match the rule", row, name)

    def test_no_list_when_every_rule_is_justified(self):
        text = HEADER + "FW-A,10,any,10.0.0.5,443,allow,Justified,No,Yes,No,,\n"
        self.assertEqual(self.upload(text).status_code, 200)
        self.assertEqual(self.review_files(), [])

    def test_no_list_without_a_file(self):
        self.assertEqual(self.review_files(), [])

    def test_an_express_refuses_the_file(self):
        express = ca_project(depth="express")
        response = self.upload(SEVEN_RULES, project=express)
        self.assertNotEqual(response.status_code, 200)
        express.refresh_from_db()
        self.assertNotIn("firewall_rule_review", express.data_artifacts or {})
