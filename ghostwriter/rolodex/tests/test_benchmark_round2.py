"""The second review's findings on the cloud benchmark results (2026-12-19), CW-TA-07 to CW-TA-14.

* CW-TA-07: a decision went to another check of the same title when a file was replaced.
* CW-TA-08: a line inside a check's Details was read as a check, and the warning was not kept.
* CW-TA-09: an empty long-details file counted as evidence, and one file could go to several checks.
* CW-TA-10: a workbook cell named a file that the bundle held under another name.
* CW-TA-11: what a project keeps, and what a file makes the reader do, had no overall bound.
* CW-TA-12: the workbook's summary did not say that checks were undecided or areas missing.
* CW-TA-13: a workbook that could not be built was left out of a bundle that looked whole.
* CW-TA-14: results held for a platform taken out of scope still reached the report's data.

Everything goes through saved projects, the stored tables, the real builder
and the views, and workbooks are read back from their bytes.
"""

# Standard Libraries
import io
import json
import re
import tracemalloc
import zipfile
from unittest import mock

# Django Imports
from django.test import Client, SimpleTestCase, TestCase
from django.urls import reverse

# 3rd Party Libraries
from openpyxl import load_workbook

# Ghostwriter Libraries
from ghostwriter.factories import (
    MgrFactory,
    ProjectAssignmentFactory,
    ProjectFactory,
    ReportFactory,
    UserFactory,
)
from ghostwriter.modules.custom_serializers import ProjectSerializer
from ghostwriter.reporting.supplemental_export import SupplementalBuildError, SupplementalDocumentBuilder
from ghostwriter.rolodex import benchmark_results as results
from ghostwriter.rolodex import option_cards
from ghostwriter.rolodex import views as rolodex_views
from ghostwriter.rolodex.models import Project
from ghostwriter.rolodex.models_benchmarks import BenchmarkCheck, BenchmarkCheckEvent, BenchmarkResultFile
from ghostwriter.rolodex.scoring import benchmarks
from ghostwriter.rolodex.tests.ca_helpers import apply_scope
from ghostwriter.rolodex.tests.test_benchmark_results import (
    compare_files,
    made_up_titles,
    ADMIN_ROWS,
    AWS_RUN,
    AWS_RUN_2,
    ENTRA_ROWS,
    HEADER,
    PASSWORD,
    TENANT,
    cloud_project,
    keep,
    m365_name,
    rebuilt,
    result_text,
    row,
    upload,
)
from ghostwriter.rolodex.tests.test_ca_remediation import answers_for

ADMIN = m365_name("1AdminCenter")
ENTRA = m365_name("5Entra")
AWS_IAM = f"{AWS_RUN}--AWS_CIS_Benchmark-IAM.csv"
SAME = "1.9 Ensure a setting is configured"
REFERENCE_RE = re.compile(r'(?:The whole text is|The details are) in "([^"]+)"')


def bundle(project):
    return dict(SupplementalDocumentBuilder(Project.objects.get(pk=project.pk)).build())


def decide(project, check, status, note, platform="m365", user=None, **more):
    entry = dict({"check": check.pk, "status": status, "note": note}, **more)
    results.apply_reviews(project, platform, [entry], user)


def checks_of(project, **filters):
    return list(BenchmarkCheck.objects.filter(result_file__project=project, **filters).order_by("position"))


def sheet_text(content, sheet):
    rows = load_workbook(io.BytesIO(content))[sheet].iter_rows(values_only=True)
    return [[cell for cell in row] for row in rows]


def summary_cells(content):
    return [cell for row in sheet_text(content, "ExecSummary") for cell in row if cell not in (None, "")]


# --- CW-TA-07 ---------------------------------------------------------------

# The rows of this module carry made-up titles: see ``made_up_titles``.
_titles = made_up_titles()


def setUpModule():
    _titles.start()


def tearDownModule():
    _titles.stop()




class DecisionCarryOverTests(TestCase):
    """Two checks of one title, each decided, and what a replacement file does to the decisions."""

    def setUp(self):
        self.project = cloud_project()
        self.user = MgrFactory(password=PASSWORD)
        self.first = keep(
            self.project,
            "m365",
            ADMIN,
            result_text(
                row(SAME, "Unknown", "setting A"), row(SAME, "Unknown", "setting B"), row("1.10 Other", "N/A")
            ),
        )
        a, b = checks_of(self.project, item=SAME)
        decide(self.project, a, "Compliant", "A passed", user=self.user)
        decide(self.project, b, "Not-Compliant", "B failed", user=self.user)

    def replace(self, *rows):
        return keep(self.project, "m365", ADMIN, result_text(*rows), self.user)

    def decisions(self):
        return [(check.details, check.final_status, check.review_note) for check in checks_of(self.project, item=SAME)]

    def events(self, action):
        return list(BenchmarkCheckEvent.objects.filter(project=self.project, action=action).order_by("id"))

    def test_rows_that_changed_places_keep_their_own_decisions(self):
        stored = self.replace(
            row(SAME, "Unknown", "setting B"), row(SAME, "Unknown", "setting A"), row("1.10 Other", "N/A")
        )
        # A script writes each check once. Two rows with one number are rows in doubt, and a decision
        # on a row in doubt is not applied to a changed file: it is offered to the row with the same text.
        self.assertEqual(self.decisions(), [("setting B", "Unknown", ""), ("setting A", "Unknown", "")])
        self.assertEqual(
            [(check.prior_status, check.prior_note) for check in checks_of(self.project, item=SAME)],
            [("Not-Compliant", "B failed"), ("Compliant", "A passed")],
        )
        self.assertEqual(stored.carry, {"carried": 0, "held": 2, "dropped": 0, "details_again": 0})
        self.assertEqual(self.events("carried over"), [])
        held = self.events("not carried")
        # Which row of which file each decision came from, and which row of which file it was offered to.
        self.assertEqual(
            [(event.from_status, event.from_position, event.position) for event in held],
            [("Compliant", 0, 1), ("Not-Compliant", 1, 0)],
        )
        for event in held:
            self.assertEqual((event.from_file_sha256, event.file_sha256), (self.first.sha256, stored.sha256))
            self.assertIn("was not read with certainty and its file changed", event.note)
        self.assertNotEqual(self.first.sha256, stored.sha256)

    def test_one_of_the_two_with_a_status_in_the_new_file_is_still_a_row_in_doubt(self):
        stored = self.replace(
            row(SAME, "Compliant", "setting A"), row(SAME, "Unknown", "setting B"), row("1.10 Other", "N/A")
        )
        # The row that says Compliant shares its number with another: it is not taken as the script's answer.
        self.assertEqual(self.decisions(), [("setting A", "Unknown", ""), ("setting B", "Unknown", "")])
        first, second = checks_of(self.project, item=SAME)
        self.assertEqual((first.status_as_read, first.list_doubt), ("Compliant", "repeated"))
        self.assertEqual((first.prior_status, second.prior_status), ("Compliant", "Not-Compliant"))
        self.assertEqual(self.events("dropped"), [])
        self.assertEqual((stored.carry["carried"], stored.carry["held"]), (0, 2))
        counts = results.summary(self.project)["m365"]
        self.assertEqual((counts["compliant"], counts["not_compliant"], counts["unresolved"]), (0, 0, 2))

    def test_one_of_the_two_gone_leaves_the_other_with_neither_decision(self):
        self.replace(row(SAME, "Unknown", "setting B"), row("1.10 Other", "N/A"))
        # Both old rows were rows in doubt. The one row left carries their title, and nothing a
        # reader was sure of says which of the two it is: no decision is applied or offered.
        self.assertEqual(self.decisions(), [("setting B", "Unknown", "")])
        (left,) = checks_of(self.project, item=SAME)
        self.assertEqual((left.prior_status, left.prior_note, left.list_doubt), ("", "", ""))
        self.assertEqual(self.events("dropped"), [])
        held = self.events("not carried")
        self.assertEqual(
            [(event.from_status, event.from_position, event.position) for event in held],
            [("Compliant", 0, None), ("Not-Compliant", 1, None)],
        )
        for event in held:
            self.assertEqual((event.file_sha256, event.from_file_sha256), ("", self.first.sha256))
            self.assertIn("nothing says", event.note)

    def test_a_third_check_of_the_title_is_left_to_decide(self):
        self.replace(
            row(SAME, "Unknown", "setting A"),
            row(SAME, "Unknown", "setting C"),
            row(SAME, "Unknown", "setting B"),
            row("1.10 Other", "N/A"),
        )
        self.assertEqual(
            self.decisions(),
            [("setting A", "Unknown", ""), ("setting C", "Unknown", ""), ("setting B", "Unknown", "")],
        )
        self.assertEqual(
            [check.prior_status for check in checks_of(self.project, item=SAME)], ["Compliant", "", "Not-Compliant"]
        )

    def test_both_changed_and_nothing_says_which_is_which_so_neither_decision_is_applied(self):
        stored = self.replace(
            row(SAME, "Unknown", "setting B, as of the new run"),
            row(SAME, "Unknown", "setting A, as of the new run"),
            row("1.10 Other", "N/A"),
        )
        for check in checks_of(self.project, item=SAME):
            self.assertEqual((check.final_status, check.review_status, check.prior_status), ("Unknown", "", ""))
        held = self.events("not carried")
        self.assertEqual(
            [(event.from_status, event.position) for event in held], [("Compliant", None), ("Not-Compliant", None)]
        )
        self.assertTrue(all("nothing says" in event.note for event in held))
        self.assertEqual(stored.carry, {"carried": 0, "held": 2, "dropped": 0, "details_again": 0})
        counts = results.summary(self.project)["m365"]
        self.assertEqual((counts["compliant"], counts["not_compliant"], counts["unresolved"]), (0, 0, 2))
        self.assertTrue(any("Decide those checks again" in note for note in results.carry_notes(stored.carry)))

    def test_identical_twins_are_carried_only_with_the_very_same_file(self):
        project = cloud_project()
        text = result_text(row(SAME, "Unknown", "same words"), row(SAME, "Unknown", "same words"))
        keep(project, "m365", ADMIN, text)
        one, two = checks_of(project)
        decide(project, one, "Compliant", "for the first")
        decide(project, two, "Not-Compliant", "for the second")
        # The same bytes again: row for row.
        keep(project, "m365", ADMIN, text)
        self.assertEqual(
            [(check.review_status, check.review_note) for check in checks_of(project)],
            [("Compliant", "for the first"), ("Not-Compliant", "for the second")],
        )
        # A different file in which the two cannot be told apart: neither is applied.
        keep(project, "m365", ADMIN, text + row("1.10 Other", "N/A") + "\r\n")
        self.assertEqual([check.review_status for check in checks_of(project, item=SAME)], ["", ""])

    def test_a_single_check_whose_evidence_changed_is_offered_its_earlier_decision_not_given_it(self):
        project = cloud_project()
        keep(project, "m365", ADMIN, result_text(*ADMIN_ROWS))
        check = BenchmarkCheck.objects.get(result_file__project=project, item_number="1.2.1")
        decide(project, check, "Compliant", "Reviewed the list of groups", user=self.user)
        newer = list(ADMIN_ROWS)
        newer[2] = row(check.item, "Unknown", "Two more public groups found")
        stored = keep(project, "m365", ADMIN, result_text(*newer), self.user)
        check = BenchmarkCheck.objects.get(result_file__project=project, item_number="1.2.1")
        self.assertEqual((check.final_status, check.review_status, check.unresolved), ("Unknown", "", True))
        self.assertEqual(
            (check.prior_status, check.prior_note, check.prior_by),
            ("Compliant", "Reviewed the list of groups", check.prior_by),
        )
        self.assertTrue(check.prior_by)
        self.assertEqual(stored.carry["held"], 1)
        held = BenchmarkCheckEvent.objects.get(project=project, action="not carried")
        self.assertIn("what the script wrote for this check changed", held.note)
        self.assertEqual((held.from_position, held.position), (2, 2))
        # Decided again: the offer is gone, the history keeps both.
        decide(project, check, "Not-Compliant", "Public groups not approved", user=self.user)
        check.refresh_from_db()
        self.assertEqual((check.final_status, check.prior_status, check.prior_note), ("Not-Compliant", "", ""))
        actions = list(BenchmarkCheckEvent.objects.filter(project=project).values_list("action", flat=True))
        self.assertEqual(actions, ["set", "not carried", "set"])

    def test_a_single_unchanged_check_keeps_its_decision_when_other_rows_change(self):
        project = cloud_project()
        keep(project, "m365", ADMIN, result_text(*ADMIN_ROWS))
        check = BenchmarkCheck.objects.get(result_file__project=project, item_number="1.2.1")
        decide(project, check, "N/A", "No public groups in use")
        newer = list(ADMIN_ROWS)
        newer[0] = row("1.1.1 (L1) Ensure Administrative accounts are cloud-only", "Not-Compliant", "1 synced admin")
        keep(project, "m365", ADMIN, result_text(*reversed(newer)))
        check = BenchmarkCheck.objects.get(result_file__project=project, item_number="1.2.1")
        self.assertEqual((check.final_status, check.review_note), ("N/A", "No public groups in use"))

    def test_long_details_stay_only_with_the_same_file_and_a_decision_made_on_them_is_offered_again(self):
        project = cloud_project()
        keep(project, "m365", ENTRA, result_text(*ENTRA_ROWS))
        name = "5.1.5.1 (L2) Ensure user consent to apps is not allowed.txt"
        results.attach_external_details(project, "m365", name, "app one\n")
        check = BenchmarkCheck.objects.get(result_file__project=project, item_number="5.1.5.1")
        decide(project, check, "Compliant", "Only approved apps")
        newer = list(ENTRA_ROWS)
        newer[0] = row("5.1.2.1 (L1) Ensure 'Per-user MFA' is disabled", "Not-Compliant", "Enabled for 2 users")
        stored = keep(project, "m365", ENTRA, result_text(*newer))
        check = BenchmarkCheck.objects.get(result_file__project=project, item_number="5.1.5.1")
        # A new run wrote new details: the old file is not this check's evidence.
        self.assertEqual((check.external_details, check.review_status, check.prior_status), ("", "", "Compliant"))
        self.assertEqual((stored.carry["details_again"], stored.carry["held"]), (1, 1))
        self.assertEqual(results.summary(project)["m365"]["external_missing"], 1)

    def test_the_history_outlasts_the_files_and_is_never_rewritten(self):
        before = list(BenchmarkCheckEvent.objects.filter(project=self.project).values())
        self.replace(row(SAME, "Unknown", "setting B"), row(SAME, "Unknown", "setting A"), row("1.10 Other", "N/A"))
        results.remove_result_files(self.project, "m365", run=TENANT, user=self.user)
        self.assertFalse(BenchmarkResultFile.objects.filter(project=self.project).exists())
        events = list(BenchmarkCheckEvent.objects.filter(project=self.project).order_by("id").values())
        self.assertEqual(events[: len(before)], before)
        self.assertEqual([event["action"] for event in events], ["set", "set", "not carried", "not carried"])
        # A decision that is a check's status when its file is removed is recorded as dropped.
        keep(self.project, "m365", ADMIN, result_text(row("1.10 Other", "Unknown")), self.user)
        (other,) = checks_of(self.project, item="1.10 Other")
        decide(self.project, other, "N/A", "Not in use", user=self.user)
        results.remove_result_files(self.project, "m365", run=TENANT, user=self.user)
        events = list(BenchmarkCheckEvent.objects.filter(project=self.project).order_by("id").values())
        self.assertEqual(events[: len(before)], before)
        self.assertEqual([event["action"] for event in events][-2:], ["set", "dropped"])
        removed = events[-1]
        self.assertTrue(removed["file_sha256"])
        self.assertIn("[The result file was removed.]", removed["note"])
        self.assertTrue(all(event["by"] for event in events))


# --- CW-TA-08 ---------------------------------------------------------------

# The review's case: Details end a line with a quote of their own, and the next line is laid out like a row.
AMBIGUOUS = (
    HEADER
    + '\n1.1 Real check\t{status}\t"Details: Tenant report: "quoted"\n'
    + '2.2 Data row\tCompliant\t"detail line"\nnext detail"\t"1.1 Establish an inventory [1,2,3]"\n'
    + '1.2 Actual check\tNot-Compliant\t"two users"\t"6.3 Require MFA [1,2,3]"\n'
)


class RowBoundaryTests(SimpleTestCase):
    def parse(self, text, encoding="utf-8"):
        return results.parse_result_file(text.encode(encoding))

    def test_a_row_like_line_inside_details_is_not_a_check(self):
        parsed = self.parse(AMBIGUOUS.format(status="Unknown"))
        self.assertEqual([check["item"] for check in parsed.checks], ["1.1 Real check", "1.2 Actual check"])
        first, second = parsed.checks
        self.assertIn('2.2 Data row\tCompliant\t"detail line"\nnext detail', first["details"])
        self.assertEqual(first["cis_controls"], "1.1 Establish an inventory [1,2,3]")
        self.assertEqual(
            (second["script_status"], second["details"], second["boundary_doubt"]),
            ("Not-Compliant", "two users", False),
        )
        self.assertEqual(parsed.notes, {"doubtful_checks": 1, "embedded_lines": 1})
        self.assertTrue(first["boundary_doubt"])

    def test_no_status_is_taken_from_a_row_whose_boundary_is_open(self):
        for status in ("Compliant", "Not-Compliant", "N/A"):
            with self.subTest(status=status):
                first = self.parse(AMBIGUOUS.format(status=status)).checks[0]
                self.assertEqual((first["script_status"], first["status_as_read"]), ("Unknown", status))

    def test_the_same_file_in_utf16_and_in_a_code_page_reads_the_same(self):
        expected = [
            (check["item"], check["script_status"])
            for check in self.parse(AMBIGUOUS.format(status="Compliant")).checks
        ]
        for encoding in ("utf-16", "cp1252"):
            with self.subTest(encoding=encoding):
                parsed = self.parse(AMBIGUOUS.format(status="Compliant"), encoding)
                self.assertEqual([(check["item"], check["script_status"]) for check in parsed.checks], expected)

    def test_whole_rows_are_read_with_no_doubt(self):
        details = 'Report: "all good"\nsecond line\twith a tab'
        parsed = self.parse(result_text(row("1.1 A", "Compliant", details), row("1.2 B", "Not-Compliant", "x")))
        self.assertEqual(
            [(check["script_status"], check["boundary_doubt"]) for check in parsed.checks],
            [("Compliant", False), ("Not-Compliant", False)],
        )
        self.assertEqual((parsed.notes, parsed.warnings), ({}, []))

    def test_a_row_with_no_controls_takes_the_next_one_in_and_both_wait_for_an_analyst(self):
        text = (
            HEADER + '\n1.1 A\tCompliant\t"no controls column"\n1.2 B\tCompliant\t"ok"\t"c2"\n1.3 C\tN/A\t"n"\t"c3"\n'
        )
        parsed = self.parse(text)
        self.assertEqual([check["item"] for check in parsed.checks], ["1.1 A", "1.3 C"])
        self.assertEqual(
            (parsed.checks[0]["script_status"], parsed.checks[0]["status_as_read"]), ("Unknown", "Compliant")
        )
        self.assertIn("1.2 B", parsed.checks[0]["details"])
        self.assertEqual(parsed.checks[1]["script_status"], "N/A")
        self.assertTrue(any("Compare the number of checks" in warning for warning in parsed.warnings))

    def test_a_file_cut_off_in_its_last_row_holds_that_row_as_unknown(self):
        text = result_text(row("1.1 A", "Compliant", "ok")) + '1.2 B\tCompliant\t"cut off in the mid'
        parsed = self.parse(text)
        self.assertEqual(
            [(check["script_status"], check["status_as_read"]) for check in parsed.checks],
            [("Compliant", ""), ("Unknown", "Compliant")],
        )
        self.assertEqual(parsed.notes["not_closed"], 1)

    def test_a_file_folded_throughout_is_refused(self):
        lines = "".join(f'{index}.1 Row\tCompliant\t"never closed\n' for index in range(1, 8))
        with self.assertRaises(results.ResultFileError) as raised:
            self.parse(HEADER + "\n" + lines)
        self.assertIn("cannot be told apart", str(raised.exception))

    def test_the_reader_stops_while_it_scans_not_after(self):
        # More rows than a result file has: refused at the first row too many.
        rows = "".join(f'{index} Row\tCompliant\t"d"\t"c"\n' for index in range(40000))
        tracemalloc.start()
        try:
            with self.assertRaises(results.ResultFileError) as raised:
                results._scan_records(rows)
            _size, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(raised.exception.status, 413)
        # A few thousand small records, not one entry for each of the 40,000 lines.
        self.assertLess(peak, 3 * 1024 * 1024)
        # Row-like lines that are no rows are bounded too, however few checks they make.
        inside = '1.1 A\tUnknown\t"start\n' + "".join(f"{index} x\tCompliant\ty\n" for index in range(30))
        with mock.patch.object(results, "MAX_ROW_LINES", 20):
            with self.assertRaises(results.ResultFileError) as raised:
                results._scan_records(inside)
        self.assertEqual(raised.exception.status, 413)


class ParseQualityIsKeptTests(TestCase):
    """What the reader was unsure of stays with the file: the card, the review, the preview and the workbook say it."""

    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.project = cloud_project()
        self.http = Client()
        self.assertTrue(self.http.login(username=self.user.username, password=PASSWORD))

    def url(self, name):
        return reverse(f"rolodex:project_benchmark_{name}", kwargs={"pk": self.project.pk, "platform": "m365"})

    def test_from_the_upload_to_the_delivered_workbook(self):
        sent = self.http.post(self.url("files"), {"files": [upload(ADMIN, AMBIGUOUS.format(status="Compliant"))]})
        self.assertEqual(sent.status_code, 200, sent.content)
        self.assertTrue(
            any("could not be read with certainty" in note for note in sent.json()["accepted"][0]["notes"])
        )

        stored = BenchmarkResultFile.objects.get(project=self.project)
        self.assertEqual(stored.parse_notes, {"doubtful_checks": 1, "embedded_lines": 1})
        check = BenchmarkCheck.objects.get(result_file=stored, position=0)
        self.assertEqual(
            (check.script_status, check.status_as_read, check.boundary_doubt, check.final_status),
            ("Unknown", "Compliant", True, "Unknown"),
        )
        # Never counted as met: one Not-Compliant, one to decide, none Compliant.
        project = Project.objects.get(pk=self.project.pk)
        entry = project.workbook_data["cloud_config"]["platforms"]["m365"]
        self.assertEqual((entry["pass"], entry["fail"], entry["unresolved"]), (0, 1, 1))
        self.assertTrue(any("could not be read with certainty" in warning for warning in entry["result_warnings"]))
        missing = option_cards.missing_benchmark_evidence(project.data_artifacts, {"cloud.m365"})
        self.assertIn("Microsoft 365 benchmark: 1 check(s) not read with certainty from the result file", missing)

        listed = self.http.get(self.url("checks")).json()
        self.assertTrue(any("could not be read with certainty" in line for line in listed["reading_notes"]))
        shown = listed["checks"][0]
        self.assertEqual(
            (shown["boundary_doubt"], shown["status_as_read"], shown["reviewable"]), (True, "Compliant", True)
        )

        preview = self.http.get(self.url("preview")).json()
        self.assertTrue(any("could not be read with certainty" in line for line in preview["coverage"]))
        self.assertTrue(preview["reading_notes"])
        self.assertFalse(preview["complete"])

        files = bundle(project)
        (name,) = [name for name in files if name.endswith(".xlsx")]
        rows = sheet_text(files[name], "AdminCenter")
        self.assertEqual(rows[1][1], "Unknown")
        self.assertTrue(
            rows[1][2].startswith(
                "[This row of the result file could not be read with certainty; the status read from it was Compliant."
            )
        )
        self.assertTrue(any("could not be read with certainty" in str(cell) for cell in summary_cells(files[name])))

    def test_an_analyst_settles_the_row_and_the_file_still_says_how_it_was_read(self):
        keep(self.project, "m365", ADMIN, AMBIGUOUS.format(status="Compliant"), self.user)
        check = BenchmarkCheck.objects.get(result_file__project=self.project, position=0)
        decide(self.project, check, "Compliant", "Compared with the script's file: one check", user=self.user)
        project = rebuilt(self.project)
        summary = project.data_artifacts[results.SUMMARY_KEY]["m365"]
        self.assertEqual((summary["doubtful_checks"], summary["compliant"], summary["unresolved"]), (0, 1, 0))
        self.assertEqual(summary["parse_notes"], {"doubtful_checks": 1, "embedded_lines": 1})
        self.assertEqual(BenchmarkResultFile.objects.get(project=project).parse_notes["embedded_lines"], 1)
        warnings = project.workbook_data["cloud_config"]["platforms"]["m365"]["result_warnings"]
        self.assertTrue(any("Compare the number of checks" in warning for warning in warnings))
        files = bundle(project)
        (name,) = [name for name in files if name.endswith(".xlsx")]
        cell = sheet_text(files[name], "AdminCenter")[1][2]
        self.assertFalse(cell.startswith("[This row"))
        self.assertTrue(cell.endswith("Assessor note: Compared with the script's file: one check"))


# --- CW-TA-09 and CW-TA-10 --------------------------------------------------

DETAILS_NAME = "5.1.5.1 (L2) Ensure user consent to apps is not allowed.txt"


class BenchmarkHttpCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)
        cls.outsider = UserFactory(password=PASSWORD)

    def setUp(self):
        self.project = cloud_project()
        self.http = Client()
        self.assertTrue(self.http.login(username=self.user.username, password=PASSWORD))

    def url(self, name, platform="m365", project=None):
        kwargs = {"pk": (project or self.project).pk, "platform": platform}
        return reverse(f"rolodex:project_benchmark_{name}", kwargs=kwargs)

    def send(self, *files, platform="m365", client=None, **extra):
        data = {"files": list(files)}
        data.update(extra)
        return (client or self.http).post(self.url("files", platform), data)

    def consent_check(self, **filters):
        return BenchmarkCheck.objects.get(result_file__project=self.project, item_number="5.1.5.1", **filters)

    def missing(self, platform="m365"):
        return results.summary(self.project)[platform]["external_missing"]


class LongDetailsEvidenceTests(BenchmarkHttpCase):
    def setUp(self):
        super().setUp()
        self.send(upload(ENTRA, result_text(*ENTRA_ROWS)))

    def test_a_file_with_nothing_in_it_is_not_evidence(self):
        empties = {
            "no bytes": b"",
            "a byte order mark": b"\xef\xbb\xbf",
            "utf-16 mark": b"\xff\xfe",
            "spaces and line ends": b" \r\n\t\r\n ",
            "null bytes": b"\x00\x00",
        }
        for case, content in empties.items():
            with self.subTest(case=case):
                answer = self.send(upload(DETAILS_NAME, content))
                self.assertEqual(answer.status_code, 400, answer.content)
                self.assertEqual(len(answer.json()["refused"]), 1)
                check = self.consent_check()
                self.assertEqual((check.external_file_name, check.external_details), ("", ""))
                self.assertEqual(self.missing(), 1)

    def test_a_refused_file_leaves_the_good_one_in_place(self):
        self.assertEqual(self.send(upload(DETAILS_NAME, "app one\n")).status_code, 200)
        self.assertEqual(self.missing(), 0)
        self.assertEqual(self.send(upload(DETAILS_NAME, "   \n")).status_code, 400)
        self.assertEqual(self.consent_check().external_details, "app one\n")
        self.assertEqual(self.missing(), 0)

    def test_a_name_with_no_text_behind_it_counts_as_missing(self):
        # What the first version could leave behind.
        BenchmarkCheck.objects.filter(pk=self.consent_check().pk).update(external_file_name=DETAILS_NAME)
        self.assertEqual(self.missing(), 1)
        project = rebuilt(self.project)
        missing = option_cards.missing_benchmark_evidence(project.data_artifacts, {"cloud.m365"})
        self.assertIn("Microsoft 365 benchmark: 1 long-details file(s) not uploaded", missing)
        files = bundle(project)
        self.assertEqual([name for name in files if name.endswith(".txt")], [])
        (name,) = [name for name in files if name.endswith(".xlsx")]
        self.assertEqual(
            sheet_text(files[name], "Entra")[2][2], "See external results\n[The file holding them was not supplied.]"
        )
        self.assertTrue(any("was not supplied" in str(cell) for cell in summary_cells(files[name])))

    def test_a_file_that_could_be_for_two_checks_is_kept_against_neither_until_the_analyst_says(self):
        title = "1.19 Ensure IAM instance roles are used for AWS resource access"
        text = result_text(
            row(f"{title}/EC2", "Unknown", "See external results"),
            row("1.20 Ensure the same for images: EC2", "Unknown", "See external results"),
            row("1.21 Something else/EC2", "Compliant", "fine"),
        )
        self.send(upload(AWS_IAM, text), platform="aws")
        first, second = checks_of(self.project, result_file__platform="aws", details=results.EXTERNAL_MARKER)
        # "EC2.txt" is the last part of one title; another check's whole title could come to the same name.
        BenchmarkCheck.objects.filter(pk=second.pk).update(item="1.20 Other/EC2")
        unclear = self.send(upload("EC2.txt", "i-0123\n"), platform="aws")
        self.assertEqual(unclear.status_code, 400, unclear.content)
        self.assertIn("attach the file to the check itself", unclear.json()["refused"][0]["reason"])
        self.assertEqual(self.missing("aws"), 2)
        chosen = self.send(upload("EC2.txt", "i-0123\n"), platform="aws", check=str(second.pk))
        self.assertEqual(chosen.status_code, 200, chosen.content)
        first.refresh_from_db()
        second.refresh_from_db()
        self.assertEqual((first.external_details, second.external_details), ("", "i-0123\n"))
        self.assertEqual(self.missing("aws"), 1)

    def test_the_analysts_choice_is_checked_like_any_other_request(self):
        decided = BenchmarkCheck.objects.get(result_file__project=self.project, item_number="5.1.2.1")
        other = cloud_project()
        keep(other, "m365", ENTRA, result_text(*ENTRA_ROWS))
        foreign = BenchmarkCheck.objects.get(result_file__project=other, item_number="5.1.5.1")
        for check_id in (decided.pk, foreign.pk, 2**61, "x", "0", "-4"):
            with self.subTest(check=check_id):
                answer = self.send(upload("anything.txt", "text\n"), check=str(check_id))
                self.assertEqual(answer.status_code, 400, answer.content)
        foreign.refresh_from_db()
        self.assertEqual(foreign.external_details, "")
        # One file for one check, and it has to be a .txt.
        two = self.send(upload("a.txt", "a"), upload("b.txt", "b"), check=str(self.consent_check().pk))
        self.assertEqual(two.status_code, 400)
        not_text = self.send(upload(ENTRA, result_text(*ENTRA_ROWS)), check=str(self.consent_check().pk))
        self.assertEqual(not_text.status_code, 400)
        # Someone with no access to the project gets nothing done.
        stranger = Client()
        self.assertTrue(stranger.login(username=self.outsider.username, password=PASSWORD))
        refused = self.send(upload(DETAILS_NAME, "x\n"), client=stranger, check=str(self.consent_check().pk))
        self.assertEqual(refused.status_code, 403)
        self.assertEqual(self.consent_check().external_details, "")

    def test_keeping_and_replacing_a_file_is_in_the_history_and_a_cut_is_said(self):
        self.send(upload(DETAILS_NAME, "app one\n"))
        with mock.patch.object(results, "MAX_EXTERNAL_CHARS", 10):
            answer = self.send(upload(DETAILS_NAME, "app one\napp two\napp three\n"))
        self.assertTrue(any("It was cut" in note for note in answer.json()["accepted"][0]["notes"]))
        check = self.consent_check()
        self.assertTrue(check.external_details.endswith(results.CUT_MARKER))
        events = BenchmarkCheckEvent.objects.filter(project=self.project, action="details file").order_by("id")
        self.assertEqual(len(events), 2)
        self.assertIn("Long-details file kept", events[0].note)
        self.assertIn("Long-details file replaced", events[1].note)
        self.assertIn(", cut", events[1].note)
        self.assertEqual((events[1].position, events[1].file_sha256), (check.position, check.result_file.sha256))
        self.assertTrue(all(event.by for event in events))


class AttachAuthorizationTests(BenchmarkHttpCase):
    """The per-check upload is a write like any other: session, token, access now, lock, scope."""

    def setUp(self):
        super().setUp()
        keep(self.project, "m365", ENTRA, result_text(*ENTRA_ROWS))
        self.check = self.consent_check()
        self.analyst = UserFactory(password=PASSWORD, role="user")
        self.assignment = ProjectAssignmentFactory(project=self.project, operator=self.analyst)
        self.analyst_http = Client()
        self.assertTrue(self.analyst_http.login(username=self.analyst.username, password=PASSWORD))

    def attach(self, client=None, platform="m365", check=None):
        return self.send(
            upload("evidence.txt", "app one\n"), client=client, platform=platform, check=str(check or self.check.pk)
        )

    def assert_nothing_kept(self):
        self.check.refresh_from_db()
        self.assertEqual((self.check.external_details, self.check.external_file_name), ("", ""))
        self.assertFalse(BenchmarkCheckEvent.objects.filter(project=self.project).exists())

    def test_an_assigned_analyst_may_attach_and_is_named_in_the_history(self):
        self.assertEqual(self.attach(client=self.analyst_http).status_code, 200)
        self.check.refresh_from_db()
        self.assertEqual(self.check.external_details, "app one\n")
        event = BenchmarkCheckEvent.objects.get(project=self.project)
        self.assertEqual((event.action, event.by), ("details file", self.analyst.username))

    def test_without_the_token_or_a_session_nothing_is_kept(self):
        strict = Client(enforce_csrf_checks=True)
        self.assertTrue(strict.login(username=self.user.username, password=PASSWORD))
        self.assertEqual(self.attach(client=strict).status_code, 403)
        self.assertIn(self.attach(client=Client()).status_code, (302, 403))
        self.assert_nothing_kept()

    def test_an_assignment_withdrawn_while_the_request_waits_for_the_lock_stops_it(self):
        real = rolodex_views._lock_project_data

        def withdrawn_meanwhile(project):
            held = real(project)
            self.assignment.delete()
            return held

        with mock.patch.object(rolodex_views, "_lock_project_data", side_effect=withdrawn_meanwhile):
            answer = self.attach(client=self.analyst_http)
        self.assertEqual(answer.status_code, 403, answer.content)
        self.assert_nothing_kept()
        # And from then on the request does not get as far as the lock.
        self.assertEqual(self.attach(client=self.analyst_http).status_code, 403)

    def test_a_project_busy_with_another_change_keeps_nothing(self):
        with mock.patch.object(rolodex_views, "_lock_project_data", return_value=False):
            answer = self.attach()
        self.assertEqual(answer.status_code, 409)
        self.assert_nothing_kept()

    def test_a_check_of_another_platform_or_of_a_platform_out_of_scope_is_refused(self):
        keep(self.project, "aws", AWS_IAM, result_text(row("1.19 Roles/EC2", "Unknown", "See external results")))
        other = BenchmarkCheck.objects.get(result_file__project=self.project, result_file__platform="aws")
        # An AWS check named on the Microsoft 365 address, and the other way round.
        self.assertEqual(self.attach(check=other.pk).status_code, 400)
        self.assertEqual(self.attach(platform="aws").status_code, 400)
        other.refresh_from_db()
        self.assertEqual(other.external_details, "")
        self.assert_nothing_kept()
        apply_scope(self.project, {"form": answers_for("On-Premises", "comprehensive"), "adjustments": {}})
        self.project.save()
        self.assertEqual(self.attach().status_code, 404)
        self.assert_nothing_kept()


LONG = "line of evidence\n" * 2500
SHARED_TITLE = "2.1 Ensure " + "a very long recommendation title that goes on " * 4


def references(content):
    """Every file a workbook's cells say sits beside it, with the row that says so."""

    found = {}
    workbook = load_workbook(io.BytesIO(content))
    for sheet in workbook.worksheets:
        for cells in sheet.iter_rows(values_only=True):
            for cell in cells:
                for name in REFERENCE_RE.findall(str(cell or "")):
                    found[name] = cells
    return found


class CompanionFileNameTests(BenchmarkHttpCase):
    def assert_every_reference_resolves(self, files, workbook_name):
        named = references(files[workbook_name])
        for name in named:
            self.assertIn(name, files, name)
            self.assertLessEqual(len(name), results.MAX_BUNDLE_NAME_CHARS)
            self.assertNotRegex(name, r'[\\/:*?"<>|]')
        return named

    def test_two_long_checks_whose_titles_start_the_same_each_point_to_their_own_file(self):
        text = result_text(
            row(SHARED_TITLE + "one", "Unknown", "first " + LONG),
            row(SHARED_TITLE + "two", "Unknown", "second " + LONG),
        )
        keep(self.project, "m365", ADMIN, text)
        files = bundle(rebuilt(self.project))
        (workbook_name,) = [name for name in files if name.endswith(".xlsx")]
        named = self.assert_every_reference_resolves(files, workbook_name)
        self.assertEqual(len(named), 2)
        for name, cells in named.items():
            # The file a row names holds that row's own text, whole.
            self.assertTrue(files[name].decode("utf-8").startswith("first" if cells[0].endswith("one") else "second"))
            self.assertEqual(
                len(files[name].decode("utf-8")),
                len("second " + LONG.strip("\n")) - (1 if cells[0].endswith("one") else 0),
            )
        sheet = load_workbook(io.BytesIO(files[workbook_name]))["AdminCenter"]
        self.assertEqual((sheet["C2"].data_type, sheet["C3"].data_type), ("s", "s"))

    def test_checks_of_one_title_with_their_own_uploaded_files(self):
        text = result_text(
            row("1.19 Roles/EC2", "Unknown", "See external results"),
            row("1.19 Roles/EC2", "Unknown", "See external results"),
        )
        keep(self.project, "aws", AWS_IAM, text)
        first, second = checks_of(self.project, result_file__platform="aws")
        results.attach_external_details(self.project, "aws", "EC2.txt", "for the first\n", check_id=first.pk)
        results.attach_external_details(self.project, "aws", "EC2.txt", "for the second\n", check_id=second.pk)
        files = bundle(rebuilt(self.project))
        (workbook_name,) = [name for name in files if "Amazon" in name and name.endswith(".xlsx")]
        named = self.assert_every_reference_resolves(files, workbook_name)
        self.assertEqual(sorted(files[name] for name in named), [b"for the first\n", b"for the second\n"])
        rows = sheet_text(files[workbook_name], "IAM")
        for index, expected in ((1, b"for the first\n"), (2, b"for the second\n")):
            (name,) = REFERENCE_RE.findall(rows[index][2])
            self.assertEqual(files[name], expected)
            self.assertIn(f"IAM row {index + 1}", name)

    def test_two_tenants_whose_names_differ_by_case_each_get_their_own_files(self):
        # A name of known length: a long one is cut to fit, and the cut is another test's subject.
        type(self.project.client).objects.filter(pk=self.project.client_id).update(name="Example Health")
        for tenant, text in (("Contoso.test", "upper\n"), ("contoso.test", "lower\n")):
            keep(self.project, "m365", m365_name("5Entra", tenant), result_text(*ENTRA_ROWS))
            results.attach_external_details(self.project, "m365", DETAILS_NAME, text, run=tenant)
        files = bundle(rebuilt(self.project))
        self.assertEqual(len({name.lower() for name in files}), len(files))
        workbooks = sorted(name for name in files if name.endswith(".xlsx"))
        self.assertEqual(len(workbooks), 2)
        contents = []
        for workbook_name in workbooks:
            (name,) = self.assert_every_reference_resolves(files, workbook_name)
            self.assertTrue(name.startswith(workbook_name[: -len(".xlsx")]))
            contents.append(files[name])
        self.assertEqual(sorted(contents), [b"lower\n", b"upper\n"])

    def test_a_name_the_bundle_already_holds_and_a_title_outside_ascii(self):
        title = "1.4 Überprüfung der Einstellungen für “Gäste” 設定"
        keep(self.project, "m365", ADMIN, result_text(row(title, "Manual", LONG)))
        stem = "Client workbook"
        clash = f"{stem} - AdminCenter row 2 {results.clean_file_part(title, 60)} (details).txt"
        taken = {clash.lower()}
        model = results.report_model(self.project, "m365", TENANT, stem=stem, taken=taken)
        (entry,) = model["external"]
        self.assertNotEqual(entry["name"].lower(), clash.lower())
        self.assertIn("Überprüfung", entry["name"])
        self.assertIn(f'"{entry["name"]}"', model["benchmarks"][0]["areas"][0]["rows"][0]["details"])
        self.assertEqual(results.companion_files(model), [(entry["name"], LONG.strip("\n").encode("utf-8"))])

    def test_a_download_brings_the_files_its_cells_name_and_the_preview_names_the_same(self):
        self.send(upload(ENTRA, result_text(*ENTRA_ROWS)), upload(DETAILS_NAME, "app one\n"))
        download = self.http.get(self.url("workbook"))
        self.assertEqual((download.status_code, download["Content-Type"]), (200, "application/zip"))
        self.assertIn(".zip", download["Content-Disposition"])
        archive = zipfile.ZipFile(io.BytesIO(download.content))
        files = {name: archive.read(name) for name in archive.namelist()}
        (workbook_name,) = [name for name in files if name.endswith(".xlsx")]
        named = self.assert_every_reference_resolves(files, workbook_name)
        self.assertEqual([files[name] for name in named], [b"app one\n"])
        preview = self.http.get(self.url("preview")).json()
        self.assertEqual(preview["external_files"], list(named))
        self.assertEqual(preview["file_name"], workbook_name)
        # The supplemental documents use the same names.
        self.assertEqual(set(files), set(bundle(self.project)) & set(files))
        # With nothing beside it, the workbook comes alone.
        other = cloud_project()
        keep(other, "m365", ADMIN, result_text(*ADMIN_ROWS))
        alone = self.http.get(self.url("workbook", project=other))
        self.assertIn("spreadsheetml", alone["Content-Type"])


# --- CW-TA-11 ---------------------------------------------------------------


class StoredSizeLimitTests(BenchmarkHttpCase):
    def big(self, number, size=4000, status="Unknown"):
        return row(f"{number} Check", status, "x" * size)

    def test_a_tenant_and_a_project_are_bounded_over_all_their_files(self):
        with mock.patch.object(results, "MAX_RUN_TEXT_BYTES", 10000):
            self.assertEqual(self.send(upload(ADMIN, result_text(self.big("1.1")))).status_code, 200)
            self.assertEqual(self.send(upload(ENTRA, result_text(self.big("5.1")))).status_code, 200)
            third = self.send(upload(m365_name("2Defender"), result_text(self.big("2.1"))))
            self.assertEqual(third.status_code, 400, third.content)
            self.assertIn("more than a benchmark run writes", third.json()["refused"][0]["reason"])
            # Another tenant has its own room.
            other = self.send(upload(m365_name("2Defender", "other.test"), result_text(self.big("2.1"))))
            self.assertEqual(other.status_code, 200, other.content)
        self.assertEqual(BenchmarkResultFile.objects.filter(project=self.project).count(), 3)
        with mock.patch.object(results, "MAX_PROJECT_TEXT_BYTES", 13000):
            fourth = self.send(upload(AWS_IAM, result_text(self.big("1.4"))), platform="aws")
        self.assertEqual(fourth.status_code, 400)
        self.assertIn("Remove results that are no longer needed", fourth.json()["refused"][0]["reason"])
        self.assertFalse(BenchmarkResultFile.objects.filter(project=self.project, platform="aws").exists())
        self.assertGreater(results.stored_bytes(self.project), 12000)
        self.assertLess(results.stored_bytes(self.project, platform="m365", run="other.test"), 5000)

    def test_a_refused_replacement_leaves_the_file_and_its_decisions_as_they_were(self):
        self.send(upload(ADMIN, result_text(self.big("1.1", 2000))))
        check = BenchmarkCheck.objects.get(result_file__project=self.project)
        decide(self.project, check, "Compliant", "Seen in the portal", user=self.user)
        with mock.patch.object(results, "MAX_RUN_TEXT_BYTES", 5000):
            bigger = self.send(upload(ADMIN, result_text(self.big("1.1", 9000))))
            self.assertEqual(bigger.status_code, 400)
            kept = BenchmarkCheck.objects.get(result_file__project=self.project)
            self.assertEqual((kept.pk, kept.review_status, len(kept.details)), (check.pk, "Compliant", 2000))
            # A smaller file in its place fits: what it replaces is not counted twice.
            smaller = self.send(upload(ADMIN, result_text(self.big("1.1", 4500))))
            self.assertEqual(smaller.status_code, 200, smaller.content)
        self.assertEqual(len(BenchmarkCheck.objects.get(result_file__project=self.project).details), 4500)

    def test_long_details_and_notes_count_too(self):
        self.send(upload(ENTRA, result_text(*ENTRA_ROWS)))
        held = results.stored_bytes(self.project)
        with mock.patch.object(results, "MAX_RUN_TEXT_BYTES", held + 100):
            too_long = self.send(upload(DETAILS_NAME, "y" * 500))
            self.assertEqual(too_long.status_code, 400)
            self.assertEqual(self.consent_check().external_details, "")
            self.assertEqual(self.send(upload(DETAILS_NAME, "y" * 50)).status_code, 200)
            # Replaced by one of the same size: only the difference is new.
            self.assertEqual(self.send(upload(DETAILS_NAME, "z" * 60)).status_code, 200)
            check = self.consent_check()
            entry = {"check": check.pk, "status": "Compliant", "note": "n" * 900}
            answer = self.http.post(
                self.url("reviews"),
                json.dumps({"reviews": [dict(entry, evidence=results.check_token(check))]}),
                content_type="application/json",
            )
            self.assertEqual(answer.status_code, 413, answer.content)
            self.assertEqual(self.consent_check().review_status, "")
        self.assertEqual(results.stored_bytes(self.project), held + 60)

    def test_the_history_is_bounded_and_a_full_one_changes_nothing(self):
        self.send(upload(ENTRA, result_text(*ENTRA_ROWS)))
        check = self.consent_check()
        # Its long-details file is not held: the decision says it rests on other evidence.
        entry = {"check": check.pk, "status": "Compliant", "note": "first", "without_details": True}
        payload = {"reviews": [dict(entry, evidence=results.check_token(check))]}
        with mock.patch.object(results, "MAX_PROJECT_EVENTS", 1):
            first = self.http.post(self.url("reviews"), json.dumps(payload), content_type="application/json")
            self.assertEqual(first.status_code, 200, first.content)
            payload["reviews"][0]["note"] = "second"
            # The check as it stands now, decision included.
            payload["reviews"][0]["evidence"] = results.check_token(self.consent_check())
            second = self.http.post(self.url("reviews"), json.dumps(payload), content_type="application/json")
            self.assertEqual(second.status_code, 413)
            self.assertEqual(self.consent_check().review_note, "first")
            # The decision could not be logged as dropped, so the file stays.
            replaced = self.send(upload(ENTRA, result_text(ENTRA_ROWS[0])))
            self.assertEqual(replaced.status_code, 400)
            self.assertEqual(self.consent_check().review_note, "first")
        self.assertEqual(BenchmarkCheckEvent.objects.filter(project=self.project).count(), 1)

    def test_the_limits_can_be_set_in_the_settings(self):
        with self.settings(CA_BENCHMARK_LIMITS={"MAX_PROJECT_EVENTS": 7, "MAX_RUN_TEXT_BYTES": -1, "OTHER": 3}):
            self.assertEqual(results._limit("MAX_PROJECT_EVENTS"), 7)
            self.assertEqual(results._limit("MAX_RUN_TEXT_BYTES"), results._DEFAULT_LIMITS["MAX_RUN_TEXT_BYTES"])
        self.assertLessEqual(results.MAX_RUN_TEXT_BYTES, results.MAX_PROJECT_TEXT_BYTES)

    def test_a_page_reads_only_as_much_of_a_check_as_it_shows(self):
        long_text = "long details " * 4000
        self.send(
            upload(
                ADMIN, result_text(row("1.1 A", "Unknown", long_text), *[self.big(f"1.{n}", 10) for n in range(2, 8)])
            )
        )
        shown = 300
        with mock.patch.object(rolodex_views_benchmarks(), "SHOWN_DETAIL_CHARS", shown), mock.patch.object(
            rolodex_views_benchmarks(), "PREVIEW_ROWS_PER_AREA", 3
        ):
            with self.assertNumQueries_at_most(30):
                preview = self.http.get(self.url("preview")).json()
            listed = self.http.get(self.url("checks"), {"state": "all"}).json()
        area = preview["benchmarks"][0]["areas"][0]
        self.assertEqual((len(area["rows"]), area["rows_total"]), (3, 7))
        self.assertEqual((len(area["rows"][0]["details"]), area["rows"][0]["details_cut"]), (shown, True))
        # The counts still cover every check, shown or not.
        self.assertEqual((preview["total"], preview["unresolved"]), (7, 7))
        self.assertEqual((len(listed["checks"][0]["details"]), listed["checks"][0]["details_cut"]), (shown, True))
        model = results.report_model(self.project, "m365", TENANT, preview_chars=shown, max_rows=3)
        self.assertTrue(all(entry["text"] is None for entry in model["external"]))

    def assertNumQueries_at_most(self, limit):
        from django.db import connection
        from django.test.utils import CaptureQueriesContext

        test = self

        class _Bounded(CaptureQueriesContext):
            def __exit__(self, *exc):
                super().__exit__(*exc)
                if exc[0] is None:
                    test.assertLessEqual(len(self.captured_queries), limit)

        return _Bounded(connection)

    def test_many_failed_item_numbers_are_listed_once_each_in_one_pass(self):
        refs = [f"{index // 100}.{index % 100}" for index in range(60000)]
        listed = benchmarks.parse_cis_refs(", ".join(refs + refs[:500]))
        self.assertEqual(listed, refs)
        self.assertEqual(benchmarks.parse_cis_refs(["1.1", " 1.1 ", "", None, "1.2"]), ["1.1", "1.2"])


def rolodex_views_benchmarks():
    from ghostwriter.rolodex import views_benchmarks

    return views_benchmarks


# --- CW-TA-12 ---------------------------------------------------------------


def chart_titles(content):
    archive = zipfile.ZipFile(io.BytesIO(content))
    titles = []
    for name in sorted(archive.namelist()):
        if name.startswith("xl/charts/chart"):
            xml = archive.read(name).decode("utf-8")
            title = xml.split("<c:title>", 1)[1].split("</c:title>", 1)[0]
            titles.append("".join(re.findall(r"<a:t>([^<]*)</a:t>", title)))
    return titles


def completeness(content):
    """The figures of the summary's completeness block, by their labels."""

    figures = {}
    for cells in sheet_text(content, "ExecSummary"):
        label = cells[8] if len(cells) > 8 else None
        numbers = [cell for cell in cells[9:] if isinstance(cell, int)]
        if isinstance(label, str) and numbers and ("check" in label.lower() or "final status" in label):
            figures[label] = numbers[-1]
    return figures


def tab_statuses(content):
    workbook = load_workbook(io.BytesIO(content))
    statuses = []
    for sheet in workbook.worksheets[1:]:
        statuses.extend(cells[1] for cells in list(sheet.iter_rows(values_only=True))[1:])
    return statuses


class SummaryCompletenessTests(TestCase):
    def workbook(self, project, word):
        files = bundle(rebuilt(project))
        (name,) = [name for name in files if word in name and name.endswith(".xlsx")]
        return files[name]

    def test_undecided_checks_are_counted_and_called_a_draft(self):
        project = cloud_project()
        rows = [row("1.1 A", "Compliant")] + [row(f"1.{n} U", "Unknown") for n in range(2, 5)]
        keep(project, "m365", ADMIN, result_text(*rows))
        content = self.workbook(project, "Microsoft 365")
        figures = completeness(content)
        self.assertEqual(
            figures,
            {
                "Checks in the result files": 4,
                "Checks with a final status": 1,
                "Unknown, no final status": 3,
                "Manual, no final status": 0,
            },
        )
        cells = summary_cells(content)
        self.assertTrue(any(str(cell).startswith("DRAFT: 3 of 4 checks have no final status") for cell in cells))
        self.assertTrue(any("No result file was supplied for 8 area(s)" in str(cell) for cell in cells))
        self.assertEqual(
            chart_titles(content),
            ["Compliance Status (1 of 4 checks decided)", "Compliance by Area (decided checks only)"],
        )
        # The summary's figures are the tabs' own.
        statuses = tab_statuses(content)
        self.assertEqual(len(statuses), figures["Checks in the result files"])
        self.assertEqual(statuses.count("Unknown"), figures["Unknown, no final status"])
        self.assertEqual(statuses.count("Compliant"), sheet_text(content, "ExecSummary")[3][0])

    def test_all_undecided_is_not_an_empty_clean_sheet(self):
        project = cloud_project()
        azure = result_text(
            *[row(f"2.{n} M", "Manual") for n in range(1, 11)], *[row(f"3.{n} U", "Unknown") for n in range(1, 100)]
        )
        keep(project, "azure", "example.test-Azure_Compute_CIS_Benchmark-2AppService.tsv", azure, encoding="utf-16")
        content = self.workbook(project, "Azure")
        self.assertEqual(
            completeness(content),
            {
                "Checks in the result files": 109,
                "Checks with a final status": 0,
                "Unknown, no final status": 99,
                "Manual, no final status": 10,
            },
        )
        cells = [str(cell) for cell in summary_cells(content)]
        self.assertTrue(
            any(
                cell.startswith("DRAFT: 109 of 109 checks have no final status (99 Unknown, 10 Manual)")
                for cell in cells
            )
        )
        # A benchmark with no file at all is named, not passed over.
        self.assertTrue(
            any("holds no results for: Foundations, Database Services, Storage Services" in cell for cell in cells)
        )
        self.assertEqual(chart_titles(content)[0], "Compliance Status (0 of 109 checks decided)")

    def test_a_settled_workbook_says_so_and_keeps_the_plain_titles(self):
        project = cloud_project()
        keep(
            project,
            "aws",
            AWS_IAM,
            result_text(row("1.4 a", "Compliant"), row("1.5 b", "N/A"), row("1.6 c", "Unknown")),
        )
        for area in ("Storage", "Logging", "Monitoring", "Networking"):
            keep(
                project, "aws", f"{AWS_RUN}--AWS_CIS_Benchmark-{area}.csv", result_text(row("2.1 d", "Not-Compliant"))
            )
        check = BenchmarkCheck.objects.get(result_file__project=project, item_number="1.6")
        decide(project, check, "Compliant", "Verified in the console", platform="aws")
        # Every check decided and every area held is still a draft: nobody has compared the files.
        draft = [str(cell) for cell in summary_cells(self.workbook(project, "Amazon"))]
        self.assertTrue(any(cell.startswith("Status: DRAFT") for cell in draft))
        self.assertIn(
            "Result files: Not verified: 5 result file(s) not compared with the script's file; their counts are "
            "provisional",
            draft,
        )
        compare_files(project)
        content = self.workbook(project, "Amazon")
        self.assertEqual(completeness(content)["Checks with a final status"], 7)
        cells = [str(cell) for cell in summary_cells(content)]
        self.assertIn("Status: FINAL", cells)
        self.assertIn("Checks decided: Yes: all 7", cells)
        self.assertIn("Coverage: Every area has its result file", cells)
        self.assertIn(
            "Result files: 5 result file(s) compared with the script's file by an assessor, row by row", cells
        )
        self.assertFalse(any(cell.startswith("DRAFT") or "No result file" in cell for cell in cells))
        self.assertEqual(chart_titles(content), ["Compliance Status", "Compliance by Area"])
        sheet = load_workbook(io.BytesIO(content))["ExecSummary"]
        for cells_row in sheet.iter_rows():
            for cell in cells_row:
                self.assertNotEqual(cell.data_type, "f", cell.coordinate)

    def test_each_tenants_workbook_counts_its_own_checks_and_the_preview_says_the_same(self):
        project = cloud_project()
        keep(project, "aws", AWS_IAM, result_text(row("1.4 a", "Compliant"), row("1.5 b", "Unknown")))
        keep(project, "aws", f"{AWS_RUN_2}--AWS_CIS_Benchmark-IAM.csv", result_text(row("1.4 a", "Not-Compliant")))
        files = bundle(rebuilt(project))
        first = [name for name in files if AWS_RUN in name][0]
        second = [name for name in files if AWS_RUN_2 in name][0]
        self.assertEqual(completeness(files[first])["Unknown, no final status"], 1)
        self.assertEqual(completeness(files[second])["Unknown, no final status"], 0)
        self.assertEqual(completeness(files[second])["Checks in the result files"], 1)
        for run, name in ((AWS_RUN, first), (AWS_RUN_2, second)):
            model = results.report_model(project, "aws", run)
            workbook_lines = [str(cell) for cell in summary_cells(files[name])]
            for line in model["coverage"]:
                self.assertIn(line, workbook_lines)
            self.assertFalse(model["complete"])


# --- CW-TA-13 ---------------------------------------------------------------

SECRET = "SECRET-CHECK-TEXT-9f2c"


class WorkbookFailureTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.project = cloud_project()
        keep(self.project, "m365", ADMIN, result_text(*ADMIN_ROWS))
        keep(self.project, "aws", AWS_IAM, result_text(row("1.4 a", "Compliant")))
        keep(self.project, "aws", f"{AWS_RUN_2}--AWS_CIS_Benchmark-IAM.csv", result_text(row("1.4 a", "Unknown")))
        self.project = rebuilt(self.project)
        self.report = ReportFactory(project=self.project)
        self.http = Client()
        self.assertTrue(self.http.login(username=self.user.username, password=PASSWORD))
        self.url = reverse("reporting:generate_supplemental", kwargs={"pk": self.report.pk})

    def logged(self):
        """Watch the two loggers a failed build writes to; the suite's older modules switch logging off."""

        from ghostwriter.reporting import supplemental_export
        from ghostwriter.rolodex import views_benchmarks

        test = self

        class _Logged:
            def __enter__(self):
                self.patches = [
                    mock.patch.object(supplemental_export.logger, "exception"),
                    mock.patch.object(views_benchmarks.logger, "exception"),
                ]
                self.mocks = [patch.start() for patch in self.patches]
                return self

            def __exit__(self, kind, error, trace):
                for patch in self.patches:
                    patch.stop()
                # SupplementalBuildError is raised on purpose; the failure itself has to be in the log.
                if kind is None or not issubclass(kind, AssertionError):
                    test.assertTrue(any(logger.called for logger in self.mocks), "the failure was not logged")
                return False

        return _Logged()

    def failing(self, when):
        from ghostwriter.reporting import benchmark_workbook

        real = benchmark_workbook.build_benchmark_workbook

        def build(project, model):
            if when(model):
                raise RuntimeError(f"could not write {SECRET}")
            return real(project, model)

        return mock.patch.object(benchmark_workbook, "build_benchmark_workbook", side_effect=build)

    def test_one_run_of_several_that_cannot_be_built_stops_the_whole_bundle(self):
        with self.failing(lambda model: model["run"] == AWS_RUN_2), self.logged():
            with self.assertRaises(SupplementalBuildError) as raised:
                SupplementalDocumentBuilder(self.project).build()
        self.assertEqual(raised.exception.documents, [f"Amazon Web Services benchmark workbook ({AWS_RUN_2})"])
        self.assertNotIn(SECRET, str(raised.exception))

    def test_the_page_downloads_nothing_and_names_what_failed(self):
        with self.failing(lambda model: model["platform"].key == "aws"), self.logged():
            response = self.http.get(self.url, follow=True)
        self.assertNotIn("zip", response.get("Content-Type", ""))
        messages = [str(message) for message in response.context["messages"]]
        (message,) = [text for text in messages if "were not generated" in text]
        self.assertIn(f"Amazon Web Services benchmark workbook ({AWS_RUN})", message)
        self.assertIn(f"Amazon Web Services benchmark workbook ({AWS_RUN_2})", message)
        self.assertIn("Nothing was downloaded", message)
        self.assertNotIn(SECRET, message)
        self.assertNotIn(SECRET, response.content.decode("utf-8", errors="replace"))

    def test_every_workbook_failing_is_said_the_same_way_and_a_retry_works(self):
        with self.failing(lambda model: True), self.logged():
            with self.assertRaises(SupplementalBuildError) as raised:
                SupplementalDocumentBuilder(self.project).build()
        self.assertEqual(len(raised.exception.documents), 3)
        response = self.http.get(self.url)
        self.assertEqual(response.status_code, 200)
        names = zipfile.ZipFile(io.BytesIO(response.content)).namelist()
        self.assertEqual(len([name for name in names if "Benchmark Assessment" in name]), 3)
        self.assertEqual(len(names), len({name.lower() for name in names}))

    def test_a_file_beside_the_workbook_that_cannot_be_made_counts_as_the_workbook_failing(self):
        with mock.patch.object(results, "companion_files", side_effect=RuntimeError(SECRET)), self.logged():
            with self.assertRaises(SupplementalBuildError) as raised:
                SupplementalDocumentBuilder(self.project).build()
        self.assertEqual(len(raised.exception.documents), 3)

    def test_a_single_download_that_fails_says_so_and_sends_no_file(self):
        url = reverse("rolodex:project_benchmark_workbook", kwargs={"pk": self.project.pk, "platform": "m365"})
        with self.failing(lambda model: True), self.logged():
            response = self.http.get(url)
        self.assertEqual(response.status_code, 500)
        self.assertNotIn(SECRET, response.content.decode("utf-8"))
        self.assertIn("could not be built", response.json()["error"])


# --- CW-TA-14 ---------------------------------------------------------------

M365_ONLY = {"providers": {}, "extraProviders": {}}


class OutOfScopePlatformTests(TestCase):
    """Two platforms hold results; one, then both, leave the scope. Nothing is deleted."""

    def setUp(self):
        self.user = MgrFactory(password=PASSWORD)
        self.project = cloud_project()
        keep(self.project, "m365", ADMIN, result_text(*ADMIN_ROWS), self.user)
        keep(
            self.project,
            "aws",
            AWS_IAM,
            result_text(row("1.4 a", "Compliant"), row("1.5 b", "Not-Compliant")),
            self.user,
        )
        check = BenchmarkCheck.objects.get(result_file__project=self.project, item_number="1.2.1")
        decide(self.project, check, "Compliant", "Reviewed the groups", user=self.user)
        self.project = rebuilt(self.project)

    def rescope(self, preset="Hybrid", **changes):
        apply_scope(self.project, {"form": answers_for(preset, "comprehensive", **changes), "adjustments": {}})
        self.project.save()
        self.project = Project.objects.get(pk=self.project.pk)
        return self.project

    def report_data(self):
        data = ProjectSerializer(Project.objects.get(pk=self.project.pk)).data
        return data, json.dumps([data["workbook_data"], data["data_artifacts"]], default=str)

    def test_both_in_scope_both_are_reported_without_who_uploaded_what(self):
        data, text = self.report_data()
        self.assertEqual(set(data["data_artifacts"][results.SUMMARY_KEY]), {"m365", "aws"})
        area = data["workbook_data"]["cloud_config"]
        # Azure is in scope too, with nothing uploaded or typed for it yet.
        self.assertEqual([entry["platform"] for entry in area["benchmarks"]], ["m365", "azure", "aws"])
        self.assertEqual((area["pass"], area["fail"]), (3, 2))
        self.assertIn(AWS_RUN, text)
        for analyst_key in ("uploaded_by", "uploaded_at", "file_id"):
            self.assertNotIn(analyst_key, text)
        # The card still has them.
        self.assertIn("uploaded_by", json.dumps(self.project.data_artifacts[results.SUMMARY_KEY]))

    def assert_only_m365(self, data, text):
        self.assertEqual(set(data["data_artifacts"][results.SUMMARY_KEY]), {"m365"})
        area = data["workbook_data"]["cloud_config"]
        self.assertEqual(set(area["platforms"]), {"m365"})
        self.assertEqual([entry["platform"] for entry in area["benchmarks"]], ["m365"])
        self.assertEqual((area["pass"], area["fail"], area["checked"]), (2, 1, 3))
        self.assertNotIn(AWS_RUN, text)
        self.assertNotIn("AWS_CIS_Benchmark", text)

    def test_one_platform_out_of_scope_is_in_nothing_a_report_reads_rebuilt_or_not(self):
        self.rescope(**M365_ONLY)
        # Not rebuilt: the stored summary and area still hold the platform.
        self.assertIn("aws", self.project.data_artifacts[results.SUMMARY_KEY])
        self.assert_only_m365(*self.report_data())
        self.project = rebuilt(self.project)
        self.assertEqual(set(self.project.data_artifacts[results.SUMMARY_KEY]), {"m365"})
        self.assert_only_m365(*self.report_data())
        self.assertFalse(any("Amazon" in name for name in bundle(self.project)))
        # Held, with its history, for a scope that takes the platform back.
        self.assertEqual(
            BenchmarkCheck.objects.filter(result_file__project=self.project, result_file__platform="aws").count(), 2
        )

    def test_the_last_platform_out_of_scope_leaves_no_list_and_no_sum(self):
        for step in ("not rebuilt", "rebuilt"):
            with self.subTest(step=step):
                self.rescope("On-Premises")
                self.assertEqual(benchmarks.platforms_of_project(self.project), [])
                if step == "rebuilt":
                    self.project = rebuilt(self.project)
                    self.assertNotIn(results.SUMMARY_KEY, self.project.data_artifacts)
                data, text = self.report_data()
                self.assertNotIn(results.SUMMARY_KEY, data["data_artifacts"])
                area = data["workbook_data"]["cloud_config"]
                self.assertEqual((area["platforms"], area["benchmarks"]), ({}, []))
                self.assertEqual((area["pass"], area["fail"], area["checked"]), (None, None, None))
                for held in (AWS_RUN, TENANT, "M365_CIS_Benchmark"):
                    self.assertNotIn(held, text)
                self.assertFalse(any("Benchmark Assessment" in name for name in bundle(self.project)))
        self.assertEqual(BenchmarkResultFile.objects.filter(project=self.project).count(), 2)
        self.assertEqual(BenchmarkCheckEvent.objects.filter(project=self.project).count(), 1)

    def test_taken_back_into_scope_the_results_and_the_decision_are_there(self):
        self.rescope("On-Premises")
        self.project = rebuilt(self.project)
        answers = {
            "q9": True,
            "providers": {"azure": True, "aws": True},
            "extraProviders": {"azure": True, "aws": True},
        }
        self.rescope(**answers)
        self.project = rebuilt(self.project)
        data, _text = self.report_data()
        self.assertEqual(set(data["data_artifacts"][results.SUMMARY_KEY]), {"m365", "aws"})
        self.assertEqual(data["workbook_data"]["cloud_config"]["pass"], 3)
        check = BenchmarkCheck.objects.get(result_file__project=self.project, item_number="1.2.1")
        self.assertEqual((check.final_status, check.review_note), ("Compliant", "Reviewed the groups"))

    def test_the_ai_request_holds_counts_of_the_platforms_in_scope_and_no_names(self):
        prompts = {"cloud_management_rt": {"instruction": "Write about the cloud.", "footer": ""}}

        def prompt():
            project = Project.objects.get(pk=self.project.pk)
            return rolodex_views._build_ai_review_prompt(
                "cloud_management", project, project.workbook_data, project.data_artifacts, prompt_texts=prompts
            )

        both = prompt()
        self.assertIn('"aws"', both)
        for name in (AWS_RUN, TENANT, "uploaded_by", "result_warnings", self.user.username):
            self.assertNotIn(name, both)
        self.rescope(**M365_ONLY)
        one = prompt()
        self.assertIn('"m365"', one)
        self.assertNotIn('"aws"', one)

    def test_the_projection_is_a_copy_and_a_tier_project_is_left_alone(self):
        stored = self.project.workbook_data["cloud_config"]
        scoped = benchmarks.scope_cloud_config(stored, ["m365"])
        self.assertIn("aws", stored["platforms"])
        self.assertEqual([entry["platform"] for entry in stored["benchmarks"]], ["m365", "azure", "aws"])
        self.assertEqual([entry["platform"] for entry in scoped["benchmarks"]], ["m365"])
        self.assertNotIn("aws", scoped["platforms"])
        self.assertIsNone(benchmarks.scope_cloud_config(None, ["m365"]))
        self.assertEqual(benchmarks.scope_benchmark_summary({"aws": {"runs": []}}, []), {})
        tier = ProjectFactory()
        tier.workbook_data = {"cloud_config": {"pass": 85, "fail": 12}}
        tier.save()
        data = ProjectSerializer(Project.objects.get(pk=tier.pk)).data
        self.assertEqual(data["workbook_data"]["cloud_config"], {"pass": 85, "fail": 12})


class NewRequestShapeTests(SimpleTestCase):
    def test_the_notes_kept_with_a_file_are_counts_of_known_kinds_only(self):
        notes = {"doubtful_checks": 2, "embedded_lines": "3", "odd_rows": True, "cut_rows": -1, "secret": 5}
        self.assertEqual(results.clean_parse_notes(notes), {"doubtful_checks": 2})
        self.assertEqual(results.clean_parse_notes("x"), {})
        self.assertEqual(results.parse_note_lines({}), [])

    def test_a_companion_name_is_bounded_unique_and_a_plain_file_name(self):
        taken = set()
        first = results.companion_name("Client/A: book", 'IAM row 2 a "title"' + " long" * 80, "txt", taken)
        second = results.companion_name("Client/A: book", 'IAM row 2 a "title"' + " long" * 80, "txt", taken)
        for name in (first, second):
            self.assertLessEqual(len(name), results.MAX_BUNDLE_NAME_CHARS)
            self.assertNotRegex(name, r'[\\/:*?"<>|]')
            self.assertTrue(name.endswith(".txt"))
        self.assertNotEqual(first.lower(), second.lower())
        self.assertTrue(results.companion_name("", "", "../../etc", set()).endswith(".etc"))
