"""The third review of the cloud benchmark results (2026-12-19), on commit ``efea37ca``.

Eight findings of the second review were closed for the case it named and
left a narrower one open, and one is new:

* CW-TA-07: a decision was carried over on what is *stored* of a row, which
  is cut, and without its CIS Controls.
* CW-TA-08: text inside Details laid out like the end of a row let the reader
  make up a check, and the workbook did not say what the reader was unsure of.
* CW-TA-09: a long-details file of characters that do not show was evidence.
* CW-TA-10: the workbook's name took the client's name as typed, slash included.
* CW-TA-11: a request over several tenants could pass the project's limit,
  the reader read parts of a file again and again, and a full history
  stopped files from being removed.
* CW-TA-12: "complete" was one figure that left out coverage nobody had
  verified and files read with doubt.
* CW-TA-15: replacing a check's long-details file left the decision made on
  the old one in place.

Every test goes through the stored tables, and where a page is involved
through the view. Synthetic data only.
"""

# Standard Libraries
import importlib
import io
import json
import os
import tempfile
import zipfile
from unittest import mock

# Django Imports
from django.apps import apps as django_apps
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import Client, SimpleTestCase, TestCase

# Ghostwriter Libraries
from ghostwriter.factories import MgrFactory, UserFactory
from ghostwriter.rolodex import benchmark_catalog as catalog
from ghostwriter.rolodex import benchmark_checklists as checklists
from ghostwriter.rolodex import benchmark_results as results
from ghostwriter.rolodex import option_cards
from ghostwriter.rolodex import views as rolodex_views
from ghostwriter.rolodex.models import Project
from ghostwriter.rolodex.models_benchmarks import (
    BenchmarkCheck,
    BenchmarkCheckEvent,
    BenchmarkCoverageNote,
    BenchmarkResultFile,
)
from ghostwriter.rolodex.tests.test_benchmark_results import (
    compare_files,
    page_body,
    run_removal,
    made_up_titles,
    ADMIN_ROWS,
    AWS_RUN,
    AWS_RUN_2,
    ENTRA_ROWS,
    HEADER,
    PASSWORD,
    cloud_project,
    keep,
    rebuilt,
    result_text,
    row,
    upload,
)
from ghostwriter.rolodex.tests.test_benchmark_round2 import (
    ADMIN,
    DETAILS_NAME,
    ENTRA,
    BenchmarkHttpCase,
    bundle,
    decide,
    references,
    summary_cells,
)


# The rows of this module carry made-up titles: see ``made_up_titles``.
_titles = made_up_titles()


def setUpModule():
    _titles.start()


def tearDownModule():
    _titles.stop()


AWS_AREAS = ("IAM", "Storage", "Logging", "Monitoring", "Networking")
AZURE_TENANT = "contoso.com"
# A row whose Details hold what separates a row's two quoted columns.
QUOTED_TABS = row("1.1 Quoted tabs", "Compliant", 'see "a"\t"b" in the portal')
ZERO_WIDTH = "\u200b"


def aws_name(area, run=AWS_RUN):
    return f"{run}--AWS_CIS_Benchmark-{area}.csv"


def keep_aws(project, iam_rows=None, run=AWS_RUN, areas=AWS_AREAS):
    """Every area of the AWS benchmark for one account: nothing is missing from its coverage."""

    for number, area in enumerate(areas, start=1):
        rows = iam_rows if area == "IAM" and iam_rows else [row(f"{number}.1 A check", "Compliant", "ok")]
        keep(project, "aws", aws_name(area, run), result_text(*rows))


def azure_name(benchmark, area):
    return f"{AZURE_TENANT}-{benchmark.marker}-{area.suffix}.tsv"


def fresh(check):
    return BenchmarkCheck.objects.select_related("result_file").get(pk=check.pk)


def parse(text):
    return results.parse_result_file(text.encode("utf-8"))


def read(parsed):
    return [(check["item"], check["script_status"], check["status_as_read"]) for check in parsed.checks]


# --- CW-TA-07 ---------------------------------------------------------------


class EvidenceFingerprintTests(TestCase):
    """A decision follows a check to a new file only when the whole row is the same row."""

    def setUp(self):
        self.project = cloud_project()

    def store(self, *rows, newline="\r\n"):
        return keep(self.project, "m365", ADMIN, result_text(*rows, newline=newline))

    def only(self, **filters):
        return BenchmarkCheck.objects.select_related("result_file").get(result_file__project=self.project, **filters)

    def assert_held(self, stored, check):
        self.assertEqual((check.final_status, check.review_status, check.unresolved), ("Unknown", "", True))
        self.assertEqual((check.prior_status, check.prior_note), ("Compliant", "Read the whole output"))
        self.assertEqual(stored.carry, {"carried": 0, "held": 1, "dropped": 0, "details_again": 0})
        event = BenchmarkCheckEvent.objects.get(project=self.project, action="not carried")
        # Which decision of which file went where: both files and both rows are named.
        self.assertEqual(event.file_sha256, stored.sha256)
        self.assertTrue(event.from_file_sha256 and event.from_file_sha256 != stored.sha256)
        self.assertEqual((event.from_position, event.position), (0, 0))
        self.assertEqual(event.evidence_sha256, check.evidence_sha256)
        self.assertFalse(BenchmarkCheckEvent.objects.filter(project=self.project, action="carried over").exists())

    def test_details_that_differ_only_past_what_is_kept_are_not_the_same_evidence(self):
        kept = "a" * results.MAX_DETAIL_CHARS
        self.store(row("1.1 Check", "Unknown", kept + "old"))
        check = self.only()
        self.assertTrue(check.text_cut)
        before = (check.details, check.evidence_sha256)
        decide(self.project, check, "Compliant", "Read the whole output")
        stored = self.store(row("1.1 Check", "Unknown", kept + "new"))
        check = self.only()
        # What is stored of the two rows is the same text. What the script wrote is not.
        self.assertEqual(check.details, before[0])
        self.assertNotEqual(check.evidence_sha256, before[1])
        self.assert_held(stored, check)

    def test_changed_cis_controls_are_changed_evidence(self):
        self.store(row("1.1 Check", "Unknown", "same details", "old control"))
        decide(self.project, self.only(), "Compliant", "Read the whole output")
        stored = self.store(row("1.1 Check", "Unknown", "same details", "new control"))
        self.assert_held(stored, self.only())

    def test_two_titles_that_differ_only_past_what_is_kept_are_not_one_check(self):
        title = "1.1 " + "t" * results.MAX_ITEM_CHARS
        self.store(row(title + " one", "Unknown", "details"))
        first = self.only()
        decide(self.project, first, "Compliant", "Read the whole output")
        stored = self.store(row(title + " two", "Unknown", "details"))
        check = self.only()
        self.assertEqual(check.item, first.item)
        self.assert_held(stored, check)

    def test_the_same_file_again_keeps_its_decisions_cut_rows_included(self):
        rows = (row("1.1 Check", "Unknown", "a" * results.MAX_DETAIL_CHARS + "tail"), row("1.2 Other", "Unknown", "x"))
        self.store(*rows)
        decide(self.project, self.only(item_number="1.1"), "N/A", "Not licensed")
        stored = self.store(*rows)
        check = self.only(item_number="1.1")
        self.assertEqual((check.final_status, check.review_note, check.prior_status), ("N/A", "Not licensed", ""))
        self.assertEqual(stored.carry["carried"], 1)

    def test_rows_that_moved_with_the_same_evidence_keep_their_decisions(self):
        first, second = row("1.1 First", "Unknown", "one"), row("1.2 Second", "Manual", "two")
        self.store(first, second)
        decide(self.project, self.only(item_number="1.2"), "Compliant", "Checked by hand")
        stored = self.store(second, first, row("1.3 New", "Compliant", "three"))
        check = self.only(item_number="1.2")
        self.assertEqual((check.position, check.final_status), (0, "Compliant"))
        self.assertEqual(stored.carry["carried"], 1)
        event = BenchmarkCheckEvent.objects.get(project=self.project, action="carried over")
        self.assertEqual((event.from_position, event.position, event.evidence_sha256), (1, 0, check.evidence_sha256))

    def test_a_row_stored_before_digests_were_kept_is_decided_again_on_a_changed_file(self):
        rows = (row("1.1 Check", "Unknown", "details"),)
        self.store(*rows)
        decide(self.project, self.only(), "Compliant", "Read the whole output")
        BenchmarkCheck.objects.filter(result_file__project=self.project).update(evidence_sha256="")
        # The same bytes again: what is stored is enough to tell the row by.
        self.assertEqual(self.store(*rows).carry["carried"], 1)
        BenchmarkCheck.objects.filter(result_file__project=self.project).update(evidence_sha256="")
        BenchmarkCheckEvent.objects.filter(project=self.project).delete()
        # Other bytes, the same rows as far as they are stored: what the old row said in full is not known.
        stored = self.store(*rows, newline="\n")
        self.assert_held(stored, self.only())

    def test_a_decision_is_never_given_to_one_of_two_checks_that_cannot_be_told_apart(self):
        twin = row("1.1 Twin", "Unknown", "identical")
        self.store(twin, twin)
        first = BenchmarkCheck.objects.filter(result_file__project=self.project).order_by("position").first()
        decide(self.project, first, "Compliant", "Read the whole output")
        stored = self.store(twin, twin, row("1.2 More", "Compliant", "x"))
        checks = BenchmarkCheck.objects.filter(result_file__project=self.project)
        self.assertFalse(checks.exclude(review_status="").exists())
        self.assertFalse(checks.exclude(prior_status="").exists())
        self.assertEqual((stored.carry["carried"], stored.carry["held"]), (0, 1))

    def test_a_decision_is_recorded_with_the_evidence_it_was_made_on(self):
        self.store(*ADMIN_ROWS)
        check = self.only(script_status="Unknown")
        decide(self.project, check, "Compliant", "Seen in the portal")
        event = BenchmarkCheckEvent.objects.get(project=self.project, action="set")
        self.assertEqual(len(check.evidence_sha256), 64)
        self.assertEqual((event.evidence_sha256, event.details_sha256), (check.evidence_sha256, ""))
        digests = set(BenchmarkCheck.objects.filter(result_file__project=self.project).values_list("evidence_sha256"))
        self.assertEqual(len(digests), len(ADMIN_ROWS))


# --- CW-TA-08: the reader ---------------------------------------------------


class StrictRowShapeTests(SimpleTestCase):
    """Only a row with the one shape the scripts write is taken as the script's answer."""

    def test_the_review_case_makes_up_no_compliant_check(self):
        real_details = 'intro "x"\t"y"\n2.2 Data row\tCompliant\t"embedded"\t"c"'
        parsed = parse(
            result_text(
                row("1.1 Real", "Unknown", real_details, "real control"),
                row("1.2 Actual", "Not-Compliant", "failed", "actual control"),
            )
        )
        self.assertEqual(
            read(parsed),
            [
                ("1.1 Real", "Unknown", "Unknown"),
                ("2.2 Data row", "Unknown", "Compliant"),
                ("1.2 Actual", "Not-Compliant", ""),
            ],
        )
        self.assertEqual([check["boundary_doubt"] for check in parsed.checks], [True, True, False])
        self.assertEqual(parsed.notes, {"doubtful_checks": 2, "split_doubt": 1, "number_breaks": 1})
        self.assertTrue(any("more quoted columns than a row has" in line for line in parsed.warnings))
        self.assertTrue(any("another section" in line for line in parsed.warnings))

    def test_quoted_tabs_in_prose_put_the_split_in_doubt_and_only_that_row(self):
        parsed = parse(result_text(QUOTED_TABS, row("1.2 Plain", "Compliant", "ok")))
        self.assertEqual(read(parsed), [("1.1 Quoted tabs", "Unknown", "Compliant"), ("1.2 Plain", "Compliant", "")])
        self.assertEqual(parsed.notes, {"doubtful_checks": 1, "split_doubt": 1})

    def test_a_row_the_scripts_write_is_read_as_before(self):
        parsed = parse(result_text(*ADMIN_ROWS))
        self.assertEqual(parsed.notes, {})
        self.assertEqual(
            [check["script_status"] for check in parsed.checks], ["Compliant", "Not-Compliant", "Unknown", "N/A"]
        )
        self.assertIn('admin "two"@example.test', parsed.checks[1]["details"])

    def test_see_external_results_is_written_without_quotes_and_is_a_whole_row(self):
        # As every script writes it: the note unquoted, CIS Controls quoted and over several lines.
        text = (
            HEADER
            + '\n5.1 Long one\tUnknown\tSee external results\t"4.1 First [1,2,3]\n4.8 Second [2,3]\n"\n'
            + row("5.2 Next", "Compliant", "ok")
            + "\n"
        )
        parsed = parse(text)
        self.assertEqual(read(parsed), [("5.1 Long one", "Unknown", ""), ("5.2 Next", "Compliant", "")])
        self.assertEqual(parsed.checks[0]["details"], results.EXTERNAL_MARKER)
        self.assertEqual(parsed.checks[0]["cis_controls"], "4.1 First [1,2,3]\n4.8 Second [2,3]")
        self.assertEqual(parsed.notes, {})

    def test_see_external_results_with_a_column_too_many_is_held(self):
        text = HEADER + '\n5.1 Long one\tCompliant\tSee external results\t"one"\t"two"\n'
        parsed = parse(text)
        self.assertEqual(read(parsed), [("5.1 Long one", "Unknown", "Compliant")])
        self.assertEqual(parsed.notes["split_doubt"], 1)

    def test_text_laid_out_exactly_like_a_whole_row_is_not_taken_for_a_check(self):
        # The reader alone cannot tell: nothing in such a file's layout says
        # the second row is text of the first, and it notes nothing.
        details = 'intro "x"\t"y"\n1.5 Data row\tCompliant\t"embedded'
        real = "1.1.1 (L1) Ensure Administrative accounts are cloud-only"
        parsed = parse(result_text(row(real, "Compliant", details, "real control")))
        self.assertEqual([check["item"] for check in parsed.checks], [real, "1.5 Data row"])
        self.assertEqual(parsed.notes, {})
        # So the reader is not the last word. The row carries no title that
        # the benchmark's script writes: it is held, with the check before
        # it, and neither is counted as the row said.
        with mock.patch.object(results, "known_checks", checklists.checklist):
            self.assertEqual(results.apply_checklist(parsed, "m365", "foundations"), "differs")
        self.assertEqual(read(parsed), [(real, "Unknown", "Compliant"), ("1.5 Data row", "Unknown", "Compliant")])
        self.assertEqual([check["list_doubt"] for check in parsed.checks], ["", "unlisted"])
        self.assertEqual(parsed.notes, {"unlisted_checks": 1, "doubtful_checks": 2})
        # Numbered for another section than the rest of its file, it is at least pointed at.
        other = parse(
            result_text(
                row("1.1 Real", "Unknown", details.replace("1.5", "2.5"), "real control"),
                row("1.2 More", "Compliant", "ok"),
            )
        )
        self.assertEqual(other.notes, {"number_breaks": 1})

    def test_number_breaks(self):
        count = results._number_breaks  # pylint: disable=protected-access
        self.assertEqual(count(["1.1 a", "1.2 b", "1.10 c"]), 0)
        self.assertEqual(count(["1.1 a", "1.2 b", "2.2 c"]), 1)
        self.assertEqual(count(["1.1 a", "1.2 b", "No number"]), 1)
        # No section holds more than half: none can be called the odd one.
        self.assertEqual(count(["1.1 a", "2.1 b"]), 0)
        self.assertEqual(count(["1.1 a", "2.1 b", "words"]), 1)
        self.assertEqual(count([]), 0)

    def test_the_digest_is_of_the_whole_row(self):
        one = parse(result_text(row("1.1 A", "Unknown", "d", "c")))
        same = parse(result_text(row("1.1 A", "Unknown", "d", "c"), newline="\n"))
        other_controls = parse(result_text(row("1.1 A", "Unknown", "d", "c2")))
        other_status = parse(result_text(row("1.1 A", "Manual", "d", "c")))
        digest = one.checks[0]["evidence_sha256"]
        self.assertEqual(digest, same.checks[0]["evidence_sha256"])
        self.assertNotEqual(digest, other_controls.checks[0]["evidence_sha256"])
        self.assertNotEqual(digest, other_status.checks[0]["evidence_sha256"])
        # Where one part ends and the next begins is part of it.
        self.assertNotEqual(results.evidence_digest("ab", "c", "", ""), results.evidence_digest("a", "bc", "", ""))


class ReaderCostTests(SimpleTestCase):
    """The reader looks at each part of a file a fixed number of times, however the file is laid out."""

    def work(self, body):
        counted = results.ScanWork()
        results._scan_records(body, counted)  # pylint: disable=protected-access
        return counted.characters

    def open_row(self, lines):
        # One row that is never closed, followed by lines that each look like the start of a row.
        filler = "".join(f"9.{number} looks like a row\tCompliant\t{'x' * 400}\n" for number in range(lines))
        return '1.1 Open\tUnknown\t"never closed\n' + filler

    def test_a_long_open_row_costs_in_step_with_its_size(self):
        costs = {}
        for lines in (1000, 2000, 4000):
            body = self.open_row(lines)
            costs[lines] = self.work(body) / len(body)
            self.assertLess(costs[lines], 4, lines)
        # Four times the lines is four times the work, not sixteen.
        self.assertLess(costs[4000], costs[1000] * 1.5)

    def test_lines_of_white_space_after_an_open_row_are_looked_at_once(self):
        body = '1.1 Open\tUnknown\t"never closed\n' + " \t \n" * 15000
        self.assertLess(self.work(body), 6 * len(body))

    def test_many_closed_rows_and_many_tabbed_lines_between_them(self):
        body = "".join(row(f"1.{number} A check", "Compliant", "x" * 200) + "\n\tstray\n" for number in range(2000))
        self.assertLess(self.work(body), 6 * len(body))

    def test_a_file_that_opens_with_many_empty_lines_is_read_at_once(self):
        text = "\n" * 300000 + result_text(row("1.1 A", "Compliant", "ok"))
        parsed = parse(text)
        self.assertEqual(read(parsed), [("1.1 A", "Compliant", "")])
        self.assertLess(parsed.work, 1000)

    def test_the_work_is_reported_and_bounded_for_a_real_file(self):
        text = result_text(*ADMIN_ROWS)
        self.assertLess(0, parse(text).work)
        self.assertLess(parse(text).work, 6 * len(text))

    def test_a_file_of_folded_rows_is_still_refused_whole(self):
        with self.assertRaises(results.ResultFileError):
            parse(HEADER + "\n" + self.open_row(50))


# --- CW-TA-08 and CW-TA-12: what the workbook says about itself -------------


class RecordsHttpCase(BenchmarkHttpCase):
    def record(self, body, platform="aws", client=None, as_sent=False):
        """Post to the records view as a page just loaded would. ``as_sent`` posts the body untouched."""

        if not as_sent:
            body = page_body(self.project, platform, body)
        return (client or self.http).post(
            self.url("records", platform), json.dumps(body), content_type="application/json"
        )

    def preview(self, platform="aws", **params):
        return self.http.get(self.url("preview", platform), params).json()

    def workbook(self, platform="aws", **params):
        answer = self.http.get(self.url("workbook", platform), params)
        self.assertEqual(answer.status_code, 200, answer.content[:300])
        if answer["Content-Type"] == "application/zip":
            archive = zipfile.ZipFile(io.BytesIO(answer.content))
            (name,) = [name for name in archive.namelist() if name.endswith(".xlsx")]
            return archive.read(name)
        return answer.content

    def cells(self, platform="aws", **params):
        return [str(cell) for cell in summary_cells(self.workbook(platform, **params))]

    def states(self, platform="aws", **params):
        return {entry["key"]: entry["value"] for entry in self.preview(platform, **params)["states"]}


class SourceIntegrityTests(RecordsHttpCase):
    """What the reader was unsure of stays in view after every check is decided."""

    def setUp(self):
        super().setUp()
        self.iam_rows = [QUOTED_TABS, row("1.2 Plain", "Compliant", "ok")]
        keep_aws(self.project, self.iam_rows)
        self.doubtful = BenchmarkCheck.objects.get(result_file__project=self.project, boundary_doubt=True)
        decide(self.project, self.doubtful, "Compliant", "Compared with the script's file", platform="aws")
        self.stored = self.doubtful.result_file
        # The other four files were compared with the scripts' own. This one was not.
        compare_files(self.project, self.user, skip=(self.stored.pk,))

    def reconcile(self, note="Opened the script's file: 2 checks, as read here.", rows=2, **more):
        return self.record({"reconcile": dict({"file": self.stored.pk, "note": note, "rows": rows}, **more)})

    def test_every_check_decided_is_not_a_final_workbook_while_a_file_was_read_with_doubt(self):
        preview = self.preview()
        self.assertEqual((preview["unresolved"], preview["complete"]), (0, False))
        self.assertEqual(
            self.states(),
            {"checks": "decided", "coverage": "complete", "evidence": "complete", "source": "unreconciled"},
        )
        self.assertTrue(
            any("have not been compared with the file the script wrote (IAM)" in line for line in preview["coverage"])
        )
        self.assertTrue(any("more quoted columns than a row has" in line for line in preview["coverage"]))
        cells = self.cells()
        self.assertIn("Checks decided: Yes: all 6", cells)
        self.assertIn(
            "Result files: Not verified: 1 result file(s) not compared with the script's file; their counts are "
            "provisional",
            cells,
        )
        self.assertTrue(any(cell.startswith("Status: DRAFT") for cell in cells))
        self.assertTrue(any("more quoted columns than a row has" in cell for cell in cells))
        self.assertNotIn("Status: FINAL", cells)
        # The bundle's workbook says the same.
        (name,) = [name for name in bundle(self.project) if "Amazon" in name or "AWS" in name]
        delivered = [str(cell) for cell in summary_cells(bundle(self.project)[name])]
        self.assertEqual(
            [cell for cell in delivered if cell.startswith("Status")],
            [cell for cell in cells if cell.startswith("Status")],
        )

    def test_the_card_and_the_report_page_say_so_too(self):
        project = rebuilt(self.project)
        held = results.summary(project)["aws"]
        self.assertEqual((held["unreconciled_files"], held["unresolved"]), (1, 0))
        entry = project.workbook_data["cloud_config"]["platforms"]["aws"]
        self.assertTrue(any("1 result file(s) are not verified" in line for line in entry["result_warnings"]))
        self.assertTrue(entry["provisional"])
        self.assertEqual(project.workbook_data["cloud_config"]["provisional_platforms"], ["AWS"])
        missing = option_cards.missing_benchmark_evidence(project.data_artifacts, {"cloud.aws"})
        self.assertTrue(any("1 result file(s) not compared with the script's file" in line for line in missing))

    def test_recording_the_comparison_settles_it_and_keeps_the_readers_notes(self):
        answer = self.reconcile()
        self.assertEqual(answer.status_code, 200, answer.content)
        self.assertIn("option_cards", answer.json())
        preview = self.preview()
        self.assertTrue(preview["complete"])
        self.assertEqual(self.states()["source"], "reconciled")
        self.assertEqual(preview["coverage"], [])
        self.assertTrue(
            any(
                "5 result file(s) were compared with the file the script wrote by the assessor" in line
                and "IAM" in line
                for line in preview["remarks"]
            )
        )
        self.assertTrue(any("more quoted columns than a row has" in line for line in preview["remarks"]))
        cells = self.cells()
        self.assertIn("Status: FINAL", cells)
        self.assertIn(
            "Result files: 5 result file(s) compared with the script's file by an assessor, row by row", cells
        )
        self.assertTrue(any("more quoted columns than a row has" in cell for cell in cells))
        stored = BenchmarkResultFile.objects.get(pk=self.stored.pk)
        self.assertEqual((stored.reconciled_by, stored.parse_notes["split_doubt"]), (self.user.username, 1))
        event = BenchmarkCheckEvent.objects.get(project=self.project, action="reconciled", area="iam")
        self.assertEqual(
            (event.to_status, event.by, event.file_sha256), ("reconciled", self.user.username, stored.sha256)
        )
        self.assertIn("2 checks", event.note)
        # The history says which rows the comparison was about, not only how many.
        self.assertIn(f"rows sha256 {results.rows_identity(stored)}", event.note)
        self.assertIn("each kept row said to be compared", event.note)
        self.assertEqual(results.summary(self.project)["aws"]["unreconciled_files"], 0)
        self.assertFalse(rebuilt(self.project).workbook_data["cloud_config"]["platforms"]["aws"]["provisional"])
        listed = self.http.get(self.url("checks", "aws"), {"state": "all"}).json()["files"]
        self.assertEqual(len(listed), 5)
        self.assertTrue(all(entry["reconciled"] for entry in listed))

    def test_the_record_can_be_taken_back_and_is_about_these_bytes_only(self):
        self.reconcile()
        # The same file again keeps the record.
        keep(self.project, "aws", aws_name("IAM"), result_text(*self.iam_rows))
        self.assertTrue(self.preview()["complete"])
        # Another file is another reading: nobody compared that one.
        keep(self.project, "aws", aws_name("IAM"), result_text(*self.iam_rows, row("1.3 New", "Compliant", "ok")))
        self.assertEqual(self.states()["source"], "unreconciled")
        self.stored = BenchmarkResultFile.objects.get(project=self.project, platform="aws", area="iam")
        doubtful = BenchmarkCheck.objects.get(result_file=self.stored, boundary_doubt=True)
        # Neither came along. The row was not read with certainty, so that it reads the same in
        # another file does not make it the same check: its decision is offered again, not applied.
        self.assertEqual((doubtful.final_status, doubtful.prior_status), ("Unknown", "Compliant"))
        self.assertEqual(self.reconcile(rows=2).status_code, 400)
        self.assertEqual(self.reconcile(rows=3).status_code, 200)
        self.assertEqual(self.states()["source"], "reconciled")
        self.assertEqual(self.reconcile(reset=True, note=None).status_code, 200)
        self.assertEqual(self.states()["source"], "unreconciled")
        actions = list(
            BenchmarkCheckEvent.objects.filter(project=self.project, action="reconciled", area="iam").values_list(
                "from_status", "to_status"
            )
        )
        self.assertEqual(actions, [("", "reconciled"), ("", "reconciled"), ("reconciled", "")])

    def test_what_cannot_be_recorded(self):
        self.assertEqual(self.reconcile(note="").status_code, 400)
        self.assertEqual(self.reconcile(note=ZERO_WIDTH * 3).status_code, 400)
        self.assertEqual(self.reconcile(note="n" * (results.MAX_NOTE_CHARS + 1)).status_code, 400)
        clean = BenchmarkResultFile.objects.get(project=self.project, platform="aws", area="storage")
        self.assertEqual(self.record({"reconcile": {"file": clean.pk, "note": "Compared"}}).status_code, 400)
        self.assertEqual(self.record({"reconcile": {"file": 10**9, "note": "Compared"}}).status_code, 404)
        for body in ({}, {"reconcile": {"file": "1"}}, {"reconcile": {"file": True}}, {"reconcile": 1, "coverage": 2}):
            self.assertEqual(self.record(body).status_code, 400, body)
        both = {
            "reconcile": {"file": self.stored.pk, "note": "x"},
            "coverage": {"run": AWS_RUN, "benchmark": "foundations"},
        }
        self.assertEqual(self.record(both).status_code, 400)
        garbled = self.http.post(self.url("records", "aws"), "not json", content_type="application/json")
        self.assertEqual(garbled.status_code, 400)
        self.assertFalse(BenchmarkResultFile.objects.filter(pk=self.stored.pk).exclude(reconciled_at=None).exists())
        self.assertFalse(
            BenchmarkCheckEvent.objects.filter(project=self.project, action="reconciled", area="iam").exists()
        )

    def test_a_record_is_a_write_like_any_other(self):
        stranger = Client()
        self.assertTrue(stranger.login(username=self.outsider.username, password=PASSWORD))
        body = {"reconcile": {"file": self.stored.pk, "note": "Compared"}}
        self.assertEqual(self.record(body, client=stranger).status_code, 403)
        strict = Client(enforce_csrf_checks=True)
        self.assertTrue(strict.login(username=self.user.username, password=PASSWORD))
        self.assertEqual(self.record(body, client=strict).status_code, 403)
        self.assertIn(self.record(body, client=Client()).status_code, (302, 403))
        # A file of another project, or of another platform, is not this one's to record.
        other = cloud_project()
        keep_aws(other, self.iam_rows)
        theirs = BenchmarkResultFile.objects.get(project=other, platform="aws", area="iam")
        self.assertEqual(self.record({"reconcile": {"file": theirs.pk, "note": "Compared"}}).status_code, 404)
        self.assertEqual(self.record(body, platform="m365").status_code, 404)
        self.assertEqual(self.record(body, platform="gcp").status_code, 404)
        with mock.patch.object(rolodex_views, "_lock_project_data", return_value=False):
            self.assertEqual(self.record(body).status_code, 409)
        self.assertFalse(BenchmarkResultFile.objects.filter(pk=self.stored.pk).exclude(reconciled_at=None).exists())

    def test_a_cut_row_is_said_on_the_workbook_after_its_check_is_decided(self):
        project = cloud_project()
        keep_aws(project, [row("1.1 Long", "Compliant", "a" * (results.MAX_DETAIL_CHARS + 5))])
        model = results.report_model(project, "aws", AWS_RUN)
        self.assertEqual(
            (model["unresolved"], model["complete"], model["states"]["source"]["value"]), (0, False, "unreconciled")
        )
        self.assertTrue(any("longer than Cyberwriter keeps and were cut" in line for line in model["coverage"]))


class CoverageStateTests(RecordsHttpCase):
    """Whether a benchmark with no result file was assessed is recorded by a person, or is not known."""

    def setUp(self):
        super().setUp()
        self.azure = catalog.get_platform("azure")
        self.compute = self.azure.benchmark("compute")
        for number, area in enumerate(self.compute.areas, start=2):
            keep(
                self.project,
                "azure",
                azure_name(self.compute, area),
                result_text(row(f"{number}.1 A check", "Compliant", "ok")),
                encoding="utf-16",
            )

    def cover(self, benchmark, area="", note="Not purchased: the statement of work lists Compute only.", **more):
        entry = dict({"run": AZURE_TENANT, "benchmark": benchmark, "area": area, "note": note}, **more)
        return self.record({"coverage": entry}, platform="azure")

    def test_a_benchmark_with_no_file_is_coverage_not_verified_and_not_a_final_workbook(self):
        preview = self.preview("azure")
        self.assertEqual((preview["unresolved"], preview["complete"]), (0, False))
        self.assertEqual(self.states("azure")["coverage"], "unverified")
        self.assertEqual(
            [(gap["benchmark"], gap["area"]) for gap in preview["coverage_gaps"]],
            [("foundations", ""), ("database", ""), ("storage", "")],
        )
        self.assertTrue(
            any(
                "holds no results for: Foundations, Database Services, Storage Services" in line
                for line in preview["coverage"]
            )
        )
        cells = self.cells("azure")
        self.assertIn("Coverage: Not verified: 3 area(s) or benchmark(s) with no result file and no record", cells)
        self.assertTrue(any(cell.startswith("Status: DRAFT") for cell in cells))
        project = rebuilt(self.project)
        self.assertEqual(results.summary(project)["azure"]["missing_benchmarks"], 3)
        missing = option_cards.missing_benchmark_evidence(project.data_artifacts, {"cloud.azure"})
        self.assertTrue(any("3 benchmark(s) with no result file and no record" in line for line in missing))

    def test_recorded_as_not_assessed_it_no_longer_holds_the_workbook_back(self):
        for benchmark in ("foundations", "database", "storage"):
            self.assertEqual(self.cover(benchmark).status_code, 200)
        compare_files(self.project, self.user)
        preview = self.preview("azure")
        self.assertTrue(preview["complete"])
        self.assertEqual(
            (self.states("azure")["coverage"], preview["coverage_gaps"], preview["coverage"]), ("recorded", [], [])
        )
        self.assertEqual([entry["by"] for entry in preview["not_assessed"]], [self.user.username] * 3)
        self.assertTrue(any("Foundations; Database Services; Storage Services" in line for line in preview["remarks"]))
        cells = self.cells("azure")
        self.assertIn("Status: FINAL", cells)
        self.assertIn("Coverage: As recorded: 3 area(s) or benchmark(s) not part of this assessment", cells)
        # The analyst's own words stay in the app: the client's workbook names what was not assessed, no more.
        self.assertFalse(any("statement of work" in cell for cell in cells))
        project = rebuilt(self.project)
        held = results.summary(project)["azure"]
        self.assertEqual(
            (held["missing_benchmarks"], held["runs"][0]["benchmarks_not_assessed"]),
            (0, ["Foundations", "Database Services", "Storage Services"]),
        )
        missing = option_cards.missing_benchmark_evidence(project.data_artifacts, {"cloud.azure"})
        self.assertFalse(any("no record" in line for line in missing))
        events = BenchmarkCheckEvent.objects.filter(project=self.project, action="coverage")
        self.assertEqual({(event.to_status, event.by) for event in events}, {("not assessed", self.user.username)})
        (name,) = [name for name in bundle(self.project) if name.endswith(".xlsx") and "Azure" in name]
        self.assertIn("Status: FINAL", [str(cell) for cell in summary_cells(bundle(self.project)[name])])

    def test_a_record_is_taken_back_by_hand_or_by_a_result_file_arriving(self):
        for benchmark in ("foundations", "database", "storage"):
            self.cover(benchmark)
        self.assertEqual(self.cover("storage", reset=True, note=None).status_code, 200)
        self.assertEqual(self.states("azure")["coverage"], "unverified")
        database = self.azure.benchmark("database")
        keep(
            self.project,
            "azure",
            azure_name(database, database.areas[0]),
            result_text(row("2.1 A check", "Compliant", "ok")),
            encoding="utf-16",
        )
        self.assertFalse(BenchmarkCoverageNote.objects.filter(project=self.project, benchmark="database").exists())
        withdrawn = BenchmarkCheckEvent.objects.filter(project=self.project, action="coverage", to_status="").order_by(
            "id"
        )
        self.assertEqual(withdrawn.count(), 2)
        self.assertIn("a result file was uploaded", withdrawn.last().note)
        # The benchmark now has files, and five areas with none: each is its own question.
        gaps = self.preview("azure")["coverage_gaps"]
        self.assertEqual(len([gap for gap in gaps if gap["benchmark"] == "database"]), len(database.areas) - 1)
        area = database.areas[1]
        self.assertEqual(self.cover("database", area.key).status_code, 200)
        recorded = self.preview("azure")["not_assessed"]
        self.assertIn(("database", area.key), [(entry["benchmark"], entry["area"]) for entry in recorded])

    def test_what_cannot_be_recorded(self):
        database = self.azure.benchmark("database")
        refused = {
            "a benchmark that has files": self.cover("compute"),
            "an area that has a file": self.cover("compute", self.compute.areas[0].key),
            "an area of a benchmark with no file": self.cover("database", database.areas[0].key),
            "no note": self.cover("storage", note=""),
        }
        for case, answer in refused.items():
            self.assertEqual(answer.status_code, 400, case)
        for case, answer in {
            "no such benchmark": self.cover("nothing"),
            "no such area": self.cover("database", "nothing"),
        }.items():
            self.assertEqual(answer.status_code, 404, case)
        other_run = {"coverage": {"run": "other.test", "benchmark": "storage", "note": "x"}}
        self.assertEqual(self.record(other_run, platform="azure").status_code, 404)
        for body in ({"coverage": {"run": AZURE_TENANT}}, {"coverage": {"run": 1, "benchmark": "storage"}}):
            self.assertEqual(self.record(body, platform="azure").status_code, 400)
        self.assertFalse(BenchmarkCoverageNote.objects.exists())
        stranger = Client()
        self.assertTrue(stranger.login(username=self.outsider.username, password=PASSWORD))
        body = {"coverage": {"run": AZURE_TENANT, "benchmark": "storage", "note": "Not purchased"}}
        self.assertEqual(self.record(body, platform="azure", client=stranger).status_code, 403)
        self.assertFalse(BenchmarkCoverageNote.objects.exists())

    def test_an_area_with_no_file_is_the_same_question(self):
        project = cloud_project()
        keep_aws(project, areas=("IAM",))
        model = results.report_model(project, "aws", AWS_RUN)
        self.assertEqual(
            (model["states"]["coverage"]["value"], len(model["coverage_gaps"]), model["complete"]),
            ("unverified", 4, False),
        )
        for area in ("storage", "logging", "monitoring", "networking"):
            results.record_coverage(project, "aws", AWS_RUN, "foundations", area, "Out of scope", user=self.user)
        compare_files(project, self.user)
        model = results.report_model(project, "aws", AWS_RUN)
        self.assertEqual(
            (model["states"]["coverage"]["value"], model["coverage_gaps"], model["complete"]), ("recorded", [], True)
        )
        self.assertEqual(results.summary(project)["aws"]["missing_areas"], 0)

    def test_everything_open_at_once_is_said_one_question_at_a_time(self):
        project = cloud_project()
        keep_aws(
            project,
            [QUOTED_TABS, row("1.2 To decide", "Unknown", "See external results")],
            areas=("IAM", "Storage"),
        )
        model = results.report_model(project, "aws", AWS_RUN)
        self.assertEqual(
            {key: (state["ok"], state["value"]) for key, state in model["states"].items()},
            {
                "checks": (False, "undecided"),
                "coverage": (False, "unverified"),
                "evidence": (False, "missing"),
                "source": (False, "unreconciled"),
            },
        )
        self.assertFalse(model["complete"])
        self.assertTrue(model["coverage"][0].startswith("DRAFT: 2 of 3 checks"))


# --- CW-TA-09 ---------------------------------------------------------------


class UsableEvidenceTests(BenchmarkHttpCase):
    def setUp(self):
        super().setUp()
        self.send(upload(ENTRA, result_text(*ENTRA_ROWS)))

    def test_text_of_characters_that_do_not_show_is_not_evidence(self):
        blanks = {
            "zero-width spaces": ZERO_WIDTH * 2,
            "a mark and a zero-width space": "\ufeff" + ZERO_WIDTH,
            "joiners and direction marks": "\u200d\u200e\u200f\u2060 \n",
            "blank fillers": "\u2800\u3164 \u115f",
            "controls": "\x01\x02\x7f\t",
        }
        for case, text in blanks.items():
            with self.subTest(case=case):
                self.assertFalse(results.has_readable_text(text))
                answer = self.send(upload(DETAILS_NAME, text))
                self.assertEqual(answer.status_code, 400, answer.content)
                self.assertIn("nothing that can be read", answer.json()["refused"][0]["reason"])
                with self.assertRaises(results.ResultFileError):
                    results.attach_external_details(self.project, "m365", DETAILS_NAME, text)
        check = self.consent_check()
        self.assertEqual((check.external_details, check.external_usable, check.external_sha256), ("", False, ""))
        self.assertEqual(self.missing(), 1)
        self.assertFalse(BenchmarkCheckEvent.objects.filter(project=self.project).exists())

    def test_text_with_anything_to_read_is_kept_as_written(self):
        for text in ("é", ZERO_WIDTH + "app\u200done\n", "日本語", "-", "0"):
            with self.subTest(text=text):
                self.assertEqual(self.send(upload(DETAILS_NAME, text)).status_code, 200)
                check = self.consent_check()
                self.assertEqual((check.external_details, check.external_usable), (text, True))
                self.assertEqual(check.external_sha256, results.text_digest(text))
        self.assertEqual(self.missing(), 0)

    def legacy(self, text, **more):
        values = dict(external_details=text, external_file_name="old.txt", external_usable=False, external_sha256="")
        values.update(more)
        BenchmarkCheck.objects.filter(pk=self.consent_check().pk).update(**values)

    def test_blank_text_kept_by_an_earlier_version_no_longer_counts_as_supplied(self):
        migration = importlib.import_module("ghostwriter.rolodex.migrations.0115_benchmark_evidence")
        for text in (" \r\n\t ", ZERO_WIDTH * 4):
            with self.subTest(text=text):
                self.legacy(text)
                migration.mark_usable_details(django_apps, None)
                check = self.consent_check()
                # Nothing stored is thrown away, and nothing is made of it.
                self.assertEqual(
                    (check.external_details, check.external_usable, check.external_sha256), (text, False, "")
                )
                self.assertEqual(self.missing(), 1)
                model = results.report_model(self.project, "m365", check.result_file.run, stem="W")
                self.assertEqual((model["external_missing"], model["external"]), (1, []))
                details = [entry["details"] for entry in model["benchmarks"][0]["areas"][0]["rows"]][1]
                self.assertIn("The file holding them was not supplied", details)
        listed = self.http.get(self.url("checks"), {"state": "all"}).json()["checks"]
        shown = next(entry for entry in listed if entry["id"] == self.consent_check().pk)
        self.assertEqual((shown["has_details_file"], shown["external_details"]), (False, ""))

    def test_text_kept_by_an_earlier_version_counts_once_the_migration_has_read_it(self):
        migration = importlib.import_module("ghostwriter.rolodex.migrations.0115_benchmark_evidence")
        self.legacy("app one\napp two\n")
        self.assertEqual(self.missing(), 1)
        migration.mark_usable_details(django_apps, None)
        check = self.consent_check()
        # Usable, and no digest is made up for text whose whole is not known. Whose file it is was
        # never recorded either, so it is held and not yet taken as this check's.
        self.assertEqual((check.external_usable, check.external_sha256), (True, ""))
        self.assertEqual((self.missing(), results.summary(self.project)["m365"]["external_unverified"]), (0, 1))

    def test_an_old_file_that_another_check_of_the_same_name_could_own_is_not_taken_as_its_own(self):
        project = cloud_project()
        twin = row("5.1 Twin title", "Unknown", "See external results")
        keep(project, "m365", ENTRA, result_text(twin, twin))
        first, second = BenchmarkCheck.objects.filter(result_file__project=project).order_by("position")
        # As the first version of the upload left it: kept on a name two checks share.
        BenchmarkCheck.objects.filter(pk=first.pk).update(
            external_details="apps of one of them", external_file_name="5.1 Twin title.txt", external_usable=True
        )
        held = results.summary(project)["m365"]
        self.assertEqual((held["external_unverified"], held["external_missing"]), (1, 1))
        model = results.report_model(project, "m365", first.result_file.run, stem="W")
        self.assertEqual(
            (model["external_unverified"], model["external"], model["states"]["evidence"]["ok"]), (1, [], False)
        )
        self.assertIn("It is not delivered", model["benchmarks"][0]["areas"][0]["rows"][0]["details"])
        self.assertTrue(any("whose file each is was never recorded" in line for line in model["coverage"]))
        # Decided only by saying that it rests on something else.
        with self.assertRaises(results.ReviewError):
            decide(project, first, "Compliant", "Seen in the portal")
        # Attached to the check itself, it is that check's.
        results.attach_external_details(project, "m365", "any name.txt", "apps of the first", check_id=first.pk)
        held = results.summary(project)["m365"]
        self.assertEqual((held["external_unverified"], held["external_missing"]), (0, 1))
        decide(project, fresh(first), "Compliant", "Seen in the portal")
        self.assertEqual(fresh(first).final_status, "Compliant")
        self.assertEqual(fresh(second).final_status, "Unknown")


# --- CW-TA-10 ---------------------------------------------------------------


class SafeNameTests(SimpleTestCase):
    def test_a_name_is_made_flat_bounded_and_portable(self):
        cases = {
            "Client / Division Benchmark.xlsx": "Client Division Benchmark.xlsx",
            "a\\b:c*d?.xlsx": "a b c d.xlsx",
            "../../etc/passwd": "etc passwd",
            "C:\\Users\\x\\report.xlsx": "C Users x report.xlsx",
            "name. .xlsx": "name.xlsx",
            "  spaced   out  .txt": "spaced out.txt",
            "tab\tand\nline\x00.txt": "tab and line.txt",
            "right\u202eto\u200bleft.txt": "right to left.txt",
            "CON.txt": "_CON.txt",
            "aux": "_aux",
            "LPT1.report.xlsx": "_LPT1.report.xlsx",
            "console.txt": "console.txt",
            "....": "file",
            "": "file",
        }
        for name, safe in cases.items():
            with self.subTest(name=name):
                self.assertEqual(results.safe_member_name(name), safe)
                self.assertTrue(results.is_safe_member_name(safe))
                # A settled name is left as it is.
                self.assertEqual(results.safe_member_name(safe), safe)
        for unsafe in ("a/b.xlsx", "a\\b.xlsx", "trailing. ", "CON", " lead.txt", "x" * 200 + ".txt", "", None):
            self.assertFalse(results.is_safe_member_name(unsafe), unsafe)

    def test_a_long_name_fits_in_bytes_and_keeps_its_extension(self):
        for stem in ("é" * 300, "診療所" * 100, "x" * 400):
            name = results.safe_member_name(f"{stem}.xlsx")
            self.assertLessEqual(len(name.encode("utf-8")), results.MAX_BUNDLE_NAME_BYTES)
            self.assertTrue(name.endswith(".xlsx"))
            name.encode("utf-8").decode("utf-8")

    def test_names_that_a_file_system_takes_for_one_name_are_told_apart(self):
        taken = set()
        names = [
            results.unique_name(name, taken)
            for name in ("Café.xlsx", "Cafe\u0301.xlsx", "CAFÉ.xlsx", "Straße.xlsx", "STRASSE.xlsx", "other.xlsx")
        ]
        self.assertEqual(
            names, ["Café.xlsx", "Café (2).xlsx", "CAFÉ (3).xlsx", "Straße.xlsx", "STRASSE (2).xlsx", "other.xlsx"]
        )
        self.assertEqual(len({results.name_key(name) for name in names}), len(names))

    def test_a_number_added_to_a_long_name_still_fits(self):
        taken = set()
        long = "診" * 100 + ".xlsx"
        first, second = results.unique_name(long, taken), results.unique_name(long, taken)
        self.assertNotEqual(first, second)
        self.assertTrue(second.endswith(" (2).xlsx"))
        for name in (first, second):
            self.assertLessEqual(len(name.encode("utf-8")), results.MAX_BUNDLE_NAME_BYTES)
            self.assertTrue(results.is_safe_member_name(name))

    def test_a_companion_of_a_long_workbook_name_fits_too(self):
        taken = set()
        name = results.companion_name("診" * 50, "Entra row 3 " + "題" * 200, "txt", taken)
        self.assertLessEqual(len(name.encode("utf-8")), results.MAX_BUNDLE_NAME_BYTES)
        self.assertTrue(results.is_safe_member_name(name))


class ArchiveMemberTests(BenchmarkHttpCase):
    """The names in the archives a person downloads, read from the archives themselves."""

    def setUp(self):
        super().setUp()
        self.send(upload(ENTRA, result_text(*ENTRA_ROWS)))
        self.send(upload(DETAILS_NAME, "app one\napp two\n"))

    def rename(self, name):
        client = self.project.client
        client.name = name
        client.save()
        self.project = Project.objects.get(pk=self.project.pk)

    def download(self):
        answer = self.http.get(self.url("workbook"))
        self.assertEqual((answer.status_code, answer["Content-Type"]), (200, "application/zip"))
        archive = zipfile.ZipFile(io.BytesIO(answer.content))
        return {name: archive.read(name) for name in archive.namelist()}

    def assert_flat_and_whole(self, files):
        for name in files:
            self.assertTrue(results.is_safe_member_name(name), name)
            self.assertNotIn("/", name)
            self.assertNotIn("\\", name)
            self.assertLessEqual(len(name.encode("utf-8")), results.MAX_BUNDLE_NAME_BYTES)
        self.assertEqual(len({results.name_key(name) for name in files}), len(files))
        workbooks = [name for name in files if name.endswith(".xlsx") and "Benchmark" in name]
        for workbook in workbooks:
            for named in references(files[workbook]):
                # Beside the workbook, in the same folder: the archive has only one.
                self.assertIn(named, files)
        return workbooks

    def test_a_slash_in_the_clients_name_makes_no_folder(self):
        for name in ("Client / Division", "Client\\Division", "Client: Division", "..\\..\\Client"):
            with self.subTest(client=name):
                self.rename(name)
                direct = self.download()
                (workbook,) = self.assert_flat_and_whole(direct)
                self.assertEqual(len(references(direct[workbook])), 1)
                self.assertIn("Division" if "Division" in name else "Client", workbook)
                supplemental = bundle(self.project)
                self.assertIn(workbook, self.assert_flat_and_whole(supplemental))
                # The page names the same file the download is.
                self.assertEqual(self.http.get(self.url("preview")).json()["file_name"], workbook)

    def test_a_long_name_in_another_script_fits(self):
        self.rename("診療所グループ" * 30)
        (workbook,) = self.assert_flat_and_whole(self.download())
        self.assertTrue(workbook.endswith(".xlsx"))
        self.assert_flat_and_whole(bundle(self.project))

    def test_every_other_document_of_the_bundle_is_flat_as_well(self):
        self.rename("Client / Division")
        project = self.project
        # A web workbook written by the current renderer (review finding CW-12).
        web_metrics = {"xlsx_base64": "c3ludGhldGlj", "xlsx_renderer": 2}
        project.data_artifacts = dict(project.data_artifacts or {}, web_metrics=web_metrics)
        project.save()
        files = bundle(project)
        self.assertTrue(any("Web App" in name for name in files), list(files))
        self.assert_flat_and_whole(files)

    def test_a_workbook_whose_name_another_document_holds_is_numbered_before_it_is_written(self):
        from ghostwriter.reporting.supplemental_export import SupplementalDocumentBuilder

        (name,) = self.assert_flat_and_whole(self.download())
        files = [(name.upper(), b"another document")]
        SupplementalDocumentBuilder(self.project)._append_benchmark_workbooks(
            files
        )  # pylint: disable=protected-access
        held = dict(files)
        numbered = f"{name[: -len('.xlsx')]} (2).xlsx"
        self.assertIn(numbered, held)
        (reference,) = references(held[numbered])
        self.assertTrue(reference.startswith(f"{numbered[: -len('.xlsx')]} - "))
        self.assertIn(reference, held)

    def test_a_name_that_is_not_safe_is_refused_before_anything_is_downloaded(self):
        from ghostwriter.reporting import benchmark_workbook
        from ghostwriter.reporting.supplemental_export import SupplementalBuildError

        with mock.patch.object(
            benchmark_workbook.results, "companion_files", return_value=[("a/b.txt", b"x")]
        ), mock.patch.object(rolodex_views_benchmarks().logger, "exception"):
            answer = self.http.get(self.url("workbook"))
            self.assertEqual(answer.status_code, 500)
            self.assertNotIn("a/b.txt", answer.content.decode())
            with mock.patch("ghostwriter.reporting.supplemental_export.logger.exception"):
                with self.assertRaises(SupplementalBuildError):
                    bundle(self.project)


def rolodex_views_benchmarks():
    from ghostwriter.rolodex import views_benchmarks

    return views_benchmarks


# --- CW-TA-11 ---------------------------------------------------------------


class BatchQuotaTests(TestCase):
    """One request over two accounts is checked as one request."""

    def setUp(self):
        self.project = cloud_project()
        for run in (AWS_RUN, AWS_RUN_2):
            keep(self.project, "aws", aws_name("IAM", run), result_text(row("1.1 To decide", "Unknown", "evidence")))
        self.first, self.second = BenchmarkCheck.objects.filter(result_file__project=self.project).order_by("id")
        self.held = results.stored_bytes(self.project)

    def entries(self, first_note, second_note):
        return [
            {"check": self.first.pk, "status": "Compliant", "note": first_note},
            {"check": self.second.pk, "status": "Compliant", "note": second_note},
        ]

    def notes(self):
        return list(
            BenchmarkCheck.objects.filter(result_file__project=self.project)
            .order_by("id")
            .values_list("review_note", flat=True)
        )

    def test_two_notes_that_each_fit_are_refused_when_together_they_do_not(self):
        with mock.patch.object(results, "MAX_PROJECT_TEXT_BYTES", self.held + 25):
            with self.assertRaises(results.ReviewError) as refused:
                results.apply_reviews(self.project, "aws", self.entries("a" * 15, "b" * 15))
            self.assertEqual(refused.exception.status, 413)
            self.assertEqual(self.notes(), ["", ""])
            self.assertFalse(BenchmarkCheckEvent.objects.filter(project=self.project).exists())
            self.assertEqual(results.stored_bytes(self.project), self.held)
            # Either of them alone fits.
            self.assertEqual(results.apply_reviews(self.project, "aws", self.entries("a" * 15, "b" * 15)[:1]), 1)
            self.assertEqual(results.stored_bytes(self.project), self.held + 15)

    def test_what_a_request_takes_away_is_counted_off_what_it_adds(self):
        with mock.patch.object(results, "MAX_PROJECT_TEXT_BYTES", self.held + 20):
            results.apply_reviews(self.project, "aws", self.entries("a" * 20, "")[:1])
            # Fifteen fewer on one account and fifteen more on the other: nothing more is kept.
            self.assertEqual(results.apply_reviews(self.project, "aws", self.entries("a" * 5, "b" * 15)), 2)
            self.assertEqual(results.stored_bytes(self.project), self.held + 20)
            with self.assertRaises(results.ReviewError):
                results.apply_reviews(self.project, "aws", self.entries("a" * 5, "b" * 16))
            self.assertEqual(self.notes(), ["a" * 5, "b" * 15])

    def test_each_account_is_still_held_to_its_own_limit(self):
        run_held = results.stored_bytes(self.project, platform="aws", run=AWS_RUN_2)
        results.apply_reviews(self.project, "aws", self.entries("a" * 20, "")[:1])
        with mock.patch.object(results, "MAX_RUN_TEXT_BYTES", run_held + 20 + 10):
            # The project as a whole would hold no more, and one account would hold too much.
            with self.assertRaises(results.ReviewError):
                results.apply_reviews(self.project, "aws", self.entries("a" * 5, "b" * 31))
            self.assertEqual(self.notes(), ["a" * 20, ""])

    def test_the_earlier_decision_a_new_one_clears_is_counted_off(self):
        BenchmarkCheck.objects.filter(pk=self.first.pk).update(prior_status="Compliant", prior_note="p" * 30)
        held = results.stored_bytes(self.project)
        with mock.patch.object(results, "MAX_PROJECT_TEXT_BYTES", held):
            self.assertEqual(results.apply_reviews(self.project, "aws", self.entries("a" * 30, "")[:1]), 1)
            self.assertEqual(results.stored_bytes(self.project), held)

    def test_a_project_already_over_its_limit_can_still_be_cleaned_up(self):
        results.apply_reviews(self.project, "aws", self.entries("a" * 50, "b" * 50))
        with mock.patch.object(results, "MAX_PROJECT_TEXT_BYTES", 10), mock.patch.object(
            results, "MAX_RUN_TEXT_BYTES", 10
        ):
            self.assertEqual(results.apply_reviews(self.project, "aws", [{"check": self.first.pk, "reset": True}]), 1)
            self.assertEqual(results.apply_reviews(self.project, "aws", self.entries("", "b" * 10)[1:]), 1)
            self.assertEqual(results.remove_result_files(self.project, "aws", run=AWS_RUN), 1)


class FullHistoryTests(BenchmarkHttpCase):
    def setUp(self):
        super().setUp()
        self.send(upload(ENTRA, result_text(*ENTRA_ROWS)))
        decide(self.project, self.consent_check(), "Compliant", "Seen in the portal", without_details=True)
        self.stored = BenchmarkResultFile.objects.get(project=self.project)

    def remove(self):
        return self.http.post(
            self.url("files_remove"), json.dumps({"file": self.stored.pk}), content_type="application/json"
        )

    def test_a_full_history_still_lets_a_file_be_removed_and_keeps_what_it_records(self):
        with mock.patch.object(results, "MAX_PROJECT_EVENTS", 1):
            answer = self.remove()
        self.assertEqual(answer.status_code, 200, answer.content)
        self.assertFalse(BenchmarkResultFile.objects.filter(project=self.project).exists())
        actions = list(BenchmarkCheckEvent.objects.filter(project=self.project).values_list("action", flat=True))
        self.assertEqual(actions, ["set", "dropped"])

    def test_with_no_room_at_all_the_removal_is_refused_whole_and_says_why(self):
        with mock.patch.object(results, "MAX_PROJECT_EVENTS", 1), mock.patch.object(
            results, "MAX_REMOVAL_EVENTS_RESERVE", 0
        ):
            answer = self.remove()
        self.assertEqual(answer.status_code, 413, answer.content)
        self.assertIn("archive_benchmark_history", answer.json()["error"])
        self.assertTrue(BenchmarkResultFile.objects.filter(pk=self.stored.pk).exists())
        self.assertEqual(self.consent_check().review_status, "Compliant")
        self.assertEqual(BenchmarkCheckEvent.objects.filter(project=self.project).count(), 1)

    def test_a_run_is_removed_whole_or_not_at_all(self):
        keep(self.project, "m365", ADMIN, result_text(*ADMIN_ROWS))
        check = BenchmarkCheck.objects.get(result_file__project=self.project, item_number="1.2.1")
        decide(self.project, check, "N/A", "No public groups")
        body = json.dumps(run_removal(self.project, self.stored.platform, self.stored.run))
        with mock.patch.object(results, "MAX_PROJECT_EVENTS", 2), mock.patch.object(
            results, "MAX_REMOVAL_EVENTS_RESERVE", 1
        ):
            answer = self.http.post(self.url("files_remove"), body, content_type="application/json")
        self.assertEqual(answer.status_code, 413)
        self.assertEqual(BenchmarkResultFile.objects.filter(project=self.project).count(), 2)
        self.assertEqual(BenchmarkCheckEvent.objects.filter(project=self.project).count(), 2)

    def test_the_history_is_written_to_a_file_before_any_of_it_is_removed(self):
        decide(self.project, fresh(self.consent_check()), "N/A", "Not licensed after all", without_details=True)
        with tempfile.TemporaryDirectory() as folder:
            kept = os.path.join(folder, "history.jsonl")
            out = io.StringIO()
            call_command("archive_benchmark_history", project_id=self.project.pk, output=kept, stdout=out)
            # Without --remove nothing is changed.
            self.assertEqual(BenchmarkCheckEvent.objects.filter(project=self.project).count(), 2)
            with open(kept, encoding="utf-8") as handle:
                rows = [json.loads(line) for line in handle]
            self.assertEqual(
                [(entry["action"], entry["to_status"]) for entry in rows], [("set", "Compliant"), ("changed", "N/A")]
            )
            self.assertTrue(all(len(entry["evidence_sha256"]) == 64 for entry in rows))
            operator = MgrFactory()
            common = dict(project_id=self.project.pk, remove=True, operator=operator.username, stdout=out)
            with self.assertRaises(CommandError):
                call_command("archive_benchmark_history", output=kept, **common)
            self.assertEqual(BenchmarkCheckEvent.objects.filter(project=self.project).count(), 2)
            archive = os.path.join(folder, "archive.jsonl")
            call_command("archive_benchmark_history", output=archive, **common)
            (left,) = BenchmarkCheckEvent.objects.filter(project=self.project)
            self.assertEqual((left.action, left.by), ("archived", operator.username))
            self.assertIn("2 entries", left.note)
            self.assertIn("archive.jsonl", left.note)
            self.assertNotIn(folder, left.note)
            with open(archive, "rb") as handle:
                import hashlib

                self.assertIn(hashlib.sha256(handle.read()).hexdigest(), left.note)
        # The decision itself is untouched, and there is room again.
        self.assertEqual(self.consent_check().review_status, "N/A")
        with mock.patch.object(results, "MAX_PROJECT_EVENTS", 2):
            decide(self.project, fresh(self.consent_check()), "Compliant", "Seen", without_details=True)


# --- CW-TA-15 ---------------------------------------------------------------


class AttachmentRevisionTests(RecordsHttpCase):
    """A decision is the check's status only while the evidence it was made on is the evidence held."""

    def setUp(self):
        super().setUp()
        self.send(upload(ENTRA, result_text(*ENTRA_ROWS)))

    def attach(self, text, name="evidence.txt"):
        return self.send(upload(name, text), check=str(self.consent_check().pk))

    def review(self, status="Compliant", note="The file lists approved apps only", token=None, **more):
        check = fresh(self.consent_check())
        entry = {"check": check.pk, "status": status, "note": note, "evidence": token or results.check_token(check)}
        entry.update(more)
        return self.http.post(self.url("reviews"), json.dumps({"reviews": [entry]}), content_type="application/json")

    def decided(self, status="Compliant", text="old: met\n"):
        self.assertEqual(self.attach(text).status_code, 200)
        self.assertEqual(self.review(status).status_code, 200)
        check = self.consent_check()
        self.assertEqual(check.final_status, status)
        return check

    def test_a_replaced_file_takes_the_decision_off_the_check(self):
        for status in ("Compliant", "Not-Compliant"):
            with self.subTest(status=status):
                before = self.decided(status)
                answer = self.attach("new: failed\n")
                self.assertEqual(answer.status_code, 200, answer.content)
                self.assertTrue(any("no longer its status" in note for note in answer.json()["accepted"][0]["notes"]))
                check = self.consent_check()
                self.assertEqual(check.external_details, "new: failed\n")
                self.assertEqual(
                    (check.final_status, check.review_status, check.review_note, check.reviewed_by),
                    ("Unknown", "", "", ""),
                )
                self.assertEqual(
                    (check.prior_status, check.prior_note, check.prior_by),
                    (status, "The file lists approved apps only", self.user.username),
                )
                event = BenchmarkCheckEvent.objects.filter(project=self.project, action="invalidated").last()
                self.assertEqual(
                    (event.from_status, event.to_status, event.by), (status, "Unknown", self.user.username)
                )
                self.assertEqual((event.position, event.file_sha256), (check.position, check.result_file.sha256))
                self.assertIn(before.external_sha256, event.note)
                self.assertIn(check.external_sha256, event.note)
                self.assertEqual(event.details_sha256, check.external_sha256)
                # Seen at once everywhere a count is read.
                held = results.summary(self.project)["m365"]
                self.assertEqual((held["unknown"], held["unresolved"]), (1, 1))
                platform = answer.json()["workbook_data"]["cloud_config"]["platforms"]["m365"]
                self.assertEqual(platform["unresolved"], 1)
                listed = self.http.get(self.url("checks"), {"state": "unresolved"}).json()["checks"]
                self.assertEqual([(entry["id"], entry["prior_status"]) for entry in listed], [(check.pk, status)])
                model = results.report_model(self.project, "m365", check.result_file.run, stem="W")
                self.assertEqual(model["benchmarks"][0]["areas"][0]["rows"][1]["status"], "Unknown")
                # Only a decision made again, on what is held now, is a status again.
                self.assertEqual(self.review(status, note="Read the new file").status_code, 200)
                check = self.consent_check()
                self.assertEqual((check.final_status, check.prior_status), (status, ""))
                set_again = BenchmarkCheckEvent.objects.filter(project=self.project, action="set").last()
                self.assertEqual(set_again.details_sha256, check.external_sha256)

    def test_the_same_text_again_changes_nothing_about_the_decision_whatever_the_file_is_called(self):
        before = self.decided()
        for name in ("evidence.txt", "renamed copy.txt"):
            answer = self.attach("old: met\n", name=name)
            self.assertEqual(answer.status_code, 200)
            self.assertTrue(any("already held this text" in note for note in answer.json()["accepted"][0]["notes"]))
            check = self.consent_check()
            self.assertEqual(
                (check.final_status, check.review_note, check.prior_status), ("Compliant", before.review_note, "")
            )
            self.assertEqual((check.external_file_name, check.external_sha256), (name, before.external_sha256))
        self.assertFalse(BenchmarkCheckEvent.objects.filter(project=self.project, action="invalidated").exists())
        kept_again = BenchmarkCheckEvent.objects.filter(project=self.project, action="details file").last()
        self.assertIn("kept again with the same contents", kept_again.note)

    def test_text_that_differs_only_past_what_is_kept_is_other_evidence(self):
        with mock.patch.object(results, "MAX_EXTERNAL_CHARS", 20):
            self.decided(text="x" * 20 + " old tail")
            kept = self.consent_check().external_details
            self.attach("x" * 20 + " new tail")
            check = self.consent_check()
            # The same text is stored. It is not the same file.
            self.assertEqual(check.external_details, kept)
            self.assertEqual((check.final_status, check.prior_status), ("Unknown", "Compliant"))

    def test_a_check_is_not_decided_without_its_file_unless_that_is_said(self):
        refused = self.review()
        self.assertEqual(refused.status_code, 400)
        self.assertIn("rests on other evidence", refused.json()["error"])
        self.assertEqual(self.consent_check().review_status, "")
        self.assertEqual(self.review(without_details=True).status_code, 200)
        event = BenchmarkCheckEvent.objects.get(project=self.project, action="set")
        self.assertIn("[Decided without the check's long-details file.]", event.note)
        check = self.consent_check()
        # The note the workbook carries is the analyst's own, and the file is still owed.
        self.assertEqual((check.review_note, self.missing()), ("The file lists approved apps only", 1))
        # The file arriving afterwards is evidence the decision never saw.
        self.assertEqual(self.attach("apps\n").status_code, 200)
        check = self.consent_check()
        self.assertEqual((check.final_status, check.prior_status), ("Unknown", "Compliant"))
        event = BenchmarkCheckEvent.objects.get(project=self.project, action="invalidated")
        self.assertIn("was supplied after the decision", event.note)
        self.assertIn("sha256 not kept ->", event.note)

    def test_a_page_loaded_before_the_file_changed_cannot_save_its_decision(self):
        self.assertEqual(self.attach("old: met\n").status_code, 200)
        listed = self.http.get(self.url("checks"), {"state": "unresolved"}).json()["checks"]
        stale = next(entry["evidence"] for entry in listed if entry["id"] == self.consent_check().pk)
        self.assertEqual(self.attach("new: failed\n").status_code, 200)
        refused = self.review(token=stale)
        self.assertEqual((refused.status_code, refused.json()["check"]), (409, self.consent_check().pk))
        self.assertIn("changed after the page was loaded", refused.json()["error"])
        self.assertEqual(self.consent_check().review_status, "")
        self.assertFalse(BenchmarkCheckEvent.objects.filter(project=self.project, action="set").exists())
        for token in ("", "0" * 32, 7, ["x"]):
            self.assertEqual(self.review(token=token or "none").status_code, 409)
        self.assertEqual(self.review().status_code, 200)
        # A result file replaced under the page is the same: the old value names evidence that is gone.
        current = results.check_token(fresh(self.consent_check()))
        self.send(upload(ENTRA, result_text(*ENTRA_ROWS, row("5.9 New", "Compliant", "x"))))
        self.assertNotEqual(results.check_token(fresh(self.consent_check())), current)

    def test_with_no_room_to_record_it_nothing_of_the_change_is_kept(self):
        before = self.decided()
        events = BenchmarkCheckEvent.objects.filter(project=self.project).count()
        with mock.patch.object(results, "MAX_PROJECT_EVENTS", events + 1):
            answer = self.attach("new: failed\n")
        self.assertEqual(answer.status_code, 400)
        check = self.consent_check()
        self.assertEqual(
            (check.external_details, check.external_sha256), (before.external_details, before.external_sha256)
        )
        self.assertEqual((check.final_status, check.prior_status), ("Compliant", ""))
        self.assertEqual(BenchmarkCheckEvent.objects.filter(project=self.project).count(), events)
        held = results.stored_bytes(self.project)
        with mock.patch.object(results, "MAX_RUN_TEXT_BYTES", held + 5):
            self.assertEqual(self.attach("new: failed, and far too long\n").status_code, 400)
        self.assertEqual(self.consent_check().final_status, "Compliant")

    def test_the_same_result_file_again_does_not_bring_the_old_decision_back(self):
        self.decided()
        self.attach("new: failed\n")
        self.assertEqual(self.send(upload(ENTRA, result_text(*ENTRA_ROWS))).status_code, 200)
        check = self.consent_check()
        self.assertEqual((check.final_status, check.review_status, check.prior_status), ("Unknown", "", "Compliant"))
        self.assertEqual((check.external_details, check.external_usable), ("new: failed\n", True))
        self.assertEqual(check.external_sha256, results.text_digest("new: failed\n"))
        self.assertFalse(BenchmarkCheckEvent.objects.filter(project=self.project, action="carried over").exists())

    def test_a_file_kept_before_digests_were_is_never_the_same_evidence(self):
        self.decided()
        BenchmarkCheck.objects.filter(pk=self.consent_check().pk).update(external_sha256="")
        # The same text, attached to the check itself. Whose file the old one was is not known,
        # so the decision made while it was held is made again.
        answer = self.attach("old: met\n")
        self.assertEqual(answer.status_code, 200)
        self.assertFalse(any("already held this text" in note for note in answer.json()["accepted"][0]["notes"]))
        check = self.consent_check()
        self.assertEqual(
            (check.final_status, check.prior_status, check.external_sha256),
            ("Unknown", "Compliant", results.text_digest("old: met\n")),
        )
        event = BenchmarkCheckEvent.objects.filter(project=self.project, action="invalidated").last()
        self.assertIn("attached to it again", event.note)
        self.assertIn("sha256 not kept ->", event.note)

    def test_a_check_of_another_project_or_platform_is_not_reached(self):
        other = cloud_project()
        keep(other, "m365", ENTRA, result_text(*ENTRA_ROWS))
        theirs = BenchmarkCheck.objects.get(result_file__project=other, item_number="5.1.5.1")
        decide(other, theirs, "Compliant", "Seen", without_details=True)
        for answer in (
            self.send(upload("evidence.txt", "x\n"), check=str(theirs.pk)),
            self.send(upload("evidence.txt", "x\n"), check=str(theirs.pk), platform="aws"),
        ):
            self.assertIn(answer.status_code, (400, 404))
        theirs.refresh_from_db()
        self.assertEqual((theirs.final_status, theirs.external_details), ("Compliant", ""))
        self.assertFalse(BenchmarkCheckEvent.objects.filter(project=other, action="invalidated").exists())

    def test_the_workbook_counts_follow_the_evidence(self):
        self.decided("Not-Compliant")
        run = self.consent_check().result_file.run
        self.assertEqual(results.report_model(self.project, "m365", run, stem="W")["counts"]["not_compliant"], 2)
        self.attach("new: met\n")
        model = results.report_model(self.project, "m365", run, stem="W")
        self.assertEqual(
            (model["counts"]["not_compliant"], model["counts"]["unknown"], model["unresolved"]), (1, 1, 1)
        )
        project = rebuilt(self.project)
        entry = project.workbook_data["cloud_config"]["platforms"]["m365"]
        self.assertEqual((entry["fail"], entry["unresolved"]), (1, 1))
        self.assertNotIn("5.1.5.1", entry.get("failed_cis_refs") or "")


class StaleReviewerTests(TestCase):
    def test_someone_else_changing_the_file_between_load_and_save_is_caught(self):
        project = cloud_project()
        keep(project, "m365", ENTRA, result_text(*ENTRA_ROWS))
        check = BenchmarkCheck.objects.select_related("result_file").get(
            result_file__project=project, item_number="5.1.5.1"
        )
        results.attach_external_details(project, "m365", "a.txt", "first", check_id=check.pk)
        seen = results.check_token(fresh(check))
        results.attach_external_details(project, "m365", "a.txt", "second", check_id=check.pk, user=UserFactory())
        entry = {"check": check.pk, "status": "Compliant", "note": "Read the first file", "evidence": seen}
        with self.assertRaises(results.ReviewError) as refused:
            results.apply_reviews(project, "m365", [entry], require_evidence=True)
        self.assertEqual(refused.exception.status, 409)
        with self.assertRaises(results.ReviewError):
            results.apply_reviews(project, "m365", [dict(entry, evidence=None)], require_evidence=True)
        entry["evidence"] = results.check_token(fresh(check))
        self.assertEqual(results.apply_reviews(project, "m365", [entry], require_evidence=True), 1)
