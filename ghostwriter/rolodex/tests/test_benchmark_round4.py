"""The fourth review of the cloud benchmark results (2026-12-19), on commit ``94c142d4``.

Each class is one finding, reproduced first and then shown fixed:

* CW-TA-07: a decision on a row the reader was unsure of followed the row
  into a changed file.
* CW-TA-08: a line inside one check's details, laid out as a row of the same
  section, was read as a check of its own with no note, and counted Compliant.
* CW-TA-09: a long-details file kept before files were tied to one check
  stopped being unverified once no other check could own it.
* CW-TA-15: taking a decision off was not checked against what the page
  showed, and neither was one analyst's decision against another's.
* CW-TA-16: a record that an area was not assessed outlived the result
  files it was about, was not counted in what a project keeps, and kept the
  time it was first written.
* CW-TA-17: the history archive was readable by others, and could be
  written through a shared directory.

Unlike the modules before it, this one runs against the real lists of the
checks each benchmark's script writes (``rolodex/benchmark_checklists.py``).
Every title below is one a script writes, or is said not to be. Synthetic
data only.
"""

# Standard Libraries
import hashlib
import io
import json
import os
import stat
import tempfile
from datetime import timedelta
from unittest import mock

# Django Imports
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import Client, SimpleTestCase, TestCase
from django.utils import timezone

# Ghostwriter Libraries
from ghostwriter.factories import MgrFactory, UserFactory
from ghostwriter.rolodex import benchmark_catalog as catalog
from ghostwriter.rolodex import benchmark_checklists as checklists
from ghostwriter.rolodex import benchmark_results as results
from ghostwriter.rolodex.management.commands import archive_benchmark_history as archive
from ghostwriter.rolodex.models import Project, ProjectBusyError
from ghostwriter.rolodex.models_benchmarks import (
    BenchmarkCheck,
    BenchmarkCheckEvent,
    BenchmarkCoverageNote,
    BenchmarkResultFile,
)
from ghostwriter.rolodex.tests.test_benchmark_results import (
    AWS_RUN,
    PASSWORD,
    TENANT,
    cloud_project,
    keep,
    m365_name,
    rebuilt,
    result_text,
    row,
    run_removal,
    upload,
)
from ghostwriter.rolodex.tests.test_benchmark_round2 import BenchmarkHttpCase, decide, sheet_text
from ghostwriter.rolodex.tests.test_benchmark_round3 import RecordsHttpCase, aws_name, azure_name

ADMIN = m365_name("1AdminCenter")
ENTRA = m365_name("5Entra")
GCP_IAM = "Example--1234567--2026-12-01--GCP_CIS_Benchmark-IAM.csv"
GCP_RUN = "Example--1234567--2026-12-01"
AWS_AREAS = ("IAM", "Storage", "Logging", "Monitoring", "Networking")

# The titles the scripts write, by CIS number.
M365 = {checklists.title_number(title): title for title in checklists.M365}
AWS = {checklists.title_number(title): title for title in checklists.AWS}
COMPUTE = {checklists.title_number(title): title for title in checklists.AZURE_COMPUTE}
FOUNDATIONS = {checklists.title_number(title): title for title in checklists.AZURE_FOUNDATIONS}
CLOUD_ONLY, EMERGENCY, GLOBAL_ADMINS = M365["1.1.1"], M365["1.1.2"], M365["1.1.3"]
PUBLIC_GROUPS, SHARED_MAILBOXES = M365["1.2.1"], M365["1.2.2"]
CONSENT = M365["5.1.5.1"]
CONSENT_FILE = f"{CONSENT}.txt"
# A title no script writes, numbered like a check of the section it sits in.
MADE_UP = "1.1.4 (L1) Ensure a setting that no benchmark asks for is configured"
# Details that end a quoted column and begin another: the reader cannot be sure where the row's columns are.
QUOTED = 'see "a"\t"b" in the portal'


def embedded(title, status="Compliant", text="embedded"):
    """Details holding a line laid out exactly as a row of the file is."""

    return f'intro "x"\t"y"\n{title}\t{status}\t"{text}'


def aws_title(section):
    """The first check the AWS script writes for a section of the benchmark."""

    return next(title for number, title in AWS.items() if number.split(".")[0] == str(section))


def keep_aws_areas(project, areas=AWS_AREAS, run=AWS_RUN, user=None):
    for area in areas:
        section = AWS_AREAS.index(area) + 1
        keep(project, "aws", aws_name(area, run), result_text(row(aws_title(section), "Compliant", "ok")), user)


def of(project, number, platform="m365"):
    return BenchmarkCheck.objects.select_related("result_file").get(
        result_file__project=project, result_file__platform=platform, item_number=number
    )


def rows_of(project, platform="m365"):
    checks = BenchmarkCheck.objects.filter(result_file__project=project, result_file__platform=platform)
    return list(checks.order_by("result_file__area", "position"))


def actions(project, action=None):
    events = BenchmarkCheckEvent.objects.filter(project=project).order_by("id")
    return list(events.filter(action=action) if action else events)


def states(project, platform, run):
    model = results.report_model(project, platform, run)
    return {key: state["value"] for key, state in model["states"].items()}


# --- CW-TA-08 ---------------------------------------------------------------


class ChecklistTests(SimpleTestCase):
    """The lists themselves, and what is compared with them."""

    def test_every_script_has_a_list_and_gcp_has_none(self):
        sizes = {
            ("m365", "foundations"): 160,
            ("azure", "foundations"): 127,
            ("azure", "compute"): 99,
            ("azure", "database"): 49,
            ("azure", "storage"): 64,
            ("aws", "foundations"): 64,
            ("oci", "foundations"): 38,
        }
        for (platform, benchmark), size in sizes.items():
            self.assertEqual(len(results.known_checks(platform, benchmark)), size, (platform, benchmark))
        self.assertIsNone(results.known_checks("gcp", "foundations"))
        self.assertIsNone(results.known_checks("m365", "nope"))
        # Every benchmark of the catalog is one or the other: none is left out by a misspelt key.
        for platform in catalog.PLATFORMS.values():
            for benchmark in platform.benchmarks:
                listed = results.known_checks(platform.key, benchmark.key)
                self.assertEqual(listed is None, platform.key == "gcp", (platform.key, benchmark.key))

    def test_a_title_is_compared_on_its_letters_and_digits(self):
        key = checklists.title_key
        self.assertEqual(key(CLOUD_ONLY), key("1.1.1  (l1) ensure ADMINISTRATIVE accounts are cloud only"))
        self.assertEqual(key("1.3.1 (L1) 'Set' \u2018it\u2019"), key('1.3.1 (L1) "Set" it'))
        self.assertNotEqual(key(CLOUD_ONLY), key(EMERGENCY))
        self.assertNotEqual(key(CLOUD_ONLY), key(CLOUD_ONLY + " and more"))
        self.assertNotEqual(key(CLOUD_ONLY), key(CLOUD_ONLY.replace("1.1.1", "1.1.9")))
        self.assertEqual(key(""), "")

    def parsed(self, *rows, platform="m365", benchmark="foundations"):
        parsed = results.parse_result_file(result_text(*rows).encode("utf-8"))
        state = results.apply_checklist(parsed, platform, benchmark)
        return parsed, state

    def read(self, parsed):
        return [
            (check["item_number"], check["script_status"], check["status_as_read"], check["list_doubt"])
            for check in parsed.checks
        ]

    def test_rows_that_are_the_scripts_checks_are_read_as_they_were(self):
        parsed, state = self.parsed(
            row(CLOUD_ONLY, "Compliant", "ok"), row(GLOBAL_ADMINS, "Not-Compliant", "5"), row(PUBLIC_GROUPS, "Unknown")
        )
        self.assertEqual(state, "listed")
        self.assertEqual(parsed.notes, {})
        self.assertEqual(
            self.read(parsed),
            [("1.1.1", "Compliant", "", ""), ("1.1.3", "Not-Compliant", "", ""), ("1.2.1", "Unknown", "", "")],
        )

    def test_the_reviews_file_holds_its_made_up_row_and_the_check_before_it(self):
        # The fixture of the review: a line of the first check's details, laid out as a row of
        # the same section. The reader alone has nothing to say about it.
        text = result_text(row(CLOUD_ONLY, "Compliant", embedded(MADE_UP), "real control"))
        alone = results.parse_result_file(text.encode("utf-8"))
        self.assertEqual(alone.notes, {})
        self.assertEqual([check["script_status"] for check in alone.checks], ["Compliant", "Compliant"])
        parsed, state = self.parsed(row(CLOUD_ONLY, "Compliant", embedded(MADE_UP), "real control"))
        self.assertEqual(state, "differs")
        self.assertEqual(
            self.read(parsed), [("1.1.1", "Unknown", "Compliant", ""), ("1.1.4", "Unknown", "Compliant", "unlisted")]
        )
        self.assertEqual(parsed.notes, {"unlisted_checks": 1, "doubtful_checks": 2})
        self.assertTrue(any("do not carry the title of a check" in line for line in parsed.warnings))
        # Applied once: a second call changes nothing.
        self.assertEqual(results.apply_checklist(parsed, "m365", "foundations"), "differs")
        self.assertEqual(parsed.notes, {"unlisted_checks": 1, "doubtful_checks": 2})

    def test_a_line_carrying_the_title_of_a_check_the_file_also_holds_is_one_too_many(self):
        parsed, state = self.parsed(
            row(CLOUD_ONLY, "Not-Compliant", embedded(EMERGENCY)), row(EMERGENCY, "Not-Compliant", "none defined")
        )
        self.assertEqual(state, "differs")
        # Nothing is guessed about which of the two is the check: neither status counts.
        self.assertEqual(
            self.read(parsed),
            [
                ("1.1.1", "Unknown", "Not-Compliant", ""),
                ("1.1.2", "Unknown", "Compliant", "repeated"),
                ("1.1.2", "Unknown", "Not-Compliant", "repeated"),
            ],
        )
        self.assertEqual(parsed.notes, {"repeated_checks": 2, "doubtful_checks": 3})

    def test_what_is_not_a_title_of_the_list_is_held_whatever_it_looks_like(self):
        cases = {
            "a number the list does not hold": "1.1.99 (L1) Ensure something",
            "another check's title under this number": EMERGENCY.replace("1.1.2", "1.1.1"),
            "a title with more to it": CLOUD_ONLY + " (and their guests)",
            "a title cut short": CLOUD_ONLY[:30],
            "no number": "Ensure Administrative accounts are cloud-only",
            "a check of another benchmark": AWS["1.4"],
        }
        for case, title in cases.items():
            with self.subTest(case=case):
                parsed, state = self.parsed(row(title, "Compliant", "ok"))
                self.assertEqual(state, "differs")
                self.assertEqual(
                    [(check["script_status"], check["list_doubt"]) for check in parsed.checks],
                    [("Unknown", "unlisted")],
                )

    def test_each_azure_benchmark_is_checked_against_its_own_list(self):
        title = COMPUTE[next(iter(COMPUTE))]
        self.assertEqual(self.parsed(row(title, "Compliant"), platform="azure", benchmark="compute")[1], "listed")
        if checklists.title_key(title) not in set(results.known_checks("azure", "storage").values()):
            self.assertEqual(self.parsed(row(title, "Compliant"), platform="azure", benchmark="storage")[1], "differs")

    def test_a_benchmark_with_no_list_is_read_as_it_was_and_said_to_be_unchecked(self):
        parsed, state = self.parsed(row("1.1 Ensure a thing", "Compliant", "ok"), platform="gcp")
        self.assertEqual(state, "none")
        self.assertEqual(
            [(check["script_status"], check["list_doubt"]) for check in parsed.checks], [("Compliant", "")]
        )
        self.assertEqual(parsed.notes, {})


NO_CHECK = "A row of the script's file that is no check"


class ListedRowsTests(RecordsHttpCase):
    """A file is relied on only where every row is a check of its script, or a person compared it."""

    def store(self, *rows, name=ADMIN, platform="m365"):
        return keep(self.project, platform, name, result_text(*rows), self.user)

    def summary(self, platform="m365"):
        return results.summary(self.project)[platform]

    def reconcile(self, stored, rows, note="Counted the checks in the script's file.", platform="m365", **more):
        body = dict({"file": stored.pk, "note": note, "rows": rows}, **more)
        return self.record({"reconcile": body}, platform=platform)

    def review(self, check, status, note="Compared with the script's file", platform="m365", **more):
        entry = dict({"check": check.pk, "status": status, "note": note}, **more)
        if "evidence" not in entry:
            entry["evidence"] = results.check_token(of(self.project, check.item_number, platform))
        if status == "Not a check":
            # What these tests set aside is a row the script's file holds as a row. A row that is
            # text of another check is the fifth and sixth rounds' subject (test_benchmark_round6).
            entry.setdefault("separate", True)
        return self.http.post(
            self.url("reviews", platform), json.dumps({"reviews": [entry]}), content_type="application/json"
        )

    def listed(self, platform="m365", **params):
        return self.http.get(self.url("checks", platform), dict({"state": "all"}, **params)).json()

    def test_a_file_of_the_scripts_checks_is_still_not_verified_as_read(self):
        stored = self.store(row(CLOUD_ONLY, "Compliant", "ok"), row(GLOBAL_ADMINS, "Not-Compliant", "5 admins"))
        self.assertEqual((stored.list_state, stored.parse_notes), ("listed", {}))
        # Every row a check of the list, nothing noted: the layout still does not say where a row ends.
        self.assertTrue(results.needs_record(stored))
        self.assertFalse(results.file_settled(stored))
        held = self.summary()
        self.assertEqual((held["compliant"], held["not_compliant"], held["unreconciled_files"]), (1, 1, 1))
        self.assertTrue(held["provisional"])
        self.assertEqual(states(self.project, "m365", TENANT)["source"], "unreconciled")
        (entry,) = self.preview("m365")["files"]
        self.assertEqual((entry["can_reconcile"], entry["reconciled"], entry["records"]), (True, False, False))
        self.assertTrue(any("scripts' own layout" in line for line in entry["notes"]))
        self.assertEqual(self.reconcile(stored, 2).status_code, 200)
        stored = BenchmarkResultFile.objects.get(pk=stored.pk)
        self.assertTrue(results.file_settled(stored))
        self.assertEqual(states(self.project, "m365", TENANT)["source"], "reconciled")
        self.assertFalse(self.summary()["provisional"])

    def test_the_made_up_check_of_the_review_counts_as_nothing_and_holds_the_workbook_back(self):
        stored = self.store(row(CLOUD_ONLY, "Compliant", embedded(MADE_UP)), row(SHARED_MAILBOXES, "Compliant", "ok"))
        self.assertEqual((stored.list_state, stored.row_count), ("differs", 3))
        held = self.summary()
        # One check counts: the one neither in doubt nor beside a row that is.
        self.assertEqual((held["compliant"], held["unresolved"], held["unreconciled_files"]), (1, 2, 1))
        self.assertEqual(held["parse_notes"], {"unlisted_checks": 1, "doubtful_checks": 2})
        made_up = of(self.project, "1.1.4")
        self.assertEqual(
            (made_up.final_status, made_up.status_as_read, made_up.list_doubt), ("Unknown", "Compliant", "unlisted")
        )
        preview = self.preview("m365")
        self.assertFalse(preview["complete"])
        self.assertEqual(self.states("m365")["source"], "unreconciled")
        (entry,) = preview["files"]
        self.assertEqual((entry["list_state"], entry["can_reconcile"], entry["reconciled"]), ("differs", True, False))
        self.assertTrue(any(cell.startswith("Status: DRAFT") for cell in self.cells("m365")))
        project = rebuilt(self.project)
        card = project.workbook_data["cloud_config"]["platforms"]["m365"]
        self.assertEqual((card["pass"], card["unresolved"]), (1, 2))
        self.assertTrue(any("1 result file(s) are not verified" in line for line in card["result_warnings"]))
        self.assertTrue(any("do not carry the title of a check" in line for line in card["result_warnings"]))

    def test_deciding_every_row_does_not_settle_the_file(self):
        stored = self.store(row(CLOUD_ONLY, "Compliant", embedded(MADE_UP)))
        for number in ("1.1.1", "1.1.4"):
            self.assertEqual(self.review(of(self.project, number), "Compliant").status_code, 200)
        self.assertEqual(self.summary()["unresolved"], 0)
        # Every check has a status, and the file is still not one the workbook can rest on.
        self.assertEqual(self.states("m365")["source"], "unreconciled")
        self.assertFalse(self.preview("m365")["complete"])
        self.assertEqual(self.summary()["unreconciled_files"], 1)
        self.assertFalse(results.file_settled(BenchmarkResultFile.objects.get(pk=stored.pk)))

    def test_a_row_in_doubt_is_settled_before_the_file_is_and_the_count_has_to_agree(self):
        stored = self.store(row(CLOUD_ONLY, "Compliant", embedded(MADE_UP)))
        refused = self.reconcile(stored, 1)
        self.assertEqual(refused.status_code, 400)
        self.assertIn("neither been decided nor set aside", refused.json()["error"])
        made_up = of(self.project, "1.1.4")
        payload = next(check for check in self.listed()["checks"] if check["id"] == made_up.pk)
        self.assertEqual(
            (payload["list_doubt"], payload["can_set_aside"], payload["reviewable"]), ("unlisted", True, True)
        )
        self.assertEqual(self.listed()["set_aside_status"], "Not a check")
        # Set aside with a note, like any decision.
        self.assertEqual(self.review(made_up, "Not a check", note="").status_code, 400)
        self.assertEqual(self.review(made_up, "Not a check", note=NO_CHECK).status_code, 200)
        made_up = of(self.project, "1.1.4")
        self.assertEqual((made_up.final_status, made_up.review_status), ("Not a check", "Not a check"))
        # It is in no count and on no tab, and the row is kept.
        held = self.summary()
        self.assertEqual((held["compliant"], held["not_compliant"], held["na"], held["unresolved"]), (0, 0, 0, 1))
        preview = self.preview("m365")
        (area,) = preview["benchmarks"][0]["areas"]
        self.assertEqual((area["rows_total"], [entry["item"] for entry in area["rows"]]), (1, [CLOUD_ONLY]))
        self.assertEqual(BenchmarkCheck.objects.filter(result_file=stored).count(), 2)
        counts = self.listed()["counts"]
        self.assertEqual((counts["all"], counts["unresolved"], counts["resolved"]), (2, 1, 1))
        # The count is the analyst's own, and has to be the number of rows kept as checks.
        for wrong in (2, 0, None, "1", 1.0, True, -1):
            with self.subTest(rows=wrong):
                self.assertEqual(self.reconcile(stored, wrong).status_code, 400)
        self.assertEqual(self.reconcile(stored, 1, note=" ").status_code, 400)
        self.assertIsNone(BenchmarkResultFile.objects.get(pk=stored.pk).reconciled_at)
        self.assertEqual(self.reconcile(stored, 1).status_code, 200)
        stored = BenchmarkResultFile.objects.get(pk=stored.pk)
        self.assertEqual((stored.reconciled_rows, stored.reconciled_by), (1, self.user.username))
        self.assertTrue(results.file_settled(stored))
        self.assertEqual(self.states("m365")["source"], "reconciled")
        event = actions(self.project, "reconciled")[-1]
        self.assertIn("1 check(s) counted in the script's file; 1 row(s) kept here as checks", event.note)
        # What the reader noted is still said, with what was set aside.
        preview = self.preview("m365")
        self.assertTrue(any("1 row(s) of the result files were set aside" in line for line in preview["remarks"]))
        self.assertTrue(any("do not carry the title of a check" in line for line in preview["remarks"]))
        self.assertEqual(preview["files"][0]["reconciled_rows"], 1)

    def test_a_later_change_to_a_row_in_doubt_takes_the_record_back(self):
        stored = self.store(row(CLOUD_ONLY, "Compliant", embedded(MADE_UP)))
        made_up = of(self.project, "1.1.4")
        self.review(made_up, "Not a check", note=NO_CHECK)
        self.assertEqual(self.reconcile(stored, 1).status_code, 200)
        # The check beside it is no row in doubt of the list: deciding it leaves the record.
        self.assertEqual(self.review(of(self.project, "1.1.1"), "Compliant").status_code, 200)
        self.assertIsNotNone(BenchmarkResultFile.objects.get(pk=stored.pk).reconciled_at)
        # Taking the row back in does not: the file now holds a row more than was counted.
        reset = {"check": made_up.pk, "reset": True, "evidence": results.check_token(of(self.project, "1.1.4"))}
        answer = self.http.post(self.url("reviews"), json.dumps({"reviews": [reset]}), content_type="application/json")
        self.assertEqual(answer.status_code, 200, answer.content)
        stored = BenchmarkResultFile.objects.get(pk=stored.pk)
        self.assertEqual((stored.reconciled_at, stored.reconciled_rows, stored.reconciled_note), (None, None, ""))
        self.assertEqual(self.states("m365")["source"], "unreconciled")
        taken_back = actions(self.project, "reconciled")[-1]
        self.assertEqual((taken_back.from_status, taken_back.to_status), ("reconciled", ""))
        self.assertIn("[The record was taken back: a row of the file that was in doubt", taken_back.note)
        self.assertIn("Counted the checks in the script's file.", taken_back.note)

    def test_any_row_of_a_file_in_the_scripts_layout_can_be_set_aside_and_none_can_be_restated(self):
        self.store(row(CLOUD_ONLY, "Compliant", "ok"), row(PUBLIC_GROUPS, "Unknown", "Evidence needed"))
        payload = {check["item_number"]: check["can_set_aside"] for check in self.listed()["checks"]}
        self.assertEqual(payload, {"1.1.1": True, "1.2.1": True})
        # A status the script decided is still not an analyst's to change.
        refused = self.review(of(self.project, "1.1.1"), "Not-Compliant", note="Looked again")
        self.assertEqual(refused.status_code, 400)
        self.assertEqual(actions(self.project), [])
        # Saying a row is no check is another thing: it takes the row out, with who and why.
        answer = self.review(of(self.project, "1.1.1"), "Not a check", note=NO_CHECK)
        self.assertEqual(answer.status_code, 200)
        self.assertEqual(of(self.project, "1.1.1").final_status, "Not a check")
        self.assertEqual(self.summary()["compliant"], 0)

    def test_a_row_set_aside_is_not_written_to_the_workbook_and_takes_no_row_number(self):
        self.send(
            upload(
                ENTRA,
                result_text(
                    row(M365["5.1.2.1"], "Compliant", embedded(MADE_UP)),
                    row(CONSENT, "Unknown", "See external results"),
                ),
            )
        )
        self.assertEqual(
            self.send(upload("evidence.txt", "app one\n"), check=str(of(self.project, "5.1.5.1").pk)).status_code, 200
        )
        self.review(of(self.project, "1.1.4"), "Not a check", note=NO_CHECK)
        content = self.workbook("m365")
        rows = sheet_text(content, "Entra")
        self.assertEqual([cells[0] for cells in rows[1:]], [M365["5.1.2.1"], CONSENT])
        self.assertFalse(any(MADE_UP in str(cell) for cells in rows for cell in cells))
        # The file beside the workbook names the row its check is written on.
        self.assertIn("Entra row 3", str(rows[2][2]))

    def test_no_list_is_held_for_the_benchmark_so_the_file_is_compared_by_count(self):
        stored = keep(
            self.project,
            "gcp",
            GCP_IAM,
            result_text(
                row("1.1 Ensure a thing", "Compliant", "ok"), row("1.2 Ensure another", "Not-Compliant", "no")
            ),
            self.user,
        )
        self.assertEqual((stored.list_state, stored.parse_notes), ("none", {}))
        # The statuses stand as read: nothing says a row is wrong. The file is still not verified.
        held = results.summary(self.project)["gcp"]
        self.assertEqual((held["compliant"], held["not_compliant"], held["unreconciled_files"]), (1, 1, 1))
        self.assertEqual(held["unchecked_files"], 0)
        self.assertEqual(states(self.project, "gcp", GCP_RUN)["source"], "unreconciled")
        self.assertTrue(any("holds no list of the checks" in line for line in results.file_note_lines(stored)))
        first, second = rows_of(self.project, "gcp")
        self.assertTrue(results.can_set_aside(first))
        # One row turns out to be no check, though the script wrote it: set aside, and the count
        # agrees with what is left.
        aside = {"check": second.pk, "status": "Not a check", "note": "Written by the script, no check"}
        results.apply_reviews(self.project, "gcp", [dict(aside, separate=True)], self.user)
        with self.assertRaises(results.ResultFileError):
            results.reconcile_file(
                self.project, "gcp", stored.pk, "Counted", rows=2, compared=True, contract=2, user=self.user
            )
        results.reconcile_file(
            self.project, "gcp", stored.pk, "Counted 1 check", rows=1, compared=True, contract=2, user=self.user
        )
        self.assertEqual(states(self.project, "gcp", GCP_RUN)["source"], "reconciled")
        held = results.summary(self.project)["gcp"]
        self.assertEqual((held["compliant"], held["not_compliant"], held["unreconciled_files"]), (1, 0, 0))
        model = results.report_model(self.project, "gcp", GCP_RUN)
        self.assertTrue(any("No list is held of the checks" in line for line in model["remarks"]))

    def test_the_same_bytes_again_keep_the_record_and_what_was_set_aside(self):
        rows = (row(CLOUD_ONLY, "Compliant", embedded(MADE_UP)),)
        stored = self.store(*rows)
        self.review(of(self.project, "1.1.4"), "Not a check", note=NO_CHECK)
        self.assertEqual(self.reconcile(stored, 1).status_code, 200)
        again = self.store(*rows)
        self.assertEqual((again.reconciled_rows, again.carry["carried"]), (1, 1))
        self.assertEqual(of(self.project, "1.1.4").review_status, "Not a check")
        # One byte more and neither stays: the record was about the other bytes.
        changed = self.store(*rows, row(SHARED_MAILBOXES, "Compliant", "ok"))
        self.assertEqual((changed.reconciled_at, changed.reconciled_rows), (None, None))
        made_up = of(self.project, "1.1.4")
        self.assertEqual((made_up.review_status, made_up.prior_status), ("", "Not a check"))

    def test_a_row_set_aside_that_a_new_file_holds_as_a_check_is_a_check_again(self):
        first = self.store(
            row(CLOUD_ONLY, "Compliant", embedded(EMERGENCY)), row(EMERGENCY, "Compliant", "two defined")
        )
        self.assertEqual(first.parse_notes.get("repeated_checks"), 2)
        inner, outer = [check for check in rows_of(self.project) if check.item_number == "1.1.2"]
        self.review(inner, "Not a check", note=NO_CHECK, evidence=results.check_token(inner))
        # The run again, without the line: 1.1.2 is the script's own row, with its own status.
        self.store(row(CLOUD_ONLY, "Compliant", "ok"), row(EMERGENCY, "Compliant", "two defined"))
        left = of(self.project, "1.1.2")
        self.assertEqual(
            (left.final_status, left.review_status, left.prior_status, left.list_doubt), ("Compliant", "", "", "")
        )
        self.assertEqual(results.summary(self.project)["m365"]["compliant"], 2)


class LegacyFileTests(RecordsHttpCase):
    """A file stored before rows were checked against a list says nothing for itself until it is read again."""

    ROWS = (row(CLOUD_ONLY, "Compliant", embedded(MADE_UP)), row(PUBLIC_GROUPS, "Unknown", "Evidence needed"))

    def setUp(self):
        super().setUp()
        self.stored = keep(self.project, "m365", ADMIN, result_text(*self.ROWS), self.user)
        # As the version before stored it: every row taken at its word, and no list state.
        BenchmarkResultFile.objects.filter(pk=self.stored.pk).update(list_state="", parse_notes={})
        BenchmarkCheck.objects.filter(result_file=self.stored, boundary_doubt=True).update(
            boundary_doubt=False, script_status="Compliant", status_as_read="", list_doubt=""
        )

    def test_it_is_not_verified_whatever_was_recorded_about_it(self):
        held = results.summary(self.project)["m365"]
        self.assertEqual((held["compliant"], held["unreconciled_files"], held["unchecked_files"]), (2, 1, 1))
        self.assertEqual(self.states("m365")["source"], "unverified")
        (entry,) = self.preview("m365")["files"]
        self.assertEqual((entry["can_reconcile"], entry["reconciled"], entry["list_state"]), (False, False, ""))
        self.assertIn("Upload it again", " ".join(entry["notes"]))
        refused = self.record({"reconcile": {"file": self.stored.pk, "note": "Looked at it", "rows": 3}}, "m365")
        self.assertEqual(refused.status_code, 400)
        self.assertIn("Upload it again", refused.json()["error"])
        # A record made by the version before does not stand in for the reading.
        BenchmarkResultFile.objects.filter(pk=self.stored.pk).update(
            reconciled_at=timezone.now(), reconciled_by="someone", reconciled_note="Compared"
        )
        self.assertEqual(self.states("m365")["source"], "unverified")
        self.assertFalse(results.file_settled(BenchmarkResultFile.objects.get(pk=self.stored.pk)))
        self.assertFalse(self.preview("m365")["files"][0]["reconciled"])
        cells = self.cells("m365")
        self.assertTrue(any("to be uploaded again" in cell for cell in cells))
        project = rebuilt(self.project)
        self.assertEqual(results.summary(project)["m365"]["unchecked_files"], 1)
        card = project.workbook_data["cloud_config"]["platforms"]["m365"]
        self.assertTrue(any("Upload them again" in line for line in card["result_warnings"]))

    def test_uploaded_again_it_is_read_as_files_are_read_now(self):
        public = of(self.project, "1.2.1")
        decide(self.project, public, "N/A", "No public groups in use", user=self.user)
        made_up = of(self.project, "1.1.4")
        BenchmarkCheck.objects.filter(pk=made_up.pk).update(
            script_status="Unknown", review_status="Compliant", review_note="Seen", reviewed_by="someone"
        )
        BenchmarkResultFile.objects.filter(pk=self.stored.pk).update(
            reconciled_at=timezone.now(), reconciled_by="someone", reconciled_note="Compared", reconciled_rows=3
        )
        again = keep(self.project, "m365", ADMIN, result_text(*self.ROWS), self.user)
        self.assertEqual((again.list_state, again.sha256), ("differs", self.stored.sha256))
        # The same bytes, read differently: the earlier record is not about this reading.
        self.assertEqual((again.reconciled_at, again.reconciled_rows), (None, None))
        made_up = of(self.project, "1.1.4")
        self.assertEqual(
            (made_up.final_status, made_up.review_status, made_up.prior_status, made_up.list_doubt),
            ("Unknown", "", "Compliant", "unlisted"),
        )
        # A check read the same both times keeps its decision.
        self.assertEqual(of(self.project, "1.2.1").final_status, "N/A")
        held = results.summary(self.project)["m365"]
        self.assertEqual(
            (held["compliant"], held["na"], held["unchecked_files"], held["unreconciled_files"]), (0, 1, 0, 1)
        )


# --- CW-TA-07 ---------------------------------------------------------------


class DoubtfulRowCarryTests(TestCase):
    """A decision on a row that was not read with certainty stays with the bytes it was made on."""

    def setUp(self):
        self.project = cloud_project()
        self.user = MgrFactory()
        self.rows = [
            row(CLOUD_ONLY, "Compliant", QUOTED),
            row(PUBLIC_GROUPS, "Unknown", "Evidence needed"),
            row(SHARED_MAILBOXES, "Compliant", "ok"),
        ]
        self.first = self.store(*self.rows)
        self.assertEqual((self.first.list_state, self.first.parse_notes.get("split_doubt")), ("listed", 1))
        doubtful = of(self.project, "1.1.1")
        self.assertEqual((doubtful.boundary_doubt, doubtful.status_as_read), (True, "Compliant"))
        decide(self.project, doubtful, "Compliant", "Compared with the portal", user=self.user)
        decide(self.project, of(self.project, "1.2.1"), "N/A", "No public groups", user=self.user)

    def store(self, *rows):
        return keep(self.project, "m365", ADMIN, result_text(*rows), self.user)

    def decisions(self):
        return {
            check.item_number: (check.final_status, check.review_status, check.prior_status)
            for check in rows_of(self.project)
        }

    def test_the_same_file_again_keeps_both_decisions(self):
        again = self.store(*self.rows)
        self.assertEqual(again.sha256, self.first.sha256)
        self.assertEqual(again.carry, {"carried": 2, "held": 0, "dropped": 0, "details_again": 0})
        held = self.decisions()
        self.assertEqual(held["1.1.1"], ("Compliant", "Compliant", ""))
        self.assertEqual(held["1.2.1"], ("N/A", "N/A", ""))

    def test_a_changed_file_keeps_the_decision_on_the_plain_row_only(self):
        changed = list(self.rows)
        changed[2] = row(SHARED_MAILBOXES, "Not-Compliant", "2 shared mailboxes allow sign-in")
        stored = self.store(*changed)
        self.assertNotEqual(stored.sha256, self.first.sha256)
        held = self.decisions()
        # The row in doubt reads the same in both files. That does not make it the same check.
        self.assertEqual(held["1.1.1"], ("Unknown", "", "Compliant"))
        self.assertEqual(held["1.2.1"], ("N/A", "N/A", ""))
        self.assertEqual(stored.carry, {"carried": 1, "held": 1, "dropped": 0, "details_again": 0})
        doubtful = of(self.project, "1.1.1")
        self.assertEqual((doubtful.prior_note, doubtful.prior_by), ("Compared with the portal", doubtful.prior_by))
        self.assertTrue(doubtful.prior_by)
        (event,) = actions(self.project, "not carried")
        self.assertEqual((event.item_number, event.from_status, event.to_status), ("1.1.1", "Compliant", ""))
        self.assertIn("was not read with certainty and its file changed", event.note)
        self.assertEqual((event.from_file_sha256, event.file_sha256), (self.first.sha256, stored.sha256))
        self.assertEqual([event.item_number for event in actions(self.project, "carried over")], ["1.2.1"])
        counts = results.summary(self.project)["m365"]
        self.assertEqual((counts["compliant"], counts["na"], counts["unresolved"]), (0, 1, 1))

    def test_rows_that_changed_places_in_a_changed_file(self):
        stored = self.store(self.rows[0], self.rows[2], self.rows[1])
        held = self.decisions()
        self.assertEqual(held["1.2.1"], ("N/A", "N/A", ""))
        self.assertEqual(held["1.1.1"], ("Unknown", "", "Compliant"))
        self.assertEqual((stored.carry["carried"], stored.carry["held"]), (1, 1))

    def test_a_row_that_only_the_new_file_leaves_in_doubt_does_not_take_a_decision_either(self):
        # 1.2.1 as it was, now followed by a line that is no check: where 1.2.1 ends is no longer certain.
        stored = self.store(self.rows[0], self.rows[1], row(MADE_UP, "Compliant", "x"), self.rows[2])
        public = of(self.project, "1.2.1")
        self.assertEqual((public.boundary_doubt, public.list_doubt), (True, ""))
        self.assertEqual(self.decisions()["1.2.1"], ("Unknown", "", "N/A"))
        self.assertEqual(stored.carry["carried"], 0)

    def test_the_decision_on_a_row_that_is_no_check_of_the_list_is_offered_not_applied(self):
        project = cloud_project()
        first = [row(CLOUD_ONLY, "Compliant", embedded(MADE_UP)), row(SHARED_MAILBOXES, "Compliant", "ok")]
        keep(project, "m365", ADMIN, result_text(*first), self.user)
        decide(project, of(project, "1.1.4"), "Compliant", "Looked compliant", user=self.user)
        # The case of the review: the made-up row decided, then any other row of the file changes.
        changed = [first[0], row(SHARED_MAILBOXES, "Not-Compliant", "2 shared mailboxes allow sign-in")]
        stored = keep(project, "m365", ADMIN, result_text(*changed), self.user)
        made_up = of(project, "1.1.4")
        self.assertEqual(
            (made_up.final_status, made_up.review_status, made_up.prior_status), ("Unknown", "", "Compliant")
        )
        self.assertEqual((stored.carry["carried"], stored.carry["held"]), (0, 1))
        self.assertEqual(results.summary(project)["m365"]["compliant"], 0)

    def test_the_offer_is_taken_up_by_deciding_again_and_the_history_keeps_both(self):
        changed = list(self.rows)
        changed[2] = row(SHARED_MAILBOXES, "Not-Compliant", "2")
        self.store(*changed)
        decide(self.project, of(self.project, "1.1.1"), "Compliant", "Compared again", user=self.user)
        doubtful = of(self.project, "1.1.1")
        self.assertEqual((doubtful.final_status, doubtful.prior_status, doubtful.prior_note), ("Compliant", "", ""))
        history = [event.action for event in actions(self.project) if event.item_number == "1.1.1"]
        self.assertEqual(history, ["set", "not carried", "set"])


# --- CW-TA-09 ---------------------------------------------------------------


class LegacyAttachmentTests(BenchmarkHttpCase):
    """A long-details file kept with no digest was kept before files were tied to one check."""

    def setUp(self):
        super().setUp()
        self.send(
            upload(
                ENTRA,
                result_text(
                    row(M365["5.1.2.1"], "Compliant", "Disabled"), row(CONSENT, "Unknown", "See external results")
                ),
            )
        )
        self.assertEqual(self.attach("app one\n").status_code, 200)
        # As the version before left it: usable text, the check's own name, and no digest.
        BenchmarkCheck.objects.filter(pk=self.consent().pk).update(external_sha256="", external_file_name=CONSENT_FILE)

    def consent(self):
        return of(self.project, "5.1.5.1")

    def attach(self, text, name="evidence.txt"):
        return self.send(upload(name, text), check=str(self.consent().pk))

    def review(self, **more):
        check = self.consent()
        entry = dict({"check": check.pk, "status": "Compliant", "note": "Approved apps only"}, **more)
        entry.setdefault("evidence", results.check_token(check))
        return self.http.post(self.url("reviews"), json.dumps({"reviews": [entry]}), content_type="application/json")

    def test_it_is_not_this_checks_file_though_no_other_check_could_own_it(self):
        # One check of the name in the whole project: the version before called this verified.
        self.assertEqual(BenchmarkCheck.objects.filter(result_file__project=self.project, item=CONSENT).count(), 1)
        held = results.summary(self.project)["m365"]
        self.assertEqual((held["external_missing"], held["external_unverified"]), (0, 1))
        self.assertEqual(states(self.project, "m365", TENANT)["evidence"], "missing")
        listed = self.http.get(self.url("checks"), {"state": "all"}).json()["checks"]
        shown = next(check for check in listed if check["item_number"] == "5.1.5.1")
        self.assertEqual((shown["has_details_file"], shown["details_unverified"]), (True, True))
        model = results.report_model(self.project, "m365", TENANT)
        self.assertTrue(any("whose file each is was never recorded" in line for line in model["coverage"]))
        # It is not delivered as the check's evidence.
        self.assertEqual([entry for entry in model["external"] if entry.get("kind") == "details"], [])
        # A decision says it does not rest on the file.
        refused = self.review()
        self.assertEqual(refused.status_code, 400)
        self.assertIn("that file is not held for it", refused.json()["error"])
        self.assertEqual(self.review(without_details=True).status_code, 200)
        self.assertIn("[Decided without the check's long-details file.]", actions(self.project, "set")[-1].note)

    def test_nothing_about_the_other_checks_changes_that(self):
        # The check that could have owned the file was removed before anyone looked: still unverified.
        other = m365_name("5Entra", "other.test")
        self.send(upload(other, result_text(row(CONSENT, "Unknown", "See external results"))))
        self.assertEqual(results.summary(self.project)["m365"]["external_unverified"], 1)
        results.remove_result_files(self.project, "m365", run="other.test", user=self.user)
        self.assertEqual(results.summary(self.project)["m365"]["external_unverified"], 1)
        self.assertEqual(self.consent().external_sha256, "")

    def test_attaching_the_same_text_again_is_new_evidence_and_the_decision_is_made_again(self):
        self.assertEqual(self.review(without_details=True).status_code, 200)
        self.assertEqual(self.consent().final_status, "Compliant")
        answer = self.attach("app one\n")
        self.assertEqual(answer.status_code, 200)
        check = self.consent()
        self.assertEqual(
            (check.final_status, check.review_status, check.prior_status, check.prior_note),
            ("Unknown", "", "Compliant", "Approved apps only"),
        )
        self.assertEqual(check.external_sha256, results.text_digest("app one\n"))
        notes = " ".join(answer.json()["accepted"][0]["notes"])
        self.assertNotIn("already held this text", notes)
        invalidated = actions(self.project, "invalidated")[-1]
        self.assertEqual((invalidated.from_status, invalidated.item_number), ("Compliant", "5.1.5.1"))
        held = results.summary(self.project)["m365"]
        self.assertEqual((held["external_unverified"], held["external_missing"], held["unresolved"]), (0, 0, 1))
        # From here on the file is the check's, and the same text again is the same evidence.
        self.assertEqual(self.review().status_code, 200)
        self.assertEqual(self.attach("app one\n").status_code, 200)
        self.assertEqual(self.consent().final_status, "Compliant")

    def test_the_text_is_kept_and_shown_while_it_waits(self):
        check = self.consent()
        self.assertEqual((check.external_usable, check.external_details), (True, "app one\n"))
        listed = self.http.get(self.url("checks"), {"state": "all"}).json()["checks"]
        shown = next(entry for entry in listed if entry["item_number"] == "5.1.5.1")
        self.assertEqual(shown["external_details"], "app one\n")


# --- CW-TA-15 ---------------------------------------------------------------


class DecisionRevisionTests(BenchmarkHttpCase):
    """Every change to a check says what the page showed for it, and is refused when that has changed."""

    def setUp(self):
        super().setUp()
        self.send(
            upload(
                ADMIN,
                result_text(row(CLOUD_ONLY, "Compliant", "ok"), row(PUBLIC_GROUPS, "Unknown", "Evidence needed")),
            )
        )
        self.other = Client()
        self.second = MgrFactory(password=PASSWORD)
        self.assertTrue(self.other.login(username=self.second.username, password=PASSWORD))

    def check(self):
        return of(self.project, "1.2.1")

    def post(self, entry, client=None):
        return (client or self.http).post(
            self.url("reviews"), json.dumps({"reviews": [entry]}), content_type="application/json"
        )

    def decision(self, status="Compliant", note="Reviewed the groups", token=None, client=None):
        entry = {"check": self.check().pk, "status": status, "note": note}
        entry["evidence"] = token if token is not None else results.check_token(self.check())
        return self.post(entry, client)

    def snapshot(self):
        check = self.check()
        return (
            check.review_status,
            check.review_note,
            check.reviewed_by,
            check.reviewed_at,
            BenchmarkCheckEvent.objects.filter(project=self.project).count(),
        )

    def assert_refused_untouched(self, answer, before):
        self.assertEqual(answer.status_code, 409, answer.content)
        self.assertEqual(answer.json()["check"], self.check().pk)
        self.assertNotIn("workbook_data", answer.json())
        self.assertEqual(self.snapshot(), before)

    def test_the_token_changes_with_the_decision_and_with_nothing_else(self):
        before = results.check_token(self.check())
        self.assertEqual(before, results.check_token(self.check()))
        self.decision()
        decided = results.check_token(self.check())
        self.assertNotEqual(before, decided)
        self.decision(note="Reviewed the groups again")
        self.assertNotEqual(decided, results.check_token(self.check()))
        # Another check's decision is not this one's revision.
        token = results.check_token(of(self.project, "1.1.1"))
        self.decision(status="N/A", note="None in use")
        self.assertEqual(token, results.check_token(of(self.project, "1.1.1")))
        self.assertEqual(len(before), 32)

    def test_a_reset_with_no_token_is_refused_and_changes_nothing(self):
        self.assertEqual(self.decision().status_code, 200)
        before = self.snapshot()
        self.assert_refused_untouched(self.post({"check": self.check().pk, "reset": True}), before)
        for token in ("", "0" * 64, 7, ["x"], {"a": 1}):
            with self.subTest(token=token):
                answer = self.post({"check": self.check().pk, "reset": True, "evidence": token})
                self.assert_refused_untouched(answer, before)

    def test_a_reset_made_on_an_earlier_decision_is_refused(self):
        self.assertEqual(self.decision().status_code, 200)
        loaded = results.check_token(self.check())
        # Someone else changes the decision after this page was loaded.
        self.assertEqual(
            self.decision(status="Not-Compliant", note="Two public groups", client=self.other).status_code, 200
        )
        before = self.snapshot()
        self.assert_refused_untouched(self.post({"check": self.check().pk, "reset": True, "evidence": loaded}), before)
        self.assertEqual(self.check().review_status, "Not-Compliant")
        # On what is held now, it goes through and is logged.
        fresh = results.check_token(self.check())
        answer = self.post({"check": self.check().pk, "reset": True, "evidence": fresh})
        self.assertEqual(answer.status_code, 200, answer.content)
        self.assertEqual((self.check().review_status, self.check().final_status), ("", "Unknown"))
        self.assertEqual(actions(self.project)[-1].action, "reset")

    def test_two_analysts_deciding_from_the_same_page_do_not_both_win(self):
        loaded = results.check_token(self.check())
        self.assertEqual(self.decision(token=loaded).status_code, 200)
        before = self.snapshot()
        late = self.decision(status="Not-Compliant", note="Two public groups", token=loaded, client=self.other)
        self.assert_refused_untouched(late, before)
        self.assertIn("someone else changed its decision", late.json()["error"])
        self.assertEqual((self.check().review_status, self.check().reviewed_by), ("Compliant", self.user.username))

    def test_a_reset_and_a_decision_made_on_the_same_page_do_not_both_win(self):
        self.assertEqual(self.decision().status_code, 200)
        loaded = results.check_token(self.check())
        answer = self.post({"check": self.check().pk, "reset": True, "evidence": loaded}, self.other)
        self.assertEqual(answer.status_code, 200)
        before = self.snapshot()
        self.assert_refused_untouched(self.decision(status="N/A", note="None in use", token=loaded), before)
        self.assertEqual(self.check().review_status, "")

    def test_one_stale_entry_refuses_the_whole_request(self):
        self.send(upload(ENTRA, result_text(row(CONSENT, "Unknown", "Evidence needed"))))
        consent = of(self.project, "5.1.5.1")
        entries = [
            {"check": consent.pk, "status": "Compliant", "note": "ok", "evidence": results.check_token(consent)},
            {"check": self.check().pk, "reset": True, "evidence": "0" * 64},
        ]
        answer = self.http.post(self.url("reviews"), json.dumps({"reviews": entries}), content_type="application/json")
        self.assertEqual((answer.status_code, answer.json()["check"]), (409, self.check().pk))
        self.assertEqual(of(self.project, "5.1.5.1").review_status, "")
        self.assertEqual(actions(self.project), [])

    def test_a_reset_made_before_the_evidence_was_replaced_is_refused(self):
        self.send(upload(ENTRA, result_text(row(CONSENT, "Unknown", "See external results"))))
        consent = of(self.project, "5.1.5.1")
        self.send(upload("evidence.txt", "app one\n"), check=str(consent.pk))
        consent = of(self.project, "5.1.5.1")
        entry = {"check": consent.pk, "status": "Compliant", "note": "ok", "evidence": results.check_token(consent)}
        self.assertEqual(self.post(entry).status_code, 200)
        loaded = results.check_token(of(self.project, "5.1.5.1"))
        # The file is replaced: the decision is no longer the status, and the page is out of date.
        self.send(upload("evidence.txt", "app one\napp two\n"), check=str(consent.pk))
        events = BenchmarkCheckEvent.objects.filter(project=self.project).count()
        answer = self.post({"check": consent.pk, "reset": True, "evidence": loaded})
        self.assertEqual(answer.status_code, 409)
        self.assertEqual(BenchmarkCheckEvent.objects.filter(project=self.project).count(), events)
        self.assertEqual(of(self.project, "5.1.5.1").prior_status, "Compliant")

    def test_nothing_to_take_off_is_still_checked_and_then_changes_nothing(self):
        before = self.snapshot()
        self.assert_refused_untouched(self.post({"check": self.check().pk, "reset": True}), before)
        answer = self.post({"check": self.check().pk, "reset": True, "evidence": results.check_token(self.check())})
        self.assertEqual(answer.status_code, 200)
        self.assertEqual(self.snapshot(), before)


# --- CW-TA-16 ---------------------------------------------------------------


class CoverageLifecycleTests(RecordsHttpCase):
    """A record that something was not assessed is about the result files held, and goes with them."""

    NOTE = "Not purchased: the statement of work lists four areas."

    def setUp(self):
        super().setUp()
        keep_aws_areas(self.project, AWS_AREAS[:4], user=self.user)

    def cover(self, area="networking", note=None, run=AWS_RUN, benchmark="foundations", platform="aws", **more):
        entry = dict({"run": run, "benchmark": benchmark, "area": area, "note": note or self.NOTE}, **more)
        return self.record({"coverage": entry}, platform=platform)

    def notes(self, **filters):
        return list(BenchmarkCoverageNote.objects.filter(project=self.project, **filters))

    def retired(self):
        return [event for event in actions(self.project, "coverage") if "[Record retired:" in event.note]

    def test_removing_the_whole_run_retires_its_record_and_the_same_name_starts_clean(self):
        self.assertEqual(self.cover().status_code, 200)
        self.assertEqual(self.states()["coverage"], "recorded")
        body = json.dumps(run_removal(self.project, "aws", AWS_RUN))
        answer = self.http.post(self.url("files_remove", "aws"), body, content_type="application/json")
        self.assertEqual(answer.status_code, 200, answer.content)
        self.assertEqual(self.notes(), [])
        (event,) = self.retired()
        self.assertEqual(
            (event.run, event.area, event.from_status, event.to_status), (AWS_RUN, "networking", "not assessed", "")
        )
        self.assertEqual(event.by, self.user.username)
        self.assertIn(self.NOTE, event.note)
        self.assertIn("every result file of this tenant or account was removed", event.note)
        # Different results under the same label: nobody has said anything about them.
        keep_aws_areas(self.project, AWS_AREAS[:3], user=self.user)
        preview = self.preview()
        self.assertEqual(self.states()["coverage"], "unverified")
        self.assertEqual(preview["not_assessed"], [])
        self.assertEqual([gap["area"] for gap in preview["coverage_gaps"]], ["monitoring", "networking"])
        self.assertFalse(preview["complete"])
        self.assertEqual(results.summary(self.project)["aws"]["missing_areas"], 2)
        # Said again for the new results, it is recorded again.
        self.assertEqual(self.cover().status_code, 200)
        self.assertEqual(self.cover("monitoring").status_code, 200)
        self.assertEqual(self.states()["coverage"], "recorded")

    def test_removing_the_files_one_by_one_retires_it_with_the_last(self):
        self.cover()
        files = list(BenchmarkResultFile.objects.filter(project=self.project).order_by("pk"))
        for stored in files[:-1]:
            results.remove_result_files(self.project, "aws", file_id=stored.pk, user=self.user)
            self.assertEqual(len(self.notes()), 1)
        results.remove_result_files(self.project, "aws", file_id=files[-1].pk, user=self.user)
        self.assertEqual(self.notes(), [])
        self.assertEqual(len(self.retired()), 1)

    def test_another_account_keeps_its_own_record(self):
        other = "Example--210987654321--2026-12-02"
        keep_aws_areas(self.project, AWS_AREAS[:4], run=other, user=self.user)
        self.cover()
        self.cover(run=other)
        results.remove_result_files(self.project, "aws", run=AWS_RUN, user=self.user)
        self.assertEqual([note.run for note in self.notes()], [other])
        self.assertEqual(self.states(run=other)["coverage"], "recorded")

    def test_a_file_arriving_for_the_area_retires_the_record(self):
        self.cover()
        keep_aws_areas(self.project, AWS_AREAS[4:], user=self.user)
        self.assertEqual(self.notes(), [])
        (event,) = self.retired()
        self.assertIn("a result file was uploaded for it", event.note)
        self.assertEqual(self.states()["coverage"], "complete")

    def test_the_last_file_of_a_benchmark_takes_the_benchmarks_area_records_with_it(self):
        azure = catalog.get_platform("azure")
        compute, foundations = azure.benchmark("compute"), azure.benchmark("foundations")
        run = "contoso.com"
        first = keep(
            self.project,
            "azure",
            azure_name(compute, compute.areas[0]),
            result_text(row(next(iter(COMPUTE.values())), "Compliant", "ok")),
            self.user,
            encoding="utf-16",
        )
        keep(
            self.project,
            "azure",
            azure_name(foundations, foundations.areas[0]),
            result_text(row(next(iter(FOUNDATIONS.values())), "Compliant", "ok")),
            self.user,
            encoding="utf-16",
        )
        self.assertEqual(
            self.cover(compute.areas[1].key, run=run, benchmark="compute", platform="azure").status_code, 200
        )
        self.assertEqual(self.cover("", run=run, benchmark="storage", platform="azure").status_code, 200)
        results.remove_result_files(self.project, "azure", file_id=first.pk, user=self.user)
        # The area's record was about a benchmark that had files. The other benchmark's record stands:
        # the tenant still has results, and it still has none for Storage.
        self.assertEqual([(note.benchmark, note.area) for note in self.notes(platform="azure")], [("storage", "")])
        (event,) = self.retired()
        self.assertIn("every result file of its benchmark was removed", event.note)
        # A file for the benchmark recorded as not assessed retires that one.
        storage = azure.benchmark("storage")
        keep(
            self.project,
            "azure",
            azure_name(storage, storage.areas[0]),
            result_text(row(checklists.AZURE_STORAGE[0], "Compliant", "ok")),
            self.user,
            encoding="utf-16",
        )
        self.assertEqual(self.notes(platform="azure"), [])
        self.assertIn("a result file was uploaded for it", self.retired()[-1].note)

    def test_a_record_left_by_an_earlier_version_is_not_read_and_goes_with_the_first_upload(self):
        results.remove_result_files(self.project, "aws", run=AWS_RUN, user=self.user)
        # As the version before left it: the files gone, the record still there.
        BenchmarkCoverageNote.objects.create(
            project=self.project,
            platform="aws",
            run=AWS_RUN,
            benchmark="foundations",
            area="networking",
            note="Stale",
            by="someone",
        )
        self.assertEqual((results.summary(self.project).get("aws") or {}).get("runs") or [], [])
        self.assertIsNone(results.report_model(self.project, "aws", AWS_RUN))
        keep_aws_areas(self.project, AWS_AREAS[:4], user=self.user)
        self.assertEqual(self.notes(), [])
        (event,) = self.retired()
        self.assertIn("it was recorded for results that were removed, and new results were uploaded", event.note)
        self.assertIn("Stale", event.note)
        self.assertEqual(self.states()["coverage"], "unverified")

    def test_such_a_record_can_be_taken_back_with_no_file_held(self):
        results.remove_result_files(self.project, "aws", run=AWS_RUN, user=self.user)
        BenchmarkCoverageNote.objects.create(
            project=self.project,
            platform="aws",
            run=AWS_RUN,
            benchmark="foundations",
            area="networking",
            note="Stale",
            by="someone",
        )
        self.assertEqual(self.cover().status_code, 404)
        # It is read for nothing, and there is no area to take it back from: it is removed as the
        # record it is, by its id and as the page showed it.
        (leftover,) = results.leftover_coverage(self.project, "aws")
        self.assertEqual(self.cover(reset=True, note=None).status_code, 404)
        stale = {"coverage": {"record": leftover.pk, "token": "0" * 32, "reset": True}}
        self.assertEqual(self.record(stale, as_sent=True).status_code, 409)
        self.assertEqual(len(self.notes()), 1)
        fresh = {"coverage": {"record": leftover.pk, "token": results.record_token(leftover), "reset": True}}
        self.assertEqual(self.record(fresh, as_sent=True).status_code, 200)
        self.assertEqual(self.notes(), [])
        self.assertIn("[Record retired: it was recorded for results that are no longer held", self.retired()[-1].note)

    def test_a_removal_that_cannot_log_the_retired_record_removes_nothing(self):
        self.cover()
        events = BenchmarkCheckEvent.objects.filter(project=self.project).count()
        with mock.patch.object(results, "MAX_PROJECT_EVENTS", events), mock.patch.object(
            results, "MAX_REMOVAL_EVENTS_RESERVE", 0
        ):
            body = json.dumps(run_removal(self.project, "aws", AWS_RUN))
            answer = self.http.post(self.url("files_remove", "aws"), body, content_type="application/json")
        self.assertEqual(answer.status_code, 413)
        self.assertEqual(BenchmarkResultFile.objects.filter(project=self.project).count(), 4)
        self.assertEqual(len(self.notes()), 1)
        self.assertEqual(self.retired(), [])

    def test_the_notes_count_against_what_the_project_keeps(self):
        held = results.stored_bytes(self.project)
        run_held = results.stored_bytes(self.project, platform="aws", run=AWS_RUN)
        self.cover(note="\u00e9" * 100)
        self.assertEqual(results.stored_bytes(self.project), held + 200)
        self.assertEqual(results.stored_bytes(self.project, platform="aws", run=AWS_RUN), run_held + 200)
        # Rewritten, only the difference counts. Taken back, it counts for nothing.
        self.cover(note="x" * 50)
        self.assertEqual(results.stored_bytes(self.project), held + 50)
        self.cover(reset=True, note=None)
        self.assertEqual(results.stored_bytes(self.project), held)
        # The same for what is written when a file is compared with the script's.
        stored = keep(
            self.project, "aws", aws_name("Networking"), result_text(row("5.99 Made up", "Compliant")), self.user
        )
        results.apply_reviews(
            self.project,
            "aws",
            [{"check": of(self.project, "5.99", "aws").pk, "status": "Not a check", "note": "n", "separate": True}],
            self.user,
        )
        before = results.stored_bytes(self.project)
        results.reconcile_file(
            self.project, "aws", stored.pk, "y" * 300, rows=0, compared=True, contract=2, user=self.user
        )
        self.assertEqual(results.stored_bytes(self.project), before + 300)

    def test_a_note_that_does_not_fit_is_refused_and_nothing_is_saved(self):
        held = results.stored_bytes(self.project, platform="aws", run=AWS_RUN)
        with mock.patch.object(results, "MAX_RUN_TEXT_BYTES", held + 10):
            refused = self.cover(note="x" * 11)
            self.assertEqual(refused.status_code, 413)
            self.assertEqual(self.notes(), [])
            self.assertEqual(actions(self.project, "coverage"), [])
            self.assertEqual(self.cover(note="x" * 10).status_code, 200)
            # A shorter one always fits: text can be taken away at the limit.
            self.assertEqual(self.cover(note="x" * 4).status_code, 200)
            self.assertEqual(self.cover(note="x" * 11).status_code, 413)
        self.assertEqual(self.notes()[0].note, "x" * 4)
        with mock.patch.object(results, "MAX_PROJECT_TEXT_BYTES", results.stored_bytes(self.project) + 5):
            self.assertEqual(self.cover(note="x" * 10).status_code, 413)
        stored = keep(
            self.project, "aws", aws_name("Networking"), result_text(row("5.99 Made up", "Compliant")), self.user
        )
        results.apply_reviews(
            self.project,
            "aws",
            [{"check": of(self.project, "5.99", "aws").pk, "status": "Not a check", "note": "n", "separate": True}],
            self.user,
        )
        with mock.patch.object(
            results, "MAX_RUN_TEXT_BYTES", results.stored_bytes(self.project, platform="aws", run=AWS_RUN) + 3
        ):
            with self.assertRaises(results.ResultFileError) as raised:
                results.reconcile_file(
                    self.project, "aws", stored.pk, "four", rows=0, compared=True, contract=2, user=self.user
                )
            self.assertEqual(raised.exception.status, 413)
        self.assertIsNone(BenchmarkResultFile.objects.get(pk=stored.pk).reconciled_at)

    def test_who_and_when_are_those_of_the_last_change(self):
        self.cover()
        (note,) = self.notes()
        long_ago = timezone.now() - timedelta(days=30)
        BenchmarkCoverageNote.objects.filter(pk=note.pk).update(at=long_ago, by="someone else")
        self.cover(note="Confirmed with the client on the closing call.")
        (note,) = self.notes()
        self.assertEqual((note.by, note.note), (self.user.username, "Confirmed with the client on the closing call."))
        self.assertGreater(note.at, long_ago + timedelta(days=29))
        (entry,) = self.preview()["not_assessed"]
        self.assertEqual(entry["by"], self.user.username)
        self.assertEqual(entry["at"][:10], note.at.isoformat()[:10])
        # The history holds both versions, each with its own time.
        history = [event for event in actions(self.project, "coverage")]
        self.assertEqual([event.from_status for event in history], ["", "not assessed"])
        self.assertEqual(history[-1].note, "Confirmed with the client on the closing call.")


# --- CW-TA-17 ---------------------------------------------------------------


class ArchiveSafetyTests(BenchmarkHttpCase):
    """The file the history is written to is its owner's alone, and nothing is removed that is not safely in it."""

    SECRET_NOTE = "note-sentinel: reviewed with the tenant administrator"

    def setUp(self):
        super().setUp()
        keep(self.project, "m365", ADMIN, result_text(row(PUBLIC_GROUPS, "Unknown", "Evidence needed")), self.user)
        decide(self.project, of(self.project, "1.2.1"), "Compliant", self.SECRET_NOTE, user=self.user)
        decide(self.project, of(self.project, "1.2.1"), "N/A", "No public groups after all", user=self.user)
        self.operator = MgrFactory()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        os.chmod(self.folder, 0o700)
        self.path = os.path.join(self.folder, "history.jsonl")

    def run_command(self, **options):
        out = io.StringIO()
        options.setdefault("project_id", self.project.pk)
        options.setdefault("output", self.path)
        call_command("archive_benchmark_history", stdout=out, stderr=out, **options)
        return out.getvalue()

    def remove(self, **options):
        options.setdefault("operator", self.operator.username)
        return self.run_command(remove=True, **options)

    def history(self):
        return list(
            BenchmarkCheckEvent.objects.filter(project=self.project).order_by("id").values_list("action", flat=True)
        )

    def assert_nothing_removed(self, left_file=False):
        self.assertEqual(self.history(), ["set", "changed"])
        self.assertEqual(os.path.exists(self.path), left_file)

    def test_the_file_is_its_owners_alone_whatever_the_mask(self):
        for mask in (0o022, 0o000, 0o077):
            with self.subTest(mask=oct(mask)):
                path = os.path.join(self.folder, f"mask-{mask}.jsonl")
                old = os.umask(mask)
                try:
                    self.run_command(output=path)
                finally:
                    os.umask(old)
                held = os.stat(path)
                self.assertEqual(stat.S_IMODE(held.st_mode), 0o600)
                self.assertEqual(held.st_uid, os.geteuid())

    def test_each_line_names_its_project_and_nothing_of_a_note_is_printed(self):
        printed = self.run_command()
        self.assertNotIn("note-sentinel", printed)
        self.assertNotIn(self.user.username, printed)
        self.assertNotIn(self.folder, printed)
        self.assertIn("2 entries written to history.jsonl", printed)
        self.assertIn("Nothing was removed", printed)
        with open(self.path, encoding="utf-8") as handle:
            lines = [json.loads(line) for line in handle]
        self.assertEqual([line["project_id"] for line in lines], [self.project.pk] * 2)
        self.assertEqual(lines[0]["note"], self.SECRET_NOTE)
        self.assert_nothing_removed(left_file=True)

    def test_it_is_never_written_over_another_file_or_through_a_link(self):
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write("kept")
        with self.assertRaises(CommandError) as raised:
            self.remove()
        self.assertIn("already exists", str(raised.exception))
        with open(self.path, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "kept")
        self.assertEqual(self.history(), ["set", "changed"])
        # A link, to a file that exists or to one that does not.
        target = os.path.join(self.folder, "target.jsonl")
        for exists in (False, True):
            link = os.path.join(self.folder, f"link-{exists}.jsonl")
            if exists:
                with open(target, "w", encoding="utf-8") as handle:
                    handle.write("target")
            os.symlink(target, link)
            with self.assertRaises(CommandError):
                self.remove(output=link)
            self.assertEqual(os.path.exists(target), exists)
            if exists:
                with open(target, encoding="utf-8") as handle:
                    self.assertEqual(handle.read(), "target")
        self.assertEqual(self.history(), ["set", "changed"])

    def test_a_directory_others_can_write_to_is_refused(self):
        for mode in (0o770, 0o707, 0o777, 0o1777, 0o720):
            with self.subTest(mode=oct(mode)):
                os.chmod(self.folder, mode)
                try:
                    with self.assertRaises(CommandError) as raised:
                        self.remove()
                    self.assertIn("can be written to by other accounts", str(raised.exception))
                    with self.assertRaises(CommandError):
                        self.run_command()
                finally:
                    os.chmod(self.folder, 0o700)
                self.assert_nothing_removed()
        # Readable by others is not writable by others.
        os.chmod(self.folder, 0o755)
        self.run_command()
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)

    def test_a_directory_of_another_account_or_none_at_all_is_refused(self):
        with mock.patch.object(archive.os, "geteuid", return_value=os.geteuid() + 1):
            with self.assertRaises(CommandError) as raised:
                self.remove()
        self.assertIn("belongs to another account", str(raised.exception))
        self.assert_nothing_removed()
        for path in (
            os.path.join(self.folder, "missing", "history.jsonl"),
            self.folder + os.sep,
            os.path.join(self.folder, ".."),
        ):
            with self.subTest(path=os.path.basename(path)):
                with self.assertRaises(CommandError):
                    self.remove(output=path)
        self.assert_nothing_removed()

    def test_a_system_that_cannot_make_the_file_private_is_refused(self):
        with mock.patch.object(archive.os, "name", "nt"):
            with self.assertRaises(CommandError) as raised:
                self.remove()
        self.assertIn("POSIX", str(raised.exception))
        self.assert_nothing_removed()

    def test_a_file_that_cannot_be_made_private_is_not_kept(self):
        with mock.patch.object(archive.os, "fchmod", side_effect=PermissionError("no")):
            with self.assertRaises(CommandError) as raised:
                self.remove()
        self.assertIn("could not be made private", str(raised.exception))
        self.assert_nothing_removed()
        # The mode the file system reports is what counts, not the one asked for.
        real = os.fstat

        def loose(descriptor):
            held = real(descriptor)
            if stat.S_ISREG(held.st_mode):
                return os.stat_result((held.st_mode | 0o044,) + tuple(held)[1:])
            return held

        with mock.patch.object(archive.os, "fstat", side_effect=loose):
            with self.assertRaises(CommandError):
                self.remove()
        self.assert_nothing_removed()

    def test_a_file_not_safely_on_disk_removes_nothing_and_is_not_left_behind(self):
        with mock.patch.object(archive.os, "fsync", side_effect=OSError("disk")):
            with self.assertRaises(CommandError) as raised:
                self.remove()
        self.assertIn("could not be written (OSError). Nothing was removed.", str(raised.exception))
        self.assertNotIn("disk", str(raised.exception))
        self.assert_nothing_removed()
        # The directory entry is synced as well as the file.
        synced = []
        real = os.fsync
        with mock.patch.object(archive.os, "fsync", side_effect=lambda fd: (synced.append(fd), real(fd))[1]):
            self.run_command()
        self.assertEqual(len(synced), 2)

    def test_a_file_that_reads_back_differently_removes_nothing(self):
        with mock.patch.object(archive, "_digest_of", return_value="0" * 64):
            with self.assertRaises(CommandError) as raised:
                self.remove()
        self.assertIn("not what was written", str(raised.exception))
        self.assert_nothing_removed(left_file=True)
        os.unlink(self.path)
        with mock.patch.object(archive, "_digest_of", side_effect=OSError("gone")):
            with self.assertRaises(CommandError):
                self.remove()
        self.assertEqual(self.history(), ["set", "changed"])

    def test_a_file_swapped_while_it_was_written_is_noticed(self):
        self.run_command()
        directory = os.open(self.folder, os.O_RDONLY)
        try:
            with self.assertRaises(archive.ArchiveError):
                archive._digest_of(
                    directory, "history.jsonl", os.stat(self.path).st_ino + 1
                )  # pylint: disable=protected-access
            digest = archive._digest_of(
                directory, "history.jsonl", os.stat(self.path).st_ino
            )  # pylint: disable=protected-access
        finally:
            os.close(directory)
        with open(self.path, "rb") as handle:
            self.assertEqual(digest, hashlib.sha256(handle.read()).hexdigest())

    def test_a_history_that_changed_under_the_command_removes_nothing(self):
        real = BenchmarkCheckEvent.objects.none().__class__.delete

        def one_short(queryset):
            removed, by_model = real(queryset)
            return removed - 1, by_model

        with mock.patch.object(BenchmarkCheckEvent.objects.none().__class__, "delete", one_short):
            with self.assertRaises(CommandError) as raised:
                self.remove()
        self.assertIn("The history changed while it was being written", str(raised.exception))
        self.assertEqual(self.history(), ["set", "changed"])

    def test_a_project_being_changed_is_left_alone(self):
        with mock.patch.object(Project, "lock_for_data_update", side_effect=ProjectBusyError("busy")):
            with self.assertRaises(CommandError) as raised:
                self.remove()
        self.assertIn("being changed by someone else", str(raised.exception))
        self.assert_nothing_removed()
        with mock.patch.object(Project, "lock_for_data_update") as locked:
            self.run_command()
        self.assertTrue(locked.called)

    def test_entries_are_removed_only_in_the_name_of_someone_allowed_to(self):
        plain = UserFactory()
        inactive = MgrFactory(is_active=False)
        for operator in (None, "", "  ", "nobody-of-that-name", plain.username, inactive.username):
            with self.subTest(operator=operator):
                with self.assertRaises(CommandError) as raised:
                    self.run_command(remove=True, operator=operator)
                self.assertIn("--operator", str(raised.exception))
                self.assert_nothing_removed()
        # A manager, and an administrator (which is what saving a superuser or a staff account makes it).
        for number, operator in enumerate((UserFactory(role="manager"), UserFactory(role="admin"))):
            project = cloud_project()
            keep(project, "m365", ADMIN, result_text(row(PUBLIC_GROUPS, "Unknown", "x")), self.user)
            decide(project, of(project, "1.2.1"), "N/A", "None", user=self.user)
            self.remove(
                project_id=project.pk, operator=operator.username, output=os.path.join(self.folder, f"{number}.jsonl")
            )
            (left,) = BenchmarkCheckEvent.objects.filter(project=project)
            self.assertEqual((left.action, left.by), ("archived", operator.username))

    def test_the_entry_left_behind_accounts_for_what_was_removed(self):
        first, last = [event.pk for event in actions(self.project)]
        printed = self.remove()
        self.assertNotIn("note-sentinel", printed)
        self.assertIn("2 entries removed from the history", printed)
        (left,) = actions(self.project)
        with open(self.path, "rb") as handle:
            digest = hashlib.sha256(handle.read()).hexdigest()
        self.assertEqual(
            (left.action, left.by, left.project_id), ("archived", self.operator.username, self.project.pk)
        )
        for part in (
            f"2 entries of the history of project {self.project.pk}",
            f"numbers {first} to {last}",
            "history.jsonl",
            digest,
            "archive_benchmark_history",
        ):
            self.assertIn(part, left.note)
        self.assertNotIn(self.folder, left.note)
        self.assertNotIn("note-sentinel", left.note)
        self.assertTrue(left.at)
        # The decision on the check is untouched.
        self.assertEqual(of(self.project, "1.2.1").final_status, "N/A")
        # What says the entries were archived is never archived itself.
        again = self.run_command(output=os.path.join(self.folder, "again.jsonl"))
        self.assertIn("No entry to write", again)
        self.assertFalse(os.path.exists(os.path.join(self.folder, "again.jsonl")))
        self.assertEqual(self.history(), ["archived"])

    def test_only_the_entries_before_a_date_are_written_and_removed(self):
        first, second = actions(self.project)
        BenchmarkCheckEvent.objects.filter(pk=first.pk).update(at=timezone.now() - timedelta(days=400))
        cutoff = (timezone.now() - timedelta(days=30)).date().isoformat()
        with self.assertRaises(CommandError):
            self.remove(before="last year")
        self.assert_nothing_removed()
        self.remove(before=cutoff)
        left = actions(self.project)
        self.assertEqual([(event.action, event.pk) for event in left[:1]], [("changed", second.pk)])
        self.assertEqual(left[-1].action, "archived")
        self.assertIn(f"written before {cutoff}", left[-1].note)
        self.assertIn(f"numbers {first.pk} to {first.pk}", left[-1].note)
        with open(self.path, encoding="utf-8") as handle:
            self.assertEqual([json.loads(line)["id"] for line in handle], [first.pk])

    def test_another_projects_history_is_not_touched(self):
        other = cloud_project()
        keep(other, "m365", ADMIN, result_text(row(PUBLIC_GROUPS, "Unknown", "x")), self.user)
        decide(other, of(other, "1.2.1"), "N/A", "None", user=self.user)
        self.remove()
        self.assertEqual(BenchmarkCheckEvent.objects.filter(project=other).count(), 1)
        with open(self.path, encoding="utf-8") as handle:
            self.assertEqual({json.loads(line)["project_id"] for line in handle}, {self.project.pk})
        with self.assertRaises(CommandError):
            self.run_command(project_id=10**9, output=os.path.join(self.folder, "none.jsonl"))
