"""Benchmark results: what the sixth review of the template alignment work found.

* CW-TA-08: setting aside a line that read as a row mends the count, and
  leaves the check the line belongs to without part of its own Details and
  CIS Controls. Such a file is put right with a corrected file, and a
  comparison covers every field of a check. A comparison recorded when it
  covered less is not relied on.
* CW-TA-09: the counts a project keeps of its results are worked out again
  before they are read, wherever the rows have moved on since.
* CW-TA-16: an area's coverage value does not come back once a record was
  made and taken back, or a file uploaded and removed. A record tied to
  results on a name alone is untied.
* CW-TA-18: a correction takes the place of the stored file it was written
  from, and of no later one.

Every row here is synthetic. The titles are the ones the scripts write.
"""

# Standard Libraries
import importlib
import io
import json
import re
import uuid
from datetime import timedelta
from unittest import mock

# Django Imports
from django.apps import apps as django_apps
from django.test import Client, TestCase
from django.urls import reverse
from django.utils import timezone

# 3rd Party Libraries
from openpyxl import load_workbook

# Ghostwriter Libraries
from ghostwriter.factories import MgrFactory, ProjectFactory
from ghostwriter.modules.custom_serializers import ProjectSerializer
from ghostwriter.reporting.views2.report import ReportDetailView
from ghostwriter.rolodex import benchmark_results as results
from ghostwriter.rolodex import option_cards
from ghostwriter.rolodex import views as rolodex_views
from ghostwriter.rolodex.models import Project, ProjectBusyError
from ghostwriter.rolodex.models_benchmarks import (
    BenchmarkCheck,
    BenchmarkCheckEvent,
    BenchmarkCoverageNote,
    BenchmarkCoverageRevision,
    BenchmarkResultFile,
)
from ghostwriter.rolodex.scoring import benchmarks
from ghostwriter.rolodex.tests.test_benchmark_results import (
    AWS_RUN,
    PASSWORD,
    TENANT,
    cloud_project,
    compare_files,
    keep,
    rebuilt,
    result_text,
    row,
    upload,
)
from ghostwriter.rolodex.tests.test_benchmark_round2 import BenchmarkHttpCase
from ghostwriter.rolodex.tests.test_benchmark_round3 import RecordsHttpCase, aws_name
from ghostwriter.rolodex.tests.test_benchmark_round4 import (
    AWS_AREAS,
    CONSENT,
    ENTRA,
    M365,
    actions,
    aws_title,
    keep_aws_areas,
    of,
    states,
)
from ghostwriter.rolodex.tests.test_benchmark_round5 import (
    ADMIN,
    ADMIN_RECORDS,
    match_of,
    record,
    records_text,
    reviewers_file,
)

MIGRATION = importlib.import_module("ghostwriter.rolodex.migrations.0118_benchmark_comparison_contract")

# What the script wrote for the first check of the review's file, before a line of it read as a row.
WHOLE_DETAILS = f'intro "x"\t"y"\n{M365["1.1.2"]}\tCompliant\t"embedded'
WHOLE_CONTROLS = "control"
ASIDE = "Not a check"


def events_of(project):
    return BenchmarkCheckEvent.objects.filter(project=project).count()


def lines_of(answer):
    return [json.loads(line) for line in answer.content.decode("utf-8").splitlines()]


def as_file(entries):
    return "\n".join(json.dumps(entry) for entry in entries) + "\n"


def corrected(answer, found=""):
    """What an analyst makes of a download of the review's file: the line back where it belongs, two records."""

    head, first, *_between, last = lines_of(answer)
    first["details"] = WHOLE_DETAILS + found
    first["cis_controls"] = WHOLE_CONTROLS
    head["checks"] = 2
    return as_file([head, first, last])


class LayoutCase(RecordsHttpCase):
    """A file in the scripts' layout, and the requests a page makes about it."""

    def store(self, text=None):
        return keep(self.project, "m365", ADMIN, text or reviewers_file(), self.user)

    def held(self):
        return BenchmarkResultFile.objects.get(project=self.project, platform="m365", area="1admincenter")

    def summary(self):
        return results.summary(self.project)["m365"]

    def review(self, check, status, note="A line of 1.1.1's details", client=None, **more):
        entry = {"check": check.pk, "status": status, "note": note, "evidence": results.check_token(check)}
        entry.update(more)
        return (client or self.http).post(
            self.url("reviews"), json.dumps({"reviews": [entry]}), content_type="application/json"
        )

    def reconcile(self, stored, rows, **more):
        body = dict({"file": stored.pk, "note": "Opened the script's file beside this one.", "rows": rows}, **more)
        return self.record({"reconcile": body}, platform="m365")

    def rows(self, stored, client=None):
        return (client or self.http).get(self.url("file_rows"), {"file": stored.pk})

    def download(self, stored, client=None):
        return (client or self.http).get(self.url("file_records"), {"file": stored.pk})

    def second_analyst(self):
        other = Client()
        self.assertTrue(other.login(username=MgrFactory(password=PASSWORD).username, password=PASSWORD))
        return other


# --- CW-TA-08: what a comparison covers ---------------------------------------


class WholeCheckComparisonTests(LayoutCase):
    """The count and the titles agreeing is not the check holding its own text."""

    def test_the_first_check_is_kept_without_its_text_and_setting_the_line_aside_does_not_verify_it(self):
        stored = self.store()
        first = of(self.project, "1.1.1")
        # What the reader made of the script's first check: neither field is what the script wrote.
        self.assertEqual((first.details, first.cis_controls), ('intro "x', "y"))
        self.assertEqual(self.review(of(self.project, "1.1.2"), ASIDE).status_code, 200)
        self.assertFalse(of(self.project, "1.1.2").aside_separate)
        self.assertEqual(results.misplaced_text_rows(stored), 1)
        # Two rows kept, two checks in the script's file, each compared in number, title and status.
        refused = self.reconcile(stored, 2)
        self.assertEqual(refused.status_code, 400)
        self.assertIn("1 row(s) of this file are set aside as text of another check", refused.json()["error"])
        self.assertIn("Download the rows as counted records", refused.json()["error"])
        with self.assertRaises(results.ResultFileError):
            results.reconcile_file(
                self.project,
                "m365",
                stored.pk,
                "Compared number title and status",
                rows=2,
                compared=True,
                contract=results.RECONCILE_CONTRACT,
                token=results.file_token(self.held()),
                require_token=True,
                user=self.user,
            )
        stored = self.held()
        self.assertEqual((stored.reconciled_at, stored.reconciled_contract, stored.reconciled_digest), (None, 0, ""))
        self.assertFalse(results.file_settled(stored))
        self.assertEqual(actions(self.project, "reconciled"), [])
        self.assertTrue(self.summary()["provisional"])
        preview = self.preview("m365")
        self.assertEqual((preview["complete"], preview["provisional"]), (False, True))
        self.assertTrue(any(cell.startswith("Status: DRAFT") for cell in self.cells("m365")))
        # The page says why, and shows no way to record a comparison for it.
        (shown,) = self.http.get(self.url("checks"), {"state": "all"}).json()["files"]
        self.assertEqual((shown["misplaced"], shown["reconciled"], shown["sha256"]), (1, False, stored.sha256))
        self.assertEqual([entry["separate"] for entry in shown["rows"]], [False, False, False])

    def test_put_right_in_a_corrected_file_both_checks_hold_what_the_script_wrote(self):
        stored = self.store()
        self.assertEqual(self.review(of(self.project, "1.1.2"), ASIDE).status_code, 200)
        answer = self.send(upload(ADMIN_RECORDS, corrected(self.download(stored))))
        self.assertEqual(answer.status_code, 200, answer.content)
        fixed = self.held()
        self.assertEqual((fixed.source_format, fixed.row_count, fixed.corrected_base), ("records", 2, stored.sha256))
        first = of(self.project, "1.1.1")
        self.assertEqual((first.details, first.cis_controls), (WHOLE_DETAILS, WHOLE_CONTROLS))
        # A person wrote it: it is compared, in every field, before it is relied on.
        self.assertFalse(results.file_settled(fixed))
        listed = self.rows(fixed).json()
        self.assertEqual(listed["comparison_contract"], results.RECONCILE_CONTRACT)
        self.assertEqual(
            [(entry["number"], entry["status"], entry["details"], entry["cis_controls"]) for entry in listed["rows"]],
            [
                ("1.1.1", "Not-Compliant", WHOLE_DETAILS, WHOLE_CONTROLS),
                ("1.1.3", "Not-Compliant", "real", "1.1 Establish an inventory [1,2,3]"),
            ],
        )
        self.assertEqual(
            (listed["file"]["sha256"], listed["file"]["token"]), (fixed.sha256, results.file_token(fixed))
        )
        self.assertEqual(self.reconcile(fixed, 2).status_code, 200)
        fixed = self.held()
        self.assertTrue(results.file_settled(fixed))
        self.assertEqual(fixed.reconciled_contract, results.RECONCILE_CONTRACT)
        self.assertEqual(fixed.reconciled_digest, results.rows_identity(fixed))
        event = actions(self.project, "reconciled")[-1]
        self.assertIn("number, title, status, Details and CIS Controls (comparison rule 2)", event.note)
        self.assertIn(f"rows sha256 {fixed.reconciled_digest}", event.note)
        held = self.summary()
        self.assertEqual((held["compliant"], held["not_compliant"], held["provisional"]), (0, 2, False))
        self.assertEqual(states(self.project, "m365", TENANT)["source"], "reconciled")
        (tab,) = self.preview("m365")["benchmarks"][0]["areas"]
        self.assertEqual(
            [(entry["status"], entry["details"], entry["cis_controls"]) for entry in tab["rows"]],
            [
                ("Not-Compliant", WHOLE_DETAILS, WHOLE_CONTROLS),
                ("Not-Compliant", "real", "1.1 Establish an inventory [1,2,3]"),
            ],
        )
        sheet = load_workbook(io.BytesIO(self.workbook("m365")))["AdminCenter"]
        written = [[cell.value for cell in line] for line in sheet.iter_rows(min_row=2)]
        self.assertEqual(
            [(line[1], line[2], line[3]) for line in written],
            [
                ("Not-Compliant", WHOLE_DETAILS, WHOLE_CONTROLS),
                ("Not-Compliant", "real", "1.1 Establish an inventory [1,2,3]"),
            ],
        )

    def test_a_row_the_script_wrote_twice_is_set_aside_as_a_row_of_its_own(self):
        twice = row(M365["1.1.3"], "Compliant", "ok")
        stored = self.store(result_text(row(M365["1.1.1"], "Compliant", "ok"), twice, twice))
        first, second = BenchmarkCheck.objects.filter(result_file=stored, item_number="1.1.3").order_by("position")
        self.assertEqual(self.review(first, "Compliant", "The same check as the row below").status_code, 200)
        self.assertEqual(self.review(second, ASIDE, "Written twice", separate=True).status_code, 200)
        second.refresh_from_db()
        self.assertTrue(second.aside_separate)
        self.assertIn("[Set aside as a row of its own in the script's file", actions(self.project, "set")[-1].note)
        self.assertEqual(results.misplaced_text_rows(stored), 0)
        self.assertEqual(self.reconcile(stored, 2).status_code, 200)
        self.assertIn("1 set aside as rows of their own", actions(self.project, "reconciled")[-1].note)
        self.assertTrue(results.file_settled(self.held()))
        # Saying afterwards that it was text of another check is a change: the record goes.
        second.refresh_from_db()
        self.assertEqual(self.review(second, ASIDE, "Written twice", separate=False).status_code, 200)
        second.refresh_from_db()
        self.assertFalse(second.aside_separate)
        self.assertEqual((self.held().reconciled_at, self.held().reconciled_contract), (None, 0))
        self.assertEqual(self.reconcile(self.held(), 2).status_code, 400)
        # The same status, note and kind again is nothing to save.
        again = self.review(second, ASIDE, "Written twice", separate=False)
        self.assertEqual((again.status_code, again.json()), (200, {"saved": 0}))
        self.assertEqual(self.review(second, ASIDE, "Written twice", separate="yes").status_code, 400)

    def test_taken_off_a_row_is_no_longer_marked(self):
        twice = row(M365["1.1.3"], "Compliant", "ok")
        stored = self.store(result_text(twice, twice))
        second = BenchmarkCheck.objects.filter(result_file=stored).order_by("position").last()
        self.assertEqual(self.review(second, ASIDE, "Written twice", separate=True).status_code, 200)
        second.refresh_from_db()
        reset = {"check": second.pk, "reset": True, "evidence": results.check_token(second)}
        answer = self.http.post(self.url("reviews"), json.dumps({"reviews": [reset]}), content_type="application/json")
        self.assertEqual(answer.status_code, 200)
        second.refresh_from_db()
        self.assertEqual((second.review_status, second.aside_separate), ("", False))

    def test_a_record_of_counted_records_set_aside_is_a_row_of_its_own(self):
        made_up = "1.1.9 (L1) Ensure a setting that no benchmark asks for is configured"
        text = records_text([record(M365["1.1.1"], "Compliant"), record(made_up, "Compliant")])
        stored = keep(self.project, "m365", ADMIN_RECORDS, text, self.user)
        shown = self.http.get(self.url("checks"), {"state": "all"}).json()["checks"]
        self.assertEqual({entry["aside_asks_kind"] for entry in shown}, {False})
        self.assertEqual(
            self.review(of(self.project, "1.1.9"), ASIDE, "Not a check of the benchmark").status_code, 200
        )
        self.assertTrue(of(self.project, "1.1.9").aside_separate)
        self.assertEqual(self.reconcile(stored, 1).status_code, 200)
        # In the scripts' layout every row asks, and what was said is shown.
        again = cloud_project()
        keep(again, "m365", ADMIN, reviewers_file(), self.user)
        listed = self.http.get(self.url("checks", project=again), {"state": "all"}).json()["checks"]
        self.assertEqual({(entry["aside_asks_kind"], entry["aside_separate"]) for entry in listed}, {(True, False)})

    def test_a_page_that_asks_for_less_than_a_comparison_covers_records_nothing(self):
        stored = self.store(result_text(row(M365["1.1.1"], "Compliant", "ok")))
        body = {"file": stored.pk, "note": "Compared", "rows": 1, "compared": True}
        for contract in (None, 1, 3, "2", True, 2.5):
            with self.subTest(contract=contract):
                sent = dict(body, token=results.file_token(self.held()))
                if contract is not None:
                    sent["contract"] = contract
                answer = self.record({"reconcile": sent}, "m365", as_sent=True)
                self.assertEqual(answer.status_code, 400)
                self.assertIn("asks for less than a comparison covers now", answer.json()["error"])
        self.assertIsNone(self.held().reconciled_at)
        self.assertEqual(actions(self.project, "reconciled"), [])
        self.assertEqual(self.http.get(self.url("checks")).json()["comparison_contract"], results.RECONCILE_CONTRACT)

    def test_the_rows_for_a_comparison_are_whole_and_given_to_who_may_see_the_project(self):
        long_details = "\n".join(f"setting {index}\t= on" for index in range(900))
        stored = self.store(result_text(row(M365["1.1.1"], "Compliant", long_details)))
        (entry,) = self.rows(stored).json()["rows"]
        self.assertEqual((entry["details"], entry["cut"], entry["set_aside"]), (long_details, False, False))
        self.assertEqual(entry["title"], M365["1.1.1"])
        stranger = Client()
        self.assertTrue(stranger.login(username=self.outsider.username, password=PASSWORD))
        self.assertEqual(self.rows(stored, stranger).status_code, 403)
        theirs = keep(cloud_project(), "m365", ADMIN, reviewers_file(), self.user)
        self.assertEqual(self.rows(theirs).status_code, 404)
        for bad in ("", "x", "0", "-1", str(10**30)):
            self.assertEqual(self.http.get(self.url("file_rows"), {"file": bad}).status_code, 404, bad)


class EarlierComparisonTests(LayoutCase):
    """A comparison recorded when it covered less is not a comparison now."""

    TEXT = result_text(row(M365["1.1.1"], "Compliant", "ok"), row(M365["1.1.3"], "Not-Compliant", "5 admins"))

    def setUp(self):
        super().setUp()
        self.stored = self.store(self.TEXT)
        self.recorded_at = timezone.now() - timedelta(days=3)
        # As the version before left a file an analyst had counted and ticked.
        BenchmarkResultFile.objects.filter(pk=self.stored.pk).update(
            reconciled_note="Counted the checks in the script's file.",
            reconciled_by="earlier.analyst",
            reconciled_at=self.recorded_at,
            reconciled_rows=2,
            reconciled_contract=0,
            reconciled_digest="",
        )

    def test_it_is_read_as_no_comparison_everywhere(self):
        stored = self.held()
        self.assertIsNotNone(stored.reconciled_at)
        self.assertEqual((results.record_stands(stored), results.file_settled(stored)), (False, False))
        held = self.summary()
        self.assertEqual((held["unreconciled_files"], held["provisional"]), (1, True))
        self.assertEqual(states(self.project, "m365", TENANT)["source"], "unreconciled")
        (entry,) = self.preview("m365")["files"]
        self.assertEqual(
            (entry["reconciled"], entry["reconciled_by"], entry["reconciled_note"], entry["reconciled_rows"]),
            (False, "", "", None),
        )
        (shown,) = self.http.get(self.url("checks"), {"state": "all"}).json()["files"]
        self.assertEqual((shown["reconciled"], shown["reconciled_by"], shown["reconciled_at"]), (False, "", None))
        self.assertTrue(any(cell.startswith("Status: DRAFT") for cell in self.cells("m365")))
        project = rebuilt(self.project)
        area = project.workbook_data["cloud_config"]
        self.assertTrue(area["platforms"]["m365"]["provisional"])
        run = project.data_artifacts[results.SUMMARY_KEY]["m365"]["runs"][0]
        (kept,) = run["benchmarks"][0]["areas"]
        self.assertEqual((kept["reconciled"], kept["verified"]), (False, False))

    def test_the_same_bytes_again_do_not_bring_it_along(self):
        again = self.store(self.TEXT)
        self.assertEqual((again.reconciled_at, again.reconciled_note, again.reconciled_contract), (None, "", 0))
        self.assertFalse(results.file_settled(again))
        # Compared now, it is relied on, and the same bytes again keep that record.
        self.assertEqual(self.reconcile(again, 2).status_code, 200)
        kept = self.store(self.TEXT)
        self.assertEqual(
            (kept.reconciled_contract, kept.reconciled_by), (results.RECONCILE_CONTRACT, self.user.username)
        )
        self.assertTrue(results.file_settled(kept))
        # A record that is about other rows than the file's is not carried.
        BenchmarkResultFile.objects.filter(pk=kept.pk).update(reconciled_digest="0" * 64)
        self.assertIsNone(self.store(self.TEXT).reconciled_at)

    def test_the_migration_takes_it_back_and_the_history_keeps_who_when_and_what(self):
        other = keep(self.project, "m365", ENTRA, result_text(row(M365["5.1.2.1"], "Compliant", "Disabled")))
        self.assertEqual(
            self.record({"reconcile": {"file": other.pk, "note": "x", "rows": 1}}, "m365").status_code, 200
        )
        before = self.held().revision
        events = events_of(self.project)
        MIGRATION.take_back_earlier_comparisons(django_apps, None)
        stored = self.held()
        self.assertEqual(
            (stored.reconciled_at, stored.reconciled_by, stored.reconciled_note, stored.reconciled_rows),
            (None, "", "", None),
        )
        self.assertEqual(stored.revision, before + 1)
        self.assertEqual(events_of(self.project), events + 1)
        event = actions(self.project, "reconciled")[-1]
        self.assertEqual((event.from_status, event.to_status, event.by), ("reconciled", "", ""))
        self.assertEqual(event.file_sha256, stored.sha256)
        self.assertIn("Counted the checks in the script's file.", event.note)
        self.assertIn(
            f"by earlier.analyst on {self.recorded_at:%Y-%m-%d %H:%M} UTC, with 2 check(s) counted", event.note
        )
        self.assertIn("before a comparison covered each check's Details and CIS Controls", event.note)
        # A comparison that covers what one covers now stays, and a second run finds nothing to do.
        self.assertTrue(results.file_settled(BenchmarkResultFile.objects.get(pk=other.pk)))
        MIGRATION.take_back_earlier_comparisons(django_apps, None)
        self.assertEqual(events_of(self.project), events + 1)
        self.assertEqual(self.reconcile(stored, 2).status_code, 200)

    def test_the_migration_marks_rows_set_aside_in_counted_records_and_no_others(self):
        made_up = "5.1.9 (L1) Ensure a setting that no benchmark asks for is configured"
        name = ENTRA.replace(".tsv", ".jsonl")
        text = records_text([record(M365["5.1.2.1"], "Compliant"), record(made_up, "Compliant")], area="5Entra")
        keep(self.project, "m365", name, text, self.user)
        rows = BenchmarkCheck.objects.filter(result_file__project=self.project, item_number__in=("5.1.9", "1.1.3"))
        rows.update(review_status=ASIDE, review_note="Set aside before the kind was asked", aside_separate=False)
        MIGRATION.mark_rows_set_aside_in_records(django_apps, None)
        self.assertTrue(of(self.project, "5.1.9").aside_separate)
        self.assertFalse(of(self.project, "1.1.3").aside_separate)
        self.assertEqual(results.misplaced_text_rows(self.held()), 1)


# --- CW-TA-18 ----------------------------------------------------------------


class CorrectionBaseTests(LayoutCase):
    """A correction is of the stored file it was written from. A later one is not written over by it."""

    def setUp(self):
        super().setUp()
        self.original = self.store()

    def test_two_people_correct_one_file_and_the_second_upload_is_told(self):
        mine, theirs = self.download(self.original), self.download(self.original, self.second_analyst())
        self.assertEqual(lines_of(mine)[0], lines_of(theirs)[0])
        head = lines_of(mine)[0]
        self.assertEqual(
            (head["corrected_from"], head["base"], head["base_generation"]),
            (self.original.sha256, self.original.sha256, str(self.original.generation)),
        )
        # The other analyst uploads theirs, and it is compared.
        answer = self.send(upload(ADMIN_RECORDS, corrected(theirs)))
        self.assertEqual(answer.status_code, 200, answer.content)
        newer = self.held()
        self.assertEqual(self.reconcile(newer, 2).status_code, 200)
        newer = self.held()
        before = (newer.pk, newer.sha256, newer.generation, newer.reconciled_at, newer.revision)
        events = events_of(self.project)
        # Mine names the same script's file, and was written from a stored file that is gone.
        stale = self.send(upload(ADMIN_RECORDS, corrected(mine, " (an older reading)")))
        self.assertEqual(stale.status_code, 409)
        (refused,) = stale.json()["refused"]
        self.assertTrue(refused["conflict"])
        self.assertIn("was not written from the result file held now", refused["reason"])
        self.assertNotIn("workbook_data", stale.json())
        held = self.held()
        self.assertEqual((held.pk, held.sha256, held.generation, held.reconciled_at, held.revision), before)
        self.assertEqual(events_of(self.project), events)
        self.assertEqual(of(self.project, "1.1.1").details, WHOLE_DETAILS)
        self.assertTrue(results.file_settled(held))
        # Written from the file held now, the next correction is kept, and says where it came from.
        head = lines_of(self.download(held))[0]
        self.assertEqual(
            (head["corrected_from"], head["base"], head["base_generation"]),
            (self.original.sha256, held.sha256, str(held.generation)),
        )
        answer = self.send(upload(ADMIN_RECORDS, corrected(self.download(held), " and a line found later")))
        self.assertEqual(answer.status_code, 200, answer.content)
        latest = self.held()
        self.assertEqual((latest.corrected_from, latest.corrected_base), (self.original.sha256, held.sha256))
        self.assertIsNone(latest.reconciled_at)
        note = actions(self.project, "correction")[-1].note
        self.assertIn(f"a correction of the file with sha256 {self.original.sha256}", note)
        self.assertIn(f"in the place of the stored file with sha256 {held.sha256}", note)

    def test_a_stale_correction_sent_with_other_files_leaves_those_kept_and_itself_out(self):
        draft = corrected(self.download(self.original))
        self.assertEqual(
            self.send(upload(ADMIN_RECORDS, corrected(self.download(self.original), "!"))).status_code, 200
        )
        held = self.held()
        entra = upload(ENTRA, result_text(row(M365["5.1.2.1"], "Compliant", "Disabled")))
        answer = self.send(upload(ADMIN_RECORDS, draft), entra)
        self.assertEqual(answer.status_code, 200)
        self.assertEqual([entry["file"] for entry in answer.json()["accepted"]], [ENTRA])
        self.assertEqual([entry.get("conflict") for entry in answer.json()["refused"]], [True])
        self.assertEqual(self.held().pk, held.pk)

    def test_the_file_held_sent_again_byte_for_byte_replaces_nothing(self):
        text = corrected(self.download(self.original))
        first = keep(self.project, "m365", ADMIN_RECORDS, text, self.user)
        self.assertEqual(self.reconcile(first, 2).status_code, 200)
        again = keep(self.project, "m365", ADMIN_RECORDS, text, self.user)
        self.assertEqual((again.sha256, again.corrected_base), (first.sha256, self.original.sha256))
        self.assertNotEqual(again.generation, first.generation)
        self.assertEqual((again.reconciled_contract, results.file_settled(again)), (results.RECONCILE_CONTRACT, True))
        # The earlier correction, sent once more after a later one took its place, is a stale one.
        later = keep(self.project, "m365", ADMIN_RECORDS, corrected(self.download(again), " later"), self.user)
        with self.assertRaises(results.ResultFileError) as raised:
            keep(self.project, "m365", ADMIN_RECORDS, text, self.user)
        self.assertEqual(raised.exception.status, 409)
        self.assertEqual(self.held().pk, later.pk)

    def test_the_same_bytes_stored_again_are_another_stored_file(self):
        draft = corrected(self.download(self.original))
        # The script's file is removed and uploaded again: the same bytes, held anew.
        results.remove_result_files(self.project, "m365", file_id=self.original.pk, user=self.user)
        again = self.store()
        self.assertEqual(again.sha256, self.original.sha256)
        with self.assertRaises(results.ResultFileError) as raised:
            keep(self.project, "m365", ADMIN_RECORDS, draft, self.user)
        self.assertEqual(raised.exception.status, 409)
        self.assertEqual(self.held().pk, again.pk)
        # Replaced by the same bytes without being removed first, it is another stored file too.
        draft = corrected(self.download(again))
        newer = self.store()
        with self.assertRaises(results.ResultFileError) as raised:
            keep(self.project, "m365", ADMIN_RECORDS, draft, self.user)
        self.assertEqual(raised.exception.status, 409)
        self.assertEqual(keep(self.project, "m365", ADMIN_RECORDS, corrected(self.download(newer))).row_count, 2)

    def test_what_a_correction_has_to_name(self):
        head, *rows = lines_of(self.download(self.original))
        cases = {
            "nothing of the stored file (an earlier download)": (("base", "base_generation"), {}, 409),
            "no digest of it": (("base",), {}, 400),
            "not which stored file": (("base_generation",), {}, 400),
            "a digest that is none": ((), {"base": "abc"}, 400),
            "a stored file that is none": ((), {"base_generation": "1"}, 400),
            "another stored file": ((), {"base_generation": str(uuid.uuid4())}, 409),
            "another file's digest": ((), {"base": "c" * 64}, 409),
            "another script's file": ((), {"corrected_from": "c" * 64}, 400),
        }
        events = events_of(self.project)
        for case, (dropped, changed, status) in cases.items():
            with self.subTest(case=case):
                header = {key: value for key, value in head.items() if key not in dropped}
                header.update(changed)
                answer = self.send(upload(ADMIN_RECORDS, as_file([header, *rows])))
                self.assertEqual(answer.status_code, status, answer.content)
        self.assertEqual(self.held().pk, self.original.pk)
        self.assertEqual(events_of(self.project), events)
        # A script's file names none of the three.
        script = dict(head, source="script")
        for key in ("corrected_from", "base", "base_generation"):
            with self.assertRaises(results.ResultFileError):
                results.parse_records_text(as_file([script, *rows]), match_of(ADMIN_RECORDS))
            script.pop(key)
        self.assertEqual(len(results.parse_records_text(as_file([script, *rows]), match_of(ADMIN_RECORDS)).checks), 3)

    def test_a_correction_is_of_one_projects_stored_file(self):
        other = cloud_project()
        theirs = keep(other, "m365", ADMIN, reviewers_file(), self.user)
        self.assertEqual(theirs.sha256, self.original.sha256)
        draft = corrected(self.download(self.original))
        with self.assertRaises(results.ResultFileError) as raised:
            keep(other, "m365", ADMIN_RECORDS, draft, self.user)
        self.assertEqual(raised.exception.status, 409)
        self.assertEqual(BenchmarkResultFile.objects.get(project=other).pk, theirs.pk)

    def test_a_correction_is_of_one_area_and_one_tenant(self):
        entra = keep(
            self.project, "m365", ENTRA, result_text(row(M365["5.1.2.1"], "Compliant", "Disabled")), self.user
        )
        elsewhere = ADMIN.replace(TENANT, "other.example.test")
        theirs = keep(self.project, "m365", elsewhere, reviewers_file(), self.user)
        head, *rows = lines_of(self.download(self.original))
        events = events_of(self.project)
        sent = {
            "as another area's": (ENTRA.replace(".tsv", ".jsonl"), dict(head, area="5Entra")),
            "as another tenant's": (elsewhere.replace(".tsv", ".jsonl"), dict(head, run="other.example.test")),
        }
        for case, (name, header) in sent.items():
            with self.subTest(case=case):
                answer = self.send(upload(name, as_file([header, *rows])))
                self.assertIn(answer.status_code, (400, 409), answer.content)
                self.assertFalse(answer.json().get("accepted"))
                self.assertEqual(len(answer.json()["refused"]), 1)
        held = BenchmarkResultFile.objects.filter(project=self.project).order_by("pk")
        self.assertEqual([stored.pk for stored in held], [self.original.pk, entra.pk, theirs.pk])
        self.assertEqual(events_of(self.project), events)

    def test_a_scripts_own_file_takes_a_corrections_place_and_names_nothing(self):
        fixed = keep(self.project, "m365", ADMIN_RECORDS, corrected(self.download(self.original)), self.user)
        text = records_text([record(M365["1.1.1"], "Not-Compliant", WHOLE_DETAILS, WHOLE_CONTROLS)])
        stored = keep(self.project, "m365", ADMIN_RECORDS, text, self.user)
        self.assertNotEqual(stored.pk, fixed.pk)
        self.assertEqual((stored.corrected_from, stored.corrected_base), ("", ""))
        self.assertTrue(results.file_settled(stored))

    def test_decisions_made_after_the_download_come_along_and_the_comparison_does_not(self):
        text = result_text(row(M365["1.1.1"], "Compliant", "ok"), row(M365["1.2.1"], "Unknown", "Evidence needed"))
        stored = self.store(text)
        download = self.download(stored)
        # After the download: a check is decided, and the file is compared.
        decided = of(self.project, "1.2.1")
        self.assertEqual(self.review(decided, "N/A", "No public groups").status_code, 200)
        self.assertEqual(self.reconcile(self.held(), 2).status_code, 200)
        head, first, second = lines_of(download)
        first["details"] = "ok, and a line the reader had dropped"
        answer = self.send(upload(ADMIN_RECORDS, as_file([head, first, second])))
        self.assertEqual(answer.status_code, 200, answer.content)
        fixed = self.held()
        # The row that was not touched keeps its decision; the file is a person's, to be compared.
        self.assertEqual(
            (of(self.project, "1.2.1").final_status, of(self.project, "1.2.1").review_note),
            ("N/A", "No public groups"),
        )
        self.assertEqual((fixed.reconciled_at, results.file_settled(fixed)), (None, False))
        self.assertEqual(fixed.corrected_base, stored.sha256)


# --- CW-TA-16 ----------------------------------------------------------------


class CoverageCountTests(RecordsHttpCase):
    """What an area showed before a record or a file came and went is not what it shows after."""

    NOTE = "Not purchased: the statement of work lists four areas."

    def setUp(self):
        super().setUp()
        keep_aws_areas(self.project, AWS_AREAS[:3], user=self.user)
        self.other = Client()
        self.assertTrue(self.other.login(username=MgrFactory(password=PASSWORD).username, password=PASSWORD))

    def gap(self, client=None, area="networking", project=None, run=None):
        params = {"run": run} if run else {}
        preview = (client or self.http).get(self.url("preview", "aws", project=project), params).json()
        entries = preview["coverage_gaps"] + preview["not_assessed"]
        return next(entry for entry in entries if entry["area"] == area)

    def cover(self, token, client=None, area="networking", run=AWS_RUN, **more):
        entry = {"run": run, "benchmark": "foundations", "area": area, "token": token}
        entry.update(more or {"note": self.NOTE})
        return self.record({"coverage": entry}, platform="aws", client=client, as_sent=True)

    def notes(self):
        return list(BenchmarkCoverageNote.objects.filter(project=self.project))

    def counts(self):
        rows = BenchmarkCoverageRevision.objects.filter(project=self.project)
        return {(entry.run, entry.benchmark, entry.area): entry.revision for entry in rows}

    def untouched(self, answer, events):
        self.assertEqual(answer.status_code, 409)
        self.assertNotIn("workbook_data", answer.json())
        self.assertEqual(events_of(self.project), events)

    def test_a_record_drafted_before_one_was_made_and_taken_back_is_refused(self):
        drafted = self.gap()["token"]
        # Another analyst records the area as not assessed, then takes that back.
        self.assertEqual(self.cover(self.gap(self.other)["token"], self.other).status_code, 200)
        recorded = self.gap(self.other)["token"]
        self.assertEqual(self.cover(recorded, self.other, reset=True).status_code, 200)
        self.assertEqual(self.notes(), [])
        # No record, the same files: the area looks as it did when the first page was loaded.
        after = self.gap()["token"]
        self.assertEqual(len({drafted, recorded, after}), 3)
        events = events_of(self.project)
        counted = self.counts()
        self.untouched(self.cover(drafted, note="old scope draft"), events)
        self.assertEqual((self.notes(), self.counts()), ([], counted))
        self.assertEqual(self.states()["coverage"], "unverified")
        self.assertFalse(self.preview()["complete"])
        self.assertEqual(results.summary(self.project)["aws"]["missing_areas"], 2)
        # The value the page shows now is the area's.
        self.assertEqual(self.cover(after).status_code, 200)
        (kept,) = self.notes()
        self.assertEqual((kept.note, kept.by), (self.NOTE, self.user.username))
        self.assertEqual(self.counts()[(AWS_RUN, "foundations", "networking")], 3)

    def test_the_value_does_not_come_back_however_often_the_record_comes_and_goes(self):
        seen = [self.gap()["token"]]
        for _round in range(3):
            self.assertEqual(self.cover(seen[-1]).status_code, 200)
            seen.append(self.gap()["token"])
            self.assertEqual(self.cover(seen[-1], note="Changed: out of scope per the change order").status_code, 200)
            seen.append(self.gap()["token"])
            self.assertEqual(self.cover(seen[-1], reset=True).status_code, 200)
            seen.append(self.gap()["token"])
        self.assertEqual(len(set(seen)), len(seen))
        events = events_of(self.project)
        for old in seen[:-1]:
            self.untouched(self.cover(old), events)
        # Taking back what is not there changes nothing, and neither does looking.
        self.assertEqual(self.cover(seen[-1], reset=True).status_code, 200)
        self.assertEqual((self.gap()["token"], events_of(self.project)), (seen[-1], events))
        # One row for the area and one for its benchmark's files, however often.
        self.assertEqual(sorted(area for _run, _benchmark, area in self.counts()), ["", "networking"])

    def test_a_file_that_came_and_went_leaves_the_area_another_value(self):
        drafted = self.gap()["token"]
        text = result_text(row(aws_title(5), "Compliant", "ok"))
        stored = keep(self.project, "aws", aws_name("Networking"), text, self.user)
        results.remove_result_files(self.project, "aws", file_id=stored.pk, user=self.user)
        # The same three files, no record: and the area was assessed in between.
        self.assertEqual(BenchmarkResultFile.objects.filter(project=self.project).count(), 3)
        self.assertNotEqual(self.gap()["token"], drafted)
        self.untouched(self.cover(drafted), events_of(self.project))
        self.assertEqual(self.notes(), [])
        self.assertEqual(self.cover(self.gap()["token"]).status_code, 200)

    def test_another_areas_record_and_another_tenants_leave_a_page_as_it_was(self):
        second_run = "Example--210987654321--2026-12-02"
        keep_aws_areas(self.project, AWS_AREAS[:3], run=second_run, user=self.user)
        other_project = cloud_project()
        keep_aws_areas(other_project, AWS_AREAS[:3], user=self.user)
        networking = self.gap()["token"]
        monitoring = self.gap(area="monitoring")["token"]
        theirs = self.gap(project=other_project)["token"]
        elsewhere = self.gap(run=second_run)["token"]
        # Monitoring is recorded and taken back; the other tenant and the other project record theirs.
        self.assertEqual(self.cover(monitoring, area="monitoring").status_code, 200)
        self.assertEqual(
            self.cover(self.gap(area="monitoring")["token"], area="monitoring", reset=True).status_code, 200
        )
        self.assertEqual(self.cover(elsewhere, run=second_run).status_code, 200)
        results.record_coverage(
            other_project, "aws", AWS_RUN, "foundations", "networking", "x", token=theirs, require_token=True
        )
        self.assertEqual(self.gap()["token"], networking)
        self.assertEqual(self.cover(networking).status_code, 200)
        # Each value is its own area's, tenant's and project's.
        self.untouched(self.cover(monitoring, area="monitoring"), events_of(self.project))
        self.assertEqual(len({networking, monitoring, theirs, elsewhere}), 4)

    def test_the_counts_go_with_the_results_they_counted(self):
        self.assertEqual(self.cover(self.gap()["token"]).status_code, 200)
        self.assertEqual(self.cover(self.gap()["token"], reset=True).status_code, 200)
        drafted = self.gap()["token"]
        self.assertTrue(self.counts())
        results.remove_result_files(self.project, "aws", run=AWS_RUN, user=self.user)
        self.assertEqual(self.counts(), {})
        # The same bytes under the same name are other results: nothing of before applies.
        keep_aws_areas(self.project, AWS_AREAS[:3], user=self.user)
        self.assertEqual(self.counts(), {(AWS_RUN, "foundations", ""): 3})
        self.untouched(self.cover(drafted), events_of(self.project))
        self.assertEqual(self.cover(self.gap()["token"]).status_code, 200)
        # One row an area and one a benchmark, whatever is done: nothing a project can fill.
        for _round in range(4):
            self.assertEqual(self.cover(self.gap()["token"], reset=True).status_code, 200)
            self.assertEqual(self.cover(self.gap()["token"]).status_code, 200)
        self.assertEqual(len(self.counts()), 2)

    def test_a_record_tied_on_its_name_alone_is_untied_by_the_migration(self):
        self.assertEqual(self.cover(self.gap()["token"]).status_code, 200)
        self.assertEqual(self.cover(self.gap(area="monitoring")["token"], area="monitoring").status_code, 200)
        generation = BenchmarkResultFile.objects.filter(project=self.project).first().run_generation
        oldest = min(BenchmarkResultFile.objects.filter(project=self.project).values_list("uploaded_at", flat=True))
        # As migration 0117 left them: tied to the results held, never written since.
        # One was written while these results were held. The other before any file held now was uploaded.
        BenchmarkCoverageNote.objects.filter(project=self.project).update(revision=0, run_generation=generation)
        BenchmarkCoverageNote.objects.filter(project=self.project, area="networking").update(
            at=oldest - timedelta(days=2), note="Recorded for the first run", by="earlier.analyst"
        )
        events = events_of(self.project)
        MIGRATION.untie_unsupported_coverage(django_apps, None)
        by_area = {note.area: note for note in self.notes()}
        self.assertEqual(
            (by_area["networking"].run_generation, by_area["monitoring"].run_generation), (None, generation)
        )
        self.assertEqual(events_of(self.project), events + 1)
        event = actions(self.project, "coverage")[-1]
        self.assertEqual(
            (event.area, event.from_status, event.to_status, event.by), ("networking", "not assessed", "", "")
        )
        self.assertIn("Recorded for the first run", event.note)
        self.assertIn("nothing says it was recorded for the results held now", event.note)
        # It is read for nothing, is listed for the analyst, and the area is a gap again.
        self.assertEqual(results.summary(self.project)["aws"]["missing_areas"], 1)
        self.assertEqual([entry["area"] for entry in self.preview()["coverage_gaps"]], ["networking"])
        self.assertEqual([entry["area"] for entry in self.preview()["not_assessed"]], ["monitoring"])
        self.assertEqual(
            [left.pk for left in results.leftover_coverage(self.project, "aws")], [by_area["networking"].pk]
        )
        self.assertEqual(self.states()["coverage"], "unverified")
        # Run again it finds nothing, and a record written since is never looked at.
        MIGRATION.untie_unsupported_coverage(django_apps, None)
        self.assertEqual(events_of(self.project), events + 1)
        BenchmarkCoverageNote.objects.filter(project=self.project, area="monitoring").update(
            at=oldest - timedelta(days=2), revision=1
        )
        MIGRATION.untie_unsupported_coverage(django_apps, None)
        self.assertEqual(
            BenchmarkCoverageNote.objects.get(project=self.project, area="monitoring").run_generation, generation
        )
        # Said again on the results held now, it is in effect, and the old record is retired.
        self.assertEqual(self.cover(self.gap()["token"]).status_code, 200)
        self.assertEqual(self.states()["coverage"], "recorded")
        self.assertEqual(results.leftover_coverage(self.project, "aws"), [])


# --- CW-TA-09 ----------------------------------------------------------------


class StoredCountsTests(BenchmarkHttpCase):
    """The counts a project keeps are read only once they are the counts of the rows as they are."""

    def setUp(self):
        super().setUp()
        text = result_text(
            row(M365["5.1.2.1"], "Compliant", "Disabled"), row(CONSENT, "Unknown", "See external results")
        )
        self.send(upload(ENTRA, text))
        consent = of(self.project, "5.1.5.1")
        self.assertEqual(self.send(upload("evidence.txt", "app one\n"), check=str(consent.pk)).status_code, 200)
        consent = of(self.project, "5.1.5.1")
        entry = {"check": consent.pk, "status": "Compliant", "note": "Approved apps only"}
        entry["evidence"] = results.check_token(consent)
        answer = self.http.post(self.url("reviews"), json.dumps({"reviews": [entry]}), content_type="application/json")
        self.assertEqual(answer.status_code, 200)
        compare_files(self.project, self.user)
        self.project = rebuilt(self.project)
        card = self.card(self.project)
        self.assertEqual((card["pass"], card["unresolved"], card["provisional"]), (2, 0, False))
        self.kept = (self.project.workbook_data, self.project.data_artifacts)

    @staticmethod
    def card(project):
        return project.workbook_data["cloud_config"]["platforms"]["m365"]

    def stored(self):
        return Project.objects.get(pk=self.project.pk)

    def as_before_the_upgrade(self):
        """The rows as an upgrade leaves them, and the counts as they were stored before it.

        The check's long-details file has no digest, so the decision on it is
        not its status; the file's comparison was recorded under the earlier
        rule. The project still holds two compliant checks and a final,
        verified platform, with no mark of what that was worked out from.
        """

        BenchmarkCheck.objects.filter(result_file__project=self.project, item_number="5.1.5.1").update(
            external_sha256=""
        )
        BenchmarkResultFile.objects.filter(project=self.project).update(reconciled_contract=0, reconciled_digest="")
        workbook, artifacts = self.kept
        artifacts = {key: value for key, value in artifacts.items() if key != results.STAMP_KEY}
        Project.objects.filter(pk=self.project.pk).update(workbook_data=workbook, data_artifacts=artifacts)
        project = self.stored()
        self.assertEqual((self.card(project)["pass"], self.card(project)["provisional"]), (2, False))
        self.assertFalse(results.projection_current(project))
        return project

    def assert_current(self, card):
        self.assertEqual(
            (card["pass"], card["unresolved"], card["not_assessed"], card["provisional"]), (1, 1, 1, True)
        )

    def test_the_report_reads_the_counts_of_the_rows_as_they_are(self):
        project = self.as_before_the_upgrade()
        data = ProjectSerializer(project).data
        area = data["workbook_data"]["cloud_config"]
        self.assert_current(area["platforms"]["m365"])
        self.assertEqual((area["pass"], area["provisional_platforms"]), (1, ["Microsoft 365"]))
        summary = data["data_artifacts"][results.SUMMARY_KEY]["m365"]
        self.assertEqual((summary["compliant"], summary["unresolved"], summary["provisional"]), (1, 1, True))
        self.assertNotIn(results.STAMP_KEY, data["data_artifacts"])
        # What was read is what is stored now: nothing is left to do on the next read.
        self.assertTrue(results.projection_current(self.stored()))
        self.assert_current(self.card(self.stored()))

    def test_the_project_page_the_cards_and_the_missing_list_read_them_too(self):
        self.as_before_the_upgrade()
        page = self.http.get(reverse("rolodex:project_detail", kwargs={"pk": self.project.pk}))
        self.assertEqual(page.status_code, 200)
        self.assert_current(page.context["workbook_data_json"]["cloud_config"]["platforms"]["m365"])
        self.assertTrue(results.projection_current(self.stored()))
        self.as_before_the_upgrade()
        missing = ReportDetailView._build_missing_supplemental_files(self.stored())
        self.assertTrue(any("1 check(s) still Unknown or Manual" in line for line in missing), missing)
        self.assertTrue(any("not compared with the script's file" in line for line in missing), missing)

    def test_the_ai_review_is_given_them_too(self):
        project = self.as_before_the_upgrade()
        project.benchmark_counts_stale = not results.refresh_projection(project)
        prompts = {"cloud_management_rt": {"instruction": "Write about the cloud.", "footer": ""}}
        prompt = rolodex_views._build_ai_review_prompt(
            "cloud_management", project, project.workbook_data, project.data_artifacts, prompt_texts=prompts
        )
        self.assertIn('"pass": 1', prompt)
        self.assertNotIn('"pass": 2', prompt)
        self.assertIn('"provisional": true', prompt)

    def test_a_row_changed_without_a_rebuild_is_noticed(self):
        project = self.stored()
        self.assertTrue(results.projection_current(project))
        stamp = project.data_artifacts[results.STAMP_KEY]
        self.assertEqual(results.projection_stamp(project), stamp)
        consent = of(self.project, "5.1.5.1")
        entry = {"check": consent.pk, "reset": True}
        results.apply_reviews(self.project, "m365", [entry], self.user)
        self.assertFalse(results.projection_current(project))
        self.assertTrue(results.refresh_projection(project))
        self.assertEqual((self.card(project)["pass"], self.card(project)["unresolved"]), (1, 1))
        self.assertNotEqual(project.data_artifacts[results.STAMP_KEY], stamp)
        # A comparison taken back, a coverage record and a removed file are noticed the same way.
        for change in (
            lambda: BenchmarkResultFile.objects.filter(project=self.project).update(reconciled_contract=0),
            lambda: BenchmarkCoverageNote.objects.create(project=self.project, platform="m365", run=TENANT, note="x"),
            lambda: BenchmarkResultFile.objects.filter(project=self.project).delete(),
        ):
            self.assertTrue(results.projection_current(self.stored()))
            change()
            self.assertFalse(results.projection_current(self.stored()))
            self.assertTrue(results.refresh_projection(self.stored()))
        self.assertIsNone(self.card(self.stored())["pass"])

    def test_typed_counts_and_everything_else_are_left_as_they_were(self):
        project = self.stored()
        workbook = dict(project.workbook_data)
        cloud = dict(workbook["cloud_config"])
        cloud["platforms"] = dict(cloud["platforms"], aws={"pass": 40, "fail": 2})
        workbook["cloud_config"] = cloud
        workbook["general"] = dict(workbook.get("general") or {}, typed_marker="kept")
        project.workbook_data = workbook
        project = rebuilt(project)
        self.assertEqual(project.workbook_data["cloud_config"]["pass"], 42)
        self.kept = (project.workbook_data, project.data_artifacts)
        project = self.as_before_the_upgrade()
        self.assertTrue(results.refresh_projection(project))
        typed = project.workbook_data["cloud_config"]["platforms"]["aws"]
        self.assertEqual((typed["pass"], typed["fail"], typed["source"]), (40, 2, "typed"))
        self.assertEqual(project.workbook_data["general"]["typed_marker"], "kept")
        self.assert_current(self.card(project))
        self.assertEqual(project.workbook_data["cloud_config"]["pass"], 41)

    def test_counts_that_cannot_be_brought_up_to_date_are_left_out_not_shown(self):
        failures = {
            "the rebuild fails": mock.patch.object(
                Project, "rebuild_data_artifacts", side_effect=ValueError("row text")
            ),
            "the project is busy": mock.patch.object(
                Project, "lock_for_data_update", side_effect=ProjectBusyError("x")
            ),
        }
        for case, failing in failures.items():
            with self.subTest(case=case):
                project = self.as_before_the_upgrade()
                kept = (project.workbook_data, project.data_artifacts)
                with failing, mock.patch.object(results, "logger") as log:
                    self.assertFalse(results.refresh_projection(project))
                    data = ProjectSerializer(self.stored()).data
                    page = self.http.get(reverse("rolodex:project_detail", kwargs={"pk": self.project.pk}))
                self.assertNotIn("row text", str(log.error.call_args))
                area = data["workbook_data"]["cloud_config"]
                card = area["platforms"]["m365"]
                self.assertEqual((card["pass"], card["fail"], card["checked"], card["unresolved"]), (None,) * 4)
                self.assertEqual((card["provisional"], card["stale"], card["runs"]), (True, True, []))
                self.assertEqual(card["result_warnings"], [benchmarks.STALE_COUNTS_WARNING])
                self.assertEqual((area["pass"], area["stale_platforms"]), (None, ["Microsoft 365"]))
                self.assertNotIn(results.SUMMARY_KEY, data["data_artifacts"])
                shown = page.context["workbook_data_json"]["cloud_config"]["platforms"]["m365"]
                self.assertEqual((shown["pass"], shown["stale"]), (None, True))
                # Nothing stored was changed by leaving them out.
                again = self.stored()
                self.assertEqual((again.workbook_data, again.data_artifacts), kept)

    # --- the seventh review: every reader of the page and the checklist, when the counts cannot be refreshed

    FAILURES = {
        "the rebuild fails": lambda: mock.patch.object(
            Project, "rebuild_data_artifacts", side_effect=ValueError("row text")
        ),
        "the project is busy": lambda: mock.patch.object(
            Project, "lock_for_data_update", side_effect=ProjectBusyError("x")
        ),
    }
    HELD_LINE = (
        "Microsoft 365 benchmark: result files are held, and what is still open in them could not be worked out"
    )

    def with_old_counts(self):
        """Stored counts no row stands behind any more: 333 compliant, 7 still open, one tenant named."""

        project = self.as_before_the_upgrade()
        workbook = json.loads(json.dumps(project.workbook_data))
        workbook["cloud_config"]["platforms"]["m365"].update({"pass": 333, "fail": 44, "unresolved": 7})
        artifacts = json.loads(json.dumps(project.data_artifacts))
        artifacts[results.SUMMARY_KEY]["m365"].update({"compliant": 333, "not_compliant": 44, "unresolved": 7})
        Project.objects.filter(pk=project.pk).update(workbook_data=workbook, data_artifacts=artifacts)
        return self.stored()

    def page(self):
        answer = self.http.get(reverse("rolodex:project_detail", kwargs={"pk": self.project.pk}))
        self.assertEqual(answer.status_code, 200)
        return answer

    def embedded(self, answer, name):
        found = re.search(
            rf'<script id="{name}" type="application/json">(.*?)</script>', answer.content.decode(), re.S
        )
        self.assertIsNotNone(found, name)
        return json.loads(found.group(1))

    def assert_withheld_page(self, answer):
        marker = {"m365": {"unavailable": True}}
        for artifacts in (
            answer.context["project_data_artifacts_json"],
            self.embedded(answer, "project-data-artifacts"),
        ):
            self.assertEqual(artifacts.get(results.SUMMARY_KEY), marker)
            self.assertNotIn(results.STAMP_KEY, artifacts)
        for workbook in (answer.context["workbook_data_json"], self.embedded(answer, "project-workbook-data")):
            card = workbook["cloud_config"]["platforms"]["m365"]
            self.assertEqual((card["pass"], card["fail"], card["unresolved"], card["runs"]), (None, None, None, []))
            self.assertEqual((card["source"], card["provisional"], card["stale"]), ("files", True, True))
        for text in (
            json.dumps(self.embedded(answer, "project-data-artifacts")),
            json.dumps(answer.context["data_questions"], default=str),
        ):
            self.assertNotIn("333", text)
            self.assertNotIn(TENANT, text)
        self.assertIn(benchmarks.STALE_COUNTS_WARNING, [str(message) for message in answer.context["messages"]])
        # The cards are told which platforms hold files from that same embedded summary, not from their counts.
        self.assertIn("benchmarkSummary: dataArtifactsState.cloud_benchmark_results || {},", answer.content.decode())

    def test_a_failed_refresh_leaves_no_old_count_in_anything_the_page_embeds(self):
        fresh_cards = self.page().context["option_cards_json"]
        self.assertIn("cloud.m365", fresh_cards)
        for case, failing in self.FAILURES.items():
            with self.subTest(case=case):
                project = self.with_old_counts()
                kept = (project.workbook_data, project.data_artifacts)
                events = events_of(self.project)
                with failing(), mock.patch.object(results, "logger"):
                    answer = self.page()
                    # The page's second way of filling in the artifacts, after the processed cards were saved.
                    with mock.patch.object(rolodex_views, "_build_processed_cards", return_value=([], True)):
                        with mock.patch.object(rolodex_views, "_save_processed_cards", return_value=[]) as saved:
                            after_save = self.page()
                    saved.assert_called()
                for shown in (answer, after_save):
                    self.assert_withheld_page(shown)
                    # The cards are laid out for a platform that holds files, as they are when the counts are current.
                    self.assertEqual(shown.context["option_cards_json"], fresh_cards)
                again = self.stored()
                self.assertEqual((again.workbook_data, again.data_artifacts), kept)
                self.assertEqual(events_of(self.project), events)
                self.assertEqual(of(self.project, "5.1.5.1").prior_status, "")

    def test_a_failed_refresh_leaves_no_old_count_and_no_missing_file_on_the_checklist(self):
        for case, failing in self.FAILURES.items():
            with self.subTest(case=case):
                project = self.with_old_counts()
                kept = (project.workbook_data, project.data_artifacts)
                with failing(), mock.patch.object(results, "logger"):
                    missing = ReportDetailView._build_missing_supplemental_files(self.stored())
                about = [line for line in missing if line.startswith("Microsoft 365 benchmark")]
                self.assertEqual(len(about), 1, missing)
                self.assertTrue(about[0].startswith(self.HELD_LINE), about)
                self.assertFalse(any("7 check(s)" in line or "333" in line for line in missing), missing)
                # A platform in scope that holds no file is still named as missing its files.
                self.assertIn("Microsoft Azure benchmark result files", missing)
                self.assertIn("Amazon Web Services benchmark result files", missing)
                again = self.stored()
                self.assertEqual((again.workbook_data, again.data_artifacts), kept)

    def test_a_summary_the_upgrade_took_out_is_not_read_as_no_files(self):
        self.as_before_the_upgrade()
        MIGRATION.withhold_stored_counts(django_apps, None)
        project = self.stored()
        self.assertNotIn(results.SUMMARY_KEY, project.data_artifacts)
        kept = (project.workbook_data, project.data_artifacts)
        fresh = rebuilt(Project.objects.get(pk=self.project.pk))
        fresh_cards = option_cards.build_option_cards(fresh)
        Project.objects.filter(pk=self.project.pk).update(workbook_data=kept[0], data_artifacts=kept[1])
        self.assertEqual(results.held_platforms(self.stored()), ["m365"])
        # As stored, with nothing saying files are held, the card is laid out for typed counts.
        self.assertNotEqual(option_cards.build_option_cards(self.stored()), fresh_cards)
        for case, failing in self.FAILURES.items():
            with self.subTest(case=case):
                with failing(), mock.patch.object(results, "logger"):
                    missing = ReportDetailView._build_missing_supplemental_files(self.stored())
                    answer = self.page()
                    data = ProjectSerializer(self.stored()).data
                self.assertNotIn("Microsoft 365 benchmark result files", missing)
                self.assertTrue(any(line.startswith(self.HELD_LINE) for line in missing), missing)
                self.assertIn("Amazon Web Services benchmark result files", missing)
                self.assert_withheld_page(answer)
                self.assertEqual(answer.context["option_cards_json"], fresh_cards)
                self.assertIsNone(data["workbook_data"]["cloud_config"]["platforms"]["m365"]["pass"])
                again = self.stored()
                self.assertEqual((again.workbook_data, again.data_artifacts), kept)

    def test_what_is_unrelated_is_read_as_it_is_stored(self):
        project = self.stored()
        workbook = dict(project.workbook_data)
        cloud = dict(workbook["cloud_config"])
        cloud["platforms"] = dict(cloud["platforms"], aws={"pass": 40, "fail": 2})
        workbook["cloud_config"] = cloud
        project.workbook_data = workbook
        project = rebuilt(project)
        self.kept = (project.workbook_data, project.data_artifacts)
        current = ReportDetailView._build_missing_supplemental_files(self.stored())
        project = self.with_old_counts()
        with self.FAILURES["the rebuild fails"](), mock.patch.object(results, "logger"):
            missing = ReportDetailView._build_missing_supplemental_files(self.stored())
            answer = self.page()
        # Every line that is not about the platform whose counts are unavailable is as it was.
        self.assertEqual(
            [line for line in missing if not line.startswith("Microsoft 365 benchmark")],
            [line for line in current if not line.startswith("Microsoft 365 benchmark")],
        )
        typed = answer.context["workbook_data_json"]["cloud_config"]["platforms"]["aws"]
        self.assertEqual((typed["pass"], typed["fail"], typed["source"]), (40, 2, "typed"))
        self.assertEqual(answer.context["workbook_data_json"]["cloud_config"]["pass"], 40)
        shown = answer.context["project_data_artifacts_json"]
        stored = self.stored().data_artifacts
        unrelated = [key for key in stored if key not in (results.SUMMARY_KEY, results.STAMP_KEY)]
        self.assertTrue(unrelated)
        self.assertEqual({key: shown.get(key) for key in unrelated}, {key: stored[key] for key in unrelated})
        # The database benchmark's line does not depend on any count.
        held = {results.SUMMARY_KEY: {"m365": {"unavailable": True}}}
        self.assertEqual(
            option_cards.missing_benchmark_evidence(held, {"cloud.m365", "cloud.aws", "internal.db_benchmark"}),
            [
                f"Microsoft 365 benchmark: {option_cards.BENCHMARK_UNAVAILABLE_LINE}",
                "Amazon Web Services benchmark result files",
                option_cards.DB_BENCHMARK_EVIDENCE_LINE,
            ],
        )

    def test_once_the_refresh_works_every_reader_has_the_counts_and_no_warning(self):
        self.with_old_counts()
        with self.FAILURES["the project is busy"](), mock.patch.object(results, "logger"):
            self.assert_withheld_page(self.page())
        answer = self.page()
        self.assert_current(answer.context["workbook_data_json"]["cloud_config"]["platforms"]["m365"])
        self.assertNotIn(benchmarks.STALE_COUNTS_WARNING, [str(message) for message in answer.context["messages"]])
        summary = answer.context["project_data_artifacts_json"][results.SUMMARY_KEY]["m365"]
        self.assertEqual((summary["compliant"], summary["unresolved"], bool(summary["runs"])), (1, 1, True))
        self.assertNotIn("unavailable", summary)
        missing = ReportDetailView._build_missing_supplemental_files(self.stored())
        self.assertIn("Microsoft 365 benchmark: 1 check(s) still Unknown or Manual", missing)
        self.assertFalse(any("could not be worked out" in line for line in missing), missing)
        self.assert_current(
            ProjectSerializer(self.stored()).data["workbook_data"]["cloud_config"]["platforms"]["m365"]
        )
        project = self.stored()
        project.benchmark_counts_stale = not results.refresh_projection(project)
        prompts = {"cloud_management_rt": {"instruction": "Write about the cloud.", "footer": ""}}
        prompt = rolodex_views._build_ai_review_prompt(
            "cloud_management", project, project.workbook_data, project.data_artifacts, prompt_texts=prompts
        )
        self.assertIn('"pass": 1', prompt)
        # The preview and the workbook were the rows' own all along.
        self.assertEqual(self.http.get(self.url("preview")).json()["unresolved"], 1)

    def test_a_platform_that_holds_files_has_no_count_whatever_was_stored_for_it(self):
        area = {
            "pass": 9,
            "platforms": {
                "m365": {"source": "typed", "pass": 5, "fail": 1},
                "aws": {"source": "typed", "pass": 4, "fail": 2},
            },
            "benchmarks": [
                {"platform": "m365", "source": "typed", "pass": 5, "fail": 1},
                {"platform": "aws", "source": "typed", "pass": 4, "fail": 2},
            ],
        }
        held = benchmarks.withhold_file_counts(area, ["m365"])
        card = held["platforms"]["m365"]
        self.assertEqual(
            (card["source"], card["pass"], card["stale"], card["provisional"]), ("files", None, True, True)
        )
        self.assertEqual((held["platforms"]["aws"], held["pass"], held["fail"]), (area["platforms"]["aws"], 4, 2))
        self.assertIs(benchmarks.withhold_file_counts(area), area)
        scoped = benchmarks.scope_cloud_config(area, ["m365", "aws"], counts_only=True, stale=True, held=["m365"])
        self.assertEqual((scoped["platforms"]["m365"]["pass"], scoped["platforms"]["aws"]["pass"]), (None, 4))
        # Worked out from a summary that says only that files are held: no count, and nothing typed in its place.
        entry = benchmarks._platform_entry({"pass": 5, "fail": 1}, None, {"unavailable": True}, "m365")
        self.assertEqual(
            (entry["source"], entry["pass"], entry["fail"], entry["checked"]), ("files", None, None, None)
        )
        self.assertEqual((entry["stale"], entry["provisional"], entry["runs"]), (True, True, []))
        self.assertEqual(entry["result_warnings"], [benchmarks.STALE_COUNTS_WARNING])

    def test_the_withheld_copies_are_copies_and_a_project_with_no_file_keeps_everything(self):
        project = self.with_old_counts()
        before = json.dumps([project.workbook_data, project.data_artifacts], sort_keys=True)
        workbook, artifacts = results.withheld_projection(project)
        self.assertEqual(json.dumps([project.workbook_data, project.data_artifacts], sort_keys=True), before)
        self.assertEqual(artifacts[results.SUMMARY_KEY], {"m365": {"unavailable": True}})
        self.assertIsNone(workbook["cloud_config"]["platforms"]["m365"]["pass"])
        empty = cloud_project()
        empty.workbook_data = {"cloud_config": {"platforms": {"m365": {"pass": 7, "fail": 1}}}}
        empty = rebuilt(empty)
        workbook, artifacts = results.withheld_projection(empty)
        self.assertEqual(workbook, empty.workbook_data)
        self.assertNotIn(results.SUMMARY_KEY, artifacts)
        self.assertEqual(results.held_platforms(empty), [])
        self.assertEqual(results.held_platforms(ProjectFactory()), [])

    def test_the_migration_takes_the_old_counts_out_and_the_first_read_works_them_out(self):
        project = self.stored()
        workbook = dict(project.workbook_data)
        cloud = dict(workbook["cloud_config"])
        cloud["platforms"] = dict(cloud["platforms"], aws={"pass": 40, "fail": 2})
        workbook["cloud_config"] = cloud
        workbook["general"] = dict(workbook.get("general") or {}, typed_marker="kept")
        project.workbook_data = workbook
        project = rebuilt(project)
        self.kept = (project.workbook_data, project.data_artifacts)
        bystander = cloud_project()
        bystander.workbook_data = {"cloud_config": {"platforms": {"m365": {"pass": 7, "fail": 1}}}}
        bystander = rebuilt(bystander)
        self.as_before_the_upgrade()
        MIGRATION.withhold_stored_counts(django_apps, None)
        # Read as the columns stand, with none of the application's code in between.
        held = self.stored()
        self.assertNotIn(results.SUMMARY_KEY, held.data_artifacts)
        self.assertNotIn(results.STAMP_KEY, held.data_artifacts)
        self.assertEqual(
            {key for key in self.kept[1] if key not in held.data_artifacts}, {results.SUMMARY_KEY, results.STAMP_KEY}
        )
        area = held.workbook_data["cloud_config"]
        card = area["platforms"]["m365"]
        self.assertEqual((card["pass"], card["fail"], card["unresolved"], card["checked"]), (None,) * 4)
        self.assertEqual((card["provisional"], card["stale"], card["runs"]), (True, True, []))
        self.assertEqual(card["result_warnings"], [benchmarks.STALE_COUNTS_WARNING])
        self.assertEqual(
            (card["source"], card["benchmark"]),
            ("files", self.kept[0]["cloud_config"]["platforms"]["m365"]["benchmark"]),
        )
        typed = area["platforms"]["aws"]
        self.assertEqual(typed, self.kept[0]["cloud_config"]["platforms"]["aws"])
        self.assertEqual((area["pass"], area["fail"], area["checked"]), (40, 2, 42))
        listed = {entry["platform"]: entry for entry in area["benchmarks"]}
        self.assertEqual(
            (listed["m365"]["pass"], listed["m365"]["provisional"], listed["aws"]["pass"]), (None, True, 40)
        )
        self.assertEqual(held.workbook_data["general"]["typed_marker"], "kept")
        self.assertEqual(
            {key: value for key, value in held.workbook_data.items() if key != "cloud_config"},
            {key: value for key, value in self.kept[0].items() if key != "cloud_config"},
        )
        # A project with no result file is not opened.
        untouched = Project.objects.get(pk=bystander.pk)
        self.assertEqual(
            (untouched.workbook_data, untouched.data_artifacts), (bystander.workbook_data, bystander.data_artifacts)
        )
        # A second run changes nothing, and the first read gives the counts of the rows as they are.
        MIGRATION.withhold_stored_counts(django_apps, None)
        again = self.stored()
        self.assertEqual((again.workbook_data, again.data_artifacts), (held.workbook_data, held.data_artifacts))
        data = ProjectSerializer(again).data
        self.assert_current(data["workbook_data"]["cloud_config"]["platforms"]["m365"])
        self.assertNotIn("stale", self.card(self.stored()))
        self.assertEqual(data["workbook_data"]["cloud_config"]["pass"], 41)
        # Run after the application has worked them out, it takes them out again and they are worked out again.
        MIGRATION.withhold_stored_counts(django_apps, None)
        self.assertFalse(results.projection_current(self.stored()))
        self.assertTrue(results.refresh_projection(self.stored()))
        self.assert_current(self.card(self.stored()))

    def test_what_the_migration_says_of_withheld_counts_is_what_the_application_says(self):
        self.assertEqual(MIGRATION.WITHHELD_WARNING, benchmarks.STALE_COUNTS_WARNING)
        self.assertEqual((MIGRATION.SUMMARY_KEY, MIGRATION.STAMP_KEY), (results.SUMMARY_KEY, results.STAMP_KEY))
        self.assertEqual(MIGRATION.SOURCE_FILES, benchmarks.SOURCE_FILES)
        self.assertEqual(MIGRATION.FILE_COUNT_KEYS, benchmarks._FILE_COUNT_KEYS)
        area = self.kept[0]["cloud_config"]
        self.assertEqual(MIGRATION._withheld_area(area), benchmarks.withhold_file_counts(area))
        self.assertEqual(MIGRATION.PLATFORM_LABELS, benchmarks.PLATFORM_LABELS)
        self.assertEqual(list(MIGRATION.PLATFORM_LABELS), list(benchmarks.PLATFORMS))
        for nothing in (None, [], "x", {}, {"platforms": {"aws": {"source": "typed", "pass": 4}}}):
            self.assertIs(MIGRATION._withheld_area(nothing), nothing)

    def test_a_project_with_no_results_and_a_project_of_the_other_kind_are_not_touched(self):
        empty = cloud_project()
        Project.objects.filter(pk=empty.pk).update(data_artifacts={})
        empty = Project.objects.get(pk=empty.pk)
        with mock.patch.object(Project, "rebuild_data_artifacts") as rebuild:
            self.assertTrue(results.refresh_projection(empty))
            tier = ProjectFactory()
            self.assertFalse(tier.is_ca_model)
            self.assertTrue(results.refresh_projection(tier))
        rebuild.assert_not_called()

    def test_withheld_counts_leave_typed_ones_and_the_stored_area_alone(self):
        area = {
            "pass": 9,
            "fail": 3,
            "platforms": {
                "m365": {
                    "source": "files",
                    "pass": 5,
                    "fail": 1,
                    "checked": 6,
                    "runs": [{"run": "x"}],
                },
                "aws": {"source": "typed", "pass": 4, "fail": 2, "checked": 6},
            },
            "benchmarks": [
                {"platform": "m365", "source": "files", "pass": 5, "fail": 1, "provisional": False},
                {"platform": "aws", "source": "typed", "pass": 4, "fail": 2, "provisional": False},
            ],
        }
        kept = json.dumps(area, sort_keys=True)
        held = benchmarks.withhold_file_counts(area)
        self.assertEqual(json.dumps(area, sort_keys=True), kept)
        self.assertEqual((held["pass"], held["fail"], held["checked"]), (4, 2, 6))
        self.assertEqual(held["platforms"]["aws"], area["platforms"]["aws"])
        self.assertEqual(held["platforms"]["m365"]["runs"], [])
        self.assertEqual(held["stale_platforms"], ["Microsoft 365"])
        scoped = benchmarks.scope_cloud_config(area, {"aws"}, stale=True)
        self.assertEqual((scoped["stale_platforms"], list(scoped["platforms"])), ([], ["aws"]))
        typed_only = {"platforms": {"aws": {"source": "typed", "pass": 4}}}
        self.assertIs(benchmarks.withhold_file_counts(typed_only), typed_only)


class StoredCountsOfLegacyFilesTests(TestCase):
    """A file nobody verified, and a coverage record, counted as final before the upgrade."""

    def test_an_unverified_file_and_an_untied_record_are_read_as_they_stand_now(self):
        user = MgrFactory(password=PASSWORD)
        project = cloud_project()
        keep_aws_areas(project, AWS_AREAS[:4], user=user)
        token = results.report_model(project, "aws", AWS_RUN)["coverage_gaps"][0]["token"]
        results.record_coverage(
            project, "aws", AWS_RUN, "foundations", "networking", "Not purchased", token=token, require_token=True
        )
        compare_files(project, user)
        project = rebuilt(project)
        card = project.workbook_data["cloud_config"]["platforms"]["aws"]
        self.assertEqual((card["provisional"], card["result_warnings"]), (False, []))
        # The upgrade: comparisons recorded under the earlier rule, a record tied on its name alone.
        BenchmarkResultFile.objects.filter(project=project).update(reconciled_contract=0)
        BenchmarkCoverageNote.objects.filter(project=project).update(run_generation=None)
        stale = dict(project.data_artifacts)
        stale.pop(results.STAMP_KEY)
        Project.objects.filter(pk=project.pk).update(data_artifacts=stale)
        data = ProjectSerializer(Project.objects.get(pk=project.pk)).data
        card = data["workbook_data"]["cloud_config"]["platforms"]["aws"]
        self.assertTrue(card["provisional"])
        self.assertTrue(any("4 result file(s) are not verified" in line for line in card["result_warnings"]))
        summary = data["data_artifacts"][results.SUMMARY_KEY]["aws"]
        self.assertEqual((summary["unreconciled_files"], summary["missing_areas"]), (4, 1))
        self.assertEqual(data["workbook_data"]["cloud_config"]["provisional_platforms"], ["AWS"])
