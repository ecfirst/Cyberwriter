"""Benchmark results: what the fifth review of the template alignment work found.

* CW-TA-08: a line inside one check's Details that carries the exact title of
  a check the script did not write in that run reads as a row, and passes the
  list of checks. So a file in the scripts' own layout is never relied on as
  read: an analyst compares its rows with the script's file. The layout that
  does say where a check ends is counted records, read here.
* CW-TA-09: a decision made while a long-details file of unknown attribution
  stood for the check's details is not the check's status.
* CW-TA-15: a row's revision only goes up, so a value handed out before a
  decision was set and taken off again is not the row's value afterwards.
* CW-TA-16: a coverage record belongs to the results a tenant or account
  holds, not to the name they go by, and is written only by a request that
  saw what is held now.

Every row here is synthetic. The titles are the ones the scripts write.
"""

# Standard Libraries
import importlib
import json
import uuid
from datetime import timedelta

# Django Imports
from django.apps import apps as django_apps
from django.test import Client, SimpleTestCase
from django.utils import timezone

# Ghostwriter Libraries
from ghostwriter.factories import MgrFactory
from ghostwriter.rolodex import benchmark_catalog as catalog
from ghostwriter.rolodex import benchmark_checklists as checklists
from ghostwriter.rolodex import benchmark_results as results
from ghostwriter.rolodex import option_cards
from ghostwriter.rolodex.models_benchmarks import (
    BenchmarkCheck,
    BenchmarkCheckEvent,
    BenchmarkCoverageNote,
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
    m365_name,
    rebuilt,
    result_text,
    row,
    run_removal,
    upload,
)
from ghostwriter.rolodex.tests.test_benchmark_round2 import BenchmarkHttpCase, sheet_text
from ghostwriter.rolodex.tests.test_benchmark_round3 import RecordsHttpCase, aws_name, azure_name
from ghostwriter.rolodex.tests.test_benchmark_round4 import (
    AWS_AREAS,
    CONSENT,
    CONSENT_FILE,
    ENTRA,
    M365,
    actions,
    embedded,
    keep_aws_areas,
    of,
    rows_of,
    states,
)

MIGRATION = importlib.import_module("ghostwriter.rolodex.migrations.0117_benchmark_revisions")

ADMIN = m365_name("1AdminCenter")
ADMIN_RECORDS = ADMIN.replace(".tsv", ".jsonl")
CONTROLS = "1.1 Establish an inventory [1,2,3]"


def record(title, status, details="ok", controls=CONTROLS):
    return {
        "id": checklists.title_number(title),
        "title": title,
        "status": status,
        "details": details,
        "cis_controls": controls,
    }


def records_text(records, *, area="1AdminCenter", run=TENANT, count=None, drop=(), **header):
    """A file of counted records as a script would write it, for the Microsoft 365 benchmark."""

    head = {
        results.RECORDS_MARKER: 1,
        "platform": "m365",
        "benchmark": "M365_CIS_Benchmark",
        "area": area,
        "run": run,
        "source": "script",
        "checks": len(records) if count is None else count,
    }
    head.update(header)
    for key in drop:
        head.pop(key)
    return "\n".join([json.dumps(head)] + [json.dumps(entry) for entry in records]) + "\n"


def match_of(name, platform="m365"):
    return catalog.match_file(catalog.get_platform(platform), name)


def reviewers_file():
    """The file of the review, byte for byte: two checks, and a line in the first one's details."""

    line = f'intro "x"\t"y"\n{M365["1.1.2"]}\tCompliant\t"embedded'
    return result_text(
        row(M365["1.1.1"], "Not-Compliant", line, "control"),
        row(M365["1.1.3"], "Not-Compliant", "real"),
    )


# --- CW-TA-08: the scripts' own layout ---------------------------------------


class ScriptLayoutTests(RecordsHttpCase):
    """A file in the scripts' layout that reads cleanly proves nothing about its rows."""

    def store(self, text=None):
        return keep(self.project, "m365", ADMIN, text or reviewers_file(), self.user)

    def summary(self):
        return results.summary(self.project)["m365"]

    def listed(self, **params):
        return self.http.get(self.url("checks"), dict({"state": "all"}, **params)).json()

    def review(self, check, status, note="Compared with the script's file", client=None, **more):
        entry = {"check": check.pk, "status": status, "note": note, "evidence": results.check_token(check)}
        entry.update(more)
        return (client or self.http).post(
            self.url("reviews"), json.dumps({"reviews": [entry]}), content_type="application/json"
        )

    def reconcile(self, stored, rows, **more):
        body = dict({"file": stored.pk, "note": "Opened the script's file beside this one.", "rows": rows}, **more)
        return self.record({"reconcile": body}, platform="m365")

    def test_the_reviewers_file_passes_every_check_of_the_reader_and_of_the_list(self):
        parsed = results.parse_result_file(reviewers_file().encode("utf-8"))
        state = results.apply_checklist(parsed, "m365", "foundations", "1admincenter")
        self.assertEqual((state, parsed.notes), ("listed", {}))
        self.assertEqual(
            [(check["item_number"], check["script_status"], check["boundary_doubt"]) for check in parsed.checks],
            [("1.1.1", "Not-Compliant", False), ("1.1.2", "Compliant", False), ("1.1.3", "Not-Compliant", False)],
        )

    def test_it_is_not_a_trusted_third_check_or_a_clean_source(self):
        stored = self.store()
        self.assertEqual((stored.list_state, stored.parse_notes, stored.source_format), ("listed", {}, ""))
        self.assertTrue(results.needs_record(stored))
        self.assertFalse(results.file_settled(stored))
        held = self.summary()
        # The row is counted as it was read, and the counts say they are not final.
        self.assertEqual((held["compliant"], held["not_compliant"]), (1, 2))
        self.assertEqual((held["unreconciled_files"], held["provisional"]), (1, True))
        self.assertEqual(states(self.project, "m365", TENANT)["source"], "unreconciled")
        preview = self.preview("m365")
        self.assertEqual((preview["complete"], preview["provisional"]), (False, True))
        self.assertTrue(any(line.startswith("PROVISIONAL: 1 result file(s)") for line in preview["coverage"]))
        cells = self.cells("m365")
        self.assertTrue(any(cell.startswith("Status: DRAFT") for cell in cells))
        self.assertIn(
            "Result files: Not verified: 1 result file(s) not compared with the script's file; their counts are "
            "provisional",
            cells,
        )
        self.assertNotIn("Status: FINAL", cells)
        project = rebuilt(self.project)
        area = project.workbook_data["cloud_config"]
        card = area["platforms"]["m365"]
        self.assertEqual((card["pass"], card["fail"], card["provisional"]), (1, 2, True))
        self.assertIn("Microsoft 365", area["provisional_platforms"])
        self.assertTrue(any("1 result file(s) are not verified" in line for line in card["result_warnings"]))
        self.assertTrue(next(entry for entry in area["benchmarks"] if entry["platform"] == "m365")["provisional"])
        missing = option_cards.missing_benchmark_evidence(project.data_artifacts, {"cloud.m365"})
        self.assertTrue(any("1 result file(s) not compared with the script's file" in line for line in missing))

    def test_the_row_that_is_no_check_is_set_aside_and_the_file_is_still_not_verified(self):
        stored = self.store()
        files = self.listed()["files"]
        self.assertEqual(len(files), 1)
        self.assertEqual(
            [(entry["number"], entry["status"], entry["set_aside"]) for entry in files[0]["rows"]],
            [("1.1.1", "Not-Compliant", False), ("1.1.2", "Compliant", False), ("1.1.3", "Not-Compliant", False)],
        )
        shown = {check["item_number"]: check for check in self.listed()["checks"]}
        self.assertEqual(
            {number: check["can_set_aside"] for number, check in shown.items()}, dict.fromkeys(shown, True)
        )
        # The script's file holds two checks. Three rows are kept: no record says the two agree.
        refused = self.reconcile(stored, 2)
        self.assertEqual(refused.status_code, 400)
        self.assertIn("3 row(s) are kept here as checks", refused.json()["error"])
        phantom = of(self.project, "1.1.2")
        self.assertEqual((phantom.script_status, phantom.reviewable), ("Compliant", False))
        self.assertEqual(self.review(phantom, "Not-Compliant").status_code, 400)
        self.assertEqual(self.review(phantom, "Not a check", "A line of 1.1.1's details").status_code, 200)
        self.assertEqual(self.reconcile(stored, 3).status_code, 400)
        # The count agrees now, and the two rows left are the script's two checks. The first of
        # them is still kept without the text that was set aside: nothing is recorded
        # (test_benchmark_round6 puts the file right with a corrected one).
        refused = self.reconcile(stored, 2)
        self.assertEqual(refused.status_code, 400)
        self.assertIn("1 row(s) of this file are set aside as text of another check", refused.json()["error"])
        held = self.summary()
        self.assertEqual((held["compliant"], held["not_compliant"], held["provisional"]), (0, 2, True))
        self.assertEqual(states(self.project, "m365", TENANT)["source"], "unreconciled")
        self.assertEqual(actions(self.project, "reconciled"), [])
        self.assertIn("[Set aside as text of another check", actions(self.project, "set")[-1].note)
        card = rebuilt(self.project).workbook_data["cloud_config"]["platforms"]["m365"]
        self.assertEqual((card["pass"], card["fail"], card["provisional"]), (0, 2, True))

    def test_a_count_that_agrees_is_not_a_comparison(self):
        stored = self.store()
        for compared in (None, False, "yes", 1):
            with self.subTest(compared=compared):
                answer = self.reconcile(stored, 3, compared=compared)
                self.assertEqual(answer.status_code, 400)
                self.assertIn("A count that agrees does not say which rows they are", answer.json()["error"])
        with self.assertRaises(results.ResultFileError):
            results.reconcile_file(self.project, "m365", stored.pk, "Counted", rows=3, user=self.user)
        self.assertIsNone(BenchmarkResultFile.objects.get(pk=stored.pk).reconciled_at)
        self.assertEqual(actions(self.project, "reconciled"), [])

    def test_a_comparison_sent_from_a_page_loaded_before_a_row_changed_is_refused(self):
        stored = self.store()
        (shown,) = self.listed()["files"]
        body = {"file": stored.pk, "note": "Compared", "rows": 3, "compared": True, "contract": 2}
        # No value at all, and the value of a page loaded before someone set a row aside.
        self.assertEqual(self.record({"reconcile": body}, "m365", as_sent=True).status_code, 409)
        other = Client()
        self.assertTrue(other.login(username=MgrFactory(password=PASSWORD).username, password=PASSWORD))
        aside = self.review(of(self.project, "1.1.2"), "Not a check", "Written twice", other, separate=True)
        self.assertEqual(aside.status_code, 200)
        stale = self.record({"reconcile": dict(body, token=shown["token"])}, "m365", as_sent=True)
        self.assertEqual(stale.status_code, 409)
        self.assertNotIn("workbook_data", stale.json())
        self.assertIsNone(BenchmarkResultFile.objects.get(pk=stored.pk).reconciled_at)
        self.assertEqual(actions(self.project, "reconciled"), [])
        # Loaded again, the page shows two rows kept, and the comparison is of those.
        (shown,) = self.listed()["files"]
        fresh = self.record({"reconcile": dict(body, rows=2, token=shown["token"])}, "m365", as_sent=True)
        self.assertEqual(fresh.status_code, 200, fresh.content)
        # Taking the record back is bound the same way.
        taken = {"file": stored.pk, "reset": True, "token": shown["token"]}
        self.assertEqual(self.record({"reconcile": taken}, "m365", as_sent=True).status_code, 409)
        self.assertIsNotNone(BenchmarkResultFile.objects.get(pk=stored.pk).reconciled_at)

    def test_setting_a_row_aside_after_the_comparison_takes_the_record_back(self):
        stored = self.store()
        self.assertEqual(self.reconcile(stored, 3).status_code, 200)
        self.assertEqual(self.review(of(self.project, "1.1.2"), "Not a check", "Not a row").status_code, 200)
        self.assertIsNone(BenchmarkResultFile.objects.get(pk=stored.pk).reconciled_at)
        self.assertTrue(self.summary()["provisional"])
        self.assertIn("[The record was taken back:", actions(self.project, "reconciled")[-1].note)

    def test_a_title_of_another_area_is_not_taken_for_this_files_check(self):
        text = result_text(
            row(M365["1.1.1"], "Compliant", embedded(M365["5.1.2.1"])), row(M365["1.1.3"], "Compliant", "ok")
        )
        stored = self.store(text)
        self.assertEqual((stored.list_state, stored.parse_notes.get("other_area_checks")), ("differs", 1))
        entra = of(self.project, "5.1.2.1")
        self.assertEqual(
            (entra.list_doubt, entra.final_status, entra.status_as_read), ("other area", "Unknown", "Compliant")
        )
        # The row before it is held with it: its details end wherever that row begins.
        self.assertEqual(of(self.project, "1.1.1").final_status, "Unknown")
        self.assertEqual(of(self.project, "1.1.3").final_status, "Compliant")
        self.assertTrue(any("another area of the benchmark" in line for line in results.file_note_lines(stored)))
        refused = self.reconcile(stored, 3)
        self.assertEqual(refused.status_code, 400)
        self.assertIn("neither been decided nor set aside", refused.json()["error"])

    def test_details_of_many_lines_and_a_run_that_skipped_checks_are_kept_as_written(self):
        details = "Policy: default\n\tsetting one = on\n\tsetting two = off\n\nSee the portal."
        stored = self.store(result_text(row(M365["1.1.1"], "Compliant", details), row(M365["1.3.1"], "N/A", "")))
        self.assertEqual((stored.row_count, stored.list_state, stored.parse_notes), (2, "listed", {}))
        self.assertEqual(of(self.project, "1.1.1").details, details)
        # Thirteen checks of the area are not in the file: a run writes what its switches ask for.
        self.assertEqual(self.reconcile(stored, 2).status_code, 200)
        self.assertEqual(states(self.project, "m365", TENANT)["source"], "reconciled")

    def test_a_benchmark_with_no_list_and_a_file_stored_before_lists_stay_unverified(self):
        gcp = cloud_project(providers={"gcp": True})
        name = "Example--1234567--2026-12-01--GCP_CIS_Benchmark-IAM.csv"
        stored = keep(gcp, "gcp", name, result_text(row("1.1 Ensure a thing", "Compliant", "ok")), self.user)
        self.assertEqual((stored.list_state, results.file_settled(stored)), ("none", False))
        self.assertTrue(results.summary(gcp)["gcp"]["provisional"])
        old = self.store()
        BenchmarkResultFile.objects.filter(pk=old.pk).update(list_state="")
        old.refresh_from_db()
        self.assertEqual(self.reconcile(old, 3).status_code, 400)
        self.assertFalse(results.file_settled(old))
        held = self.summary()
        self.assertEqual((held["unchecked_files"], held["provisional"]), (1, True))


# --- CW-TA-08: counted records ------------------------------------------------


class CountedRecordsReaderTests(SimpleTestCase):
    """The layout that says where each check ends, and everything that refuses a file in it."""

    RECORDS = [record(M365["1.1.1"], "Not-Compliant", "5 admins\n\tsynced: 2"), record(M365["1.1.3"], "Compliant")]

    def parse(self, text, name=ADMIN_RECORDS):
        raw = text if isinstance(text, bytes) else text.encode("utf-8")
        return results.parse_upload(raw, name, match_of(name))

    def test_every_record_is_a_check_and_nothing_else_is(self):
        # The line that reads as a row in the scripts' layout is text of the details here.
        line = f'intro "x"\t"y"\n{M365["1.1.2"]}\tCompliant\t"embedded'
        parsed = self.parse(
            records_text([record(M365["1.1.1"], "Not-Compliant", line), record(M365["1.1.3"], "Not-Compliant")])
        )
        self.assertEqual((parsed.source_format, parsed.notes, parsed.corrected_from), ("records", {}, ""))
        self.assertEqual(
            [(check["item_number"], check["script_status"], check["boundary_doubt"]) for check in parsed.checks],
            [("1.1.1", "Not-Compliant", False), ("1.1.3", "Not-Compliant", False)],
        )
        self.assertEqual(parsed.checks[0]["details"], line)
        self.assertEqual(results.apply_checklist(parsed, "m365", "foundations", "1admincenter"), "listed")
        self.assertEqual(parsed.checks[0]["level"], "L1")
        self.assertEqual(len(parsed.checks[0]["evidence_sha256"]), 64)

    def test_a_byte_order_mark_windows_line_ends_and_a_producer_are_read(self):
        text = records_text(self.RECORDS, producer="m365_cis_benchmark.ps1  2026.12", benchmark_version="7.0.0")
        parsed = self.parse(("\ufeff" + text.replace("\n", "\r\n")).encode("utf-8"))
        self.assertEqual((len(parsed.checks), parsed.producer), (2, "m365_cis_benchmark.ps1 2026.12"))
        self.assertEqual(parsed.checks[0]["details"], "5 admins\n\tsynced: 2")

    def test_what_refuses_the_whole_file(self):
        good = self.RECORDS
        twice = [good[0], dict(good[1], id="1.1.1", title=M365["1.1.1"])]
        cases = {
            "fewer records than counted": records_text(good, count=3),
            "more records than counted": records_text(good, count=1),
            "no record": records_text([]),
            "a count that is not a number": records_text(good, count="2"),
            "a count that is true": records_text(good, count=True),
            "a repeated id": records_text(twice),
            "a field too many": records_text([dict(good[0], note="x"), good[1]]),
            "a field too few": records_text([{k: v for k, v in good[0].items() if k != "cis_controls"}, good[1]]),
            "a status the scripts do not write": records_text([dict(good[0], status="Unknwon"), good[1]]),
            "a status in another case": records_text([dict(good[0], status="compliant"), good[1]]),
            "an id that is no number": records_text([dict(good[0], id="1.1.x"), good[1]]),
            "a title that does not open with the id": records_text([dict(good[0], id="1.1.2"), good[1]]),
            "a title of two lines": records_text([dict(good[0], title=M365["1.1.1"] + "\nmore"), good[1]]),
            "details that are not text": records_text([dict(good[0], details=["a"]), good[1]]),
            "a NUL": records_text([dict(good[0], details="a\x00b"), good[1]]),
            "a lone surrogate": records_text([dict(good[0], details="a\ud800b"), good[1]]),
            "a preview run": records_text([dict(good[0], details="Information available with full report"), good[1]]),
            "an empty line between records": records_text(good).replace("\n", "\n\n", 1),
            "a line that is not JSON": records_text(good) + "not json\n",
            "a line that is a list": records_text(good, count=3) + "[1]\n",
            "a field named twice": records_text(good).replace('"status":', '"id": "9.9", "status":', 1),
            "another version of the layout": records_text(good, **{results.RECORDS_MARKER: 2}),
            "no marker": records_text(good, drop=(results.RECORDS_MARKER,)),
            "no source": records_text(good, drop=("source",)),
            "a source that is neither": records_text(good, source="analyst"),
            "a header field too many": records_text(good, signed="yes"),
            "another platform": records_text(good, platform="azure"),
            "another benchmark": records_text(good, benchmark="Azure_CIS_Benchmark"),
            "another area than the name's": records_text(good, area="5Entra"),
            "another tenant than the name's": records_text(good, run="other.test"),
            "a correction that names no file": records_text(good, source="correction"),
            "a correction that names no digest": records_text(good, source="correction", corrected_from="abc"),
            "a script's file that names a corrected one": records_text(good, corrected_from="a" * 64),
            "a version that is not text": records_text(good, benchmark_version=7),
            "the scripts' own layout under this name": result_text(row(M365["1.1.1"], "Compliant", "ok")),
            "not UTF-8": records_text(good).encode("utf-16"),
            "nothing": "",
        }
        for case, text in cases.items():
            with self.subTest(case=case):
                with self.assertRaises(results.ResultFileError) as raised:
                    self.parse(text)
                # A refusal names a line, never the line's text.
                self.assertNotIn("5 admins", str(raised.exception))

    def test_another_version_of_the_benchmark_is_noted_not_refused(self):
        parsed = self.parse(records_text(self.RECORDS, benchmark_version="7.1.0"))
        self.assertEqual(parsed.notes, {"version_differs": 1})
        self.assertTrue(any("another version of the benchmark" in line for line in parsed.warnings))

    def test_the_name_says_which_layout_a_file_is_in(self):
        self.assertEqual(match_of(ADMIN_RECORDS), match_of(ADMIN))
        with self.assertRaises(results.ResultFileError):
            self.parse(records_text(self.RECORDS), name=ADMIN)
        with self.assertRaises(catalog.UnknownResultFile):
            match_of(ADMIN.replace(".tsv", ".json"))

    def test_every_area_holds_one_section_and_every_listed_check_has_an_area(self):
        for platform in catalog.PLATFORMS.values():
            for benchmark in platform.benchmarks:
                sections = [area.section for area in benchmark.areas]
                self.assertEqual(len(set(sections)), len(sections), benchmark.name)
                self.assertTrue(all(section.isdigit() for section in sections), benchmark.name)
                for number in results.known_checks(platform.key, benchmark.key) or {}:
                    self.assertIn(number.split(".")[0], sections, (benchmark.name, number))


class CountedRecordsTests(RecordsHttpCase):
    """A script's counted records are relied on as read. A person's correction is not, until compared."""

    GOOD = [record(M365["1.1.1"], "Not-Compliant", "5 admins"), record(M365["1.1.3"], "Unknown", "Evidence needed")]

    def summary(self):
        return results.summary(self.project)["m365"]

    def listed(self):
        return self.http.get(self.url("checks"), {"state": "all"}).json()

    def test_a_scripts_file_needs_nobody(self):
        answer = self.send(upload(ADMIN_RECORDS, records_text(self.GOOD, producer="m365_cis_benchmark.ps1")))
        self.assertEqual(answer.status_code, 200, answer.content)
        (kept,) = answer.json()["accepted"]
        self.assertEqual((kept["checks"], kept["notes"]), (2, []))
        stored = BenchmarkResultFile.objects.get(project=self.project, platform="m365")
        self.assertEqual(
            (stored.source_format, stored.list_state, stored.producer), ("records", "listed", "m365_cis_benchmark.ps1")
        )
        self.assertFalse(results.needs_record(stored))
        self.assertTrue(results.file_settled(stored))
        held = self.summary()
        self.assertEqual((held["not_compliant"], held["unreconciled_files"], held["provisional"]), (1, 0, False))
        self.assertEqual(states(self.project, "m365", TENANT)["source"], "clean")
        self.assertEqual(self.listed()["files"], [])
        self.assertIn(
            "Result files: Every result file is counted records, each row a check the benchmark's script writes",
            self.cells("m365"),
        )
        # Nothing to record, and no row of it is anything but the record its script wrote.
        body = {"file": stored.pk, "note": "Compared", "rows": 2}
        self.assertEqual(self.record({"reconcile": body}, "m365").status_code, 400)
        decided = of(self.project, "1.1.1")
        self.assertFalse(results.can_set_aside(decided))
        entry = {"check": decided.pk, "status": "Not a check", "note": "x", "evidence": results.check_token(decided)}
        refused = self.http.post(
            self.url("reviews"), json.dumps({"reviews": [entry]}), content_type="application/json"
        )
        self.assertEqual(refused.status_code, 400)

    def test_a_refused_file_keeps_nothing(self):
        answer = self.send(upload(ADMIN_RECORDS, records_text(self.GOOD, count=5)))
        self.assertEqual(answer.status_code, 400)
        (refused,) = answer.json()["refused"]
        self.assertIn("The header counts 5 check(s) and 2 record(s) follow it", refused["reason"])
        self.assertFalse(BenchmarkResultFile.objects.filter(project=self.project).exists())

    def test_a_row_that_is_on_no_list_is_still_held(self):
        made_up = "1.1.9 (L1) Ensure a setting that no benchmark asks for is configured"
        text = records_text([self.GOOD[0], record(made_up, "Compliant")])
        stored = keep(self.project, "m365", ADMIN_RECORDS, text, self.user)
        self.assertEqual((stored.list_state, results.file_settled(stored)), ("differs", False))
        row_held = of(self.project, "1.1.9")
        self.assertEqual((row_held.final_status, row_held.list_doubt), ("Unknown", "unlisted"))
        self.assertTrue(results.can_set_aside(row_held))
        self.assertTrue(self.summary()["provisional"])

    def test_sent_in_both_layouts_the_counted_records_are_the_ones_kept(self):
        answer = self.send(
            upload(ADMIN, reviewers_file()), upload(ADMIN_RECORDS, records_text(self.GOOD)), upload(ENTRA, ENTRA_TEXT)
        )
        self.assertEqual(answer.status_code, 200, answer.content)
        self.assertEqual([entry["file"] for entry in answer.json()["skipped"]], [ADMIN])
        formats = dict(BenchmarkResultFile.objects.filter(project=self.project).values_list("area", "source_format"))
        self.assertEqual(formats, {"1admincenter": "records", "5entra": ""})
        self.assertEqual(BenchmarkCheck.objects.filter(result_file__area="1admincenter").count(), 2)

    def test_the_script_layout_file_is_replaced_and_an_unchanged_rows_decision_comes_along(self):
        keep(
            self.project,
            "m365",
            ADMIN,
            result_text(
                row(M365["1.1.1"], "Not-Compliant", "5 admins", CONTROLS),
                row(M365["1.1.3"], "Unknown", "Evidence needed", CONTROLS),
            ),
            self.user,
        )
        results.apply_reviews(
            self.project, "m365", [{"check": of(self.project, "1.1.3").pk, "status": "N/A", "note": "No tenant"}]
        )
        stored = keep(self.project, "m365", ADMIN_RECORDS, records_text(self.GOOD), self.user)
        self.assertEqual((stored.carry["carried"], stored.source_format), (1, "records"))
        self.assertEqual(of(self.project, "1.1.3").final_status, "N/A")
        self.assertEqual(BenchmarkResultFile.objects.filter(project=self.project).count(), 1)
        self.assertTrue(results.file_settled(stored))


ENTRA_TEXT = result_text(row(M365["5.1.2.1"], "Compliant", "Disabled"))


class CorrectionTests(RecordsHttpCase):
    """Rows that setting one aside does not mend are put right in a file of counted records, by a person."""

    def setUp(self):
        super().setUp()
        self.original = keep(self.project, "m365", ADMIN, reviewers_file(), self.user)

    def download(self, stored=None, client=None, **params):
        params.setdefault("file", (stored or self.original).pk)
        return (client or self.http).get(self.url("file_records"), params)

    def corrected(self, text, found=""):
        """What the analyst makes of the download: the line back in 1.1.1's details, two records."""

        head, first, *_phantom, last = [json.loads(line) for line in text.splitlines()]
        first["details"] = f'intro "x"\t"y"\n{M365["1.1.2"]}\tCompliant\t"embedded{found}'
        head["checks"] = 2
        return "\n".join(json.dumps(entry) for entry in (head, first, last)) + "\n"

    def test_the_download_is_the_rows_as_read_and_says_it_is_a_correction(self):
        answer = self.download()
        self.assertEqual(answer.status_code, 200)
        self.assertIn(ADMIN_RECORDS, answer["Content-Disposition"])
        self.assertEqual(answer["X-Content-Type-Options"], "nosniff")
        head, *rows = [json.loads(line) for line in answer.content.decode("utf-8").splitlines()]
        self.assertEqual(
            (head["source"], head["corrected_from"], head["checks"]), ("correction", self.original.sha256, 3)
        )
        self.assertEqual([entry["id"] for entry in rows], ["1.1.1", "1.1.2", "1.1.3"])
        self.assertEqual(set(rows[0]), {"id", "title", "status", "details", "cis_controls"})

    def test_it_is_given_only_to_someone_who_may_change_the_project(self):
        stranger = Client()
        self.assertTrue(stranger.login(username=self.outsider.username, password=PASSWORD))
        self.assertEqual(self.download(client=stranger).status_code, 403)
        self.assertIn(self.download(client=Client()).status_code, (302, 403))
        other = cloud_project()
        theirs = keep(other, "m365", ADMIN, reviewers_file(), self.user)
        self.assertEqual(self.download(theirs).status_code, 404)
        for bad in ("", "x", "0", "-1", str(10**30)):
            self.assertEqual(self.download(file=bad).status_code, 404, bad)

    def test_uploaded_unchanged_it_is_not_a_way_around_the_comparison(self):
        text = self.download().content.decode("utf-8")
        stored = keep(self.project, "m365", ADMIN_RECORDS, text, self.user)
        self.assertEqual((stored.source_format, stored.corrected_from), ("records", self.original.sha256))
        self.assertTrue(results.needs_record(stored))
        self.assertFalse(results.file_settled(stored))
        held = results.summary(self.project)["m365"]
        self.assertEqual((held["compliant"], held["provisional"]), (1, True))
        self.assertTrue(any("written by a person as a correction" in line for line in results.file_note_lines(stored)))

    def test_the_corrected_file_takes_the_originals_place_and_is_compared(self):
        same = self.corrected(self.download().content.decode("utf-8"))
        answer = self.send(upload(ADMIN_RECORDS, same))
        self.assertEqual(answer.status_code, 200, answer.content)
        stored = BenchmarkResultFile.objects.get(project=self.project, platform="m365")
        self.assertEqual((stored.row_count, stored.corrected_from), (2, self.original.sha256))
        (event,) = actions(self.project, "correction")
        self.assertIn(f"a correction of the file with sha256 {self.original.sha256}", event.note)
        self.assertEqual((event.by, event.file_sha256), (self.user.username, stored.sha256))
        held = results.summary(self.project)["m365"]
        self.assertEqual((held["compliant"], held["not_compliant"], held["provisional"]), (0, 2, True))
        self.assertEqual(states(self.project, "m365", TENANT)["source"], "unreconciled")
        body = {"file": stored.pk, "note": "Held against the script's file: two checks.", "rows": 2}
        self.assertEqual(self.record({"reconcile": body}, "m365").status_code, 200)
        self.assertEqual(states(self.project, "m365", TENANT)["source"], "reconciled")
        self.assertFalse(results.summary(self.project)["m365"]["provisional"])
        # The same correction again keeps the record; a later version of it is compared again.
        held = keep(self.project, "m365", ADMIN_RECORDS, same, self.user)
        self.assertIsNotNone(held.reconciled_at)
        text = self.download(held).content.decode("utf-8")
        self.assertEqual(json.loads(text.splitlines()[0])["corrected_from"], self.original.sha256)
        again = keep(self.project, "m365", ADMIN_RECORDS, self.corrected(text, " and one more line"), self.user)
        self.assertIsNone(again.reconciled_at)
        self.assertEqual(again.corrected_from, self.original.sha256)
        self.assertEqual(len(actions(self.project, "correction")), 3)

    def test_a_correction_of_some_other_file_is_refused(self):
        right = self.corrected(self.download().content.decode("utf-8"))
        text = right.replace(self.original.sha256, "b" * 64)
        answer = self.send(upload(ADMIN_RECORDS, text))
        self.assertEqual(answer.status_code, 400)
        self.assertIn("corrects a result file that is not the one held", answer.json()["refused"][0]["reason"])
        held = BenchmarkResultFile.objects.get(project=self.project, platform="m365")
        self.assertEqual((held.pk, held.sha256), (self.original.pk, self.original.sha256))
        self.assertEqual(actions(self.project, "correction"), [])
        # Nor is one kept where no file is held to correct.
        results.remove_result_files(self.project, "m365", run=TENANT, user=self.user)
        with self.assertRaises(results.ResultFileError):
            keep(self.project, "m365", ADMIN_RECORDS, right, self.user)


# --- CW-TA-09 ----------------------------------------------------------------


class HeldDecisionTests(BenchmarkHttpCase):
    """A decision made while a file of unknown attribution stood for the check's details."""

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
        self.decided_at = timezone.now() - timedelta(days=30)
        self.seed()

    def seed(self, status="Compliant", note="Approved apps only", logged=None):
        """As an earlier version left it: a file with no digest, and a decision in effect on the check."""

        check = self.consent()
        BenchmarkCheck.objects.filter(pk=check.pk).update(
            external_sha256="",
            external_file_name=CONSENT_FILE,
            review_status=status,
            review_note=note,
            reviewed_by="earlier.analyst",
            reviewed_at=self.decided_at,
            review_without_details=False,
            prior_status="",
            prior_note="",
        )
        BenchmarkCheckEvent.objects.create(
            project=self.project,
            platform="m365",
            benchmark="foundations",
            area="5entra",
            run=TENANT,
            item_number=check.item_number,
            item=check.item,
            action="set",
            from_status="Unknown",
            to_status=status,
            note=logged or note,
            by="earlier.analyst",
            file_sha256=check.result_file.sha256,
            position=check.position,
        )

    def consent(self):
        return of(self.project, "5.1.5.1")

    def attach(self, text, name="evidence.txt"):
        return self.send(upload(name, text), check=str(self.consent().pk))

    def review(self, **more):
        check = self.consent()
        entry = dict({"check": check.pk, "status": "Compliant", "note": "Approved apps only"}, **more)
        entry.setdefault("evidence", results.check_token(check))
        return self.http.post(self.url("reviews"), json.dumps({"reviews": [entry]}), content_type="application/json")

    def summary(self):
        return results.summary(self.project)["m365"]

    def migrate(self):
        MIGRATION.hold_unattributed_decisions(django_apps, None)

    def test_it_is_not_the_checks_status_anywhere_a_status_is_read(self):
        check = self.consent()
        self.assertEqual(
            (check.review_status, check.decision_untrusted, check.final_status), ("Compliant", True, "Unknown")
        )
        held = self.summary()
        self.assertEqual((held["compliant"], held["unknown"], held["unresolved"]), (1, 1, 1))
        self.assertEqual(held["external_unverified"], 1)
        model = results.report_model(self.project, "m365", TENANT)
        self.assertEqual((model["unresolved"], model["states"]["checks"]["ok"]), (1, False))
        (tab,) = model["benchmarks"][0]["areas"]
        consent = next(entry for entry in tab["rows"] if entry["item"] == CONSENT)
        self.assertEqual((consent["status"], consent["reviewed"]), ("Unknown", False))
        self.assertNotIn("Assessor note", consent["details"])
        card = rebuilt(self.project).workbook_data["cloud_config"]["platforms"]["m365"]
        self.assertEqual((card["pass"], card["not_assessed"], card["unresolved"]), (1, 1, 1))
        listed = self.http.get(self.url("checks"), {"state": "all"}).json()["checks"]
        shown = next(entry for entry in listed if entry["item_number"] == "5.1.5.1")
        self.assertEqual((shown["decision_untrusted"], shown["final_status"]), (True, "Unknown"))
        # It is among the checks still to decide, with the decision shown as held.
        counts = self.http.get(self.url("checks"), {"state": "unresolved"}).json()
        self.assertEqual((counts["counts"]["unresolved"], counts["counts"]["resolved"]), (1, 0))
        self.assertEqual([entry["item_number"] for entry in counts["checks"]], ["5.1.5.1"])

    def test_the_migration_keeps_it_beside_the_check_as_an_earlier_decision(self):
        before = self.consent()
        self.migrate()
        check = self.consent()
        self.assertEqual(
            (check.review_status, check.review_note, check.reviewed_by, check.reviewed_at), ("", "", "", None)
        )
        self.assertEqual(
            (check.prior_status, check.prior_note, check.prior_by, check.prior_at),
            ("Compliant", "Approved apps only", "earlier.analyst", self.decided_at),
        )
        self.assertEqual(check.revision, before.revision + 1)
        self.assertEqual(
            (check.external_usable, check.external_sha256, check.external_details), (True, "", "app one\n")
        )
        event = actions(self.project, "invalidated")[-1]
        self.assertEqual((event.from_status, event.to_status, event.by), ("Compliant", "Unknown", ""))
        self.assertIn("Approved apps only", event.note)
        self.assertIn("whose file it is was never recorded", event.note)
        self.assertEqual((event.file_sha256, event.position), (check.result_file.sha256, check.position))
        # Run again, there is nothing left for it to do.
        events = len(actions(self.project))
        self.migrate()
        self.assertEqual((len(actions(self.project)), self.consent().revision), (events, check.revision))
        self.assertEqual(self.summary()["unresolved"], 1)

    def test_the_migration_leaves_what_it_is_not_about(self):
        other = of(self.project, "5.1.2.1")
        # A decision said to be made without the file, a file tied to its check, and a file nobody uses.
        self.seed(status="N/A", note="No apps", logged=f"No apps\n{results.WITHOUT_DETAILS_NOTE}")
        BenchmarkCheck.objects.filter(pk=other.pk).update(external_usable=True, external_details="left over")
        self.migrate()
        check = self.consent()
        self.assertEqual((check.review_status, check.review_without_details, check.prior_status), ("N/A", True, ""))
        self.assertEqual((check.decision_untrusted, check.final_status), (False, "N/A"))
        self.assertEqual(of(self.project, "5.1.2.1").final_status, "Compliant")
        self.assertEqual(actions(self.project, "invalidated"), [])
        self.assertEqual(self.summary()["na"], 1)
        self.seed()
        BenchmarkCheck.objects.filter(pk=check.pk).update(external_sha256=results.text_digest("app one\n"))
        self.migrate()
        self.assertEqual((self.consent().review_status, self.consent().final_status), ("Compliant", "Compliant"))

    def test_the_same_bytes_again_do_not_make_it_the_status(self):
        text = result_text(
            row(M365["5.1.2.1"], "Compliant", "Disabled"), row(CONSENT, "Unknown", "See external results")
        )
        again = keep(self.project, "m365", ENTRA, text, self.user)
        self.assertEqual((again.carry["carried"], again.carry["held"]), (0, 1))
        check = self.consent()
        self.assertEqual(
            (check.review_status, check.prior_status, check.prior_by), ("", "Compliant", "earlier.analyst")
        )
        # The file came along with the same bytes, and is no more this check's than it was.
        self.assertEqual((check.external_usable, check.external_sha256), (True, ""))
        event = actions(self.project, "not carried")[-1]
        self.assertIn("whose file it is was never recorded", event.note)
        self.assertEqual(self.summary()["unresolved"], 1)

    def test_attached_again_with_the_same_text_it_is_decided_again(self):
        self.migrate()
        answer = self.attach("app one\n")
        self.assertEqual(answer.status_code, 200, answer.content)
        check = self.consent()
        self.assertEqual(
            (check.review_status, check.prior_status, check.prior_note), ("", "Compliant", "Approved apps only")
        )
        self.assertEqual(check.external_sha256, results.text_digest("app one\n"))
        self.assertEqual(self.summary()["external_unverified"], 0)
        self.assertEqual(self.review().status_code, 200)
        check = self.consent()
        self.assertEqual(
            (check.final_status, check.prior_status, check.review_without_details), ("Compliant", "", False)
        )
        self.assertEqual(self.summary()["compliant"], 2)

    def test_attached_again_before_any_migration_the_decision_is_taken_off_and_kept(self):
        self.assertEqual(self.attach("app one\n").status_code, 200)
        check = self.consent()
        self.assertEqual(
            (check.review_status, check.prior_status, check.prior_by), ("", "Compliant", "earlier.analyst")
        )
        self.assertIn("attached to it again", actions(self.project, "invalidated")[-1].note)

    def test_made_expressly_without_the_file_it_stands_and_comes_along(self):
        # The same status and note, now said to rest on other evidence: that is a change, and it is saved.
        self.assertEqual(self.review().status_code, 400)
        answer = self.review(without_details=True)
        self.assertEqual(answer.status_code, 200, answer.content)
        self.assertEqual(answer.json()["saved"], 1)
        check = self.consent()
        self.assertEqual(
            (check.review_without_details, check.decision_untrusted, check.final_status), (True, False, "Compliant")
        )
        self.assertEqual(check.reviewed_by, self.user.username)
        self.assertIn(results.WITHOUT_DETAILS_NOTE, actions(self.project, "changed")[-1].note)
        self.assertEqual(self.summary()["compliant"], 2)
        text = result_text(
            row(M365["5.1.2.1"], "Compliant", "Disabled"), row(CONSENT, "Unknown", "See external results")
        )
        again = keep(self.project, "m365", ENTRA, text, self.user)
        self.assertEqual(again.carry["carried"], 1)
        self.assertEqual((self.consent().final_status, self.consent().review_without_details), ("Compliant", True))
        # Taking it off clears what was said about it too.
        self.assertEqual(self.review(reset=True).status_code, 200)
        self.assertFalse(self.consent().review_without_details)


# --- CW-TA-15 ----------------------------------------------------------------


class RowRevisionTests(BenchmarkHttpCase):
    """A value handed out for a row is never the row's value again once the row has changed."""

    def setUp(self):
        super().setUp()
        keep(
            self.project,
            "m365",
            ADMIN,
            result_text(row(M365["1.2.1"], "Unknown", "Evidence needed"), row(M365["1.3.1"], "Manual", "Look")),
            self.user,
        )
        self.other = Client()
        self.assertTrue(self.other.login(username=MgrFactory(password=PASSWORD).username, password=PASSWORD))

    def check(self, number="1.2.1"):
        return of(self.project, number)

    def shown(self, client=None, number="1.2.1"):
        listed = (client or self.http).get(self.url("checks"), {"state": "all"}).json()["checks"]
        return next(entry for entry in listed if entry["item_number"] == number)

    def post(self, *entries, client=None):
        return (client or self.http).post(
            self.url("reviews"), json.dumps({"reviews": list(entries)}), content_type="application/json"
        )

    def snapshot(self):
        check = self.check()
        return (
            check.review_status,
            check.review_note,
            check.reviewed_by,
            check.revision,
            BenchmarkCheckEvent.objects.filter(project=self.project).count(),
            json.dumps(rebuilt(self.project).workbook_data["cloud_config"]["platforms"]["m365"], sort_keys=True),
        )

    def test_a_decision_drafted_before_the_check_was_decided_and_reopened_is_refused(self):
        pk = self.check().pk
        first = self.shown()["evidence"]
        draft = {"check": pk, "status": "Compliant", "note": "Drafted on Monday", "evidence": first}
        self.assertEqual(self.post(draft).status_code, 200)
        theirs = self.shown(self.other)["evidence"]
        changed = {"check": pk, "status": "Not-Compliant", "note": "Three public groups", "evidence": theirs}
        self.assertEqual(self.post(changed, client=self.other).status_code, 200)
        # The first analyst's page is stale for a reset too, as it was before this change.
        self.assertEqual(self.post({"check": pk, "reset": True, "evidence": first}).status_code, 409)
        theirs = self.shown(self.other)["evidence"]
        self.assertEqual(
            self.post({"check": pk, "reset": True, "evidence": theirs}, client=self.other).status_code, 200
        )
        reopened = self.check()
        self.assertEqual((reopened.review_status, reopened.prior_status, reopened.revision), ("", "", 3))
        # Undecided again, as it was when the first page was loaded. That page's value is still not the row's.
        self.assertNotEqual(results.check_token(reopened), first)
        before = self.snapshot()
        answer = self.post(draft)
        self.assertEqual(answer.status_code, 409)
        self.assertEqual(answer.json()["check"], pk)
        self.assertNotIn("workbook_data", answer.json())
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.check().final_status, "Unknown")
        # Loaded again, the same analyst decides it on what is held.
        fresh = dict(draft, evidence=self.shown()["evidence"])
        self.assertEqual(self.post(fresh).status_code, 200)

    def test_the_value_moves_with_every_change_and_with_nothing_else(self):
        pk = self.check().pk
        seen = [self.shown()["evidence"]]
        self.assertEqual(self.shown()["evidence"], seen[0])
        self.assertEqual(self.shown(self.other)["evidence"], seen[0])
        steps = (
            {"status": "Compliant", "note": "a"},
            {"status": "Compliant", "note": "b"},
            {"reset": True},
            {"status": "Compliant", "note": "a"},
            {"reset": True},
        )
        for step in steps:
            self.assertEqual(self.post(dict(step, check=pk, evidence=seen[-1])).status_code, 200)
            seen.append(self.shown()["evidence"])
        self.assertEqual(len(set(seen)), len(seen))
        self.assertEqual(self.check().revision, len(steps))
        # Saving what is already held changes nothing, and neither does another row's decision.
        self.assertEqual(self.post(dict(steps[0], check=pk, evidence=seen[-1])).status_code, 200)
        held = self.shown()["evidence"]
        answer = self.post({"check": pk, "status": "Compliant", "note": "a", "evidence": held})
        self.assertEqual((answer.status_code, answer.json()), (200, {"saved": 0}))
        self.assertEqual(self.shown()["evidence"], held)
        other = self.shown(number="1.3.1")
        decided = {"check": other["id"], "status": "N/A", "note": "None", "evidence": other["evidence"]}
        self.assertEqual(self.post(decided).status_code, 200)
        self.assertEqual(self.shown()["evidence"], held)

    def test_one_stale_row_refuses_the_whole_request(self):
        first, second = self.shown(), self.shown(number="1.3.1")
        moved = {"check": second["id"], "status": "N/A", "note": "None", "evidence": second["evidence"]}
        self.assertEqual(self.post(moved, client=self.other).status_code, 200)
        before = self.snapshot()
        answer = self.post(
            {"check": first["id"], "status": "Compliant", "note": "ok", "evidence": first["evidence"]},
            {"check": second["id"], "reset": True, "evidence": second["evidence"]},
        )
        self.assertEqual((answer.status_code, answer.json()["check"]), (409, second["id"]))
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.check("1.3.1").review_status, "N/A")

    def test_the_same_file_and_the_same_details_again_are_not_the_same_row(self):
        text = result_text(row(CONSENT, "Unknown", "See external results"))
        keep(self.project, "m365", ENTRA, text, self.user)
        seen = [results.check_token(of(self.project, "5.1.5.1"))]
        for body in ("first\n", "second\n", "first\n"):
            check = of(self.project, "5.1.5.1")
            self.assertEqual(self.send(upload("d.txt", body), check=str(check.pk)).status_code, 200)
            seen.append(results.check_token(of(self.project, "5.1.5.1")))
        # The same bytes stored again are a new file with new rows.
        keep(self.project, "m365", ENTRA, text, self.user)
        seen.append(results.check_token(of(self.project, "5.1.5.1")))
        self.assertEqual(len(set(seen)), len(seen))
        stale = {"check": of(self.project, "5.1.5.1").pk, "status": "N/A", "note": "x", "evidence": seen[0]}
        self.assertEqual(self.post(dict(stale, without_details=True)).status_code, 409)


# --- CW-TA-16 ----------------------------------------------------------------


class CoverageGenerationTests(RecordsHttpCase):
    """A coverage record is about the results held, and is written only by a page that saw them."""

    NOTE = "Not purchased: the statement of work lists four areas."

    def setUp(self):
        super().setUp()
        keep_aws_areas(self.project, AWS_AREAS[:4], user=self.user)
        self.other = Client()
        self.assertTrue(self.other.login(username=MgrFactory(password=PASSWORD).username, password=PASSWORD))

    def gap(self, client=None, platform="aws", area="networking", benchmark="foundations", **params):
        preview = (client or self.http).get(self.url("preview", platform), params).json()
        entries = preview["coverage_gaps"] + preview["not_assessed"]
        return next(entry for entry in entries if (entry["benchmark"], entry["area"]) == (benchmark, area))

    def cover(
        self, token, client=None, platform="aws", run=AWS_RUN, benchmark="foundations", area="networking", **more
    ):
        entry = {"run": run, "benchmark": benchmark, "area": area, "token": token}
        entry.update(more or {"note": self.NOTE})
        return self.record({"coverage": entry}, platform=platform, client=client, as_sent=True)

    def notes(self, **filters):
        return list(BenchmarkCoverageNote.objects.filter(project=self.project, **filters))

    def untouched(self, answer, events):
        self.assertEqual(answer.status_code, 409)
        self.assertIn("changed after the page was loaded", answer.json()["error"])
        self.assertNotIn("workbook_data", answer.json())
        self.assertEqual(len(actions(self.project)), events)

    def test_an_attestation_from_a_page_loaded_for_results_since_removed_is_refused(self):
        loaded = self.gap()["token"]
        # Someone else removes every file and uploads the same bytes under the same name.
        results.remove_result_files(self.project, "aws", run=AWS_RUN, user=self.user)
        keep_aws_areas(self.project, AWS_AREAS[:4], user=self.user)
        events = len(actions(self.project))
        self.untouched(self.cover(loaded), events)
        self.untouched(self.cover(None), events)
        self.assertEqual(self.notes(), [])
        self.assertEqual(self.states()["coverage"], "unverified")
        self.assertFalse(self.preview()["complete"])
        # Loaded again, the same person says it of the results held now.
        self.assertEqual(self.cover(self.gap()["token"]).status_code, 200)
        (kept,) = self.notes()
        current = BenchmarkResultFile.objects.filter(project=self.project, platform="aws").first().run_generation
        self.assertEqual((kept.run_generation, kept.revision, kept.by), (current, 1, self.user.username))
        self.assertEqual(self.states()["coverage"], "recorded")

    def test_a_record_of_removed_results_is_not_reinstated_by_a_delayed_reset_or_edit(self):
        self.assertEqual(self.cover(self.gap()["token"]).status_code, 200)
        loaded = self.gap()["token"]
        results.remove_result_files(self.project, "aws", run=AWS_RUN, user=self.user)
        keep_aws_areas(self.project, AWS_AREAS[:4], user=self.user)
        self.assertEqual(self.notes(), [])
        events = len(actions(self.project))
        self.untouched(self.cover(loaded, note="Still not purchased"), events)
        self.untouched(self.cover(loaded, reset=True), events)
        self.assertEqual(self.notes(), [])

    def test_two_people_writing_one_record_the_second_is_told(self):
        self.assertEqual(self.cover(self.gap()["token"]).status_code, 200)
        mine, theirs = self.gap()["token"], self.gap(self.other)["token"]
        self.assertEqual(mine, theirs)
        self.assertEqual(
            self.cover(theirs, client=self.other, note="Out of scope per the change order").status_code, 200
        )
        events = len(actions(self.project))
        self.untouched(self.cover(mine, reset=True), events)
        self.untouched(self.cover(mine, note="Mine"), events)
        (kept,) = self.notes()
        self.assertEqual((kept.note, kept.revision), ("Out of scope per the change order", 2))
        # A record taken back and made again is another record.
        self.assertEqual(self.cover(self.gap()["token"], reset=True).status_code, 200)
        after_reset = self.gap()["token"]
        self.assertEqual(self.cover(after_reset).status_code, 200)
        self.untouched(self.cover(after_reset), len(actions(self.project)))

    def test_other_files_of_the_same_results_do_not_make_a_page_stale_and_the_benchmarks_own_do(self):
        azure = catalog.get_platform("azure")
        compute = azure.benchmark("compute")
        apps, containers, cycle = compute.areas[0], compute.areas[1], compute.areas[2]

        def keep_area(benchmark, area):
            text = result_text(row(f"{area.section}.1 A check", "Compliant", "ok"))
            return keep(self.project, "azure", azure_name(benchmark, area), text, self.user, encoding="utf-16")

        keep_area(compute, apps)
        tenant = BenchmarkResultFile.objects.get(project=self.project, platform="azure").run
        batch = self.gap(platform="azure", benchmark="compute", area="15batch")["token"]
        storage = self.gap(platform="azure", benchmark="storage", area="")["token"]
        # A file of another benchmark of the same tenant: what both pages showed still holds.
        foundations = azure.benchmark("foundations")
        keep_area(foundations, foundations.areas[0])
        self.assertEqual(self.gap(platform="azure", benchmark="compute", area="15batch")["token"], batch)
        self.assertEqual(self.gap(platform="azure", benchmark="storage", area="")["token"], storage)
        # Another file of the Compute benchmark: its areas are not what the page showed.
        keep_area(compute, containers)
        about = dict(platform="azure", run=tenant, benchmark="compute", area="15batch")
        self.untouched(self.cover(batch, **about), len(actions(self.project)))
        self.assertEqual(
            self.cover(storage, platform="azure", run=tenant, benchmark="storage", area="").status_code, 200
        )
        fresh = self.gap(platform="azure", benchmark="compute", area="15batch")["token"]
        self.assertEqual(self.cover(fresh, **about).status_code, 200)
        # The record lasts while its results do: a further file of the benchmark leaves it in effect.
        keep_area(compute, cycle)
        self.assertEqual(len(self.notes(platform="azure")), 2)
        recorded = {entry["area"] for entry in self.preview("azure")["not_assessed"]}
        self.assertEqual(recorded, {"", "15batch"})

    def test_a_value_is_of_one_tenant_of_one_platform_of_one_project(self):
        other_project = cloud_project()
        keep_aws_areas(other_project, AWS_AREAS[:4], user=self.user)
        second_run = "Example--210987654321--2026-12-02"
        keep_aws_areas(self.project, AWS_AREAS[:4], run=second_run, user=self.user)
        mine = self.gap()["token"]
        theirs = results.report_model(other_project, "aws", AWS_RUN)["coverage_gaps"][0]["token"]
        second = self.gap(run=second_run)["token"]
        self.assertEqual(len({mine, theirs, second}), 3)
        events = len(actions(self.project))
        self.untouched(self.cover(theirs), events)
        self.untouched(self.cover(second), events)
        self.untouched(self.cover(mine, run=second_run), events)
        self.assertEqual(self.cover(second, run=second_run).status_code, 200)
        self.assertEqual([note.run for note in self.notes()], [second_run])
        self.assertEqual(BenchmarkCoverageNote.objects.filter(project=other_project).count(), 0)

    def test_removing_a_tenants_results_by_name_removes_only_the_results_the_page_showed(self):
        project = rebuilt(self.project)
        (shown,) = project.data_artifacts[results.SUMMARY_KEY]["aws"]["runs"]
        self.assertEqual(shown["token"], run_removal(self.project, "aws", AWS_RUN)["token"])

        def remove(body, client=None):
            return (client or self.http).post(
                self.url("files_remove", "aws"), json.dumps(body), content_type="application/json"
            )

        # Someone else removes the results and uploads others under the same name.
        results.remove_result_files(self.project, "aws", run=AWS_RUN, user=self.user)
        keep_aws_areas(self.project, AWS_AREAS[:2], user=self.user)
        held = set(BenchmarkResultFile.objects.filter(project=self.project).values_list("pk", flat=True))
        events = len(actions(self.project))
        for body in ({"run": AWS_RUN, "token": shown["token"]}, {"run": AWS_RUN}):
            self.untouched(remove(body), events)
        self.assertEqual(remove({"run": AWS_RUN, "token": 7}).status_code, 400)
        self.assertEqual(
            set(BenchmarkResultFile.objects.filter(project=self.project).values_list("pk", flat=True)), held
        )
        # A file added to the same results after the page was loaded is not removed unseen either.
        fresh = run_removal(self.project, "aws", AWS_RUN)
        keep_aws_areas(self.project, AWS_AREAS[2:3], user=self.user)
        self.untouched(remove(fresh), events)
        self.assertEqual(remove(run_removal(self.project, "aws", AWS_RUN)).status_code, 200)
        self.assertFalse(BenchmarkResultFile.objects.filter(project=self.project).exists())
        # The value is for the card, and is in nothing a report is given.
        scoped = benchmarks.scope_benchmark_summary(project.data_artifacts[results.SUMMARY_KEY], {"aws"})
        self.assertNotIn("token", json.dumps(scoped))

    def test_a_record_left_by_other_results_is_read_for_nothing_and_removed_as_itself(self):
        # As a version that did not retire records left it: tied to nothing the account holds.
        left = BenchmarkCoverageNote.objects.create(
            project=self.project,
            platform="aws",
            run=AWS_RUN,
            benchmark="foundations",
            area="networking",
            note="Recorded for the first run",
            by="earlier.analyst",
            run_generation=uuid.uuid4(),
        )
        self.assertEqual(self.states()["coverage"], "unverified")
        self.assertEqual(results.summary(self.project)["aws"]["missing_areas"], 1)
        self.assertEqual([gap["area"] for gap in self.preview()["coverage_gaps"]], ["networking"])
        self.assertEqual(self.preview()["not_assessed"], [])
        listed = self.http.get(self.url("checks", "aws"), {"state": "all"}).json()["leftover_records"]
        self.assertEqual([(entry["id"], entry["note"]) for entry in listed], [(left.pk, "Recorded for the first run")])
        # It cannot be taken back as though it were in effect, nor removed on a guess.
        self.assertEqual(self.cover(self.gap()["token"], reset=True).status_code, 200)
        self.assertEqual(len(self.notes()), 1)
        events = len(actions(self.project))
        guess = {"coverage": {"record": left.pk, "token": "0" * 32, "reset": True}}
        self.untouched(self.record(guess, as_sent=True), events)
        self.untouched(self.record({"coverage": {"record": left.pk, "reset": True}}, as_sent=True), events)
        without_reset = {"coverage": {"record": left.pk, "token": listed[0]["token"]}}
        self.assertEqual(self.record(without_reset, as_sent=True).status_code, 400)
        stranger = Client()
        self.assertTrue(stranger.login(username=self.outsider.username, password=PASSWORD))
        removal = {"coverage": {"record": left.pk, "token": listed[0]["token"], "reset": True}}
        self.assertEqual(self.record(removal, client=stranger, as_sent=True).status_code, 403)
        self.assertEqual(self.record(removal, as_sent=True).status_code, 200)
        self.assertEqual(self.notes(), [])
        retired = actions(self.project, "coverage")[-1]
        self.assertIn("Recorded for the first run", retired.note)
        self.assertIn("[Record retired: it was recorded for results that are no longer held", retired.note)

    def test_a_new_attestation_retires_what_other_results_left(self):
        BenchmarkCoverageNote.objects.create(
            project=self.project,
            platform="aws",
            run=AWS_RUN,
            benchmark="foundations",
            area="networking",
            note="Recorded for the first run",
        )
        self.assertEqual(self.cover(self.gap()["token"]).status_code, 200)
        (kept,) = self.notes()
        self.assertEqual((kept.note, kept.revision), (self.NOTE, 1))
        history = [event.note for event in actions(self.project, "coverage")]
        self.assertIn("[Record retired: it was recorded for results that were removed.]", history[-2])
        self.assertEqual(self.states()["coverage"], "recorded")

    def test_a_record_in_effect_is_not_removed_as_a_leftover(self):
        self.assertEqual(self.cover(self.gap()["token"]).status_code, 200)
        (kept,) = self.notes()
        self.assertEqual(results.leftover_coverage(self.project, "aws"), [])
        body = {"coverage": {"record": kept.pk, "token": results.record_token(kept), "reset": True}}
        self.assertEqual(self.record(body, as_sent=True).status_code, 400)
        self.assertEqual(len(self.notes()), 1)

    def test_the_migration_ties_each_record_to_the_results_held_and_to_no_others(self):
        self.assertEqual(self.cover(self.gap()["token"]).status_code, 200)
        orphan = BenchmarkCoverageNote.objects.create(
            project=self.project, platform="aws", run="Gone--1--2026-01-01", benchmark="foundations", note="Old"
        )
        keep(self.project, "m365", ADMIN, reviewers_file(), self.user)
        # As the columns stand right after they are added: one value on every row.
        same = uuid.uuid4()
        BenchmarkResultFile.objects.filter(project=self.project).update(generation=same, run_generation=same)
        BenchmarkCoverageNote.objects.filter(project=self.project).update(run_generation=None)
        MIGRATION.fill_generations(django_apps, None)
        files = list(BenchmarkResultFile.objects.filter(project=self.project))
        self.assertEqual(len({stored.generation for stored in files}), len(files))
        by_run = {(stored.platform, stored.run): stored.run_generation for stored in files}
        self.assertEqual(len(set(by_run.values())), 2)
        self.assertEqual(len({stored.run_generation for stored in files if stored.platform == "aws"}), 1)
        (kept,) = self.notes(run=AWS_RUN)
        self.assertEqual(kept.run_generation, by_run[("aws", AWS_RUN)])
        self.assertIsNone(BenchmarkCoverageNote.objects.get(pk=orphan.pk).run_generation)
        self.assertEqual(self.states()["coverage"], "recorded")
        self.assertEqual([record.pk for record in results.leftover_coverage(self.project, "aws")], [orphan.pk])


class ConsistencyTests(RecordsHttpCase):
    """The card, the preview, the workbook and the bundle say the same of one tenant's results."""

    def test_a_workbook_is_final_only_once_every_file_was_compared_or_is_counted_records(self):
        project = self.project
        keep_aws_areas(project, AWS_AREAS, user=self.user)
        self.assertEqual(self.states()["source"], "unreconciled")
        self.assertFalse(self.preview()["complete"])
        compare_files(project, self.user, skip=[BenchmarkResultFile.objects.filter(project=project).first().pk])
        self.assertEqual(self.states()["source"], "unreconciled")
        self.assertTrue(rebuilt(project).workbook_data["cloud_config"]["platforms"]["aws"]["provisional"])
        compare_files(project, self.user)
        preview = self.preview()
        self.assertEqual((preview["complete"], preview["provisional"]), (True, False))
        self.assertIn("Status: FINAL", self.cells())
        self.assertEqual(rebuilt(project).workbook_data["cloud_config"]["provisional_platforms"], [])
        sheet = sheet_text(self.workbook(), "IAM")
        self.assertEqual(len(sheet), 2)
        self.assertEqual(len(rows_of(project, "aws")), 5)
        # One file replaced by another run's: that tab is provisional again, and the workbook a draft.
        keep(project, "aws", aws_name("IAM"), result_text(row(next(iter(AWS_TITLES)), "Compliant", "again")))
        self.assertEqual(self.states()["source"], "unreconciled")
        self.assertTrue(any(cell.startswith("Status: DRAFT") for cell in self.cells()))


AWS_TITLES = [title for title in checklists.AWS if title.startswith("1.")]
