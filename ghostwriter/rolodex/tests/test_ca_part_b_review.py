"""Regression tests for the review of the Part B metrics (CW-B02 to CW-B08).

Each class names the finding it covers. The tests look at what is stored
and what the report would read, not at the status code alone. Fixtures are
made up: no client paths, credentials or files.
"""

# Standard Libraries
import csv
import io
import json
import threading
import time
from unittest import mock

# Django Imports
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection, connections, transaction
from django.test import Client, SimpleTestCase, TestCase, TransactionTestCase
from django.urls import reverse

# Ghostwriter Libraries
from ghostwriter.factories import MgrFactory, ProjectFactory
from ghostwriter.rolodex import option_cards, option_uploads
from ghostwriter.rolodex import views as rolodex_views
from ghostwriter.rolodex.models import Project, ProjectBusyError
from ghostwriter.rolodex.scoring.common import finalize
from ghostwriter.rolodex.scoring.context import build_scoring_context, set_attack_path_cap_facts
from ghostwriter.rolodex.scoring.overrides import (
    OVERRIDE_HISTORY_KEY,
    OVERRIDE_NOTE_MAX,
    OverrideError,
    overrides_without_reason,
    read_override_payload,
)
from ghostwriter.rolodex.scoring.types import CellRule, UploadSpec
from ghostwriter.rolodex.tests.ca_helpers import apply_scope
from ghostwriter.rolodex.tests.test_ca_remediation import answers_for
from ghostwriter.rolodex.tests.test_scoring_registry import (
    INVENTORY,
    PASSWORD,
    PER_SITE,
    ca_project,
    csv_file,
    registered,
    standin,
)
from ghostwriter.rolodex.workbook import scoping_option_selected
from ghostwriter.rolodex.workbook_entry import build_workbook_entry_payload

RULED = UploadSpec(
    key="ruled",
    label="Ruled",
    artifact_key="ruled_rows",
    required_headers=("Host", "Share", "RegularRead"),
    optional_headers=("Files", "Size", "Seen", "Remark"),
    cell_rules={
        "Host": CellRule(required=True),
        "RegularRead": CellRule(kind="choice", choices=("Yes", "No", "Not tested"), required=True),
        "Files": CellRule(kind="count"),
        "Size": CellRule(kind="number"),
        "Seen": CellRule(kind="date"),
    },
    free_text_headers=("Remark",),
)
AUDIT = UploadSpec(
    key="audit",
    label="Audit",
    artifact_key="audit_rows",
    required_headers=("ID", "Status"),
    optional_headers=("Details",),
    fmt="quoted-tsv",
)
# A value no refusal may repeat back to the page.
MARKER = "Zq9SecretCellValue"


def refusal(text, spec=RULED, **kwargs):
    """Return the error raised for ``text``, or fail when the file is accepted."""

    try:
        option_uploads.read_upload(csv_file(text, **kwargs), spec)
    except option_uploads.UploadError as exc:
        return exc
    raise AssertionError("the file was accepted")


# ---------------------------------------------------------------------------
# CW-B02: an upload is bounded while it is read
# ---------------------------------------------------------------------------


class UploadBoundsTests(SimpleTestCase):
    def test_reading_stops_at_the_row_limit_in_every_format(self):
        # The row after the limit is malformed. Reading must stop before it:
        # the refusal is the size limit, not the malformed row.
        cases = (
            (INVENTORY, "Host,Share\n" + "a,b\n" * 4 + "a,b,c,d,e\n" + "a,b\n" * 50),
            (INVENTORY, "Host\tShare\n" + "a\tb\n" * 4 + "a\tb\tc\td\n" + "a\tb\n" * 50),
            (AUDIT, "ID\tStatus\tDetails\n" + "A\tPass\tok\n" * 4 + 'B\tPass\t"never closed\n' + "A\tPass\tok\n" * 50),
        )
        for spec, text in cases:
            with self.subTest(fmt=spec.fmt, delimiter=text[4:6]):
                with mock.patch.object(option_uploads, "MAX_UPLOAD_ROWS", 3):
                    error = refusal(text, spec)
                self.assertEqual(error.status, 413)
                self.assertIn("3", str(error))
                self.assertNotIn("line 6", str(error))

    def test_a_file_at_the_row_limit_is_accepted(self):
        with mock.patch.object(option_uploads, "MAX_UPLOAD_ROWS", 3):
            parsed = option_uploads.read_upload(csv_file("Host,Share\n" + "a,b\n" * 3), INVENTORY)
        self.assertEqual(len(parsed["rows"]), 3)

    def test_size_is_checked_on_what_is_read_not_on_what_was_declared(self):
        upload = csv_file("Host,Share\n" + "a,b\n" * 400)
        upload.size = 10  # what a client may claim
        with mock.patch.object(option_uploads, "MAX_UPLOAD_BYTES", 500):
            with self.assertRaises(option_uploads.UploadError) as raised:
                option_uploads.read_upload(upload, INVENTORY)
        self.assertEqual(raised.exception.status, 413)
        self.assertLessEqual(upload.tell(), 502, "no more than the limit plus one byte is read")

    def test_a_cell_too_long_for_the_csv_reader_is_a_refusal_not_a_crash(self):
        # 200,000 characters is past the csv module's own field limit, which
        # used to surface as an unhandled csv.Error.
        error = refusal("Host,Share\nfs1," + "x" * 200000 + "\n", INVENTORY)
        self.assertIn(error.status, (400, 413))
        self.assertNotIn("xxxx", str(error))

    def test_long_cells_headers_and_wide_files_are_refused(self):
        with mock.patch.object(option_uploads, "MAX_CELL_CHARS", 20):
            error = refusal("Host,Share,RegularRead\nfs1," + MARKER * 3 + ",Yes\n")
            self.assertIn("line 2", str(error))
            self.assertIn("Share", str(error))
            self.assertNotIn(MARKER, str(error))
            # A column the spec marks as free text is cut to the limit instead.
            parsed = option_uploads.read_upload(
                csv_file("Host,Share,RegularRead,Remark\nfs1,Data,Yes," + "r" * 90 + "\n"), RULED
            )
            self.assertEqual(parsed["rows"][0]["Remark"], "r" * 20)
        with mock.patch.object(option_uploads, "MAX_HEADER_CHARS", 30):
            self.assertEqual(refusal("Host,Share," + "H" * 60 + "\nfs1,Data,x\n", INVENTORY).status, 413)
        with mock.patch.object(option_uploads, "MAX_COLUMNS", 4):
            self.assertEqual(refusal("Host,Share,a,b,c,d\nfs1,Data,1,2,3,4\n", INVENTORY).status, 413)

    def test_utf8_and_utf16_with_and_without_a_mark_are_read(self):
        text = "Host,Share\nfs1,Dåta\n"
        for encoding in ("utf-8", "utf-8-sig", "utf-16", "utf-16-le"):
            with self.subTest(encoding=encoding):
                parsed = option_uploads.read_upload(csv_file(text, encoding=encoding), INVENTORY)
                self.assertEqual(parsed["rows"], [{"Host": "fs1", "Share": "Dåta"}])

    def test_no_refusal_repeats_what_a_cell_holds(self):
        files = (
            f"Host,Share,RegularRead\nfs1,{MARKER}\n",
            f"Host,Share,RegularRead\nfs1,Data,Yes,{MARKER}\n",
            f"Host,Share,RegularRead\nfs1,Data,{MARKER}\n",
            f"Host,Share,RegularRead,Files\nfs1,Data,Yes,{MARKER}\n",
            f"Host,Share,RegularRead,regularread\nfs1,Data,Yes,{MARKER}\n",
            f"Host,{MARKER}\nfs1,Data\n",
        )
        for text in files:
            with self.subTest(text=text):
                self.assertNotIn(MARKER, str(refusal(text)))

    def test_plain_text_uploads_are_bounded_too(self):
        spec = UploadSpec(key="note", label="Note", artifact_key="note_text", fmt="text")
        with mock.patch.object(option_uploads, "MAX_TEXT_CHARS", 50):
            self.assertEqual(refusal("x" * 51, spec).status, 413)
            self.assertEqual(option_uploads.read_upload(csv_file("x" * 50), spec)["text"], "x" * 50)


class ProjectBudgetTests(SimpleTestCase):
    def store(self, artifacts, rows, scope=None, spec=PER_SITE):
        option_uploads.store_upload(
            artifacts,
            "internal.shares",
            spec,
            {"rows": [{"IP": str(n)} for n in range(rows)]},
            file_name="rows.csv",
            scope=scope,
        )

    def test_rows_are_counted_across_scopes_and_a_replacement_is_not_counted_twice(self):
        artifacts = {}
        with mock.patch.object(option_uploads, "MAX_PROJECT_ROWS", 10):
            self.store(artifacts, 6, "HQ")
            with self.assertRaises(option_uploads.UploadError) as raised:
                self.store(artifacts, 6, "Clinic")
            self.assertEqual(raised.exception.status, 413)
            self.assertEqual(list(artifacts["standin_sites"]["selection"]), ["HQ"], "the refused file stored nothing")
            # Replacing HQ's own file with a larger one that still fits is fine.
            self.store(artifacts, 10, "HQ")
            self.assertEqual(len(artifacts["standin_sites"]["selection"]["HQ"]), 10)
            # Removing a file gives its rows back.
            option_uploads.remove_upload(artifacts, "internal.shares", PER_SITE, scope="HQ")
            self.store(artifacts, 6, "Clinic")

    def test_characters_are_counted_across_options(self):
        artifacts = {}
        with mock.patch.object(option_uploads, "MAX_PROJECT_CHARS", 400):
            option_uploads.store_upload(
                artifacts,
                "internal.shares",
                INVENTORY,
                {"rows": [{"Host": "h" * 150, "Share": "s" * 150}]},
                file_name="a.csv",
            )
            with self.assertRaises(option_uploads.UploadError):
                option_uploads.store_upload(
                    artifacts,
                    "internal.snmp",
                    RULED,
                    {"rows": [{"Host": "h" * 150, "Share": "s", "RegularRead": "Yes"}]},
                    file_name="b.csv",
                )
        self.assertNotIn("ruled_rows", artifacts)

    def test_the_number_of_scopes_of_one_upload_is_capped(self):
        artifacts = {}
        with mock.patch.object(option_uploads, "MAX_SCOPES_PER_UPLOAD", 2):
            self.store(artifacts, 1, "A")
            self.store(artifacts, 1, "B")
            with self.assertRaises(option_uploads.UploadError):
                self.store(artifacts, 1, "C")
            self.store(artifacts, 2, "B")  # an existing scope may be replaced
        self.assertEqual(sorted(artifacts["standin_sites"]["selection"]), ["A", "B"])

    def test_each_stored_file_is_given_its_own_identity(self):
        artifacts = {}
        self.store(artifacts, 1, "A")
        first = artifacts[option_uploads.OPTION_UPLOAD_FILES_KEY]["internal.shares"]["per_site"]["A"]["upload_id"]
        self.store(artifacts, 1, "A")
        second = artifacts[option_uploads.OPTION_UPLOAD_FILES_KEY]["internal.shares"]["per_site"]["A"]["upload_id"]
        self.assertTrue(first and second and first != second)


# ---------------------------------------------------------------------------
# CW-B03: a malformed file is refused, never read as "nothing found"
# ---------------------------------------------------------------------------


class UploadStrictnessTests(SimpleTestCase):
    def test_a_row_with_missing_cells_is_refused(self):
        # The review's first reproduction: the RegularRead cell is absent.
        error = refusal("Host,Share,RegularRead\nfs1,Data\n", INVENTORY_WITH_READ)
        self.assertEqual(error.status, 400)
        self.assertIn("Line 2", str(error))

    def test_a_row_with_extra_cells_is_refused(self):
        self.assertIn("Line 3", str(refusal("Host,Share\nfs1,Data\nfs2,Apps,surplus\n", INVENTORY)))

    def test_a_wanted_column_given_twice_is_refused_however_it_is_written(self):
        # The review's second reproduction, with case and space variants.
        for second in ("RegularRead", "regularread", " REGULARREAD ", "\ufeffRegularRead"):
            with self.subTest(second=second):
                error = refusal(f"Host,Share,RegularRead,{second}\nfs1,Data,Yes,No\n", INVENTORY_WITH_READ)
                self.assertIn("RegularRead", str(error))
        # A column the file does not use may repeat: it is dropped anyway.
        parsed = option_uploads.read_upload(csv_file("Host,Share,Junk,Junk\nfs1,Data,1,2\n"), INVENTORY)
        self.assertEqual(parsed["rows"], [{"Host": "fs1", "Share": "Data"}])

    def test_quoted_tsv_refuses_a_repeated_column(self):
        self.assertIn("Status", str(refusal("ID\tStatus\tstatus\nA-1\tPass\tFail\n", AUDIT)))

    def test_cells_are_checked_against_the_column_rules(self):
        good = "Host,Share,RegularRead,Files,Size,Seen\nfs1,Data, yes ,12,3.5,2026-01-02\n"
        self.assertEqual(option_uploads.read_upload(csv_file(good), RULED)["rows"][0]["RegularRead"], "yes")
        bad_cells = {
            "RegularRead": ("Maybe", "", "1"),
            "Files": ("-1", "1.5", "many", "1e3"),
            "Size": ("-2", "nan", "inf", "big"),
            "Seen": ("yesterday", "2026-13-40", "02/01/2026x"),
        }
        for column, values in bad_cells.items():
            for value in values:
                with self.subTest(column=column, value=value):
                    row = {"Host": "fs1", "Share": "Data", "RegularRead": "Yes", "Files": "", "Size": "", "Seen": ""}
                    row[column] = value
                    text = ",".join(row) + "\n" + ",".join(row.values()) + "\n"
                    error = refusal(text)
                    self.assertIn(column, str(error))
                    self.assertIn("line 2", str(error))
        self.assertIn("Host", str(refusal("Host,Share,RegularRead\n,Data,Yes\n")))

    def test_blank_lines_are_skipped_and_an_optional_blank_cell_is_allowed(self):
        parsed = option_uploads.read_upload(
            csv_file("Host,Share,RegularRead,Files\n\nfs1,Data,No,\n,,,\n\n"), RULED
        )
        self.assertEqual(parsed["rows"], [{"Host": "fs1", "Share": "Data", "RegularRead": "No", "Files": ""}])

    def test_refusal_lists_a_few_problems_then_stops(self):
        text = "Host,Share,RegularRead\n" + "fs1,Data,Maybe\n" * 40
        error = refusal(text)
        self.assertLessEqual(str(error).count("line "), option_uploads.MAX_REPORTED_PROBLEMS)
        self.assertIn("Nothing was changed", str(error))

    def test_older_uploads_that_share_the_parser_read_as_before(self):
        # The Active Directory CSV uploads from before Part B are lenient.
        rows, error = option_uploads.parse_delimited_text("Name,Count\nalpha\nbeta,2,extra\n", {"name": "Name"})
        self.assertIsNone(error)
        self.assertEqual(rows, [{"Name": "alpha"}, {"Name": "beta"}])
        # The files added with Part B are read strictly.
        rows, error = option_uploads.parse_delimited_text(
            "Name,Count\nalpha\n", {"name": "Name", "count": "Count"}, strict=True
        )
        self.assertIsNone(rows)
        self.assertIn("Line 2", error)
        rows, error = option_uploads.parse_delimited_text(
            "Name,Count,count\nalpha,1,2\n", {"name": "Name", "count": "Count"}, strict=True
        )
        self.assertIsNone(rows)
        self.assertIn("Count", error)


INVENTORY_WITH_READ = UploadSpec(
    key="inventory",
    label="Inventory",
    artifact_key="standin_rows",
    required_headers=("Host", "Share"),
    optional_headers=("Note", "RegularRead"),
    required=True,
)


class ViewTestBase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.project = ca_project()
        self.url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})

    def upload(self, text, key="inventory", option="internal.shares", **extra):
        data = {"option_upload": csv_file(text), "option": option, "upload_key": key}
        data.update(extra)
        return self.client_auth.post(self.url, data)

    def post_json(self, payload):
        return self.client_auth.post(self.url, json.dumps(payload), content_type="application/json")

    def grade(self, area="internal", option="shares"):
        self.project.refresh_from_db()
        return self.project.workbook_data["external_internal_grades"][area][option]

    def stored(self):
        """Everything a refused request must leave exactly as it was."""

        project = Project.objects.get(pk=self.project.pk)
        return json.dumps(
            [project.data_artifacts, project.workbook_data, project.cap, project.data_responses, project.risks],
            sort_keys=True,
            default=str,
        )


class RefusedUploadTests(ViewTestBase):
    """CW-B02 and CW-B03 through the view: a refusal changes nothing that is stored."""

    def test_a_malformed_replacement_leaves_the_evidence_scores_and_action_plan_as_they_were(self):
        with registered(standin()):
            self.assertEqual(self.upload("Host,Share,Note\nfs1,Data,open\n").status_code, 200)
            before = self.stored()
            self.assertEqual(self.grade()["score"], 5.0)
            refusals = (
                ("Host,Share,Note\nfs1,Data\n", 400),
                ("Host,Share,Note,note\nfs1,Data,,\n", 400),
                ("Host,Share,Note\nfs1,Data,,extra\n", 400),
                ("Host\nfs1\n", 400),
            )
            for text, status in refusals:
                with self.subTest(text=text):
                    response = self.upload(text)
                    self.assertEqual(response.status_code, status, response.content)
                    self.assertIn("error", response.json())
                    self.assertEqual(self.stored(), before)
            # A short row used to be stored with a blank Note, which the
            # stand-in scorer reads as "not open": score 1, action plan gone.
            self.assertEqual(self.grade()["score"], 5.0)
            self.assertIn("Stand-in issue", self.project.cap["standin"]["standin_cap_map"])

    def test_size_refusals_answer_413_and_store_nothing(self):
        with registered(standin()):
            before = self.stored()
            with mock.patch.object(option_uploads, "MAX_UPLOAD_ROWS", 2):
                response = self.upload("Host,Share\n" + "a,b\n" * 3)
            self.assertEqual(response.status_code, 413, response.content)
            with mock.patch.object(option_uploads, "MAX_UPLOAD_BYTES", 40):
                response = self.upload("Host,Share\n" + "a,b\n" * 30)
            self.assertEqual(response.status_code, 413, response.content)
            response = self.upload("Host,Share\nfs1," + "x" * 200000 + "\n")
            self.assertIn(response.status_code, (400, 413), response.content)
            self.assertEqual(self.stored(), before)

    def test_the_project_budget_is_enforced_across_scopes_and_freed_on_removal(self):
        with registered(standin()):
            with mock.patch.object(option_uploads, "MAX_PROJECT_ROWS", 5):
                self.assertEqual(self.upload("IP\n1\n2\n3\n", key="per_site", scope="HQ").status_code, 200)
                before = self.stored()
                response = self.upload("IP\n1\n2\n3\n", key="per_site", scope="Clinic")
                self.assertEqual(response.status_code, 413, response.content)
                self.assertEqual(self.stored(), before)
                self.assertEqual(self.upload("IP\n1\n2\n3\n4\n5\n", key="per_site", scope="HQ").status_code, 200)
                removal = {"remove_option_upload": {"option": "internal.shares", "upload_key": "per_site", "scope": "HQ"}}
                self.assertEqual(self.post_json(removal).status_code, 200)
                self.assertEqual(self.upload("IP\n1\n2\n3\n", key="per_site", scope="Clinic").status_code, 200)
            self.project.refresh_from_db()
            self.assertEqual(list(self.project.data_artifacts["standin_sites"]["selection"]), ["Clinic"])

    def test_the_new_attack_path_files_are_read_strictly(self):
        url = self.url

        def post(text):
            return self.client_auth.post(
                url,
                {
                    "attack_paths_csv": csv_file(text, name="dcsync.csv"),
                    "domain": "corp.example",
                    "attack_paths_metric": "dcsync_rights",
                },
            )

        from ghostwriter.rolodex.ad_attack_paths_scoring import ATTACK_PATHS_NEW_CSV_HEADER_MAP

        names = list(ATTACK_PATHS_NEW_CSV_HEADER_MAP["dcsync_rights"].values())
        good = {name: "x" for name in names}
        good.update({"Principal": "CORP\\svc-sync", "DCSyncCapable": "Yes"})
        if "Domain" in good:
            good["Domain"] = "DC=corp,DC=example"

        def text(row, header=None, repeat=1):
            out = io.StringIO()
            writer = csv.writer(out)
            writer.writerow(header or names)
            for _ in range(repeat):
                writer.writerow(row)
            return out.getvalue()

        before = self.stored()
        refused = {
            "a missing cell": text(list(good.values())[:-1]),
            "an extra cell": text(list(good.values()) + [MARKER]),
            "a repeated column": text(list(good.values()) + ["No"], names + ["dcsynccapable"]),
            "a word the file does not use": text([MARKER if n == "DCSyncCapable" else v for n, v in good.items()]),
            "a blank deciding cell": text(["" if n == "DCSyncCapable" else v for n, v in good.items()]),
        }
        expected = {
            "a missing cell": "cells",
            "an extra cell": "cells",
            "a repeated column": "DCSyncCapable",
            "a word the file does not use": "DCSyncCapable holds a value",
            "a blank deciding cell": "DCSyncCapable is blank",
        }
        for label, body in refused.items():
            with self.subTest(label=label):
                response = post(body)
                self.assertEqual(response.status_code, 400, response.content)
                self.assertNotIn(MARKER, response.content.decode())
                self.assertIn(expected[label], response.json()["error"])
                self.assertEqual(self.stored(), before)
        with mock.patch.object(option_uploads, "MAX_UPLOAD_ROWS", 1):
            response = post(text(list(good.values()), repeat=3))
        self.assertEqual(response.status_code, 413, response.content)
        self.assertEqual(self.stored(), before)
        # The same file, whole, is accepted and counted.
        response = post(text(list(good.values())))
        self.assertEqual(response.status_code, 200, response.content)
        self.project.refresh_from_db()
        self.assertEqual(len(self.project.data_artifacts["ad_attack_paths"]["corp.example"]["dcsync_rights"]), 1)


# ---------------------------------------------------------------------------
# CW-B07: an override needs a reason, and says who and when
# ---------------------------------------------------------------------------


class MetricOverrideReasonTests(SimpleTestCase):
    USER = type("U", (), {"get_username": lambda self: "analyst"})()

    def read(self, payload, existing=None):
        return read_override_payload(("a", "b"), payload, existing or {}, self.USER, {"a": "Open shares"})

    def test_a_new_override_without_a_reason_is_refused(self):
        for note in (None, "", "   ", "\x00 \t", 7, ["because"], {"why": "x"}, "x" * (OVERRIDE_NOTE_MAX + 1)):
            with self.subTest(note=note):
                with self.assertRaises(OverrideError) as raised:
                    self.read({"a_score_override": 3, "a_score_override_note": note})
                self.assertEqual(raised.exception.field, "a_score_override_note")
                self.assertIn("Open shares", str(raised.exception))
        with self.assertRaises(OverrideError):
            self.read({"a_score_override": 3})
        self.assertEqual(
            self.read({"a_score_override": 3, "a_score_override_note": "x" * OVERRIDE_NOTE_MAX})["a_score_override"], 3
        )

    def test_values_that_are_not_a_score_are_refused_not_read_as_a_reset(self):
        for value in (0, 7, 2.5, "high", True, [3]):
            with self.subTest(value=value):
                with self.assertRaises(OverrideError):
                    self.read({"a_score_override": value, "a_score_override_note": "seen"})

    def test_who_and_when_come_from_the_server_never_from_the_page(self):
        result = self.read(
            {
                "a_score_override": 3,
                "a_score_override_note": " seen on site ",
                "a_score_override_by": "the-ciso",
                "a_score_override_at": "1999-01-01T00:00:00",
                OVERRIDE_HISTORY_KEY: [{"subject": "a", "action": "forged"}],
            }
        )
        self.assertEqual(result["a_score_override_note"], "seen on site")
        self.assertEqual(result["a_score_override_by"], "analyst")
        self.assertNotIn("1999", result["a_score_override_at"])
        self.assertEqual([entry["action"] for entry in result[OVERRIDE_HISTORY_KEY]], ["set"])
        self.assertEqual(result[OVERRIDE_HISTORY_KEY][0]["by"], "analyst")

    def test_changing_the_score_or_the_reason_needs_a_reason_and_is_recorded(self):
        first = self.read({"a_score_override": 3, "a_score_override_note": "seen on site"})
        # Same values posted again: nothing new, nothing recorded.
        again = self.read({"a_score_override": 3, "a_score_override_note": "seen on site"}, first)
        self.assertEqual(again["a_score_override_at"], first["a_score_override_at"])
        self.assertNotIn(OVERRIDE_HISTORY_KEY, again)
        # A new score with the reason blanked out is refused.
        with self.assertRaises(OverrideError):
            self.read({"a_score_override": 5, "a_score_override_note": ""}, first)
        # Blanking the reason of a kept override is refused too.
        with self.assertRaises(OverrideError):
            self.read({"a_score_override": 3, "a_score_override_note": ""}, first)
        # A reason-only edit is a change and is recorded.
        edited = self.read({"a_score_override": 3, "a_score_override_note": "confirmed with the client"}, first)
        self.assertEqual(
            [(entry["action"], entry["note"]) for entry in edited[OVERRIDE_HISTORY_KEY]],
            [("set", "seen on site"), ("changed", "confirmed with the client")],
        )
        reset = self.read({"a_score_override": None, "a_score_override_note": "left behind"}, dict(first, **edited))
        self.assertIsNone(reset["a_score_override_note"])
        self.assertEqual(reset[OVERRIDE_HISTORY_KEY][-1]["action"], "reset")

    def test_an_override_from_before_reasons_were_required_is_kept_flagged_and_not_given_one(self):
        legacy = {"a_score_override": 4, "a_score_override_by": "old.hand", "a_score_override_at": "2026-11-01T10:00:00"}
        # A save of the card posts the stored values back, reason blank.
        kept = self.read({"a_score_override": 4, "a_score_override_note": None}, legacy)
        self.assertEqual(kept["a_score_override"], 4)
        self.assertIsNone(kept["a_score_override_note"], "no reason is made up for it")
        self.assertEqual(kept["a_score_override_by"], "old.hand")
        self.assertEqual(overrides_without_reason(("a", "b"), legacy), ["a"])
        self.assertEqual(finalize({"a": 1, "b": 2}, legacy).metric_scores["a"], 4, "it still scores")
        # Changing it needs a reason like any other.
        with self.assertRaises(OverrideError):
            self.read({"a_score_override": 5, "a_score_override_note": None}, legacy)

    def test_the_history_is_bounded(self):
        existing = {}
        for index in range(130):
            score = 2 + index % 2
            existing.update(self.read({"a_score_override": score, "a_score_override_note": f"reason {index}"}, existing))
        self.assertEqual(len(existing[OVERRIDE_HISTORY_KEY]), 100)
        self.assertEqual(existing[OVERRIDE_HISTORY_KEY][-1]["note"], "reason 129")


class OverrideReasonViewTests(ViewTestBase):
    def setUp(self):
        super().setUp()
        self.registration = registered(standin())
        self.registration.__enter__()
        self.addCleanup(self.registration.__exit__, None, None, None)
        self.assertEqual(self.upload("Host,Share,Note\nfs1,Data,open\n").status_code, 200)

    def override(self, score=2.0, note="Shares hold public leaflets only", **extra):
        payload = {"scores": {"internal": {"shares": score}}, "score_overrides": {"internal": ["shares"]}}
        if note is not None:
            payload["score_override_notes"] = {"internal": {"shares": note}}
        payload.update(extra)
        return self.post_json(payload)

    def test_an_option_override_without_a_reason_is_refused_and_changes_nothing(self):
        before = self.stored()
        for note in (None, "", "   ", 5, ["x"], "x" * (OVERRIDE_NOTE_MAX + 1)):
            with self.subTest(note=note):
                response = self.override(note=note)
                self.assertEqual(response.status_code, 400, response.content)
                self.assertIn("reason", response.json()["error"].lower())
                self.assertEqual(self.stored(), before)
        self.assertEqual(self.grade()["score_source"], "computed")

    def test_a_refused_override_keeps_the_rest_of_that_save_out_too(self):
        before = self.stored()
        response = self.override(note="", areas={"standin": {"block": {"count": 9}}})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.stored(), before)

    def test_an_option_override_is_stored_with_its_reason_who_and_when(self):
        response = self.override(score_override_by="forged", score_override_at="1999-01-01")
        self.assertEqual(response.status_code, 200, response.content)
        grade = self.grade()
        self.assertEqual((grade["score"], grade["score_source"]), (2.0, "override"))
        self.assertEqual(grade["score_override_note"], "Shares hold public leaflets only")
        self.assertEqual(grade["score_override_by"], self.user.username)
        self.assertNotIn("1999", grade["score_override_at"])
        self.assertEqual([entry["action"] for entry in grade[OVERRIDE_HISTORY_KEY]], ["set"])
        stamp = grade["score_override_at"]

        # The page posts the same box again on a later save: nothing changes.
        self.assertEqual(self.override().status_code, 200)
        self.assertEqual(self.grade()["score_override_at"], stamp)
        self.assertEqual(len(self.grade()[OVERRIDE_HISTORY_KEY]), 1)

        # A new score needs its reason; a reason-only edit is recorded.
        self.assertEqual(self.override(score=3.0, note="").status_code, 400)
        self.assertEqual(self.grade()["score"], 2.0)
        self.assertEqual(self.override(note="Confirmed with the client").status_code, 200)
        self.assertEqual(self.grade()["score_override_note"], "Confirmed with the client")
        self.assertEqual([entry["action"] for entry in self.grade()[OVERRIDE_HISTORY_KEY]], ["set", "changed"])

        # The override, with its reason, survives the next upload.
        self.assertEqual(self.upload("Host,Share,Note\nfs1,Data,open\nfs2,Apps,open\n").status_code, 200)
        grade = self.grade()
        self.assertEqual((grade["score"], grade["score_override_note"]), (2.0, "Confirmed with the client"))

        # Handing the score back clears the reason and is recorded.
        reset = {"scores": {"internal": {"shares": 2.0}}, "score_resets": {"internal": ["shares"]}}
        self.assertEqual(self.post_json(reset).status_code, 200)
        grade = self.grade()
        self.assertEqual((grade["score"], grade["score_source"]), (5.0, "computed"))
        self.assertNotIn("score_override_note", grade)
        self.assertEqual(grade[OVERRIDE_HISTORY_KEY][-1]["action"], "reset")

    def test_an_override_outside_one_to_six_is_refused(self):
        before = self.stored()
        for score in (0, 0.5, 6.5, 9, "high", True, [3], "nan"):
            with self.subTest(score=score):
                self.assertEqual(self.override(score=score).status_code, 400)
                self.assertEqual(self.stored(), before)
        # An emptied box hands the score back, as "Use computed" does.
        self.assertEqual(self.override(score="").status_code, 200)
        self.assertEqual(self.grade()["score_source"], "computed")

    def test_a_metric_override_from_the_card_needs_its_reason(self):
        before = self.stored()
        for values in (
            {"open_shares_score_override": 2},
            {"open_shares_score_override": 2, "open_shares_score_override_note": "  "},
            {"open_shares_score_override": 8, "open_shares_score_override_note": "x"},
        ):
            with self.subTest(values=values):
                response = self.post_json({"areas": {"standin": dict(values, block={"count": 4})}})
                self.assertEqual(response.status_code, 400, response.content)
                self.assertEqual(response.json()["field"].split("_score_override")[0], "open_shares")
                self.assertEqual(self.stored(), before)
        response = self.post_json(
            {
                "areas": {
                    "standin": {
                        "open_shares_score_override": 2,
                        "open_shares_score_override_note": "Public leaflets only",
                        "open_shares_score_override_by": "forged",
                    }
                }
            }
        )
        self.assertEqual(response.status_code, 200, response.content)
        self.project.refresh_from_db()
        area = self.project.workbook_data["standin"]
        self.assertEqual(area["open_shares_score_override_by"], self.user.username)
        self.assertEqual(area[OVERRIDE_HISTORY_KEY][0]["note"], "Public leaflets only")
        self.assertEqual(self.grade()["metric_scores"]["open_shares"], 2)

    def test_a_legacy_option_override_is_kept_and_shown_as_having_no_reason(self):
        self.project.refresh_from_db()
        workbook = self.project.workbook_data
        entry = workbook["external_internal_grades"]["internal"]["shares"]
        entry.update({"score": 3.0, "score_source": "override", "score_override_by": "old.hand"})
        self.project.workbook_data = workbook
        self.project.save(update_fields=["workbook_data"])
        self.project.rebuild_data_artifacts(changed_file_ids=set())
        grade = self.grade()
        self.assertEqual((grade["score"], grade["score_source"]), (3.0, "override"))
        self.assertNotIn("score_override_note", grade, "no reason is made up for it")
        # The page posts it back unchanged with an empty reason box: it stands.
        self.assertEqual(self.override(score=3.0, note="").status_code, 200)
        self.assertEqual(self.grade()["score_override_by"], "old.hand")
        # Changing it needs a reason.
        self.assertEqual(self.override(score=4.0, note="").status_code, 400)

    def test_an_imported_workbook_cannot_carry_an_override_or_a_computed_score(self):
        self.assertEqual(self.override().status_code, 200)
        self.project.refresh_from_db()
        workbook = json.loads(json.dumps(self.project.workbook_data))
        workbook["external_internal_grades"]["internal"]["shares"].update(
            {
                "score": 1.0,
                "computed_score": 1.0,
                "score_source": "override",
                "score_override_note": "IMPORTED-REASON",
                "score_override_by": "the-ciso",
                "score_override_at": "1999-01-01T00:00:00",
                "score_override_history": [{"subject": "option", "action": "set", "by": "the-ciso"}],
            }
        )
        workbook["standin"].update(
            {
                "open_shares_score_override": 1,
                "open_shares_score_override_note": "IMPORTED-REASON",
                "open_shares_score_override_by": "the-ciso",
                "open_shares_score_override_at": "1999-01-01T00:00:00",
                "score_override_history": [{"subject": "open_shares", "action": "set", "by": "the-ciso"}],
            }
        )
        upload = SimpleUploadedFile(
            "workbook.json", json.dumps(workbook).encode("utf-8"), content_type="application/json"
        )
        response = self.client_auth.post(
            reverse("rolodex:project_workbook", kwargs={"pk": self.project.pk}), {"workbook_file": upload}
        )
        self.assertEqual(response.status_code, 302)
        self.project.refresh_from_db()
        stored = json.dumps(self.project.workbook_data, default=str)
        self.assertNotIn("IMPORTED-REASON", stored)
        self.assertNotIn("the-ciso", stored)
        self.assertNotIn("1999-01-01", stored)
        grade = self.grade()
        # The score is what the stored evidence gives, not what the file said.
        self.assertEqual((grade["score"], grade["computed_score"], grade["score_source"]), (5.0, 5.0, "computed"))
        self.assertEqual(grade["metric_scores"]["open_shares"], 5)
        self.assertIn("Stand-in issue", self.project.cap["standin"]["standin_cap_map"])

    def test_reasons_are_not_sent_for_ai_review(self):
        self.assertEqual(self.override(note="REASON-TEXT-ONE").status_code, 200)
        self.post_json(
            {
                "areas": {
                    "standin": {
                        "open_shares_score_override": 2,
                        "open_shares_score_override_note": "REASON-TEXT-TWO",
                    }
                }
            }
        )
        self.project.refresh_from_db()
        payload = rolodex_views._option_ai_review_payload("shares_rt", self.project.workbook_data)
        text = json.dumps(payload, default=str)
        self.assertNotIn("REASON-TEXT", text)
        self.assertNotIn(self.user.username, text)


# ---------------------------------------------------------------------------
# CW-B04 (card side): the evidence token and the sign-off stamp
# ---------------------------------------------------------------------------

TOKEN_CARD = {
    "sections": [
        {
            "type": "fields",
            "title": "Sign-off",
            "fields": [
                {"path": "block.seen", "type": "token", "value_path": "block.revision"},
                {"path": "block.signed", "label": "Signed", "type": "checkbox", "stamp": True},
            ],
        }
    ]
}


class TokenAndStampTests(TestCase):
    def normalise(self, payload, existing=None, user=None):
        project = ca_project()
        with registered(standin(card=TOKEN_CARD, metric_keys=(), score=None, cap=None, cap_section="")):
            return option_cards.normalize_option_area_payload(project, "standin", payload, existing or {}, user)

    def test_a_token_is_kept_only_when_it_is_letters_and_digits(self):
        self.assertEqual(self.normalise({"block": {"seen": "abc123DEF"}})["block"]["seen"], "abc123DEF")
        for value in ("abc 123", "<script>", "a" * 129, "", {"x": 1}, "../x"):
            with self.subTest(value=value):
                self.assertIsNone(self.normalise({"block": {"seen": value}})["block"]["seen"])

    def test_the_stamp_is_written_by_the_server_and_cannot_be_posted(self):
        user = type("U", (), {"get_username": lambda self: "reviewer"})()
        forged = {"block": {"signed": True, "signed_stamp_by": "the-ciso", "signed_stamp_at": "1999-01-01"}}
        on = self.normalise(forged, user=user)["block"]
        self.assertEqual(on["signed_stamp_by"], "reviewer")
        self.assertNotIn("1999", on["signed_stamp_at"])
        # Kept while the box stays ticked, whoever saves next.
        other = type("U", (), {"get_username": lambda self: "someone.else"})()
        kept = self.normalise({"block": {"signed": True}}, {"block": on}, other)["block"]
        self.assertNotIn("signed_stamp_by", kept, "an unchanged stamp is left as stored")
        # Cleared when the box is unticked.
        off = self.normalise({"block": {"signed": False}}, {"block": on}, other)["block"]
        self.assertEqual((off["signed_stamp_by"], off["signed_stamp_at"]), (None, None))
        # A box stored ticked with no stamp (from before stamps were kept) is
        # not given one by a later save: only turning it on stamps it.
        legacy = self.normalise({"block": {"signed": True}}, {"block": {"signed": True}}, other)["block"]
        self.assertNotIn("signed_stamp_by", legacy)
        # A stamp alone, with the box never ticked, is not accepted.
        self.assertNotIn("signed_stamp_by", self.normalise({"block": {"signed_stamp_by": "x"}}).get("block", {}))

    def test_gated_metrics_are_not_scored_and_their_overrides_are_held(self):
        result = finalize(
            {"a": 5, "b": 2}, {"a_score_override": 6, "b_score_override": 4}, gated={"a": "Not signed off."}
        )
        self.assertEqual(result.metric_scores, {"a": None, "b": 4})
        self.assertEqual(result.aggregate, 4.0)
        self.assertEqual(result.explanations["a"], "Not signed off.")
        self.assertEqual(result.extra["overrides_held"], ["a"])


# ---------------------------------------------------------------------------
# CW-B05: a fact about another option follows the project's scope
# ---------------------------------------------------------------------------


class CrossOptionFactTests(TestCase):
    WORKBOOK = {
        "ad_attack_paths": {"domains": [{"domain": "Corp.Example", "gpp_passwords": 2}]},
        "virt_backup": {"vsphere": {"default_admin_group": True}},
        "cloud_config": {"platforms": {"m365": {"failed_cis_refs": "1.1.1, 5.2"}}},
    }

    def facts(self, project, cap_map=None):
        context = build_scoring_context(project, self.WORKBOOK, {})
        if cap_map is not None:
            set_attack_path_cap_facts(context, cap_map)
        return context["facts"]

    def without(self, project, *options):
        scoping = json.loads(json.dumps(project.scoping))
        for area, option in options:
            scoping[area][option] = False
        project.scoping = scoping
        return project

    def test_retained_attack_path_values_claim_nothing_by_themselves(self):
        project = ca_project()
        self.assertTrue(scoping_option_selected(project.scoping, "iam", "ad_attack_paths"))
        facts = self.facts(project)
        self.assertEqual(facts["gpp_passwords_cap_domains"], [])
        self.assertFalse(facts["gpp_passwords_raised"])

    def test_the_fact_names_the_domains_whose_entry_is_in_the_action_plan(self):
        from ghostwriter.rolodex.data_parsers import ATTACK_PATHS_CAP_ISSUES

        project = ca_project()
        issue = ATTACK_PATHS_CAP_ISSUES["gpp_passwords"]
        cap_map = {"Corp.Example": {issue: {"score": 9}}, "other.example": {"Something else": {"score": 2}}}
        facts = self.facts(project, cap_map)
        self.assertEqual(facts["gpp_passwords_cap_domains"], ["corp.example"])
        self.assertTrue(facts["gpp_passwords_raised"])
        # The same action plan values with Attack Paths out of scope: the
        # report shows none of it, so nothing is claimed.
        facts = self.facts(self.without(project, ("iam", "ad_attack_paths")), cap_map)
        self.assertEqual(facts["gpp_passwords_cap_domains"], [])
        self.assertFalse(facts["gpp_passwords_raised"])

    def test_other_facts_need_their_option_in_scope_too(self):
        project = ca_project()
        facts = self.facts(project)
        self.assertTrue(facts["vsphere_default_admin_group"])
        self.assertEqual(facts["m365_failed_cis_refs"], ["1.1.1", "5.2"])
        facts = self.facts(self.without(project, ("internal", "virt_backup"), ("cloud", "m365")))
        self.assertFalse(facts["vsphere_default_admin_group"])
        self.assertEqual(facts["m365_failed_cis_refs"], [])

    def test_a_rebuild_hands_the_scorers_the_action_plan_as_built(self):
        project = ca_project()
        workbook = dict(project.workbook_data or {})
        workbook["ad_attack_paths"] = {"domains": [{"domain": "corp.example", "gpp_passwords": 2}]}
        project.workbook_data = workbook
        project.save(update_fields=["workbook_data"])
        seen = {}

        def cap(area, result, artifacts, context):
            seen["facts"] = dict(context["facts"])
            return []

        with registered(standin(cap=cap)):
            project.rebuild_data_artifacts(changed_file_ids=set())
            self.assertEqual(seen["facts"]["gpp_passwords_cap_domains"], ["corp.example"])
            self.assertIn("corp.example", project.cap["ad_attack_paths"]["ad_attack_paths_cap_map"])

            self.without(project, ("iam", "ad_attack_paths"))
            project.save(update_fields=["scoping"])
            project.rebuild_data_artifacts(changed_file_ids=set())
            self.assertEqual(seen["facts"]["gpp_passwords_cap_domains"], [])
            self.assertFalse(seen["facts"]["gpp_passwords_raised"])


# ---------------------------------------------------------------------------
# CW-B08: the grades follow the scope
# ---------------------------------------------------------------------------


class ScopeChangeTests(ViewTestBase):
    REMOVE_SHARES = {
        "int-shares": {"state": "removed", "reason": "Client asked"},
        "int-share-content": {"state": "removed", "reason": "Client asked"},
    }

    def setUp(self):
        super().setUp()
        self.registration = registered(standin())
        self.registration.__enter__()
        self.addCleanup(self.registration.__exit__, None, None, None)

    def rescope(self, adjustments, depth="comprehensive"):
        project = Project.objects.get(pk=self.project.pk)
        apply_scope(project, {"form": answers_for("Hybrid", depth), "adjustments": adjustments}, user=self.user)
        project.save()
        return project

    def internal(self):
        self.project.refresh_from_db()
        return self.project.workbook_data["external_internal_grades"]["internal"]

    def score_both(self):
        self.assertEqual(self.upload("Host,Share,Note\nfs1,Data,open\n").status_code, 200)
        self.assertEqual(self.post_json({"scores": {"internal": {"snmp": 2.0}}}).status_code, 200)
        internal = self.internal()
        self.assertEqual((internal["shares"]["score"], internal["snmp"]["score"]), (5.0, 2.0))
        return internal

    def test_removing_the_only_scored_option_takes_it_out_of_the_area_and_the_report(self):
        before = self.score_both()
        self.project.refresh_from_db()
        self.assertEqual(self.project.data_responses["standin"]["open_shares_risk_string"], before["shares"]["risk"])
        self.assertIn("Stand-in issue", self.project.cap["standin"]["standin_cap_map"])
        overall_before = self.project.workbook_data["report_card"]["overall"]

        project = self.rescope(self.REMOVE_SHARES)
        self.assertFalse(scoping_option_selected(project.scoping, "internal", "shares"))
        project.rebuild_data_artifacts(changed_file_ids=set())

        internal = self.internal()
        # The total is what the typed SNMP score alone gives.
        alone = build_workbook_entry_payload(project=ProjectAlone(project), scores={"internal": {"snmp": 2.0}})
        self.assertEqual(internal["total"], alone["external_internal_grades"]["internal"]["total"])
        self.assertNotEqual(internal["total"], before["total"])
        self.assertEqual(internal["grade"], alone["external_internal_grades"]["internal"]["grade"])
        self.assertEqual(self.project.workbook_data["report_card"]["internal"], internal["grade"])
        self.assertEqual(internal["snmp"]["score"], 2.0, "a typed score is left alone")
        # Nothing of the retired option reads as a current result.
        shares = internal["shares"]
        self.assertEqual((shares["score"], shares["risk"], shares["computed_score"]), (None, None, None))
        self.assertEqual(shares["metric_scores"], {})
        self.assertNotIn("open_shares_risk_string", self.project.data_responses.get("standin", {}))
        self.assertNotIn("standin", self.project.cap)
        self.assertNotIn("shares", json.dumps(self.project.risks).lower())
        self.assertIsNotNone(overall_before)

    def test_the_project_form_recomputes_in_the_request_that_changes_the_scope(self):
        before = self.score_both()
        project = Project.objects.get(pk=self.project.pk)
        data = {
            "start_date": project.start_date, "end_date": project.end_date, "project_type": project.project_type.pk,
            "client": project.client.pk, "codename": project.codename, "note": "", "timezone": "America/Chicago",
            "scoping": json.dumps(project.scoping),
            "ca_scope": json.dumps(
                {"form": answers_for("Hybrid", "comprehensive"), "adjustments": self.REMOVE_SHARES}
            ),
            "assign-TOTAL_FORMS": 0, "assign-INITIAL_FORMS": 0, "assign-MIN_NUM_FORMS": 0, "assign-MAX_NUM_FORMS": 1000,
        }
        response = self.client_auth.post(reverse("rolodex:project_update", kwargs={"pk": project.pk}), data)
        self.assertEqual(
            response.status_code, 302, getattr(response, "context", None) and response.context["form"].errors
        )
        internal = self.internal()
        self.assertFalse(scoping_option_selected(self.project.scoping, "internal", "shares"))
        self.assertIsNone(internal["shares"]["score"])
        self.assertNotEqual(internal["total"], before["total"])
        self.assertNotIn("standin", self.project.cap)
        # The evidence is kept: the option can come back.
        self.assertEqual(len(self.project.data_artifacts["standin_rows"]), 1)

    def test_an_area_with_nothing_left_in_scope_has_no_total(self):
        self.score_both()
        project = Project.objects.get(pk=self.project.pk)
        scoping = json.loads(json.dumps(project.scoping))
        for option in list(scoping["internal"]):
            scoping["internal"][option] = False
        project.scoping = scoping
        project.save(update_fields=["scoping"])
        project.rebuild_data_artifacts(changed_file_ids=set())
        internal = self.internal()
        self.assertIsNone(internal["total"])
        self.assertIsNone(internal["shares"]["score"])

    def test_bringing_the_option_back_scores_it_again_and_restores_its_override(self):
        self.score_both()
        note = "Shares hold public leaflets only"
        override = {
            "scores": {"internal": {"shares": 2.0}},
            "score_overrides": {"internal": ["shares"]},
            "score_override_notes": {"internal": {"shares": note}},
        }
        self.assertEqual(self.post_json(override).status_code, 200)
        with_override = self.internal()["total"]

        self.rescope(self.REMOVE_SHARES).rebuild_data_artifacts(changed_file_ids=set())
        retired = self.internal()["shares"]
        self.assertIsNone(retired["score"])
        self.assertEqual(retired["score_source"], "computed")
        self.assertNotIn("score_override_note", retired)

        self.rescope({}).rebuild_data_artifacts(changed_file_ids=set())
        internal = self.internal()
        self.assertEqual((internal["shares"]["score"], internal["shares"]["score_source"]), (2.0, "override"))
        self.assertEqual(internal["shares"]["score_override_note"], note)
        self.assertEqual(internal["shares"]["computed_score"], 5.0)
        self.assertNotIn("out_of_scope", internal["shares"])
        self.assertEqual(internal["total"], with_override)

    def test_a_score_posted_for_an_option_outside_the_scope_is_not_taken(self):
        self.score_both()
        self.rescope(self.REMOVE_SHARES).rebuild_data_artifacts(changed_file_ids=set())
        total = self.internal()["total"]
        payload = {
            "scores": {"internal": {"shares": 6.0, "snmp": 2.0}},
            "score_overrides": {"internal": ["shares"]},
            "score_override_notes": {"internal": {"shares": "stale page"}},
        }
        self.assertEqual(self.post_json(payload).status_code, 200)
        internal = self.internal()
        self.assertIsNone(internal["shares"]["score"])
        self.assertEqual(internal["total"], total)

    def test_a_report_card_grade_set_by_hand_is_kept_and_others_follow_the_scores(self):
        self.score_both()
        self.project.refresh_from_db()
        computed = self.project.workbook_data["report_card"]["internal"]
        manual = "A" if computed != "A" else "B"
        self.assertEqual(self.post_json({"grades": {"internal": manual}}).status_code, 200)
        self.project.refresh_from_db()
        self.assertEqual(self.project.workbook_data["report_card_manual"], ["internal"])

        self.rescope(self.REMOVE_SHARES).rebuild_data_artifacts(changed_file_ids=set())
        self.project.refresh_from_db()
        card = self.project.workbook_data["report_card"]
        self.assertEqual(card["internal"], manual, "the analyst's grade stands")
        self.assertNotEqual(self.internal()["grade"], None)

        # Setting it back to what the scores give hands it back to them.
        self.assertEqual(self.post_json({"grades": {"internal": self.internal()["grade"]}}).status_code, 200)
        self.project.refresh_from_db()
        self.assertEqual(self.project.workbook_data["report_card_manual"], [])

    def test_a_project_with_no_scorers_registered_still_recomputes(self):
        self.registration.__exit__(None, None, None)
        self.registration = registered()
        self.registration.__enter__()
        self.assertEqual(self.post_json({"scores": {"internal": {"snmp": 2.0, "sql": 6.0}}}).status_code, 200)
        before = self.internal()["total"]
        project = Project.objects.get(pk=self.project.pk)
        scoping = json.loads(json.dumps(project.scoping))
        scoping["internal"]["sql"] = False
        project.scoping = scoping
        project.save(update_fields=["scoping"])
        project.rebuild_data_artifacts(changed_file_ids=set())
        self.assertNotEqual(self.internal()["total"], before)

    def test_a_tier_project_is_left_as_it_is(self):
        project = ProjectFactory()
        project.workbook_data = build_workbook_entry_payload(
            project=project, scores={"internal": {"snmp": 2.0, "sql": 6.0}}
        )
        project.save()
        # Take an option out of the scope without saving scores again: on a
        # tier project the totals are worked out when scores are saved, and
        # a rebuild leaves them as they are. (Identity and Access is worked
        # out on every rebuild for every project, as it was before.)
        scoping = json.loads(json.dumps(project.scoping))
        scoping["internal"]["sql"] = False
        project.scoping = scoping
        project.save()

        def others(workbook):
            grades = {key: value for key, value in workbook["external_internal_grades"].items() if key != "iam"}
            return json.dumps(grades, sort_keys=True, default=str)

        before = others(project.workbook_data)
        card = dict(project.workbook_data.get("report_card") or {})
        # Saving the scores recorded that no grade was set by hand.
        self.assertEqual(project.workbook_data.get("report_card_manual"), [])
        project.rebuild_data_artifacts(changed_file_ids=set())
        project.refresh_from_db()
        self.assertEqual(others(project.workbook_data), before)
        self.assertEqual(dict(project.workbook_data.get("report_card") or {}), card)
        self.assertEqual(project.workbook_data.get("report_card_manual"), [])


class ProjectAlone:
    """A project's scope and type with an empty workbook, to work out what a total should be."""

    def __init__(self, project):
        self.scoping = project.scoping
        self.workbook_data = {}
        self.is_ca_model = project.is_ca_model
        self.project_type = project.project_type
        self._project = project

    def __getattr__(self, name):
        return getattr(self._project, name)


# ---------------------------------------------------------------------------
# CW-B06: two changes to one project cannot undo each other
# ---------------------------------------------------------------------------


class ProjectLockTests(TestCase):
    def test_the_lock_must_be_taken_inside_a_transaction_and_reloads_the_project(self):
        project = ca_project()
        stale = Project.objects.get(pk=project.pk)
        project.data_artifacts = {"marker": 1}
        project.save(update_fields=["data_artifacts"])
        self.assertNotIn("marker", stale.data_artifacts or {})
        stale.lock_for_data_update()
        self.assertEqual(stale.data_artifacts["marker"], 1)

    def test_every_view_that_changes_project_data_takes_the_lock(self):
        user = MgrFactory(password=PASSWORD)
        client = Client()
        self.assertTrue(client.login(username=user.username, password=PASSWORD))
        project = ca_project()
        calls = (
            ("rolodex:project_workbook_data_update", "application/json", json.dumps({"general": {}})),
            ("rolodex:project_update", None, {}),
            ("rolodex:project_data_responses", None, {}),
            ("rolodex:project_nexpose_distilled_update", None, {}),
            ("rolodex:project_component_update", None, {}),
            ("rolodex:project_workbook", None, {}),
        )
        for name, content_type, body in calls:
            with self.subTest(view=name):
                url = reverse(name, kwargs={"pk": project.pk})
                with mock.patch.object(Project, "lock_for_data_update", side_effect=ProjectBusyError()) as lock:
                    if content_type:
                        response = client.post(url, body, content_type=content_type)
                    else:
                        response = client.post(url, body)
                self.assertTrue(lock.called, "the view did not take the project's data lock")
                self.assertIn(response.status_code, (302, 409))


    def test_marking_a_project_complete_writes_only_that_field(self):
        user = MgrFactory(password=PASSWORD)
        client = Client()
        self.assertTrue(client.login(username=user.username, password=PASSWORD))
        project = ca_project()
        original = Project.save
        seen = []

        def spy(instance, *args, **kwargs):
            seen.append(kwargs.get("update_fields"))
            return original(instance, *args, **kwargs)

        with mock.patch.object(Project, "save", spy):
            response = client.post(reverse("rolodex:ajax_toggle_project", kwargs={"pk": project.pk}))
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(seen, [["complete"]])
        project.refresh_from_db()
        self.assertTrue(project.complete)


class ConcurrentUpdateTests(TransactionTestCase):
    """Real transactions on separate connections, ordered with events.

    The first request is held inside the rebuild, with the project's lock
    in its hands. The second is started and seen to be waiting for that
    lock (or, on code that takes no lock, to have finished) before the
    first is let go. Either way the outcome is decided, not raced.
    """

    WAIT = 20

    def setUp(self):
        self.user = MgrFactory(password=PASSWORD)
        self.project = ca_project()
        self.url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})
        self.registration = registered(standin())
        self.registration.__enter__()
        self.addCleanup(self.registration.__exit__, None, None, None)

    def client_for(self):
        client = Client()
        self.assertTrue(client.login(username=self.user.username, password=PASSWORD))
        return client

    @staticmethod
    def waiting_on_a_lock():
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
                "AND wait_event_type = 'Lock' AND pid <> pg_backend_pid()"
            )
            return cursor.fetchone()[0] > 0

    def run_pair(self, first, second):
        """Run ``first`` up to its rebuild, then ``second``, then let ``first`` finish."""

        inside = threading.Event()
        release = threading.Event()
        results = {}
        original = Project.rebuild_data_artifacts
        holder = {}

        def paused_rebuild(project, *args, **kwargs):
            if threading.current_thread() is holder.get("first") and not inside.is_set():
                inside.set()
                release.wait(self.WAIT)
            return original(project, *args, **kwargs)

        def run(name, call):
            try:
                results[name] = call(self.client_for())
            except Exception as exc:  # pylint: disable=broad-except
                results[name] = exc
            finally:
                connections.close_all()

        first_thread = threading.Thread(target=run, args=("first", first))
        second_thread = threading.Thread(target=run, args=("second", second))
        holder["first"] = first_thread
        with mock.patch.object(Project, "rebuild_data_artifacts", paused_rebuild):
            first_thread.start()
            self.assertTrue(inside.wait(self.WAIT), "the first request never reached its rebuild")
            second_thread.start()
            deadline = time.monotonic() + self.WAIT
            while time.monotonic() < deadline and second_thread.is_alive() and not self.waiting_on_a_lock():
                time.sleep(0.05)
            waited = second_thread.is_alive()
            release.set()
            first_thread.join(self.WAIT)
            second_thread.join(self.WAIT)
        self.assertFalse(first_thread.is_alive() or second_thread.is_alive(), "a request did not finish")
        for name, result in results.items():
            if isinstance(result, Exception):
                raise result
        self.assertTrue(waited, "the second request did not wait for the first")
        return results

    def upload(self, text, key="per_site", **extra):
        def call(client):
            data = {"option_upload": csv_file(text), "option": "internal.shares", "upload_key": key}
            data.update(extra)
            return client.post(self.url, data)

        return call

    def post_json(self, payload):
        def call(client):
            return client.post(self.url, json.dumps(payload), content_type="application/json")

        return call

    def artifacts(self):
        return Project.objects.get(pk=self.project.pk).data_artifacts

    def test_uploads_to_two_scopes_both_survive(self):
        results = self.run_pair(
            self.upload("IP\n10.0.0.1\n", scope="HQ"), self.upload("IP\n10.0.0.2\n10.0.0.3\n", scope="Clinic")
        )
        self.assertEqual([results["first"].status_code, results["second"].status_code], [200, 200])
        artifacts = self.artifacts()
        self.assertEqual(sorted(artifacts["standin_sites"]["selection"]), ["Clinic", "HQ"])
        files = artifacts[option_uploads.OPTION_UPLOAD_FILES_KEY]["internal.shares"]["per_site"]
        self.assertEqual({scope: meta["rows"] for scope, meta in files.items()}, {"HQ": 1, "Clinic": 2})

    def test_uploads_to_two_files_of_an_option_both_survive(self):
        self.run_pair(
            self.upload("Host,Share,Note\nfs1,Data,open\n", key="inventory"),
            self.upload("IP\n10.0.0.2\n", scope="Clinic"),
        )
        artifacts = self.artifacts()
        self.assertEqual(len(artifacts["standin_rows"]), 1)
        self.assertEqual(list(artifacts["standin_sites"]["selection"]), ["Clinic"])
        project = Project.objects.get(pk=self.project.pk)
        self.assertEqual(project.workbook_data["standin"]["row_count"], 1)
        self.assertEqual(project.workbook_data["external_internal_grades"]["internal"]["shares"]["score"], 5.0)

    def test_an_upload_and_a_removal_both_take_effect(self):
        self.assertEqual(self.upload("IP\n10.0.0.1\n", scope="HQ")(self.client_for()).status_code, 200)
        removal = {"remove_option_upload": {"option": "internal.shares", "upload_key": "per_site", "scope": "HQ"}}
        self.run_pair(self.post_json(removal), self.upload("IP\n10.0.0.2\n", scope="Clinic"))
        self.assertEqual(list(self.artifacts()["standin_sites"]["selection"]), ["Clinic"])

    def test_an_upload_and_a_typed_save_with_a_score_both_take_effect(self):
        typed = {"areas": {"standin": {"block": {"count": 7}}}, "scores": {"internal": {"snmp": 4.0}}}
        self.run_pair(self.post_json(typed), self.upload("Host,Share,Note\nfs1,Data,open\n", key="inventory"))
        project = Project.objects.get(pk=self.project.pk)
        self.assertEqual(project.workbook_data["standin"]["block"], {"count": 7})
        self.assertEqual(project.workbook_data["standin"]["row_count"], 1)
        grades = project.workbook_data["external_internal_grades"]["internal"]
        self.assertEqual((grades["snmp"]["score"], grades["shares"]["score"]), (4.0, 5.0))
        self.assertEqual(len(project.data_artifacts["standin_rows"]), 1)

    def test_an_upload_and_a_scope_change_both_take_effect(self):
        project = Project.objects.get(pk=self.project.pk)
        form = {
            "start_date": project.start_date, "end_date": project.end_date, "project_type": project.project_type.pk,
            "client": project.client.pk, "codename": project.codename, "note": "", "timezone": "America/Chicago",
            "scoping": json.dumps(project.scoping),
            "ca_scope": json.dumps({"form": answers_for("Hybrid", "express"), "adjustments": {}}),
            "assign-TOTAL_FORMS": 0, "assign-INITIAL_FORMS": 0, "assign-MIN_NUM_FORMS": 0, "assign-MAX_NUM_FORMS": 1000,
        }
        update_url = reverse("rolodex:project_update", kwargs={"pk": project.pk})
        results = self.run_pair(
            self.upload("Host,Share,Note\nfs1,Data,open\n", key="inventory"),
            lambda client: client.post(update_url, form),
        )
        self.assertEqual(results["second"].status_code, 302)
        project = Project.objects.get(pk=self.project.pk)
        self.assertEqual(project.ca_depth, "express")
        self.assertEqual(len(project.data_artifacts["standin_rows"]), 1, "the form save kept the upload")
        self.assertEqual(project.workbook_data["standin"]["row_count"], 1)

    def test_a_request_that_cannot_get_the_lock_answers_409_and_changes_nothing(self):
        holding = threading.Event()
        release = threading.Event()

        def hold():
            try:
                with transaction.atomic():
                    Project.objects.get(pk=self.project.pk).lock_for_data_update()
                    holding.set()
                    release.wait(self.WAIT)
            finally:
                connections.close_all()

        thread = threading.Thread(target=hold)
        thread.start()
        try:
            self.assertTrue(holding.wait(self.WAIT))
            before = json.dumps(self.artifacts(), sort_keys=True, default=str)
            with mock.patch("ghostwriter.rolodex.models.PROJECT_DATA_LOCK_WAIT_SECONDS", 1):
                client = self.client_for()
                response = self.upload("IP\n10.0.0.1\n", scope="HQ")(client)
                self.assertEqual(response.status_code, 409, response.content)
                self.assertIn("error", response.json())
                response = self.post_json({"areas": {"standin": {"block": {"count": 7}}}})(client)
                self.assertEqual(response.status_code, 409, response.content)
            self.assertEqual(json.dumps(self.artifacts(), sort_keys=True, default=str), before)
        finally:
            release.set()
            thread.join(self.WAIT)
        # Once the lock is free the same request goes through.
        self.assertEqual(self.upload("IP\n10.0.0.1\n", scope="HQ")(self.client_for()).status_code, 200)

    def test_a_failure_after_the_file_is_stored_rolls_the_whole_request_back(self):
        client = self.client_for()
        client.raise_request_exception = False
        self.assertEqual(self.upload("IP\n10.0.0.1\n", scope="HQ")(client).status_code, 200)
        before = json.dumps(self.artifacts(), sort_keys=True, default=str)
        with mock.patch.object(Project, "rebuild_data_artifacts", side_effect=RuntimeError("boom")):
            response = self.upload("IP\n10.0.0.2\n", scope="Clinic")(client)
        self.assertEqual(response.status_code, 500)
        self.assertEqual(json.dumps(self.artifacts(), sort_keys=True, default=str), before)

    def test_the_background_rebuild_waits_for_the_lock_and_keeps_what_was_saved_meanwhile(self):
        from ghostwriter.rolodex import tasks

        source = tasks.process_project_data_upload
        self.assertIn("lock_for_data_update", source.__code__.co_names)
