"""Tests for the boundary between the stored File Shares evidence and what a client is sent.

The stored rows keep everything that was uploaded. The report context
(``ProjectSerializer``), the project page and the ordinary supplemental
documents hold only rows built from an allow list; the full paths leave
through the full-path export alone, which is asked for by hand and logged.

Every host, share, person and path here is made up.
"""

# Standard Libraries
import io
import json
import zipfile
from unittest import mock

# Django Imports
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, TestCase
from django.urls import reverse

# 3rd Party Libraries
from openpyxl import load_workbook

# Ghostwriter Libraries
from ghostwriter.factories import MgrFactory, UserFactory
from ghostwriter.modules.custom_serializers import ProjectSerializer
from ghostwriter.reporting import supplemental_export
from ghostwriter.reporting.supplemental_export import (
    ShareFindingsExportTooLarge,
    SupplementalDocumentBuilder,
    build_share_findings_export,
)
from ghostwriter.rolodex.models import Project, ShareFindingsExportLog
from ghostwriter.rolodex.scoring.types import UploadSpec
from ghostwriter.rolodex.share_paths import (
    EXPORT_NOTICE,
    HOST_PLACEHOLDER,
    SHARE_CLEANUP_COLUMNS,
    SHARE_ERROR_COLUMNS,
    SHARE_INVENTORY_COLUMNS,
    SHARE_PLACEHOLDER,
    SHARE_SUMMARY_COLUMNS,
)
from ghostwriter.rolodex.tests.test_scoring_registry import ca_project, registered, standin
from ghostwriter.rolodex.tests.test_share_paths import ERROR_TEXTS, PRIVATE_WORDS, RAW_PATHS

PASSWORD = "SuperNaturalReporting!"
CREDENTIALS = "Credentials stored in files readable by all domain users"
READABLE = "File shares readable by all domain users"
GPP_ISSUE = "Plaintext Credentials Recoverable from Group Policy Preferences on SYSVOL"

INVENTORY_HEADER = (
    "Host,Share,ShareClass,Type,Remark,EnumeratedAs,Tested,RegularRead,RegularWrite,RegularEntries,"
    "AdminEntries,Expected,Notes"
)
FINDINGS_HEADER = "Host,Share,Path,Stage,Category,RuleID,MatchCount,SizeBytes,Modified"
SUMMARY_HEADER = (
    "Host,Share,EntriesListed,FilesOpened,Truncated,CredentialFindings,PHIFindings,PIIFindings,"
    "SensitiveFileFindings,AccessDeniedDirs,Seconds"
)


def quoted(value):
    """Return ``value`` as one CSV cell."""

    return '"' + str(value).replace('"', '""') + '"'


def line(*cells):
    return ",".join(quoted(cell) for cell in cells)


def needles():
    """Everything that must be found nowhere a client can read: each raw path, as written and as JSON writes it."""

    found = []
    for path in RAW_PATHS.values():
        found.append(path)
        found.append(json.dumps(path)[1:-1])
    return found + list(PRIVATE_WORDS)


def inventory_csv():
    """An inventory whose remarks, notes, hosts and shares hold a path in every spelling."""

    rows = [
        line("FS01", "C$", "Admin", "Disk", "Default share", "admin", "Yes", "No", "Not Tested", "", "14", "No", ""),
        line("FS01", "Dept", "Standard", "Disk", "Team files", "admin", "Yes", "Yes", "Yes", "8", "8", "No", ""),
        line("DC01", "SYSVOL", "System", "Disk", "Logon share", "admin", "Yes", "Yes", "No", "2", "2", "Yes", ""),
    ]
    refused = ("admin", "Yes", "No", "Not Tested", "", "", "No")
    for path in RAW_PATHS.values():
        rows.append(line("FS02", "Scans", "Standard", "Disk", path, *refused, path))
        rows.append(line(path, "Apps", "Standard", "Disk", "see " + path, *refused, ""))
        rows.append(line("FS03", path, "Standard", "Disk", "", *refused, "at " + path))
    return INVENTORY_HEADER + "\n" + "\n".join(rows) + "\n"


def errors_csv():
    rows = [line("FS09", "", "reachability", "unreachable")]
    rows += [line("FS01", "Dept", "read", text) for text in ERROR_TEXTS]
    rows += [line(path, "Dept", "write", "delete failed: " + path) for path in RAW_PATHS.values()]
    rows += [line("FS01", path, "sample", path) for path in RAW_PATHS.values()]
    return "Host,Share,Stage,Error\n" + "\n".join(rows) + "\n"


def cleanup_csv():
    rows = [line("FS01", "Dept", r"\\FS01\Dept\ecfirst-0a1b2c3d.txt")]
    rows += [line("FS01", "Dept", path) for path in RAW_PATHS.values()]
    rows += [line(path, path, "ecfirst-4e5f6a7b.txt") for path in RAW_PATHS.values()]
    return "Host,Share,Path\n" + "\n".join(rows) + "\n"


def summary_csv():
    rows = [line("FS01", "Dept", "5000", "200", "Yes", "1", "0", "2", "0", "3", "41.2")]
    rows += [line(path, path, "1", "1", "No", "0", "0", "0", "0", "0", "1") for path in RAW_PATHS.values()]
    return SUMMARY_HEADER + "\n" + "\n".join(rows) + "\n"


def findings_csv():
    rows = [
        line("FS01", "Dept", path, "content", "Credential", "C-PASSASSIGN", "1", "512", "2026-02-03 04:05:06")
        for path in RAW_PATHS.values()
    ]
    rows += [
        line(path, "Dept", r"HR\notes one.txt", "content", "PII", "C-SSN", "2", "900", "2026-02-03 04:05:06")
        for path in RAW_PATHS.values()
    ]
    rows += [
        line("FS01", path, r"HR\notes two.txt", "filename", "SensitiveFile", "F-BACKUP", "1", "900", "2026-02-03")
        for path in RAW_PATHS.values()
    ]
    return FINDINGS_HEADER + "\n" + "\n".join(rows) + "\n"


class ShareBoundaryCase(TestCase):
    """A Comprehensive project whose File Shares files hold a path wherever a cell lets one in."""

    @classmethod
    def setUpTestData(cls):
        cls.manager = MgrFactory(password=PASSWORD)
        cls.outsider = UserFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.manager.username, password=PASSWORD))
        self.project = ca_project()
        self.update_url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})
        self.export_url = reverse("rolodex:project_share_findings_export", kwargs={"pk": self.project.pk})

    def upload(self, key, text, name="rows.csv", project=None):
        url = self.update_url
        if project is not None:
            url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": project.pk})
        upload = SimpleUploadedFile(name, text.encode("utf-8"), content_type="text/csv")
        return self.client_auth.post(url, {"option_upload": upload, "option": "internal.shares", "upload_key": key})

    def upload_everything(self):
        """Upload the five files and return the page's answers."""

        responses = []
        for key, text in (
            ("shares", inventory_csv()),
            ("errors", errors_csv()),
            ("cleanup", cleanup_csv()),
            ("summary", summary_csv()),
            ("findings", findings_csv()),
        ):
            response = self.upload(key, text)
            self.assertEqual(response.status_code, 200, response.content)
            responses.append(response)
        self.project.refresh_from_db()
        return responses

    def poison_stored_rows(self):
        """Put a path where a file can no longer carry one: rows as they could be stored before files were checked."""

        project = Project.objects.get(pk=self.project.pk)
        artifacts = dict(project.data_artifacts or {})
        paths = list(RAW_PATHS.values())
        artifacts["shares_findings"] = list(artifacts.get("shares_findings") or []) + [
            {
                "Host": "FS01",
                "Share": "Dept",
                "Path": r"HR\notes six.txt",
                "Stage": path,
                "Category": path,
                "RuleID": path,
                "MatchCount": path,
                "SizeBytes": path,
                "Modified": path,
            }
            for path in paths
        ]
        artifacts["shares"] = list(artifacts.get("shares") or []) + [
            {
                "Host": "FS04",
                "Share": "Media",
                "ShareClass": path,
                "Type": path,
                "Remark": path,
                "EnumeratedAs": path,
                "Tested": path,
                "RegularRead": path,
                "RegularWrite": path,
                "RegularEntries": path,
                "AdminEntries": path,
                "Expected": path,
                "Notes": path,
                "Unlisted": path,
            }
            for path in paths
        ]
        artifacts["shares_summary"] = list(artifacts.get("shares_summary") or []) + [
            dict({column: path for column in SHARE_SUMMARY_COLUMNS}, Unlisted=path) for path in paths
        ]
        artifacts["shares_errors"] = list(artifacts.get("shares_errors") or []) + [
            {"Host": "FS01", "Share": "Dept", "Stage": path, "Error": path, "Unlisted": path} for path in paths
        ]
        # The record of the uploaded files, with a typed name and fields nobody lists.
        files = dict(artifacts.get("option_upload_files") or {})
        records = dict(files.get("internal.shares") or {})
        records["shares"] = dict(records.get("shares") or {"rows": 1}, file_name=paths[0], comment=paths[1])
        records[paths[2]] = {"file_name": paths[3], "rows": 1}
        files["internal.shares"] = records
        artifacts["option_upload_files"] = files
        workbook = dict(project.workbook_data or {})
        shares = dict(workbook.get("shares") or {})
        shares["cleanup_shares"] = [{"host": path, "share": path, "files": 1, "note": path} for path in paths]
        workbook["shares"] = shares
        Project.objects.filter(pk=project.pk).update(data_artifacts=artifacts, workbook_data=workbook)
        self.project = Project.objects.get(pk=project.pk)

    def assert_nothing_private(self, text, where):
        for needle in needles():
            self.assertNotIn(needle, text, f"{needle!r} found in {where}")

    def bundle(self):
        """Return the ordinary supplemental documents as the download zips them."""

        files = SupplementalDocumentBuilder(self.project).build()
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as bundle:
            for name, content in files:
                bundle.writestr(name, content)
        archive.seek(0)
        return zipfile.ZipFile(archive)

    def sheets(self, bundle):
        """Yield ``(file name, sheet name, rows)`` for every sheet in a bundle."""

        for name in bundle.namelist():
            if not name.endswith(".xlsx"):
                continue
            for sheet in load_workbook(io.BytesIO(bundle.read(name))).worksheets:
                yield name, sheet.title, list(sheet.iter_rows(values_only=True))


class StoredEvidenceTests(ShareBoundaryCase):
    def test_the_stored_rows_keep_what_was_uploaded(self):
        self.upload_everything()
        artifacts = self.project.data_artifacts
        path = RAW_PATHS["unc"]
        self.assertIn(path, [row["Remark"] for row in artifacts["shares"]])
        self.assertIn(path, [row["Notes"] for row in artifacts["shares"]])
        self.assertIn(path, [row["Host"] for row in artifacts["shares"]])
        self.assertIn(ERROR_TEXTS[0], [row["Error"] for row in artifacts["shares_errors"]])
        self.assertIn(path, [row["Path"] for row in artifacts["shares_cleanup"]])
        self.assertIn(path, [row["Path"] for row in artifacts["shares_findings"]])
        self.assertEqual(len(artifacts["shares_findings"]), 3 * len(RAW_PATHS))


class PageAndWorkbookTests(ShareBoundaryCase):
    def test_no_answer_to_an_upload_holds_anything_private(self):
        for response in self.upload_everything():
            self.assert_nothing_private(response.content.decode("utf-8"), "the page's answer")

    def test_workbook_values_scores_and_action_plan_hold_nothing_private(self):
        self.upload_everything()
        self.assert_nothing_private(json.dumps(self.project.workbook_data, default=str), "workbook_data")
        plain = json.dumps(self.project.workbook_data, default=str, ensure_ascii=False)
        self.assert_nothing_private(plain, "workbook_data")
        self.assert_nothing_private(json.dumps(self.project.cap, default=str), "cap")
        self.assert_nothing_private(json.dumps(self.project.data_responses, default=str), "data_responses")
        cleanup = self.project.workbook_data["shares"]["cleanup_shares"]
        self.assertIn({"host": "FS01", "share": "Dept", "files": 1 + len(RAW_PATHS)}, cleanup)
        self.assertEqual(
            sum(1 for row in cleanup if (row["host"], row["share"]) == (HOST_PLACEHOLDER, SHARE_PLACEHOLDER)),
            len(RAW_PATHS),
        )

    def test_the_project_page_holds_nothing_private(self):
        self.upload_everything()
        response = self.client_auth.get(reverse("rolodex:project_detail", kwargs={"pk": self.project.pk}))
        self.assertEqual(response.status_code, 200)
        self.assert_nothing_private(response.content.decode("utf-8"), "the project page")


class ReportContextTests(ShareBoundaryCase):
    def context(self):
        data = ProjectSerializer(self.project).data
        return data, json.dumps(data, default=str), json.dumps(data, default=str, ensure_ascii=False)

    def test_nothing_private_is_anywhere_in_the_report_context(self):
        self.upload_everything()
        _, escaped, plain = self.context()
        self.assert_nothing_private(escaped, "the report context")
        self.assert_nothing_private(plain, "the report context")

    def test_nothing_private_from_rows_stored_before_files_were_checked(self):
        self.upload_everything()
        self.poison_stored_rows()
        data, escaped, plain = self.context()
        self.assert_nothing_private(escaped, "the report context")
        self.assert_nothing_private(plain, "the report context")
        shares = data["workbook_data"]["shares"]
        self.assertEqual(
            shares["cleanup_shares"],
            [{"host": HOST_PLACEHOLDER, "share": SHARE_PLACEHOLDER, "files": 1}] * len(RAW_PATHS),
        )
        self.assertEqual({row["modified"] for row in shares["report_rows"]}, {"", "2026-02-03"})
        records = data["data_artifacts"]["option_upload_files"]["internal.shares"]
        self.assertTrue(set(records) <= {"shares", "findings", "summary", "errors", "cleanup"})
        for record in records.values():
            self.assertTrue(set(record) <= {"rows", "unparsed", "uploaded_by", "uploaded_at", "upload_id"})

    def test_only_rows_stored_directly_are_also_clean(self):
        # No upload at all: the rows were put on the project some other way.
        self.poison_stored_rows()
        data, escaped, plain = self.context()
        self.assert_nothing_private(escaped, "the report context")
        self.assert_nothing_private(plain, "the report context")
        self.assertNotIn("shares_findings", data["data_artifacts"])

    def test_each_share_artifact_holds_only_its_client_columns(self):
        self.upload_everything()
        data, _, _ = self.context()
        artifacts = data["data_artifacts"]
        self.assertNotIn("shares_findings", artifacts)
        columns = {
            "shares": SHARE_INVENTORY_COLUMNS,
            "shares_summary": SHARE_SUMMARY_COLUMNS,
            "shares_errors": SHARE_ERROR_COLUMNS,
            "shares_cleanup": SHARE_CLEANUP_COLUMNS,
        }
        for key, expected in columns.items():
            self.assertTrue(artifacts[key], key)
            for row in artifacts[key]:
                self.assertEqual(tuple(row), expected, key)
        # Ordinary evidence is still there to read.
        self.assertIn(
            {
                "Host": "FS01",
                "Share": "Dept",
                "ShareClass": "Standard",
                "Type": "Disk",
                "EnumeratedAs": "admin",
                "Tested": "Yes",
                "RegularRead": "Yes",
                "RegularWrite": "Yes",
                "RegularEntries": "8",
                "AdminEntries": "8",
                "Expected": "No",
            },
            artifacts["shares"],
        )
        self.assertEqual(len(artifacts["shares"]), 3 + 3 * len(RAW_PATHS))
        self.assertIn(
            {"Host": "FS09", "Share": "", "Stage": "reachability", "Error": "Host unreachable", "Count": 1},
            artifacts["shares_errors"],
        )
        self.assertEqual(
            sum(row["Count"] for row in artifacts["shares_errors"]), 1 + len(ERROR_TEXTS) + 2 * len(RAW_PATHS)
        )
        self.assertEqual(sum(row["Count"] for row in artifacts["shares_cleanup"]), 1 + 2 * len(RAW_PATHS))

    def test_report_rows_are_there_and_name_the_findings_as_the_export_does(self):
        self.upload_everything()
        data, _, _ = self.context()
        rows = data["workbook_data"]["shares"]["report_rows"]
        references = [reference for row in rows for reference in row["references"]]
        self.assertEqual(sorted(references), [f"FS-{number:04d}" for number in range(1, 3 * len(RAW_PATHS) + 1)])
        response = self.client_auth.post(self.export_url)
        sheet = load_workbook(io.BytesIO(response.content)).active
        export = {row[0]: row for row in list(sheet.iter_rows(values_only=True))[2:]}
        self.assertEqual(sorted(export), sorted(references))
        for row in rows:
            for reference in row["references"]:
                self.assertEqual(export[reference][8], row["path"])
                self.assertEqual(export[reference][4:7], (row["category"], row["what_matched"], row["matched_on"]))

    def test_record_of_the_uploaded_files_keeps_no_typed_name(self):
        typed = f"{PRIVATE_WORDS[0]} Ngozi {PRIVATE_WORDS[8]} alpha.csv"
        response = self.upload("shares", inventory_csv(), name=typed)
        self.assertEqual(response.status_code, 200, response.content)
        self.project.refresh_from_db()
        stored = self.project.data_artifacts["option_upload_files"]["internal.shares"]["shares"]
        self.assertEqual(stored["file_name"], typed)
        data, escaped, plain = self.context()
        record = data["data_artifacts"]["option_upload_files"]["internal.shares"]["shares"]
        self.assertNotIn("file_name", record)
        self.assertEqual(record["rows"], 3 + 3 * len(RAW_PATHS))
        self.assertTrue(set(record) <= {"rows", "unparsed", "uploaded_by", "uploaded_at", "upload_id"})
        self.assert_nothing_private(escaped, "the report context")
        self.assert_nothing_private(plain, "the report context")

    def test_a_project_with_no_share_files_is_left_alone(self):
        data, _, _ = self.context()
        for key in ("shares", "shares_findings", "shares_summary", "shares_errors", "shares_cleanup"):
            self.assertNotIn(key, data["data_artifacts"])
        self.assertNotIn("report_rows", data["workbook_data"].get("shares") or {})


class SupplementalBundleTests(ShareBoundaryCase):
    def test_the_bundle_holds_nothing_private(self):
        self.upload_everything()
        self.poison_stored_rows()
        bundle = self.bundle()
        seen = 0
        for name, title, rows in self.sheets(bundle):
            self.assert_nothing_private(name + " " + title, "a sheet name")
            for row in rows:
                for value in row:
                    seen += 1
                    self.assert_nothing_private(str(value), f"{name} / {title}")
        self.assertTrue(seen)
        for name in bundle.namelist():
            self.assertNotIn("FileShare-Findings", name)

    def test_file_shares_workbook_holds_the_inventory_and_summary_only(self):
        self.upload_everything()
        sheets = {title: rows for name, title, rows in self.sheets(self.bundle()) if "File Shares" in name}
        self.assertEqual(sorted(sheets), ["Sampling summary", "Share inventory"])
        self.assertEqual(sheets["Share inventory"][0], SHARE_INVENTORY_COLUMNS)
        self.assertEqual(sheets["Sampling summary"][0], SHARE_SUMMARY_COLUMNS)
        self.assertEqual(len(sheets["Share inventory"]), 1 + 3 + 3 * len(RAW_PATHS))
        self.assertIn(
            ("FS01", "Dept", "Standard", "Disk", "admin", "Yes", "Yes", "Yes", "8", "8", "No"),
            sheets["Share inventory"],
        )
        self.assertIn(
            ("FS01", "Dept", "5000", "200", "Yes", "1", "0", "2", "0", "3", "41.2"), sheets["Sampling summary"]
        )
        for rows in sheets.values():
            for header in ("Remark", "Notes", "Error", "Path"):
                self.assertNotIn(header, rows[0])

    def test_every_cell_is_written_as_text(self):
        project = Project.objects.get(pk=self.project.pk)
        artifacts = dict(project.data_artifacts or {})
        artifacts["shares"] = [
            {
                "Host": "=1+1",
                "Share": "=SUM(A1)",
                "ShareClass": "Standard",
                "Type": "Disk",
                "Tested": "Yes",
                "RegularRead": "Yes",
                "RegularWrite": "No",
                "RegularEntries": "8",
            }
        ]
        Project.objects.filter(pk=project.pk).update(data_artifacts=artifacts)
        self.project = Project.objects.get(pk=project.pk)
        bundle = self.bundle()
        name = next(name for name in bundle.namelist() if "File Shares" in name)
        sheet = load_workbook(io.BytesIO(bundle.read(name))).active
        for row in sheet.iter_rows():
            for cell in row:
                self.assertIn(cell.data_type, ("s", "n"))
                if cell.value is not None:
                    self.assertEqual(cell.data_type, "s")
                    self.assertIsInstance(cell.value, str)
        # A count stays a text cell, and a formula-shaped host is not a host name.
        self.assertEqual([cell.value for cell in sheet[2]][:2], [HOST_PLACEHOLDER, "=SUM(A1)"])
        self.assertEqual(sheet.cell(row=2, column=9).value, "8")

    def test_prose_columns_of_any_option_are_left_out(self):
        prose = UploadSpec(
            key="inventory",
            label="Inventory",
            artifact_key="standin_rows",
            required_headers=("Host", "Share"),
            optional_headers=("Note", "Detail"),
            free_text_headers=("Note", " detail "),
        )
        project = Project.objects.get(pk=self.project.pk)
        artifacts = dict(project.data_artifacts or {})
        artifacts["standin_rows"] = [
            {"Host": "fs1", "Share": "Data", "Note": RAW_PATHS["unc"], "Detail": RAW_PATHS["absolute"], "Extra": "x"}
        ]
        Project.objects.filter(pk=project.pk).update(data_artifacts=artifacts)
        self.project = Project.objects.get(pk=project.pk)
        with registered(standin(uploads=(prose,))):
            sheets = list(self.sheets(self.bundle()))
        standin_sheets = [(title, rows) for name, title, rows in sheets if "Stand-in" in name]
        self.assertEqual(standin_sheets, [("Inventory", [("Host", "Share"), ("fs1", "Data")])])

    def test_an_upload_that_is_all_prose_makes_no_sheet(self):
        prose = UploadSpec(
            key="inventory",
            label="Inventory",
            artifact_key="standin_rows",
            required_headers=("Note",),
            free_text_headers=("Note",),
        )
        project = Project.objects.get(pk=self.project.pk)
        artifacts = dict(project.data_artifacts or {})
        artifacts["standin_rows"] = [{"Note": RAW_PATHS["unc"]}]
        Project.objects.filter(pk=project.pk).update(data_artifacts=artifacts)
        self.project = Project.objects.get(pk=project.pk)
        with registered(standin(uploads=(prose,))):
            names = self.bundle().namelist()
        self.assertFalse(any("Stand-in" in name for name in names))


class FullPathExportTests(ShareBoundaryCase):
    def test_export_holds_the_stored_paths_and_is_logged_once(self):
        self.upload_everything()
        response = self.client_auth.post(self.export_url)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Cache-Control"], "no-store")
        self.assertIn("_FileShare-Findings_", response["Content-Disposition"])

        sheet = load_workbook(io.BytesIO(response.content)).active
        rows = list(sheet.iter_rows(values_only=True))
        self.assertEqual(rows[0][0], EXPORT_NOTICE)
        self.assertEqual(
            rows[1],
            (
                "Reference",
                "Host",
                "Share",
                "Path",
                "Category",
                "What matched",
                "Opened or matched on name",
                "Modified",
                "Path as written in the report",
            ),
        )
        body = rows[2:]
        stored = self.project.data_artifacts["shares_findings"]
        self.assertEqual(len(body), len(stored))
        self.assertEqual(sorted(row[3] for row in body), sorted(row["Path"] for row in stored))
        self.assertEqual(sorted(row[1] for row in body), sorted(row["Host"] for row in stored))
        self.assertEqual([row[0] for row in body], [f"FS-{number:04d}" for number in range(1, len(stored) + 1)])
        for path in RAW_PATHS.values():
            self.assertIn(path, [row[3] for row in body])
        for row in body:
            self.assertIn(row[7], ("2026-02-03 04:05:06", "2026-02-03"))
            for word in PRIVATE_WORDS:
                self.assertNotIn(word, row[8])

        log = ShareFindingsExportLog.objects.get()
        self.assertEqual(
            (log.project_id, log.user_id, log.username, log.row_count),
            (self.project.pk, self.manager.pk, self.manager.username, len(stored)),
        )
        # A second request is a second export, logged on its own.
        self.assertEqual(self.client_auth.post(self.export_url).status_code, 200)
        self.assertEqual(ShareFindingsExportLog.objects.count(), 2)

    def test_every_cell_of_the_export_is_text(self):
        project = Project.objects.get(pk=self.project.pk)
        artifacts = dict(project.data_artifacts or {})
        artifacts["shares_findings"] = [
            {"Host": "=1+1", "Share": "@SUM(A1)", "Path": "=HYPERLINK(\"http://x\")", "Stage": "content",
             "Category": "PII", "RuleID": "C-SSN", "MatchCount": "1", "Modified": "=NOW()"},
            {"Host": "FS01", "Share": "Dept", "Path": "+cmd|' /C calc'!A0", "Stage": "content",
             "Category": "PII", "RuleID": "C-SSN", "MatchCount": "1", "Modified": "2026-02-03 04:05:06"},
        ]
        Project.objects.filter(pk=project.pk).update(data_artifacts=artifacts)
        response = self.client_auth.post(self.export_url)
        sheet = load_workbook(io.BytesIO(response.content)).active
        for row in sheet.iter_rows(min_row=2):
            for cell in row:
                self.assertEqual(cell.data_type, "s", cell.coordinate)
        values = [[cell.value for cell in row] for row in sheet.iter_rows(min_row=3)]
        self.assertEqual(sorted(row[3] for row in values), ["+cmd|' /C calc'!A0", "=HYPERLINK(\"http://x\")"])
        # A modified cell that is not a date is left blank, never copied.
        self.assertEqual(sorted(row[7] or "" for row in values), ["", "2026-02-03 04:05:06"])

    def test_export_is_not_in_the_bundle(self):
        self.upload_everything()
        bundle = self.bundle()
        for name in bundle.namelist():
            self.assertNotIn("FileShare-Findings", name)
        for name, title, rows in self.sheets(bundle):
            self.assertNotEqual(title, "File Share Findings")
            for row in rows:
                self.assertNotIn(EXPORT_NOTICE, row)
                self.assertNotIn("Path as written in the report", row)
        self.assertEqual(ShareFindingsExportLog.objects.count(), 0)

    def test_get_and_requests_without_edit_rights_export_nothing_and_log_nothing(self):
        self.upload_everything()
        response = self.client_auth.get(self.export_url)
        self.assertEqual(response.status_code, 405)
        self.assert_nothing_private(response.content.decode("utf-8", "replace"), "the answer to a GET")
        other = Client()
        self.assertTrue(other.login(username=self.outsider.username, password=PASSWORD))
        for response in (other.post(self.export_url), other.get(self.export_url)):
            self.assertIn(response.status_code, (403, 405))
            self.assertNotIn("spreadsheetml", response.get("Content-Type", ""))
            self.assert_nothing_private(response.content.decode("utf-8", "replace"), "the answer to an outsider")
        self.assertEqual(other.post(self.export_url).status_code, 403)
        self.assertEqual(Client().post(self.export_url).status_code, 302)
        self.assertEqual(ShareFindingsExportLog.objects.count(), 0)

    def test_no_findings_exports_nothing_and_logs_nothing(self):
        self.assertEqual(self.client_auth.post(self.export_url).status_code, 404)
        self.upload("shares", inventory_csv())
        self.assertEqual(self.client_auth.post(self.export_url).status_code, 404)
        self.assertEqual(ShareFindingsExportLog.objects.count(), 0)

    def test_more_rows_than_the_limit_are_refused_before_anything_is_written(self):
        self.upload_everything()
        stored = len(self.project.data_artifacts["shares_findings"])
        self.assertEqual(supplemental_export.SHARE_FINDINGS_EXPORT_MAX_ROWS, 250000)
        with mock.patch.object(supplemental_export, "SHARE_FINDINGS_EXPORT_MAX_ROWS", stored - 1):
            with mock.patch.object(supplemental_export, "Workbook") as workbook:
                with self.assertRaises(ShareFindingsExportTooLarge) as raised:
                    build_share_findings_export(self.project)
                workbook.assert_not_called()
        message = str(raised.exception)
        self.assertIn(str(stored), message)
        self.assertIn(str(stored - 1), message)
        self.assert_nothing_private(message, "the refusal")
        with mock.patch.object(supplemental_export, "SHARE_FINDINGS_EXPORT_MAX_ROWS", stored):
            _, content, row_count = build_share_findings_export(self.project)
        self.assertEqual(row_count, stored)
        self.assertTrue(content)

    def test_export_is_written_a_row_at_a_time(self):
        self.upload_everything()
        with mock.patch.object(supplemental_export, "Workbook", wraps=supplemental_export.Workbook) as workbook:
            name, content, row_count = build_share_findings_export(self.project)
        options = workbook.call_args[0][1]
        self.assertTrue(options["constant_memory"])
        self.assertNotIn("in_memory", options)
        self.assertEqual(
            (options["strings_to_formulas"], options["strings_to_urls"], options["strings_to_numbers"]),
            (False, False, False),
        )
        self.assertEqual(row_count, 3 * len(RAW_PATHS))
        self.assertTrue(name.endswith(".xlsx"))
        rows = list(load_workbook(io.BytesIO(content)).active.iter_rows(values_only=True))
        self.assertEqual(len(rows), 2 + row_count)


class UploadRefusalTests(ShareBoundaryCase):
    """A file that cannot be told apart from a clean result is refused, and nothing changes."""

    VALID = (
        "Host,Share,ShareClass,Type,Tested,RegularRead,RegularWrite\n"
        "FS01,C$,Admin,Disk,Yes,No,Not Tested\n"
        "FS01,Dept,Standard,Disk,Yes,Yes,Not Tested\n"
    )

    def grade(self):
        self.project.refresh_from_db()
        return self.project.workbook_data["external_internal_grades"]["internal"]["shares"]

    def snapshot(self):
        self.project.refresh_from_db()
        return json.dumps(
            [self.project.data_artifacts, self.project.workbook_data, self.project.cap], sort_keys=True, default=str
        )

    def test_the_two_files_of_the_review_are_refused_and_change_nothing(self):
        self.assertEqual(self.upload("shares", self.VALID).status_code, 200)
        self.assertEqual(self.grade()["metric_scores"]["readable_shares"], 2)
        before = self.snapshot()
        short = "Host,Share,ShareClass,Type,Tested,RegularRead,RegularWrite\nFS,Team-zq,standard,disk,Yes\n"
        twice = (
            "Host,Share,ShareClass,Type,Tested,RegularRead,RegularWrite,RegularRead\n"
            "FS,Team-zq,standard,disk,Yes,Yes,No,No\n"
        )
        for text in (short, twice):
            response = self.upload("shares", text)
            self.assertEqual(response.status_code, 400, response.content)
            self.assertNotIn("zq", response.content.decode("utf-8"))
            self.assertEqual(self.snapshot(), before)
        self.assertIn(READABLE, self.project.cap["shares"]["shares_cap_map"])

    def test_the_same_files_as_a_first_upload_score_nothing(self):
        short = "Host,Share,ShareClass,Type,Tested,RegularRead,RegularWrite\nFS,Team,standard,disk,Yes\n"
        self.assertEqual(self.upload("shares", short).status_code, 400)
        self.project.refresh_from_db()
        self.assertNotIn("shares", self.project.data_artifacts or {})
        grade = (self.project.workbook_data.get("external_internal_grades") or {}).get("internal", {}).get("shares")
        self.assertFalse((grade or {}).get("metric_scores", {}).get("readable_shares"))

    def test_rows_with_no_answer_are_not_assessed_all_the_way_to_the_report(self):
        text = (
            "Host,Share,ShareClass,Type,Tested,RegularRead,RegularWrite\n"
            "FS01,Dept,Standard,Disk,Yes,Error,Not Tested\n"
            "FS01,Apps,Standard,Disk,Yes,Manual,Not Tested\n"
            "FS01,Scans,Standard,Disk,No,,Not Tested\n"
        )
        self.assertEqual(self.upload("shares", text).status_code, 200)
        grade = self.grade()
        self.assertIsNone(grade["metric_scores"]["readable_shares"])
        self.assertIn("readable_shares", grade["not_assessed"])
        self.assertNotIn(READABLE, (self.project.cap.get("shares") or {}).get("shares_cap_map") or {})
        data = ProjectSerializer(self.project).data
        reported = data["workbook_data"]["external_internal_grades"]["internal"]["shares"]
        self.assertIsNone(reported["metric_scores"]["readable_shares"])
        self.assertIn("readable_shares", reported["not_assessed"])
        notes = data["workbook_data"]["shares"]["warnings"]
        self.assertTrue(any("Read access could not be judged for 3 of 3" in note for note in notes))

    def test_a_positive_beside_rows_with_no_answer_is_scored_and_raised(self):
        text = (
            "Host,Share,ShareClass,Type,Tested,RegularRead,RegularWrite\n"
            "FS01,Dept,Standard,Disk,Yes,Yes,Not Tested\n"
            "FS01,Apps,Standard,Disk,Yes,Error,Not Tested\n"
        )
        self.assertEqual(self.upload("shares", text).status_code, 200)
        grade = self.grade()
        self.assertEqual(grade["metric_scores"]["readable_shares"], 2)
        self.assertIn(READABLE, self.project.cap["shares"]["shares_cap_map"])
        notes = self.project.workbook_data["shares"]["warnings"]
        self.assertTrue(any("Read access could not be judged for 1 of 2" in note for note in notes))

    def test_every_share_tested_and_refused_is_a_clean_result(self):
        text = (
            "Host,Share,ShareClass,Type,Tested,RegularRead,RegularWrite\n"
            "FS01,Dept,Standard,Disk,Yes,No,Not Tested\n"
            "FS01,C$,Admin,Disk,Yes,No,Not Tested\n"
        )
        self.assertEqual(self.upload("shares", text).status_code, 200)
        grade = self.grade()
        self.assertEqual(grade["metric_scores"]["readable_shares"], 1)
        self.assertEqual(grade["metric_scores"]["admin_share_access"], 1)
        self.assertFalse((self.project.cap.get("shares") or {}).get("shares_cap_map"))

    def test_an_empty_findings_file_means_nothing_found(self):
        self.assertEqual(self.upload("shares", self.VALID).status_code, 200)
        self.assertEqual(self.upload("findings", FINDINGS_HEADER + "\n").status_code, 200)
        grade = self.grade()
        for metric in ("exposed_credentials", "exposed_regulated_data", "sensitive_filenames"):
            self.assertEqual(grade["metric_scores"][metric], 1)


class GroupPolicyPasswordEntryTests(ShareBoundaryCase):
    """The File Shares credentials entry and the attack-path Group Policy password entry, through a rebuild."""

    DOMAIN = "corp.example"
    INVENTORY = (
        "Host,Share,ShareClass,Type,Tested,RegularRead,RegularWrite\n"
        "DC01,SYSVOL,System,Disk,Yes,Yes,Not Tested\n"
    )

    def findings(self, domain=None, extra=""):
        domain = domain or self.DOMAIN
        return (
            FINDINGS_HEADER
            + "\n"
            + f"DC01,SYSVOL,{domain}\\Policies\\{{31B2}}\\Machine\\Preferences\\Groups\\Groups.xml,"
            + "content,Credential,C-CPASSWORD,1,512,2026-02-03 04:05:06\n"
            + extra
        )

    def set_attack_paths(self, in_scope, domain=None, gpp_passwords=1):
        """Keep attack-path values on the project and put the option in or out of its scope."""

        project = Project.objects.get(pk=self.project.pk)
        workbook = dict(project.workbook_data or {})
        workbook["ad_attack_paths"] = {"domains": [{"domain": domain or self.DOMAIN, "gpp_passwords": gpp_passwords}]}
        scoping = json.loads(json.dumps(project.scoping or {}))
        iam = dict(scoping.get("iam") or {})
        iam["selected"] = True
        iam["ad_attack_paths"] = bool(in_scope)
        scoping["iam"] = iam
        project.workbook_data = workbook
        project.scoping = scoping
        project.rebuild_data_artifacts()
        project.save()
        self.project = Project.objects.get(pk=project.pk)
        return self.project

    def cap(self):
        self.project.refresh_from_db()
        cap = self.project.cap or {}
        return (
            (cap.get("shares") or {}).get("shares_cap_map") or {},
            (cap.get("ad_attack_paths") or {}).get("ad_attack_paths_cap_map") or {},
        )

    def upload_shares(self, findings):
        self.assertEqual(self.upload("shares", self.INVENTORY).status_code, 200)
        response = self.upload("findings", findings)
        self.assertEqual(response.status_code, 200, response.content)

    def test_kept_attack_path_values_out_of_scope_keep_the_file_shares_entry(self):
        self.set_attack_paths(in_scope=False)
        self.upload_shares(self.findings())
        shares, _ = self.cap()
        self.assertIn(CREDENTIALS, shares)

    def test_same_domain_in_scope_is_raised_once_by_attack_paths(self):
        self.set_attack_paths(in_scope=True)
        self.upload_shares(self.findings())
        shares, attack_paths = self.cap()
        self.assertIn(GPP_ISSUE, attack_paths.get(self.DOMAIN, {}))
        self.assertNotIn(CREDENTIALS, shares)
        # The count and the score still show the file.
        self.assertEqual(self.project.workbook_data["shares"]["credential_content_files"], 1)
        grade = self.project.workbook_data["external_internal_grades"]["internal"]["shares"]
        self.assertEqual(grade["metric_scores"]["exposed_credentials"], 5)

    def test_taking_attack_paths_out_of_scope_brings_the_file_shares_entry_back(self):
        self.set_attack_paths(in_scope=True)
        self.upload_shares(self.findings())
        self.assertNotIn(CREDENTIALS, self.cap()[0])
        self.set_attack_paths(in_scope=False)
        self.assertIn(CREDENTIALS, self.cap()[0])
        self.set_attack_paths(in_scope=True)
        self.assertNotIn(CREDENTIALS, self.cap()[0])

    def test_attack_paths_in_scope_with_nothing_raised_keeps_the_file_shares_entry(self):
        self.set_attack_paths(in_scope=True, gpp_passwords=0)
        self.upload_shares(self.findings())
        shares, attack_paths = self.cap()
        self.assertNotIn(GPP_ISSUE, attack_paths.get(self.DOMAIN, {}))
        self.assertIn(CREDENTIALS, shares)

    def test_a_different_domain_keeps_the_file_shares_entry(self):
        self.set_attack_paths(in_scope=True, domain="other.example")
        self.upload_shares(self.findings())
        shares, attack_paths = self.cap()
        self.assertIn(GPP_ISSUE, attack_paths.get("other.example", {}))
        self.assertIn(CREDENTIALS, shares)

    def test_a_second_credential_keeps_the_file_shares_entry(self):
        self.set_attack_paths(in_scope=True)
        extra = "FS01,Dept,IT\\Scripts\\map drives.ps1,content,Credential,C-NETUSE,1,300,2026-02-03 04:05:06\n"
        self.upload_shares(self.findings(extra=extra))
        shares, attack_paths = self.cap()
        self.assertIn(GPP_ISSUE, attack_paths.get(self.DOMAIN, {}))
        self.assertIn(CREDENTIALS, shares)
