"""The ``duplicates`` tab of the password workbook, grouped by NTLM hash.

It has to match what ``passwordProcessing.ps1`` writes for the same file: one
row for each hash that two or more accounts of a domain hold, cracked or not.
Every hash and password here is made up.
"""

# Standard Libraries
import base64
import io

# Django Imports
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, SimpleTestCase, TestCase
from django.urls import reverse

# 3rd Party Libraries
from openpyxl import load_workbook

# Ghostwriter Libraries
from ghostwriter.factories import ProjectFactory, UserFactory
from ghostwriter.modules.linting_utils import LINTER_CONTEXT
from ghostwriter.reporting.supplemental_export import SupplementalDocumentBuilder
from ghostwriter.rolodex import password_scope
from ghostwriter.rolodex import views as rolodex_views

HEADERS = ["NTLM Hash", "NTLM Password", "Count", "Usernames"]

HASH_MIXED = "aaaa0000aaaa0000aaaa0000aaaa0001"
HASH_UNCRACKED = "bbbb0000bbbb0000bbbb0000bbbb0002"
HASH_ONCE = "cccc0000cccc0000cccc0000cccc0003"
HASH_LAB = "dddd0000dddd0000dddd0000dddd0004"
HASH_BLANK = password_scope.EMPTY_NT_HASH

CSV_HEADER = (
    "Domain,Username,LM Hash,NTLM Hash,NTLM Password,NTLM State,User Info,Last Changed Time,Lockout,Disabled,"
    "Expired,No Expire\n"
)


def csv_row(
    domain, username, ntlm_hash, password="", state="Not Cracked", disabled="N"
):
    return f"{domain},{username},,{ntlm_hash},{password},{state},,2026-01-01,N,{disabled},N,N\n"


PASSWORD_CSV = CSV_HEADER + "".join(
    [
        # Shared by a cracked and an uncracked row, the hash written in two cases.
        csv_row("corp.test", "bob", HASH_MIXED.upper()),
        csv_row("corp.test", "alice", HASH_MIXED, "Synthetic-Pass-1", "Cracked"),
        # Shared by three accounts, none cracked: a disabled and a machine account count too.
        csv_row("corp.test", "erin", HASH_UNCRACKED),
        csv_row("corp.test", "dave", HASH_UNCRACKED, disabled="Y"),
        csv_row("corp.test", "WKSTN01$", HASH_UNCRACKED),
        # The hash of an empty password.
        csv_row("corp.test", "guest", HASH_BLANK, "", "Cracked"),
        csv_row("corp.test", "kiosk", HASH_BLANK, "", "Cracked", disabled="Y"),
        # Held once in this domain.
        csv_row("corp.test", "solo", HASH_ONCE, "Synthetic-Pass-3", "Cracked"),
        # No hash at all.
        csv_row("corp.test", "nohash", ""),
        # Another domain: a hash of corp.test held once here, and a pair of its own.
        csv_row("lab.test", "zed", HASH_MIXED, "Synthetic-Pass-1", "Cracked"),
        csv_row("lab.test", "yan", HASH_LAB, "Synthetic-Pass-4", "Cracked"),
        csv_row("lab.test", "xia", HASH_LAB, "Synthetic-Pass-4", "Cracked"),
        # A domain where nothing is shared.
        csv_row("single.test", "only", HASH_ONCE, "Synthetic-Pass-3", "Cracked"),
    ]
)

EXPECTED_CORP = [
    [HASH_UNCRACKED, "Not Cracked", 3, "dave; erin; WKSTN01$"],
    [HASH_BLANK, "(blank password)", 2, "guest; kiosk"],
    [HASH_MIXED, "Synthetic-Pass-1", 2, "alice; bob"],
]
EXPECTED_LAB = [[HASH_LAB, "Synthetic-Pass-4", 2, "xia; yan"]]


def processed():
    view = rolodex_views.ProjectWorkbookDataUpdate
    rows, error = view._parse_password_csv(
        SimpleUploadedFile("hashes.csv", PASSWORD_CSV.encode("utf-8"))
    )
    assert error is None, error
    return view._process_password_csv(rows, {})


def as_cells(entries):
    return [[entry[header] for header in HEADERS] for entry in entries]


def sheet_rows(workbook_bytes, name):
    workbook = load_workbook(io.BytesIO(workbook_bytes))
    return [list(row) for row in workbook[name].iter_rows(values_only=True)]


def sheet_names(workbook_bytes):
    return load_workbook(io.BytesIO(workbook_bytes)).sheetnames


def analyst_workbook(payload):
    return rolodex_views.ProjectWorkbookDataUpdate._render_password_workbook(
        payload["raw"], payload["domains"]
    )


def client_workbook(payload):
    return SupplementalDocumentBuilder._render_password_workbook(
        payload["raw"], payload["domains"], include_ntlm_state=False
    )


RENDERERS = (("analyst", analyst_workbook), ("client", client_workbook))


class DuplicateHashRowsTests(SimpleTestCase):
    def rows(self, *accounts):
        """Rows of the cracking file, from accounts given one by one or as one list."""

        if len(accounts) == 1 and not isinstance(accounts[0], tuple):
            accounts = tuple(accounts[0])
        return [
            {
                "Username": username,
                "NTLM Hash": ntlm_hash,
                "NTLM Password": password,
                "NTLM State": state,
            }
            for username, ntlm_hash, password, state in accounts
        ]

    def test_columns_and_their_order(self):
        self.assertEqual(list(password_scope.DUPLICATES_HEADERS), HEADERS)
        rows = self.rows(
            ("a", HASH_LAB, "Synthetic-Pass-4", "Cracked"),
            ("b", HASH_LAB, "Synthetic-Pass-4", "Cracked"),
        )
        self.assertEqual(
            list(password_scope.build_duplicate_hash_rows(rows)[0]), HEADERS
        )

    def test_a_hash_held_once_is_not_listed(self):
        rows = self.rows(
            ("a", HASH_ONCE, "Synthetic-Pass-3", "Cracked"),
            ("b", HASH_LAB, "", "Not Cracked"),
            ("c", "", "", "Not Cracked"),
            ("d", "   ", "", "Not Cracked"),
        )
        self.assertEqual(password_scope.build_duplicate_hash_rows(rows), [])
        self.assertEqual(password_scope.build_duplicate_hash_rows([]), [])
        self.assertEqual(password_scope.build_duplicate_hash_rows(None), [])

    def test_uncracked_accounts_are_grouped(self):
        rows = self.rows(
            (name, HASH_UNCRACKED, "", "Not Cracked") for name in ("a", "b")
        )
        self.assertEqual(
            as_cells(password_scope.build_duplicate_hash_rows(rows)),
            [[HASH_UNCRACKED, "Not Cracked", 2, "a; b"]],
        )

    def test_cracked_password_is_shown_when_any_account_was_cracked(self):
        rows = self.rows(
            ("a", HASH_MIXED, "", "Not Cracked"),
            ("b", f"  {HASH_MIXED.upper()} ", "Synthetic-Pass-1", "Cracked"),
            ("c", HASH_MIXED, "", "not cracked"),
        )
        self.assertEqual(
            as_cells(password_scope.build_duplicate_hash_rows(rows)),
            [[HASH_MIXED, "Synthetic-Pass-1", 3, "a; b; c"]],
        )

    def test_a_password_on_a_row_marked_not_cracked_is_not_used(self):
        rows = self.rows(
            ("a", HASH_MIXED, "Synthetic-Stale", "Not Cracked"),
            ("b", HASH_MIXED, "", "Cracked"),
        )
        self.assertEqual(
            password_scope.build_duplicate_hash_rows(rows)[0]["NTLM Password"],
            "Not Cracked",
        )

    def test_empty_hash_is_a_blank_password_whatever_the_file_says(self):
        for password, state in (
            ("", "Cracked"),
            ("", "Not Cracked"),
            ("Synthetic-Wrong", "Cracked"),
        ):
            with self.subTest(password=password, state=state):
                rows = self.rows(
                    ("a", HASH_BLANK.upper(), password, state),
                    ("b", HASH_BLANK, password, state),
                )
                self.assertEqual(
                    as_cells(password_scope.build_duplicate_hash_rows(rows)),
                    [[HASH_BLANK, "(blank password)", 2, "a; b"]],
                )

    def test_count_is_accounts_and_usernames_are_sorted_and_unique(self):
        rows = self.rows(
            ("zoe", HASH_LAB, "", "Not Cracked"),
            ("Adam", HASH_LAB, "", "Not Cracked"),
            ("bea", HASH_LAB, "", "Not Cracked"),
            ("ZOE", HASH_LAB, "", "Not Cracked"),
        )
        entry = password_scope.build_duplicate_hash_rows(rows)[0]
        self.assertEqual(entry["Count"], 4)
        self.assertEqual(entry["Usernames"], "Adam; bea; zoe")

    def test_most_shared_first(self):
        rows = self.rows(
            [("a", HASH_LAB, "", "Not Cracked"), ("b", HASH_LAB, "", "Not Cracked")]
            + [(f"u{index}", HASH_UNCRACKED, "", "Not Cracked") for index in range(3)]
            + [
                ("c", HASH_MIXED, "", "Not Cracked"),
                ("d", HASH_MIXED, "", "Not Cracked"),
            ]
        )
        listed = [
            (entry["NTLM Hash"], entry["Count"])
            for entry in password_scope.build_duplicate_hash_rows(rows)
        ]
        self.assertEqual(listed, [(HASH_UNCRACKED, 3), (HASH_MIXED, 2), (HASH_LAB, 2)])

    def test_header_case_and_spacing_do_not_matter(self):
        rows = [
            {
                " ntlm hash ": HASH_LAB,
                "USERNAME": "a",
                "ntlm password": "Synthetic-Pass-4",
                "Ntlm State": "Cracked",
            },
            {
                " ntlm hash ": HASH_LAB,
                "USERNAME": "b",
                "ntlm password": "Synthetic-Pass-4",
                "Ntlm State": "Cracked",
            },
        ]
        self.assertEqual(
            as_cells(password_scope.build_duplicate_hash_rows(rows)),
            [[HASH_LAB, "Synthetic-Pass-4", 2, "a; b"]],
        )


class ProcessedPasswordCsvTests(SimpleTestCase):
    def setUp(self):
        self.payload = processed()

    def test_each_domain_is_grouped_by_hash_over_all_of_its_accounts(self):
        domains = self.payload["domains"]
        self.assertEqual(as_cells(domains["corp.test"]["duplicates"]), EXPECTED_CORP)
        self.assertEqual(as_cells(domains["lab.test"]["duplicates"]), EXPECTED_LAB)
        self.assertEqual(domains["single.test"]["duplicates"], [])

    def test_the_counts_made_from_the_file_are_unchanged(self):
        metrics = self.payload["metrics"]
        self.assertEqual(metrics["corp.test"]["passwords_cracked"], 4)
        self.assertEqual(metrics["corp.test"]["enabled_accounts"], 3)
        self.assertEqual(metrics["lab.test"]["passwords_cracked"], 3)
        self.assertEqual(len(self.payload["domains"]["corp.test"]["cracked"]), 4)

    def test_both_workbooks_write_the_tab_as_the_script_does(self):
        for label, render in RENDERERS:
            with self.subTest(workbook=label):
                content = render(self.payload)
                self.assertEqual(
                    sheet_rows(content, "duplicates-corp.test"),
                    [HEADERS] + EXPECTED_CORP,
                )
                self.assertEqual(
                    sheet_rows(content, "duplicates-lab.test"), [HEADERS] + EXPECTED_LAB
                )

    def test_no_tab_for_a_domain_where_no_hash_is_shared(self):
        for label, render in RENDERERS:
            with self.subTest(workbook=label):
                names = sheet_names(render(self.payload))
                self.assertNotIn("duplicates-single.test", names)
                self.assertIn("cracked-single.test", names)

    def test_artifacts_stored_before_the_change_are_regrouped_from_their_rows(self):
        legacy = processed()
        legacy["domains"]["corp.test"]["duplicates"] = [
            {"NTLM Password": "Synthetic-Pass-1", "Count": 1},
            {"NTLM Password": "Synthetic-Pass-3", "Count": 1},
        ]
        del legacy["domains"]["lab.test"]["duplicates"]
        for label, render in RENDERERS:
            with self.subTest(workbook=label):
                content = render(legacy)
                self.assertEqual(
                    sheet_rows(content, "duplicates-corp.test"),
                    [HEADERS] + EXPECTED_CORP,
                )
                self.assertEqual(
                    sheet_rows(content, "duplicates-lab.test"), [HEADERS] + EXPECTED_LAB
                )

    def test_rows_without_a_domain_are_regrouped_under_nodomain(self):
        rows = [
            {
                "Domain": "",
                "Username": name,
                "NTLM Hash": HASH_LAB,
                "NTLM Password": "",
                "NTLM State": "Not Cracked",
            }
            for name in ("a", "b")
        ]
        legacy = {
            "domain": "NoDomain",
            "duplicates": [{"NTLM Password": "Synthetic-Pass-4", "Count": 2}],
        }
        self.assertEqual(
            password_scope.duplicates_table_rows("nodomain", legacy, rows),
            [[HASH_LAB, "Not Cracked", 2, "a; b"]],
        )


class LintSampleTests(SimpleTestCase):
    def test_the_sample_duplicates_have_the_tab_columns(self):
        domains = LINTER_CONTEXT["project"]["data_artifacts"]["password"]["domains"]
        entries = [
            entry for domain in domains.values() for entry in domain["duplicates"]
        ]
        self.assertTrue(entries)
        for entry in entries:
            self.assertEqual(list(entry), HEADERS)


class StoredWorkbookDownloadTests(TestCase):
    """The analyst's download is in the current layout whenever the file was uploaded."""

    LOGIN = "Synthetic-Test-Login-1"

    def test_a_workbook_stored_before_the_change_downloads_grouped_by_hash(self):
        manager = UserFactory(password=self.LOGIN, role="manager")
        project = ProjectFactory()
        legacy = processed()
        legacy["domains"]["corp.test"]["duplicates"] = [
            {"NTLM Password": "Synthetic-Pass-1", "Count": 1}
        ]
        legacy["xlsx_base64"] = base64.b64encode(b"PK\x03\x04stale").decode("ascii")
        legacy["xlsx_filename"] = "client_Password_Report.xlsx"
        project.data_artifacts = {"password": legacy}
        project.save(update_fields=["data_artifacts"])
        client = Client()
        self.assertTrue(client.login(username=manager.username, password=self.LOGIN))

        response = client.get(
            reverse("rolodex:project_password_data_download", kwargs={"pk": project.pk})
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn("client_Password_Report.xlsx", response["Content-Disposition"])
        self.assertEqual(
            sheet_rows(response.content, "duplicates-corp.test"),
            [HEADERS] + EXPECTED_CORP,
        )
