"""The ``duplicates`` tab of the password workbook, grouped by NTLM hash, and the workbook around it.

It has to match what ``passwordProcessing.ps1`` writes for a normal cracking
file: one row for each hash that two or more accounts of a domain hold,
cracked or not. Two rules are stricter than the script (review CW-PW-03):
only a 32-character hex value is a hash, and Count is distinct accounts.
The workbook writes every cell literally (CW-PW-01), regroups older stored
lists from the rows (CW-PW-02) and never cuts a username list silently
(CW-PW-04). Every hash, account and password here is made up.
"""

# Standard Libraries
import base64
import io
import zipfile
from unittest import mock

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
from ghostwriter.rolodex import password_scope, password_workbook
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


def csv_row(domain, username, ntlm_hash, password="", state="Not Cracked", disabled="N"):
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
    rows, error = view._parse_password_csv(SimpleUploadedFile("hashes.csv", PASSWORD_CSV.encode("utf-8")))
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
    return rolodex_views.ProjectWorkbookDataUpdate._render_password_workbook(payload["raw"], payload["domains"])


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
        self.assertEqual(list(password_scope.build_duplicate_hash_rows(rows)[0]), HEADERS)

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
        rows = self.rows((name, HASH_UNCRACKED, "", "Not Cracked") for name in ("a", "b"))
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

    def test_count_is_distinct_accounts_the_same_set_the_usernames_list(self):
        rows = self.rows(
            ("zoe", HASH_LAB, "", "Not Cracked"),
            ("Adam", HASH_LAB, "", "Not Cracked"),
            ("bea", HASH_LAB, "", "Not Cracked"),
            ("ZOE", HASH_LAB, "", "Not Cracked"),
        )
        entry = password_scope.build_duplicate_hash_rows(rows)[0]
        self.assertEqual(entry["Count"], 3)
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
        listed = [(entry["NTLM Hash"], entry["Count"]) for entry in password_scope.build_duplicate_hash_rows(rows)]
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
                self.assertEqual(sheet_rows(content, "duplicates-lab.test"), [HEADERS] + EXPECTED_LAB)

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
                self.assertEqual(sheet_rows(content, "duplicates-lab.test"), [HEADERS] + EXPECTED_LAB)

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
        domains = {
            "nodomain": {"domain": "NoDomain", "duplicates": [{"NTLM Password": "Synthetic-Pass-4", "Count": 2}]}
        }
        for label, render in RENDERERS:
            with self.subTest(workbook=label):
                content = render({"raw": rows, "domains": domains})
                self.assertEqual(
                    sheet_rows(content, "duplicates-NoDomain"), [HEADERS, [HASH_LAB, "Not Cracked", 2, "a; b"]]
                )

    def test_an_older_empty_list_is_not_read_as_no_shared_hash(self):
        # The older tab counted cracked passwords: with none cracked it stored an empty list.
        legacy = processed()
        legacy["domains"]["corp.test"]["duplicates"] = []
        legacy["domains"]["lab.test"]["duplicates"] = []
        for label, render in RENDERERS:
            with self.subTest(workbook=label):
                content = render(legacy)
                self.assertEqual(sheet_rows(content, "duplicates-corp.test"), [HEADERS] + EXPECTED_CORP)
                self.assertEqual(sheet_rows(content, "duplicates-lab.test"), [HEADERS] + EXPECTED_LAB)
                self.assertNotIn("duplicates-single.test", sheet_names(content))

    def test_a_stored_list_is_read_only_for_a_domain_whose_rows_are_not_kept_and_is_marked_unverified(self):
        domains = {
            "kept.test": {
                "domain": "kept.test",
                "duplicates": [
                    {"NTLM Hash": HASH_LAB.upper(), "NTLM Password": "Not Cracked", "Count": 2, "Usernames": "a; b"}
                ],
            },
            "old.test": {"domain": "old.test", "duplicates": [{"NTLM Password": "Synthetic-Pass-1", "Count": 3}]},
            "empty.test": {"domain": "empty.test", "duplicates": []},
        }
        rows = [{"Domain": "other.test", "Username": "x", "NTLM Hash": HASH_ONCE}]
        for label, render in RENDERERS:
            with self.subTest(workbook=label):
                content = render({"raw": rows, "domains": domains})
                self.assertEqual(
                    sheet_rows(content, "duplicates-kept.test"),
                    [
                        HEADERS,
                        [HASH_LAB, "Not Cracked", 2, "a; b"],
                        [None, None, None, None],
                        [password_workbook.UNVERIFIED_SUMMARY_NOTE, None, None, None],
                    ],
                )
                # An older entry, or an older empty list, says nothing either way: the tab says so.
                for domain in ("old.test", "empty.test"):
                    self.assertEqual(
                        sheet_rows(content, f"duplicates-{domain}"),
                        [HEADERS, [None, None, None, None], [password_workbook.NOT_ASSESSED_NOTE, None, None, None]],
                    )


class StoredSummaryValidationTests(SimpleTestCase):
    """A stored summary is held to the rules the rows are (review CW-PW-03)."""

    def entry(self, ntlm_hash, usernames, password="Not Cracked"):
        return {"NTLM Hash": ntlm_hash, "NTLM Password": password, "Count": 2, "Usernames": usernames}

    def groups(self, *entries):
        return password_scope.stored_duplicate_groups({"duplicates": list(entries)})

    def test_the_reviews_partial_raw_project_gives_no_confirmed_row(self):
        legacy = {
            "domain": "legacy.test",
            "duplicates": [self.entry("n/a", "alpha; beta"), self.entry("b" * 32, "Same; same")],
        }
        known_rows = [{"Domain": "known.test", "Username": "k", "NTLM Hash": HASH_ONCE, "NTLM State": "Not Cracked"}]
        payload = rolodex_views.ProjectWorkbookDataUpdate._process_password_csv(known_rows, {})
        payload["domains"]["legacy.test"] = legacy
        for label, render in RENDERERS:
            with self.subTest(workbook=label):
                rows = sheet_rows(render(payload), "duplicates-legacy.test")
                self.assertEqual(rows[1:], [[None] * 4, [password_workbook.NOT_ASSESSED_NOTE, None, None, None]])

    def test_a_valid_summary_entry_is_accepted_with_its_hash_normalised(self):
        groups = self.groups(self.entry(f"  {HASH_LAB.upper()} ", "zed; Amy; amy"))
        self.assertEqual(groups, [{"hash": HASH_LAB, "password": "Not Cracked", "accounts": ["Amy", "zed"]}])

    def test_what_the_rows_would_refuse_the_summary_refuses_too(self):
        cases = {
            "not a hash": self.entry("n/a", "alpha; beta"),
            "short hash": self.entry(HASH_LAB[:31], "alpha; beta"),
            "one account twice": self.entry(HASH_LAB, "Same; same"),
            "blank names": self.entry(HASH_LAB, "alpha; ;  "),
            "no names": self.entry(HASH_LAB, ""),
        }
        for case, entry in cases.items():
            with self.subTest(case=case):
                self.assertEqual(self.groups(entry), [])

    def test_an_account_under_two_hashes_is_in_neither_and_a_hash_listed_twice_is_dropped(self):
        groups = self.groups(
            self.entry(HASH_LAB, "torn; a; b"), self.entry(HASH_MIXED, "torn; c"), self.entry(HASH_UNCRACKED, "d; e")
        )
        self.assertEqual(
            [(group["hash"], group["accounts"]) for group in groups],
            [(HASH_UNCRACKED, ["d", "e"]), (HASH_LAB, ["a", "b"])],
        )
        twice = self.groups(self.entry(HASH_LAB, "a; b"), self.entry(HASH_LAB, "c; d"))
        self.assertEqual(twice, [])

    def test_the_empty_password_hash_keeps_its_label(self):
        (group,) = self.groups(self.entry(HASH_BLANK, "a; b", password="Synthetic-Wrong"))
        self.assertEqual(group["password"], "(blank password)")


SPACED_CSV = CSV_HEADER + "".join(
    [
        "corp.test,lead,," + HASH_LAB + ',"  leading",Cracked,,2026-01-01,N,N,N,N\n',
        "corp.test,trail,," + HASH_LAB + ',"trailing ",Cracked,,2026-01-01,N,N,N,N\n',
        "corp.test,both,," + HASH_MIXED + ',"   ",Cracked,,2026-01-01,N,N,N,N\n',
        "corp.test,spacey,," + HASH_MIXED + ',"   ",Cracked,,2026-01-01,N,N,N,N\n',
        "corp.test,tabbed,," + HASH_ONCE + ',"a\tb, c \u00e9",Cracked,,2026-01-01,N,N,N,N\n',
        "corp.test,formula,," + HASH_UNCRACKED + ',"  =1+1  ",Cracked,,2026-01-01,N,N,N,N\n',
    ]
)


class ExactPasswordTests(SimpleTestCase):
    """A recovered password is kept exactly as the file has it (review CW-PW-05)."""

    def parsed(self, text):
        rows, error = rolodex_views.ProjectWorkbookDataUpdate._parse_password_csv(
            SimpleUploadedFile("hashes.csv", text.encode("utf-8"))
        )
        self.assertIsNone(error)
        return rows

    def test_the_parser_keeps_spaces_tabs_commas_and_accents_in_the_password(self):
        passwords = {row["Username"]: row["NTLM Password"] for row in self.parsed(SPACED_CSV)}
        self.assertEqual(
            passwords,
            {
                "lead": "  leading",
                "trail": "trailing ",
                "both": "   ",
                "spacey": "   ",
                "tabbed": "a\tb, c \u00e9",
                "formula": "  =1+1  ",
            },
        )
        # Other cells are still trimmed.
        text = CSV_HEADER + "corp.test, padded ,," + HASH_LAB + ",x,Cracked,,2026-01-01,N,N,N,N\n"
        self.assertEqual(self.parsed(text)[0]["Username"], "padded")

    def test_two_passwords_that_differ_only_in_spaces_are_a_conflict(self):
        text = CSV_HEADER + "".join(
            [
                "corp.test,a,," + HASH_LAB + ',"  secret ",Cracked,,2026-01-01,N,N,N,N\n',
                "corp.test,b,," + HASH_LAB + ',"secret",Cracked,,2026-01-01,N,N,N,N\n',
            ]
        )
        entries = password_scope.build_duplicate_hash_rows(self.parsed(text))
        self.assertEqual(entries[0]["NTLM Password"], password_scope.CONFLICTING_PASSWORD_LABEL)
        same = text.replace('"secret"', '"  secret "')
        self.assertEqual(password_scope.build_duplicate_hash_rows(self.parsed(same))[0]["NTLM Password"], "  secret ")

    def test_a_password_of_spaces_only_is_a_password(self):
        groups, _excluded = password_scope.group_duplicate_hashes(self.parsed(SPACED_CSV))
        listed = {group["hash"]: group["password"] for group in groups}
        self.assertEqual(listed[HASH_MIXED], "   ")

    def test_both_workbooks_write_the_passwords_as_they_are(self):
        payload = rolodex_views.ProjectWorkbookDataUpdate._process_password_csv(self.parsed(SPACED_CSV), {})
        for label, render in RENDERERS:
            with self.subTest(workbook=label):
                content = render(payload)
                for sheet in ("raw", "cracked-corp.test", "enabled-corp.test"):
                    rows = sheet_rows(content, sheet)
                    column = rows[0].index("NTLM Password")
                    written = {row[column] for row in rows[1:]}
                    self.assertTrue(
                        {"  leading", "trailing ", "   ", "a\tb, c \u00e9", "  =1+1  "} <= written, (sheet, written)
                    )
                formula = cells_of(content, "raw")
                for row in formula.iter_rows(min_row=2):
                    for cell in row:
                        if cell.value is not None:
                            self.assertEqual(cell.data_type, "s")


class LintSampleTests(SimpleTestCase):
    def test_the_sample_duplicates_have_the_tab_columns(self):
        domains = LINTER_CONTEXT["project"]["data_artifacts"]["password"]["domains"]
        entries = [entry for domain in domains.values() for entry in domain["duplicates"]]
        self.assertTrue(entries)
        for entry in entries:
            self.assertEqual(list(entry), HEADERS)


class StoredWorkbookDownloadTests(TestCase):
    """The analyst's download is in the current layout whenever the file was uploaded."""

    LOGIN = "Synthetic-Test-Login-1"

    def download(self, payload):
        manager = UserFactory(password=self.LOGIN, role="manager")
        project = ProjectFactory()
        project.data_artifacts = {"password": payload}
        project.save(update_fields=["data_artifacts"])
        client = Client()
        self.assertTrue(client.login(username=manager.username, password=self.LOGIN))
        url = reverse("rolodex:project_password_data_download", kwargs={"pk": project.pk})
        return project, client.get(url)

    def test_an_older_empty_list_downloads_regrouped_and_nothing_stored_changes(self):
        legacy = processed()
        legacy["domains"]["corp.test"]["duplicates"] = []
        legacy["xlsx_base64"] = base64.b64encode(b"PK\x03\x04stale").decode("ascii")
        legacy["xlsx_filename"] = "client_Password_Report.xlsx"
        project, response = self.download(legacy)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(sheet_rows(response.content, "duplicates-corp.test"), [HEADERS] + EXPECTED_CORP)
        project.refresh_from_db()
        self.assertEqual(project.data_artifacts["password"]["domains"]["corp.test"]["duplicates"], [])

    def test_rows_kept_without_a_stored_workbook_still_download(self):
        payload = processed()
        project, response = self.download(payload)
        self.assertEqual(response.status_code, 200)
        self.assertIn("duplicates-corp.test", sheet_names(response.content))

    def test_only_a_stored_workbook_is_served_as_that_and_named_so(self):
        stored = analyst_workbook(processed())
        payload = {
            "xlsx_base64": base64.b64encode(stored).decode("ascii"),
            "xlsx_filename": "client_Password_Report.xlsx",
        }
        project, response = self.download(payload)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content, stored)
        self.assertIn("client_Password_Report (as stored at upload).xlsx", response["Content-Disposition"])

    def test_a_workbook_that_cannot_be_built_is_not_replaced_by_the_stored_one(self):
        payload = processed()
        payload["xlsx_base64"] = base64.b64encode(b"PK\x03\x04stale").decode("ascii")
        with mock.patch.object(rolodex_views, "render_password_workbook", side_effect=ValueError("cell text")):
            with mock.patch.object(rolodex_views, "logger") as log:
                project, response = self.download(payload)
        self.assertEqual(response.status_code, 302)
        self.assertNotIn("cell text", str(log.error.call_args))

    def test_a_workbook_stored_before_the_change_downloads_grouped_by_hash(self):
        manager = UserFactory(password=self.LOGIN, role="manager")
        project = ProjectFactory()
        legacy = processed()
        legacy["domains"]["corp.test"]["duplicates"] = [{"NTLM Password": "Synthetic-Pass-1", "Count": 1}]
        legacy["xlsx_base64"] = base64.b64encode(b"PK\x03\x04stale").decode("ascii")
        legacy["xlsx_filename"] = "client_Password_Report.xlsx"
        project.data_artifacts = {"password": legacy}
        project.save(update_fields=["data_artifacts"])
        client = Client()
        self.assertTrue(client.login(username=manager.username, password=self.LOGIN))

        response = client.get(reverse("rolodex:project_password_data_download", kwargs={"pk": project.pk}))

        self.assertEqual(response.status_code, 200)
        self.assertIn("client_Password_Report.xlsx", response["Content-Disposition"])
        self.assertEqual(
            sheet_rows(response.content, "duplicates-corp.test"),
            [HEADERS] + EXPECTED_CORP,
        )


class HashValidityAndAccountTests(SimpleTestCase):
    """Only real hashes and distinct accounts make a reuse finding (CW-PW-03)."""

    def rows(self, *accounts):
        return [
            {"Username": username, "NTLM Hash": ntlm_hash, "NTLM Password": password, "NTLM State": state}
            for username, ntlm_hash, password, state in accounts
        ]

    def test_one_account_written_twice_is_not_reuse(self):
        rows = self.rows(("same-user", HASH_LAB, "", "Not Cracked"), ("SAME-USER", HASH_LAB, "", "Not Cracked"))
        self.assertEqual(password_scope.build_duplicate_hash_rows(rows), [])
        # Two accounts and repeated copies of them: two accounts.
        rows += self.rows(("other", HASH_LAB, "", "Not Cracked"), ("Other", HASH_LAB.upper(), "", "Not Cracked"))
        self.assertEqual(
            as_cells(password_scope.build_duplicate_hash_rows(rows)),
            [[HASH_LAB, "Not Cracked", 2, "other; same-user"]],
        )

    def test_text_that_is_not_a_hash_groups_nothing(self):
        for value in ("N/A", "n/a", "-", "Not available", "abc123", HASH_LAB[:31], HASH_LAB + "0", "g" * 32):
            with self.subTest(value=value):
                rows = self.rows(("alpha", value, "", "Not Cracked"), ("beta", value, "", "Not Cracked"))
                groups, excluded = password_scope.group_duplicate_hashes(rows)
                self.assertEqual(groups, [])
                self.assertEqual(excluded["invalid_hash"], 2)

    def test_rows_with_no_username_are_not_accounts(self):
        rows = self.rows(("", HASH_LAB, "", "Not Cracked"), ("", HASH_LAB, "", "Not Cracked"))
        groups, excluded = password_scope.group_duplicate_hashes(rows)
        self.assertEqual((groups, excluded["no_username"]), ([], 2))
        rows += self.rows(("a", HASH_LAB, "", "Not Cracked"), ("b", HASH_LAB, "", "Not Cracked"))
        self.assertEqual(
            as_cells(password_scope.build_duplicate_hash_rows(rows)), [[HASH_LAB, "Not Cracked", 2, "a; b"]]
        )

    def test_an_account_listed_with_two_hashes_is_in_no_group(self):
        rows = self.rows(
            ("torn", HASH_LAB, "", "Not Cracked"),
            ("torn", HASH_MIXED, "", "Not Cracked"),
            ("a", HASH_LAB, "", "Not Cracked"),
            ("b", HASH_MIXED, "", "Not Cracked"),
            ("c", HASH_MIXED, "", "Not Cracked"),
        )
        groups, excluded = password_scope.group_duplicate_hashes(rows)
        self.assertEqual([(group["hash"], group["accounts"]) for group in groups], [(HASH_MIXED, ["b", "c"])])
        self.assertEqual(excluded, {"invalid_hash": 0, "no_username": 0, "ambiguous_account": 2})

    def test_cracked_rows_that_disagree_are_not_reported_as_the_password(self):
        rows = self.rows(
            ("a", HASH_MIXED, "Synthetic-Pass-1", "Cracked"),
            ("b", HASH_MIXED, "Synthetic-Pass-9", "Cracked"),
            ("c", HASH_MIXED, "", "Not Cracked"),
        )
        entry = password_scope.build_duplicate_hash_rows(rows)[0]
        self.assertEqual(entry["NTLM Password"], password_scope.CONFLICTING_PASSWORD_LABEL)
        # Agreeing rows give the password, whichever account they are on.
        rows[1]["NTLM Password"] = "Synthetic-Pass-1"
        self.assertEqual(password_scope.build_duplicate_hash_rows(rows)[0]["NTLM Password"], "Synthetic-Pass-1")

    def test_disabled_machine_and_uncracked_accounts_still_count(self):
        groups, _excluded = password_scope.group_duplicate_hashes(processed()["raw"])
        listed = {group["hash"]: group["accounts"] for group in groups}
        self.assertIn(["dave", "erin", "WKSTN01$"], listed.values())

    def test_the_upload_keeps_how_many_rows_were_left_out(self):
        payload = processed()
        self.assertEqual(
            payload["domains"]["corp.test"]["duplicates_excluded"],
            {"invalid_hash": 1, "no_username": 0, "ambiguous_account": 0},
        )
        self.assertEqual(
            payload["domains"]["lab.test"]["duplicates_excluded"],
            {"invalid_hash": 0, "no_username": 0, "ambiguous_account": 0},
        )


def cells_of(workbook_bytes, name):
    """The cells of a sheet as stored: openpyxl with formulas kept as formulas."""

    return load_workbook(io.BytesIO(workbook_bytes), data_only=False)[name]


def sheet_xml(workbook_bytes):
    archive = zipfile.ZipFile(io.BytesIO(workbook_bytes))
    return {name: archive.read(name).decode("utf-8") for name in archive.namelist() if name.startswith("xl/")}


TRICKY = ("=1+1", "{=1+1}", "https://example.test/login", "@SUM(1,2)", "+1-1")
HASH_LEADING_ZEROS = "0012ab00" * 4


def tricky_payload():
    rows = []
    for index, password in enumerate(TRICKY):
        for holder in ("a", "b"):
            rows.append(
                {
                    "Domain": "corp.test",
                    "Username": f"{holder}{index}",
                    "NTLM Hash": f"{index:02d}" + "e" * 30,
                    "NTLM Password": password,
                    "NTLM State": "Cracked",
                    "User Info": "https://example.test/profile",
                    "Last Changed Time": "=NOW()",
                    "Lockout": "N",
                    "Disabled": "N",
                    "Expired": "N",
                    "No Expire": "N",
                    "LM Hash": "",
                }
            )
    rows += [
        {"Domain": "corp.test", "Username": name, "NTLM Hash": HASH_LEADING_ZEROS, "NTLM State": "Not Cracked"}
        for name in ("zero1", "zero2")
    ]
    view = rolodex_views.ProjectWorkbookDataUpdate
    return view._process_password_csv(rows, {"corp.test": {"a0", "b0"}})


class LiteralCellTests(SimpleTestCase):
    """No cell of either copy of the workbook is a formula or a link (CW-PW-01)."""

    def test_every_cell_is_written_as_text_and_the_count_as_a_number(self):
        payload = tricky_payload()
        for label, render in RENDERERS:
            with self.subTest(workbook=label):
                content = render(payload)
                book = load_workbook(io.BytesIO(content), data_only=False)
                for sheet in book.worksheets:
                    self.assertEqual(list(sheet._hyperlinks), [], sheet.title)
                    for row in sheet.iter_rows():
                        for cell in row:
                            if cell.value is not None:
                                self.assertIn(cell.data_type, ("s", "n"), f"{sheet.title}!{cell.coordinate}")
                for part, xml in sheet_xml(content).items():
                    self.assertNotIn("<f>", xml, part)
                    self.assertNotIn("<f ", xml, part)
                    self.assertNotIn("hyperlink", xml.lower(), part)
                duplicates = cells_of(content, "duplicates-corp.test")
                written = {row[1].value: row for row in duplicates.iter_rows(min_row=2)}
                for password in TRICKY:
                    self.assertEqual(written[password][1].data_type, "s")
                    self.assertEqual((written[password][2].value, written[password][2].data_type), (2, "n"))
                zeros = [row for row in duplicates.iter_rows(min_row=2) if row[0].value == HASH_LEADING_ZEROS]
                self.assertEqual(zeros[0][0].data_type, "s")
                raw = cells_of(content, "raw")
                self.assertIn("=NOW()", [cell.value for cell in raw[2]])

    def test_the_client_copy_leaves_out_the_ntlm_state_column(self):
        payload = tricky_payload()
        self.assertIn("NTLM State", sheet_rows(analyst_workbook(payload), "raw")[0])
        self.assertNotIn("NTLM State", sheet_rows(client_workbook(payload), "raw")[0])
        self.assertNotIn("NTLM State", sheet_rows(client_workbook(payload), "cracked-corp.test")[0])

    def test_an_over_long_cell_is_cut_with_a_mark_that_says_so(self):
        long_text = "x" * 40000
        fitted = password_workbook.fit_cell_text(long_text)
        self.assertLessEqual(password_workbook.text_length(fitted), password_workbook.MAX_CELL_CHARS)
        self.assertRegex(fitted, r" \[cut: \d+ more characters\]$")
        kept = len(fitted) - len(fitted[fitted.rindex(" [cut:") :])
        self.assertEqual(int(fitted.rsplit("cut: ", 1)[1].split()[0]), 40000 - kept)
        self.assertEqual(password_workbook.fit_cell_text("short"), "short")
        # A character outside the BMP is two units for Excel, and is never split.
        emoji = "\U0001f600" * 20000
        fitted = password_workbook.fit_cell_text(emoji)
        self.assertLessEqual(password_workbook.text_length(fitted), password_workbook.MAX_CELL_CHARS)
        self.assertTrue(fitted.split(" [cut:")[0].strip("\U0001f600") == "")

    def test_two_domains_whose_tab_names_are_cut_alike_both_get_their_tabs(self):
        first, second = "a-very-long-domain-name-one.test", "a-very-long-domain-name-two.test"
        rows = [
            {"Domain": domain, "Username": name, "NTLM Hash": HASH_LAB, "NTLM State": "Not Cracked"}
            for domain in (first, second)
            for name in ("u1", "u2")
        ]
        payload = rolodex_views.ProjectWorkbookDataUpdate._process_password_csv(rows, {})
        for label, render in RENDERERS:
            with self.subTest(workbook=label):
                names = sheet_names(render(payload))
                self.assertEqual(len(names), len({name.lower() for name in names}))
                self.assertEqual(len([name for name in names if name.startswith("duplicates-")]), 2)


class UsernameOverflowTests(SimpleTestCase):
    """A username list too long for one cell points to a sheet that lists every account (CW-PW-04)."""

    def test_two_thousand_machine_accounts_are_all_listed(self):
        names = [f"workstation-{index:05d}$" for index in range(2000)]
        rows = [
            {"Domain": "corp.test", "Username": name, "NTLM Hash": HASH_LAB, "NTLM State": "Not Cracked"}
            for name in names
        ]
        payload = rolodex_views.ProjectWorkbookDataUpdate._process_password_csv(rows, {})
        stored = payload["domains"]["corp.test"]["duplicates"][0]
        self.assertEqual(stored["Count"], 2000)
        self.assertEqual(stored["Usernames"].split("; "), names)
        for label, render in RENDERERS:
            with self.subTest(workbook=label):
                content = render(payload)
                (row,) = sheet_rows(content, "duplicates-corp.test")[1:]
                self.assertEqual(row[:3], [HASH_LAB, "Not Cracked", 2000])
                self.assertLessEqual(password_workbook.text_length(row[3]), password_workbook.MAX_CELL_CHARS)
                listed, suffix = row[3].rsplit("; ", 1)
                shown = listed.split("; ")
                self.assertEqual(shown, names[: len(shown)])
                self.assertEqual(suffix, f"… and {2000 - len(shown)} more: see sheet 'dupaccounts-corp.test'")
                overflow = sheet_rows(content, "dupaccounts-corp.test")
                self.assertEqual(overflow[0], ["NTLM Hash", "Username"])
                self.assertEqual([entry[1] for entry in overflow[1:]], names)
                self.assertEqual(overflow[-1], [HASH_LAB, "workstation-01999$"])

    def test_the_limit_itself(self):
        sheet = "dupaccounts-x"
        limit = password_workbook.MAX_CELL_CHARS
        # Names that join to exactly the limit fit; one more character does not.
        exact = ["a" * 16381, "b" * 16384]
        self.assertEqual(password_workbook.text_length("; ".join(exact)), limit)
        self.assertEqual(password_workbook.usernames_cell(exact, sheet), ("; ".join(exact), False))
        over = ["a" * 16382, "b" * 16384]
        cell, overflowed = password_workbook.usernames_cell(over, sheet)
        self.assertTrue(overflowed)
        self.assertLessEqual(password_workbook.text_length(cell), limit)
        self.assertTrue(cell.endswith("more: see sheet 'dupaccounts-x'"))
        # A name is shown whole or not at all, and multi-byte names count as Excel counts them.
        wide = ["\U0001f600" * 9000, "\u00e9" * 9000, "c" * 9000]
        cell, overflowed = password_workbook.usernames_cell(wide, sheet)
        self.assertTrue(overflowed)
        self.assertLessEqual(password_workbook.text_length(cell), limit)
        # 18,000 units for the first name, 9,000 for the second: both fit whole, the third does not.
        self.assertEqual(cell.split("; ")[:2], wide[:2])
        self.assertTrue(cell.endswith("… and 1 more: see sheet 'dupaccounts-x'"))

    def test_several_long_groups_share_one_overflow_sheet_per_domain(self):
        rows = []
        for domain in ("one.test", "two.test"):
            for ntlm_hash in (HASH_LAB, HASH_MIXED):
                rows += [
                    {"Domain": domain, "Username": f"{ntlm_hash[:4]}-{'m' * 40}-{index:04d}", "NTLM Hash": ntlm_hash}
                    for index in range(800)
                ]
        payload = rolodex_views.ProjectWorkbookDataUpdate._process_password_csv(rows, {})
        content = client_workbook(payload)
        for domain in ("one.test", "two.test"):
            overflow = sheet_rows(content, f"dupaccounts-{domain}")[1:]
            self.assertEqual(len(overflow), 1600)
            self.assertEqual({entry[0] for entry in overflow}, {HASH_LAB, HASH_MIXED})

    def test_a_short_list_is_unchanged_and_gets_no_extra_sheet(self):
        content = analyst_workbook(processed())
        self.assertFalse([name for name in sheet_names(content) if name.startswith("dupaccounts-")])


class ClientExportTests(TestCase):
    def test_the_client_zip_holds_the_literal_workbook(self):
        project = ProjectFactory()
        project.data_artifacts = {"password": tricky_payload()}
        project.save(update_fields=["data_artifacts"])
        files = dict(SupplementalDocumentBuilder(project).build())
        (name,) = [name for name in files if name.endswith("Detailed Password Strength Findings.xlsx")]
        content = files[name]
        for part, xml in sheet_xml(content).items():
            self.assertNotIn("<f>", xml, part)
        self.assertNotIn("NTLM State", sheet_rows(content, "raw")[0])
        self.assertIn("duplicates-corp.test", sheet_names(content))
