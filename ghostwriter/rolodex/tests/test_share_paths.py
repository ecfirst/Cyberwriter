"""Tests for writing a file share path into a document (CA model spec, section 7.8).

Every host, share, person and path here is made up.
"""

# Standard Libraries
import inspect

# Django Imports
from django.test import SimpleTestCase

# Ghostwriter Libraries
from ghostwriter.rolodex import share_paths
from ghostwriter.rolodex.share_paths import (
    EXPORT_COLUMNS,
    EXPORT_NOTICE,
    MASK,
    REPORT_ROWS_PER_SHARE,
    SHARE_PATH_ARTIFACT_KEYS,
    build_share_export_rows,
    build_share_report_rows,
    mask_paths_in_text,
    mask_rows,
    mask_share_path,
)


def finding(host, share, path, rule="C-PASSASSIGN", category="Credential", stage="content", **extra):
    row = {
        "Host": host,
        "Share": share,
        "Path": path,
        "Stage": stage,
        "Category": category,
        "RuleID": rule,
        "MatchCount": "1",
        "SizeBytes": "2048",
        "Modified": "2026-03-04 10:11:12",
    }
    row.update(extra)
    return row


FINDINGS = [
    finding("FS01", "Dept", r"HR\Terminations\2024\Smith, John\severance letter.docx", "C-SSN", "PII"),
    finding("FS01", "Users", r"jsmith\Desktop\passwords.xlsx", "F-CREDNAME", stage="filename"),
    finding("NAS2", "Scans", "123-45-6789 Doe MRI.pdf", "F-PHINAME", "PHI", "filename"),
    finding("APP1", "Deploy", "web.config", "F-CONFIG", stage="filename"),
    finding("APP1", "Deploy", "web.config", "C-CONNSTR"),
    finding("FS01", "Dept", r"Finance\Payroll 2024-03-15\run.csv", "C-CARD", "PII"),
    finding("FS01", "Dept", r"Finance\Vendors\Okafor, Ngozi\statement march.csv", "C-CARD", "PII"),
    finding("FS01", "Dept", r"Finance\Vendors\Lindqvist, Tove\statement april.csv", "C-CARD", "PII"),
    finding("FS01", "Dept", r"IT\Backups\domain-controller.bak", "F-BACKUP", "SensitiveFile", "filename"),
]


def strings_in(value):
    """Yield every string held anywhere in ``value``."""

    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from strings_in(key)
            yield from strings_in(item)
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            yield from strings_in(item)


def private_parts(path):
    """Return the raw path and each part of it that masking must hide."""

    parts = [part for part in path.replace("/", "\\").split("\\") if part]
    # The first folder is kept by rule; a deeper folder and the file name are not.
    return [path] + parts[1:] if len(parts) > 1 else [path]


class MaskSharePathExampleTests(SimpleTestCase):
    """The table of section 7.8."""

    def test_deeper_folders_become_one_marker(self):
        self.assertEqual(
            mask_share_path("FS01", "Dept", r"HR\Terminations\2024\Smith, John\severance letter.docx"),
            "\\\\FS01\\Dept\\HR\\\u20263 folders\u2026\\se\u2022\u2022\u2022.docx",
        )

    def test_folder_under_a_users_share_is_written_as_user(self):
        self.assertEqual(
            mask_share_path("FS01", "Users", r"jsmith\Desktop\passwords.xlsx"),
            "\\\\FS01\\Users\\<user>\\\u20261 folder\u2026\\pa\u2022\u2022\u2022.xlsx",
        )

    def test_name_starting_with_an_identifier_is_masked_whole(self):
        self.assertEqual(
            mask_share_path("NAS2", "Scans", "123-45-6789 Doe MRI.pdf"),
            "\\\\NAS2\\Scans\\\u2022\u2022\u2022.pdf",
        )

    def test_web_config_at_the_top_of_a_share(self):
        # The spec's table writes this row as "we•••.config". Its own rule 5
        # ("a name of three characters or fewer is masked whole") and its last
        # row ("run.csv" -> "•••.csv") say the opposite for a three-character
        # name. The two cannot both hold, so the reading that shows less is
        # the one built.
        self.assertEqual(
            mask_share_path("APP1", "Deploy", "web.config"), "\\\\APP1\\Deploy\\\u2022\u2022\u2022.config"
        )

    def test_date_in_a_hidden_folder_and_a_short_name(self):
        self.assertEqual(
            mask_share_path("FS01", "Dept", r"Finance\Payroll 2024-03-15\run.csv"),
            "\\\\FS01\\Dept\\Finance\\\u20261 folder\u2026\\\u2022\u2022\u2022.csv",
        )


class MaskSharePathEdgeTests(SimpleTestCase):
    def test_path_with_no_folders(self):
        self.assertEqual(mask_share_path("FS01", "Dept", "budget draft.xlsx"), f"\\\\FS01\\Dept\\bu{MASK}.xlsx")

    def test_path_of_only_one_folder(self):
        self.assertEqual(
            mask_share_path("FS01", "Dept", r"HR\handbook.pdf"), f"\\\\FS01\\Dept\\HR\\ha{MASK}.pdf"
        )
        # A path that names a folder and no file.
        self.assertEqual(mask_share_path("FS01", "Dept", "HR\\"), "\\\\FS01\\Dept\\HR")
        self.assertEqual(
            mask_share_path("FS01", "Dept", "HR\\Reviews\\Jones, Amy\\"),
            "\\\\FS01\\Dept\\HR\\\u20262 folders\u2026",
        )

    def test_empty_path_is_the_share(self):
        for path in ("", None, "  ", "\\"):
            self.assertEqual(mask_share_path("FS01", "Dept", path), "\\\\FS01\\Dept")

    def test_mixed_forward_and_back_slashes(self):
        self.assertEqual(
            mask_share_path("FS01", "Dept", "HR/Reviews\\2023/Jones, Amy\\\\review.docx"),
            f"\\\\FS01\\Dept\\HR\\\u20263 folders\u2026\\re{MASK}.docx",
        )
        self.assertEqual(
            mask_share_path("FS01", "Dept", "/HR/handbook.pdf"), f"\\\\FS01\\Dept\\HR\\ha{MASK}.pdf"
        )

    def test_share_named_home_dollar_hides_the_first_folder(self):
        self.assertEqual(
            mask_share_path("FS01", "Home$", r"ajones\notes.txt"), f"\\\\FS01\\Home$\\<user>\\no{MASK}.txt"
        )

    def test_every_user_folder_name_hides_the_folder_after_it(self):
        names = (
            "Users",
            "Home",
            "Homes",
            "Profiles",
            "UserData",
            "Redirected",
            "FolderRedirection",
            "Documents and Settings",
        )
        for name in names:
            for spelling in (name, name.upper(), name.lower()):
                with self.subTest(share=spelling):
                    masked = mask_share_path("FS01", spelling, r"bwayne\Documents\taxes.pdf")
                    self.assertEqual(
                        masked, f"\\\\FS01\\{spelling}\\<user>\\\u20261 folder\u2026\\ta{MASK}.pdf"
                    )
                with self.subTest(folder=spelling):
                    masked = mask_share_path("FS01", "Dept", f"{spelling}\\bwayne\\Documents\\taxes.pdf")
                    self.assertEqual(
                        masked, f"\\\\FS01\\Dept\\{spelling}\\<user>\\\u20261 folder\u2026\\ta{MASK}.pdf"
                    )
                    self.assertNotIn("bwayne", masked)

    def test_user_folder_name_deeper_down_stays_inside_the_marker(self):
        masked = mask_share_path("FS01", "Dept", r"IT\Archive\Users\bwayne\taxes.pdf")
        self.assertEqual(masked, f"\\\\FS01\\Dept\\IT\\\u20263 folders\u2026\\ta{MASK}.pdf")

    def test_file_straight_under_a_user_folder_name(self):
        self.assertEqual(
            mask_share_path("FS01", "Dept", r"Users\index.txt"), f"\\\\FS01\\Dept\\Users\\in{MASK}.txt"
        )
        self.assertEqual(mask_share_path("FS01", "Users", "index.txt"), f"\\\\FS01\\Users\\in{MASK}.txt")

    def test_file_with_no_extension(self):
        self.assertEqual(mask_share_path("FS01", "Dept", r"IT\README"), f"\\\\FS01\\Dept\\IT\\RE{MASK}")
        self.assertEqual(mask_share_path("FS01", "Dept", r"IT\SAM"), f"\\\\FS01\\Dept\\IT\\{MASK}")

    def test_name_of_three_characters_or_fewer_is_masked_whole(self):
        for name in ("a.txt", "ab.txt", "abc.txt"):
            self.assertEqual(mask_share_path("FS01", "Dept", name), f"\\\\FS01\\Dept\\{MASK}.txt")
        self.assertEqual(mask_share_path("FS01", "Dept", "abcd.txt"), f"\\\\FS01\\Dept\\ab{MASK}.txt")

    def test_mask_is_the_same_length_whatever_the_name(self):
        short = mask_share_path("FS01", "Dept", "abcde.txt")
        long = mask_share_path("FS01", "Dept", "ab" + "x" * 80 + ".txt")
        self.assertEqual(short, long)

    def test_name_containing_an_email_address(self):
        self.assertEqual(
            mask_share_path("FS01", "Dept", r"Sales\jane.roe@example.org.txt"),
            f"\\\\FS01\\Dept\\Sales\\{MASK}.txt",
        )
        self.assertEqual(
            mask_share_path("FS01", "Dept", r"Sales\notes for jane.roe@example.org.docx"),
            f"\\\\FS01\\Dept\\Sales\\no{MASK}.docx",
        )
        # The address is the whole name: what follows its last dot is all that is left.
        self.assertEqual(
            mask_share_path("FS01", "Dept", r"Sales\jane.roe@example.org"), f"\\\\FS01\\Dept\\Sales\\{MASK}.org"
        )

    def test_identifiers_in_the_first_folder_are_scrubbed(self):
        cases = {
            "Payroll 2024-03-15": f"Payroll {MASK}",
            "Payroll 03-15-2024": f"Payroll {MASK}",
            "Claims March 3, 2021": f"Claims {MASK}",
            "Claims 3 Mar 2021": f"Claims {MASK}",
            "Acct 12345678": f"Acct {MASK}",
            "123-45-6789": MASK,
            "Mail jane.roe@example.org": f"Mail {MASK}",
            "FY2024": "FY2024",
            "Room 12345": "Room 12345",
        }
        for folder, shown in cases.items():
            with self.subTest(folder=folder):
                self.assertEqual(
                    mask_share_path("FS01", "Dept", f"{folder}\\summary.xlsx"),
                    f"\\\\FS01\\Dept\\{shown}\\su{MASK}.xlsx",
                )

    def test_leading_characters_touched_by_the_scrub_mask_the_whole_name(self):
        for name in ("20240315_scan.pdf", "A1234567.pdf", "2024-03-15 visit.pdf", "3-15-24 visit.pdf"):
            with self.subTest(name=name):
                self.assertEqual(mask_share_path("FS01", "Dept", name), f"\\\\FS01\\Dept\\{MASK}.pdf")
        # Further along the name the identifier is hidden with the rest of it.
        self.assertEqual(
            mask_share_path("FS01", "Dept", "visit 2024-03-15.pdf"), f"\\\\FS01\\Dept\\vi{MASK}.pdf"
        )

    def test_only_letters_and_figures_after_the_last_dot_are_an_extension(self):
        self.assertEqual(mask_share_path("FS01", "Dept", "Dr. Smith notes"), f"\\\\FS01\\Dept\\Dr{MASK}")
        self.assertEqual(mask_share_path("FS01", "Dept", "scan.20240315"), f"\\\\FS01\\Dept\\sc{MASK}")
        self.assertEqual(mask_share_path("FS01", "Dept", "archive.tar.gz"), f"\\\\FS01\\Dept\\ar{MASK}.gz")
        self.assertEqual(mask_share_path("FS01", "Dept", ".env"), f"\\\\FS01\\Dept\\.e{MASK}")

    def test_path_written_in_full_loses_its_host_and_share(self):
        self.assertEqual(
            mask_share_path("FS01", "Dept", r"\\fs01\dept\ecfirst-1a2b3c4d.txt"),
            f"\\\\FS01\\Dept\\ec{MASK}.txt",
        )
        self.assertEqual(
            mask_share_path("FS01", "Dept", r"\\FS01\Dept\HR\Reviews\review.docx"),
            f"\\\\FS01\\Dept\\HR\\\u20261 folder\u2026\\re{MASK}.docx",
        )

    def test_no_hidden_part_of_a_path_is_shown(self):
        for row in FINDINGS:
            masked = mask_share_path(row["Host"], row["Share"], row["Path"])
            for part in private_parts(row["Path"]):
                with self.subTest(path=row["Path"], part=part):
                    self.assertNotIn(part, masked)


class ShareReportRowTests(SimpleTestCase):
    def test_references_run_in_host_share_path_order_whatever_the_stored_order(self):
        rows = build_share_export_rows(FINDINGS)
        order = [(row["Host"], row["Share"], row["Path"]) for row in rows]
        self.assertEqual(order, sorted(order, key=lambda item: tuple(part.casefold() for part in item)))
        self.assertEqual(
            [row["Reference"] for row in rows], [f"FS-{n:04d}" for n in range(1, len(FINDINGS) + 1)]
        )
        shuffled = build_share_export_rows(list(reversed(FINDINGS)))
        self.assertEqual(shuffled, rows)
        self.assertEqual(build_share_report_rows(list(reversed(FINDINGS))), build_share_report_rows(FINDINGS))

    def test_content_row_of_a_file_is_numbered_before_its_name_row(self):
        rows = [row for row in build_share_export_rows(FINDINGS) if row["Host"] == "APP1"]
        self.assertEqual(
            [(row["Reference"], row["Opened or matched on name"]) for row in rows],
            [("FS-0001", "Opened"), ("FS-0002", "Matched on name")],
        )

    def test_row_holds_plain_words_and_the_masked_path(self):
        rows = build_share_report_rows(FINDINGS)
        row = next(row for row in rows if row["host"] == "NAS2")
        self.assertEqual(
            row,
            {
                "reference": "FS-0009",
                "references": ["FS-0009"],
                "host": "NAS2",
                "share": "Scans",
                "path": "\\\\NAS2\\Scans\\\u2022\u2022\u2022.pdf",
                "category": "Health information",
                "what_matched": "file named for health information",
                "matched_on": "Matched on name",
                "modified": "2026-03-04",
                "count": 1,
                "more": False,
                "text": "",
            },
        )

    def test_spec_examples_of_what_matched(self):
        self.assertEqual(share_paths.what_matched_label("C-PASSASSIGN"), "password assignment in a script")
        self.assertEqual(share_paths.what_matched_label("f-privkey"), "private key file")

    def test_every_rule_and_category_of_the_tool_has_plain_words(self):
        rules = (
            "F-KEEPASS F-PRIVKEY F-CREDNAME F-CONFIG F-DIRDUMP C-PASSASSIGN C-CONNSTR C-NETUSE C-PSSECURE "
            "C-PRIVKEY C-AWSKEY C-CPASSWORD C-BEARER F-PHINAME C-MRN C-DOB C-HL7 C-PATIENT C-SSN C-CARD "
            "F-BACKUP F-DISK F-MAIL"
        ).split()
        labels = {share_paths.what_matched_label(rule) for rule in rules}
        self.assertEqual(len(labels), len(rules))
        for label in labels:
            self.assertNotRegex(label, r"[A-Z]-[A-Z]{3,}")
        self.assertEqual(
            [share_paths.category_label(name) for name in ("Credential", "PHI", "PII", "SensitiveFile")],
            ["Credential", "Health information", "Personal information", "Sensitive file"],
        )

    def test_unknown_rule_or_category_is_not_echoed(self):
        row = build_share_report_rows(
            [finding("FS01", "Dept", r"HR\x-ray notes.txt", rule=r"HR\secret", category="Strange")]
        )[0]
        self.assertEqual((row["category"], row["what_matched"]), ("Other", "match in the file"))

    def test_two_paths_that_mask_alike_are_one_row_with_a_count(self):
        report = build_share_report_rows(FINDINGS)
        rows = [row for row in report if row["what_matched"] == "payment card number pattern"]
        collapsed = [row for row in rows if row["count"] == 2]
        self.assertEqual(len(collapsed), 1)
        self.assertEqual(collapsed[0]["path"], f"\\\\FS01\\Dept\\Finance\\\u20262 folders\u2026\\st{MASK}.csv")
        self.assertEqual(len(collapsed[0]["references"]), 2)
        self.assertEqual(collapsed[0]["reference"], collapsed[0]["references"][0])
        # The third card finding sits one folder higher, so it reads differently and stays a row of its own.
        self.assertEqual(sorted(row["count"] for row in rows), [1, 2])

    def test_collapsed_row_shows_the_latest_modified_date(self):
        rows = build_share_report_rows(
            [
                finding("FS01", "Dept", r"HR\A\notes one.txt", Modified="2025-01-02 00:00:00"),
                finding("FS01", "Dept", r"HR\B\notes two.txt", Modified="2026-05-06 00:00:00"),
            ]
        )
        self.assertEqual([(row["count"], row["modified"]) for row in rows], [(2, "2026-05-06")])

    def test_rows_of_a_share_are_ordered_by_category_then_content_before_name(self):
        findings = [
            finding("FS01", "Dept", r"A\backup of site.bak", "F-BACKUP", "SensitiveFile", "filename"),
            finding("FS01", "Dept", r"B\card numbers.csv", "C-CARD", "PII"),
            finding("FS01", "Dept", r"C\patient list.csv", "F-PHINAME", "PHI", "filename"),
            finding("FS01", "Dept", r"D\patient notes.txt", "C-MRN", "PHI"),
            finding("FS01", "Dept", r"E\passwords.kdbx", "F-KEEPASS", stage="filename"),
            finding("FS01", "Dept", r"F\deploy script.ps1", "C-PASSASSIGN"),
        ]
        rows = build_share_report_rows(findings)
        self.assertEqual(
            [(row["category"], row["matched_on"]) for row in rows],
            [
                ("Credential", "Opened"),
                ("Credential", "Matched on name"),
                ("Health information", "Opened"),
                ("Health information", "Matched on name"),
                ("Personal information", "Opened"),
                ("Sensitive file", "Matched on name"),
            ],
        )

    def test_a_share_shows_at_most_25_rows_then_how_many_more(self):
        backup = ("F-BACKUP", "SensitiveFile", "filename")
        findings = [
            finding("FS01", "Dept", f"Folder {index:02d}\\notes {index:02d}.bak", *backup)
            for index in range(1, 31)
        ]
        findings.append(finding("FS01", "Dept", r"Zeta\deploy script.ps1", "C-PASSASSIGN"))
        findings.append(finding("FS02", "Apps", r"Setup\install script.ps1", "C-PASSASSIGN"))
        rows = build_share_report_rows(findings)

        first_share = [row for row in rows if row["host"] == "FS01"]
        self.assertEqual(len(first_share), REPORT_ROWS_PER_SHARE + 1)
        self.assertEqual(REPORT_ROWS_PER_SHARE, 25)
        # The credential is the last path of the share and still comes first.
        self.assertEqual(first_share[0]["category"], "Credential")
        self.assertEqual(first_share[0]["reference"], "FS-0031")
        closing = first_share[-1]
        self.assertTrue(closing["more"])
        self.assertEqual(closing["count"], 6)
        self.assertEqual(closing["text"], "and 6 more in this share")
        self.assertEqual((closing["reference"], closing["path"]), ("", ""))
        self.assertTrue(all(not row["more"] for row in first_share[:-1]))

        second_share = [row for row in rows if row["host"] == "FS02"]
        self.assertEqual([(row["reference"], row["more"]) for row in second_share], [("FS-0032", False)])
        # The export is not limited: every stored row is there.
        self.assertEqual(len(build_share_export_rows(findings)), 32)

    def test_exactly_25_rows_have_no_closing_row(self):
        findings = [finding("FS01", "Dept", f"Folder {index:02d}\\notes.txt") for index in range(25)]
        rows = build_share_report_rows(findings)
        self.assertEqual(len(rows), 25)
        self.assertFalse(any(row["more"] for row in rows))

    def test_no_report_row_holds_a_raw_path_or_a_snippet(self):
        findings = [dict(row, Snippet="password = hu****r2") for row in FINDINGS]
        rows = build_share_report_rows(findings)
        held = list(strings_in(rows))
        for row in findings:
            for part in private_parts(row["Path"]):
                for text in held:
                    self.assertNotIn(part, text)
        self.assertFalse(any("hu****r2" in text for text in held))
        self.assertFalse(any("Snippet" in row or "snippet" in row for row in rows))

    def test_nothing_stored_gives_no_rows(self):
        for stored in (None, [], "x", [None, "row"]):
            self.assertEqual(build_share_report_rows(stored), [])
            self.assertEqual(build_share_export_rows(stored), [])


class ShareExportRowTests(SimpleTestCase):
    def test_one_row_per_stored_finding_with_the_path_in_full(self):
        rows = build_share_export_rows(FINDINGS)
        self.assertEqual(len(rows), len(FINDINGS))
        self.assertEqual(sorted(row["Path"] for row in rows), sorted(row["Path"] for row in FINDINGS))
        for row in rows:
            self.assertEqual(tuple(row), EXPORT_COLUMNS)
            self.assertEqual(
                row["Path as written in the report"], mask_share_path(row["Host"], row["Share"], row["Path"])
            )
            self.assertEqual(row["Modified"], "2026-03-04 10:11:12")

    def test_identical_stored_rows_are_each_kept(self):
        rows = build_share_export_rows([FINDINGS[0], dict(FINDINGS[0])])
        self.assertEqual([row["Reference"] for row in rows], ["FS-0001", "FS-0002"])

    def test_snippet_is_left_out(self):
        rows = build_share_export_rows([dict(FINDINGS[0], Snippet="ssn 123-**-****")])
        self.assertFalse(any("123-**" in text for text in strings_in(rows)))

    def test_references_agree_with_the_report_rows(self):
        export = {row["Reference"]: row for row in build_share_export_rows(FINDINGS)}
        report = build_share_report_rows(FINDINGS)
        seen = []
        for row in report:
            self.assertEqual(len(row["references"]), row["count"])
            for reference in row["references"]:
                seen.append(reference)
                full = export[reference]
                self.assertEqual(
                    (full["Host"], full["Share"], full["Path as written in the report"]),
                    (row["host"], row["share"], row["path"]),
                )
                self.assertEqual(
                    (full["Category"], full["What matched"], full["Opened or matched on name"]),
                    (row["category"], row["what_matched"], row["matched_on"]),
                )
        # Nothing is over the limit here, so every stored row is behind a report row.
        self.assertEqual(sorted(seen), sorted(export))

    def test_notice_and_columns(self):
        self.assertEqual(
            EXPORT_NOTICE,
            "Contains full file paths, which may include personal information. "
            "Send only through a protected channel.",
        )
        self.assertEqual(
            EXPORT_COLUMNS,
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


class MaskRowsTests(SimpleTestCase):
    def test_cleanup_rows_are_copied_with_the_path_masked(self):
        stored = [{"Host": "FS01", "Share": "Dept", "Path": r"\\FS01\Dept\ecfirst-1a2b3c4d.txt"}]
        masked = mask_rows(stored)
        self.assertEqual(masked, [{"Host": "FS01", "Share": "Dept", "Path": f"\\\\FS01\\Dept\\ec{MASK}.txt"}])
        self.assertEqual(stored[0]["Path"], r"\\FS01\Dept\ecfirst-1a2b3c4d.txt")

    def test_another_path_column_can_be_named(self):
        stored = [{"Host": "FS01", "Share": "Dept", "File": r"HR\Reviews\review.docx"}]
        masked = mask_rows(stored, path_column="File")
        self.assertEqual(masked[0]["File"], f"\\\\FS01\\Dept\\HR\\\u20261 folder\u2026\\re{MASK}.docx")

    def test_path_in_an_error_text_is_cut_back_to_the_share(self):
        stored = [
            {"Host": "FS01", "Share": "", "Stage": "reachability", "Error": "unreachable"},
            {
                "Host": "FS01",
                "Share": "Dept",
                "Stage": "read",
                "Error": r"[Error 13] Permission denied: '\\\\fs01\\Dept\\HR\\Smith, John\\review.docx'",
            },
            {"Host": "FS01", "Share": "Dept", "Stage": "write", "Error": r"delete failed: HR\Smith\x.txt"},
        ]
        masked = mask_rows(stored)
        self.assertEqual(masked[0], stored[0])
        self.assertEqual(masked[1]["Error"], "[Error 13] Permission denied: '\\\\fs01\\Dept\\\u2026")
        self.assertEqual(masked[2]["Error"], "delete failed: \u2026")
        for text in strings_in(masked):
            self.assertNotIn("Smith", text)
            self.assertNotIn("review", text)

    def test_text_naming_only_a_host_and_share_is_left_alone(self):
        for text in ("STATUS_ACCESS_DENIED: \\\\fs01\\Dept", "STATUS_LOGON_FAILURE (0xc000006d)", ""):
            self.assertEqual(mask_paths_in_text(text), text)
        self.assertEqual(mask_paths_in_text(None), "")

    def test_rows_that_are_not_rows_are_dropped(self):
        self.assertEqual(mask_rows(None), [])
        self.assertEqual(mask_rows(["x", None, {"Host": "FS01"}]), [{"Host": "FS01"}])


class ShareModuleTests(SimpleTestCase):
    def test_artifact_keys_that_carry_a_raw_path(self):
        self.assertEqual(SHARE_PATH_ARTIFACT_KEYS, ("shares_findings", "shares_cleanup", "shares_errors"))

    def test_module_needs_no_django(self):
        source = inspect.getsource(share_paths)
        self.assertNotIn("import django", source)
        self.assertNotIn("from django", source)
        self.assertNotIn("from ghostwriter", source)
