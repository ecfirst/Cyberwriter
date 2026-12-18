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
    ERROR_OTHER,
    ERROR_UNREACHABLE,
    EXPORT_COLUMNS,
    EXPORT_NOTICE,
    HOST_PLACEHOLDER,
    MASK,
    REPORT_ROWS_PER_SHARE,
    SHARE_ARTIFACT_KEYS,
    SHARE_BUNDLE_ARTIFACT_KEYS,
    SHARE_CLEANUP_COLUMNS,
    SHARE_ERROR_COLUMNS,
    SHARE_INVENTORY_COLUMNS,
    SHARE_PATH_ARTIFACT_KEYS,
    SHARE_PLACEHOLDER,
    SHARE_SUMMARY_COLUMNS,
    build_share_cleanup_rows,
    build_share_client_artifacts,
    build_share_client_rows,
    build_share_error_rows,
    build_share_export_rows,
    build_share_inventory_rows,
    build_share_report_rows,
    build_share_summary_rows,
    clean_cleanup_shares,
    display_host,
    display_share,
    error_category,
    iter_share_export_rows,
    mask_share_path,
    modified_date,
    modified_timestamp,
    share_client_columns,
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


# One path in every spelling a tool, a person or an error message may give it.
# The people, the file names and every folder below the first are invented
# words found in no other fixture and no generated name, so a search for them
# tells whether any part of a path got through. (The first folder of a path
# is shown by rule, so it is an ordinary word.)
RAW_PATHS = {
    "unc": r"\\FS09\Dept\Finance\Zephyrvault\Okaforth Ngozi\zqledger alpha.xlsx",
    "unc with forward slashes": "//FS09/Dept/Finance/Zephyrvault/Lindqvarn Tove/zqledger beta.xlsx",
    "drive letter": r"C:\Users\Example\Zephyrvault\Marlowick Quentin\zqledger gamma.xlsx",
    "drive letter with forward slashes": "C:/Users/Example/Zephyrvault/Abernathule Zed/zqledger delta.xlsx",
    "absolute": "/srv/quartzexports/quartzpatients/Castellune Ysolde/zqledger epsilon.hl7",
    "relative with forward slashes": "clinic/quartzrecords/Vandermolt Piet/zqledger zeta.xlsx",
    "relative with backslashes": r"HR\Quartzreviews\Thackerind Imogen\zqledger eta.docx",
    "mixed separators": r"Dept/HR\Quartzterminations/Okonkwell Bram\zqledger theta.docx",
}
# What must be found nowhere once a row is built for a client.
PRIVATE_WORDS = (
    "Okaforth",
    "Lindqvarn",
    "Marlowick",
    "Abernathule",
    "Castellune",
    "Vandermolt",
    "Thackerind",
    "Okonkwell",
    "zqledger",
    "Zephyrvault",
    "quartz",
)
# An error message quoting each of them: bare, in single and double quotes,
# with spaces around it, after a colon, and several in one message.
ERROR_TEXTS = (
    [f"Failed to open {path}" for path in RAW_PATHS.values()]
    + [f"[Errno 13] Permission denied: '{path}'" for path in RAW_PATHS.values()]
    + [f'could not read "{path}" (STATUS_ACCESS_DENIED)' for path in RAW_PATHS.values()]
    + [f"   {path}   " for path in RAW_PATHS.values()]
    + [path for path in RAW_PATHS.values()]
    + [
        "copy {} to {} failed".format(RAW_PATHS["unc"], RAW_PATHS["drive letter with forward slashes"]),
        "first {}; then '{}', then \"{}\"".format(
            RAW_PATHS["relative with forward slashes"], RAW_PATHS["absolute"], RAW_PATHS["mixed separators"]
        ),
        "delete failed: {}\t{}".format(RAW_PATHS["drive letter"], RAW_PATHS["relative with backslashes"]),
    ]
)


def assert_nothing_private(test, built):
    """Fail when a raw path, a quoted form of one or any private word is anywhere in ``built``."""

    held = list(strings_in(built))
    for needle in list(RAW_PATHS.values()) + list(PRIVATE_WORDS):
        for text in held:
            test.assertNotIn(needle, text)
            test.assertNotIn(needle.casefold(), text.casefold())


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


class DisplayNameTests(SimpleTestCase):
    """A host or share cell is shown only when it is a host or share name."""

    def test_ordinary_host_names_and_addresses_are_kept(self):
        for host in ("FS01", "fs01.corp.example", "nas-2", "APP_1", "10.20.30.40", "192.168.1.15", "fe80::1"):
            with self.subTest(host=host):
                self.assertEqual(display_host(host), host)
        self.assertEqual(display_host("  FS01  "), "FS01")
        self.assertEqual(display_host(r"\\FS01"), "FS01")
        self.assertEqual(display_host("[fe80::1]"), "fe80::1")

    def test_ordinary_share_names_are_kept(self):
        for share in ("Dept", "Home$", "C$", "print$", "Documents and Settings", "Scans (2nd floor)", "R&D"):
            with self.subTest(share=share):
                self.assertEqual(display_share(share), share)
        self.assertEqual(display_share("\\Dept\\"), "Dept")

    def test_blank_stays_blank(self):
        for value in ("", None, "   ", "\\"):
            self.assertEqual(display_host(value), "")
            self.assertEqual(display_share(value), "")

    def test_a_path_in_the_cell_is_replaced_by_the_placeholder(self):
        for label, path in RAW_PATHS.items():
            with self.subTest(path=label):
                self.assertEqual(display_host(path), HOST_PLACEHOLDER)
                self.assertEqual(display_share(path), SHARE_PLACEHOLDER)
        self.assertEqual(display_host(r"FS01\Dept"), HOST_PLACEHOLDER)
        self.assertEqual(display_share("Dept/HR"), SHARE_PLACEHOLDER)
        self.assertEqual(display_share("C:"), SHARE_PLACEHOLDER)

    def test_a_cell_that_is_not_a_name_is_replaced_by_the_placeholder(self):
        for host in ("Okaforth Ngozi laptop", "jane.roe@example.org", "host\tname", "a,b", "fe80::1%Okaforth Ngozi"):
            with self.subTest(host=host):
                self.assertEqual(display_host(host), HOST_PLACEHOLDER)
        look_alikes = ("HR\uff0fReviews", "HR\u2215Reviews", "HR\uff3cReviews", "HR\u29f8Reviews", "HR\u00a0Reviews")
        for share in ('say "x"', "a|b", "who?", "line\nbreak", "a*", "<Dept>") + look_alikes:
            with self.subTest(share=share):
                self.assertEqual(display_share(share), SHARE_PLACEHOLDER)

    def test_an_over_long_cell_is_replaced_by_the_placeholder(self):
        self.assertEqual(display_host("h" * 255), "h" * 255)
        self.assertEqual(display_host("h" * 256), HOST_PLACEHOLDER)
        self.assertEqual(display_share("s" * 80), "s" * 80)
        self.assertEqual(display_share("s" * 81), SHARE_PLACEHOLDER)

    def test_identifiers_are_scrubbed_from_a_name(self):
        hosts = {
            "srv-2024-03-15": f"srv-{MASK}",
            "ws1234567": f"ws{MASK}",
            "123-45-6789": MASK,
            "pc-03.15.2024": f"pc-{MASK}",
            "ws12345": "ws12345",
        }
        for host, shown in hosts.items():
            with self.subTest(host=host):
                self.assertEqual(display_host(host), shown)
        shares = {
            "Payroll 2024-03-15": f"Payroll {MASK}",
            "jane.roe@example.org": MASK,
            "Acct 12345678": f"Acct {MASK}",
            "SSN 123-45-6789": f"SSN {MASK}",
            "Claims March 3, 2021": f"Claims {MASK}",
            "FY2024": "FY2024",
        }
        for share, shown in shares.items():
            with self.subTest(share=share):
                self.assertEqual(display_share(share), shown)

    def test_an_address_is_not_read_as_a_date(self):
        self.assertEqual(display_host("10.11.12.13"), "10.11.12.13")
        # Three numbers are not an address, and they read as a date.
        self.assertEqual(display_host("10.11.12"), MASK)

    def test_what_is_shown_reads_the_same_when_checked_again(self):
        for value in ("FS01", "srv-2024-03-15", r"FS01\Dept", "jane.roe@example.org", "10.20.30.40", ""):
            self.assertEqual(display_host(display_host(value)), display_host(value))
            self.assertEqual(display_share(display_share(value)), display_share(value))

    def test_masked_path_shows_the_checked_host_and_share(self):
        self.assertEqual(
            mask_share_path("srv-2024-03-15", "jane.roe@example.org", r"HR\handbook.pdf"),
            f"\\\\srv-{MASK}\\{MASK}\\HR\\ha{MASK}.pdf",
        )
        masked = mask_share_path(RAW_PATHS["unc"], RAW_PATHS["absolute"], r"HR\handbook.pdf")
        self.assertEqual(masked, f"\\\\{HOST_PLACEHOLDER}\\{SHARE_PLACEHOLDER}\\HR\\ha{MASK}.pdf")

    def test_every_spelling_of_a_path_is_masked(self):
        for label, path in RAW_PATHS.items():
            with self.subTest(path=label):
                masked = mask_share_path("FS09", "Dept", path)
                self.assertTrue(masked.startswith("\\\\FS09\\Dept"))
                parts = [part for part in path.replace("/", "\\").split("\\") if part]
                # Everything under the first folder is hidden, whatever the separators.
                for part in parts[-2:]:
                    self.assertNotIn(part, masked)
                self.assertNotIn("zqledger", masked)


class ModifiedTests(SimpleTestCase):
    """``Modified`` is a date or it is blank. The cell is never handed back."""

    def test_a_date_or_timestamp_is_written_one_way(self):
        cases = {
            "2026-03-04 10:11:12": ("2026-03-04", "2026-03-04 10:11:12"),
            "2026-03-04T10:11:12": ("2026-03-04", "2026-03-04 10:11:12"),
            "2026-03-04T10:11:12Z": ("2026-03-04", "2026-03-04 10:11:12"),
            "2026-03-04T10:11:12.123456+02:00": ("2026-03-04", "2026-03-04 10:11:12"),
            "2026-03-04 10:11": ("2026-03-04", "2026-03-04 10:11:00"),
            "2026-03-04": ("2026-03-04", "2026-03-04"),
            "  2026-03-04  ": ("2026-03-04", "2026-03-04"),
            "2024-02-29": ("2024-02-29", "2024-02-29"),
        }
        for value, (date, timestamp) in cases.items():
            with self.subTest(value=value):
                self.assertEqual(modified_date(value), date)
                self.assertEqual(modified_timestamp(value), timestamp)

    def test_anything_else_is_blank(self):
        values = list(RAW_PATHS.values()) + [
            "2026-02-30",
            "2026-13-01",
            "2026-03-04 25:00:00",
            "03/04/2026",
            "March 4, 2026",
            "yesterday",
            "2026-03-04 Okaforth Ngozi",
            "2026-03-04\\HR\\Reviews",
            "2026-03-04/quartzpatients",
            "2026-03-04T10:11:12 C:/Users/Example",
            "0000-00-00",
            "x" * 5000,
            "",
            None,
            5,
        ]
        for value in values:
            with self.subTest(value=str(value)[:40]):
                self.assertEqual(modified_date(value), "")
                self.assertEqual(modified_timestamp(value), "")

    def test_report_row_never_carries_a_modified_cell_that_is_not_a_date(self):
        for label, path in RAW_PATHS.items():
            with self.subTest(path=label):
                rows = build_share_report_rows([finding("FS01", "Dept", r"HR\notes one.txt", Modified=path)])
                self.assertEqual(rows[0]["modified"], "")
                assert_nothing_private(self, rows)

    def test_collapsed_row_ignores_a_modified_cell_that_is_not_a_date(self):
        rows = build_share_report_rows(
            [
                finding("FS01", "Dept", r"HR\A\notes one.txt", Modified="2025-01-02 00:00:00"),
                finding("FS01", "Dept", r"HR\B\notes two.txt", Modified=RAW_PATHS["unc"]),
                finding("FS01", "Dept", r"HR\C\notes six.txt", Modified="zzzz"),
            ]
        )
        self.assertEqual([(row["count"], row["modified"]) for row in rows], [(3, "2025-01-02")])

    def test_export_row_never_carries_a_modified_cell_that_is_not_a_date(self):
        rows = build_share_export_rows([finding("FS01", "Dept", r"HR\notes one.txt", Modified=RAW_PATHS["absolute"])])
        self.assertEqual(rows[0]["Modified"], "")


class ErrorRowTests(SimpleTestCase):
    """An error row is a host, a share, a stage, a fixed phrase and a count. Its text is never copied."""

    def test_no_spelling_of_a_path_in_the_error_text_gets_through(self):
        stored = [
            {"Host": "FS01", "Share": "Dept", "Stage": stage, "Error": text}
            for text in ERROR_TEXTS
            for stage in ("read", "write", "sample", "enumerate", "reachability")
        ]
        built = build_share_error_rows(stored)
        self.assertTrue(built)
        assert_nothing_private(self, built)
        for row in built:
            self.assertEqual(tuple(row), SHARE_ERROR_COLUMNS)
            self.assertEqual((row["Host"], row["Share"]), ("FS01", "Dept"))
        self.assertEqual(sum(row["Count"] for row in built), len(stored))
        # The stored rows are not changed.
        self.assertEqual(stored[0]["Error"], ERROR_TEXTS[0])

    def test_the_phrase_is_one_of_a_fixed_set(self):
        phrases = {
            ERROR_UNREACHABLE,
            ERROR_OTHER,
            "Write-test file could not be deleted",
            "Skipped after repeated authentication failures",
            "Authentication failed",
            "DFS referral",
            "Access denied",
            "Connection failed",
        }
        for text in ERROR_TEXTS + ["", None, "x" * 9000, "unreachable", "STATUS_LOGON_FAILURE"]:
            for stage in ("reachability", "enumerate", "read", "write", "sample", "", "nonsense", RAW_PATHS["unc"]):
                self.assertIn(error_category(stage, text), phrases)

    def test_the_tools_own_messages_are_told_apart(self):
        cases = [
            ("reachability", "unreachable", ERROR_UNREACHABLE),
            ("enumerate", "skipped: run stopped after repeated authentication failures", "Skipped after repeated"
             " authentication failures"),
            ("enumerate", "regular account: SMB SessionError: STATUS_LOGON_FAILURE", "Authentication failed"),
            ("enumerate", "admin account: STATUS_ACCOUNT_LOCKED_OUT", "Authentication failed"),
            ("read", "Received unexpected status: (3221226071) STATUS_PATH_NOT_COVERED", "DFS referral"),
            ("read", "STATUS_ACCESS_DENIED: 0xc0000022", "Access denied"),
            ("write", "delete failed: STATUS_ACCESS_DENIED", "Write-test file could not be deleted"),
            ("read", "Connection timed out", "Connection failed"),
            ("sample", "KeyError", ERROR_OTHER),
            ("enumerate", "unexpected: ValueError", ERROR_OTHER),
        ]
        for stage, text, phrase in cases:
            with self.subTest(text=text):
                self.assertEqual(error_category(stage, text), phrase)

    def test_rows_that_read_alike_are_one_row_with_a_count(self):
        stored = [
            {"Host": "FS09", "Share": "", "Stage": "reachability", "Error": "unreachable"},
            {"Host": "FS01", "Share": "Dept", "Stage": "read", "Error": "ACCESS_DENIED on " + RAW_PATHS["unc"]},
            {"Host": "fs01", "Share": "Dept", "Stage": "Read", "Error": "ACCESS_DENIED " + RAW_PATHS["absolute"]},
            {"Host": "FS01", "Share": "Dept", "Stage": "read", "Error": "STATUS_ACCESS_DENIED"},
        ]
        self.assertEqual(
            build_share_error_rows(stored),
            [
                {"Host": "FS09", "Share": "", "Stage": "reachability", "Error": ERROR_UNREACHABLE, "Count": 1},
                {"Host": "FS01", "Share": "Dept", "Stage": "read", "Error": "Access denied", "Count": 2},
                {"Host": "fs01", "Share": "Dept", "Stage": "read", "Error": "Access denied", "Count": 1},
            ],
        )

    def test_a_stage_the_tool_does_not_write_is_not_echoed(self):
        built = build_share_error_rows([{"Host": "FS01", "Share": "Dept", "Stage": RAW_PATHS["unc"], "Error": "x"}])
        self.assertEqual(
            built, [{"Host": "FS01", "Share": "Dept", "Stage": "other", "Error": ERROR_OTHER, "Count": 1}]
        )

    def test_a_path_in_the_host_or_share_cell_is_not_copied(self):
        stored = [
            {"Host": path, "Share": other, "Stage": "read", "Error": "x"}
            for path in RAW_PATHS.values()
            for other in RAW_PATHS.values()
        ]
        built = build_share_error_rows(stored)
        assert_nothing_private(self, built)
        self.assertEqual(
            built,
            [
                {
                    "Host": HOST_PLACEHOLDER,
                    "Share": SHARE_PLACEHOLDER,
                    "Stage": "read",
                    "Error": ERROR_OTHER,
                    "Count": len(stored),
                }
            ],
        )

    def test_columns_no_row_names_are_not_copied(self):
        built = build_share_error_rows(
            [{"Host": "FS01", "Share": "Dept", "Stage": "read", "Error": "x", "Detail": RAW_PATHS["unc"], "_x": "y"}]
        )
        self.assertEqual([tuple(row) for row in built], [SHARE_ERROR_COLUMNS])

    def test_rows_that_are_not_rows_are_dropped(self):
        self.assertEqual(build_share_error_rows(None), [])
        self.assertEqual(build_share_error_rows("x"), [])
        self.assertEqual(build_share_error_rows({"Host": "FS01"}), [])
        self.assertEqual(len(build_share_error_rows(["x", None, {"Host": "FS01"}])), 1)


class CleanupRowTests(SimpleTestCase):
    def test_cleanup_rows_are_copied_with_the_path_masked(self):
        stored = [
            {"Host": "FS01", "Share": "Dept", "Path": r"\\FS01\Dept\ecfirst-1a2b3c4d.txt"},
            {"Host": "FS01", "Share": "Dept", "Path": r"\\FS01\Dept\ecfirst-5e6f7a8b.txt"},
            {"Host": "FS02", "Share": "Apps", "Path": r"\\FS02\Apps\ecfirst-0a0b0c0d.txt"},
        ]
        self.assertEqual(
            build_share_cleanup_rows(stored),
            [
                {"Host": "FS01", "Share": "Dept", "Path": f"\\\\FS01\\Dept\\ec{MASK}.txt", "Count": 2},
                {"Host": "FS02", "Share": "Apps", "Path": f"\\\\FS02\\Apps\\ec{MASK}.txt", "Count": 1},
            ],
        )
        self.assertEqual(stored[0]["Path"], r"\\FS01\Dept\ecfirst-1a2b3c4d.txt")

    def test_no_spelling_of_a_path_gets_through_in_any_cell(self):
        for label, path in RAW_PATHS.items():
            with self.subTest(path=label):
                built = build_share_cleanup_rows(
                    [
                        {"Host": "FS09", "Share": "Dept", "Path": path},
                        {"Host": path, "Share": "Dept", "Path": "ecfirst-1a2b3c4d.txt"},
                        {"Host": "FS09", "Share": path, "Path": "ecfirst-1a2b3c4d.txt"},
                        {"Host": "FS09", "Share": "Dept", "Path": "x.txt", "Notes": path},
                    ]
                )
                for row in built:
                    self.assertEqual(tuple(row), SHARE_CLEANUP_COLUMNS)
                    for part in [part for part in path.replace("/", "\\").split("\\") if part][-2:]:
                        self.assertNotIn(part, " ".join(str(value) for value in row.values()))
                self.assertFalse(any("zqledger" in text for text in strings_in(built)))

    def test_workbook_list_of_cleanup_shares_is_checked_again(self):
        cleaned = clean_cleanup_shares(
            [
                {"host": "FS01", "share": "Dept", "files": 2},
                {"host": RAW_PATHS["unc"], "share": RAW_PATHS["absolute"], "files": "3", "note": RAW_PATHS["unc"]},
                "x",
            ]
        )
        self.assertEqual(
            cleaned,
            [
                {"host": "FS01", "share": "Dept", "files": 2},
                {"host": HOST_PLACEHOLDER, "share": SHARE_PLACEHOLDER, "files": 0},
            ],
        )
        self.assertEqual(clean_cleanup_shares(None), [])


def inventory_row(**cells):
    row = {
        "Host": "FS01",
        "Share": "Dept",
        "ShareClass": "Standard",
        "Type": "Disk",
        "Remark": "",
        "EnumeratedAs": "admin",
        "Tested": "Yes",
        "RegularRead": "Yes",
        "RegularWrite": "Not Tested",
        "RegularEntries": "8",
        "AdminEntries": "9",
        "Expected": "No",
        "Notes": "",
    }
    row.update(cells)
    return row


class InventoryRowTests(SimpleTestCase):
    def test_ordinary_row_keeps_its_evidence(self):
        self.assertEqual(
            build_share_inventory_rows([inventory_row(Remark="Department files", Notes="admin listing unavailable")]),
            [
                {
                    "Host": "FS01",
                    "Share": "Dept",
                    "ShareClass": "Standard",
                    "Type": "Disk",
                    "EnumeratedAs": "admin",
                    "Tested": "Yes",
                    "RegularRead": "Yes",
                    "RegularWrite": "Not Tested",
                    "RegularEntries": "8",
                    "AdminEntries": "9",
                    "Expected": "No",
                }
            ],
        )

    def test_remark_and_notes_are_never_copied(self):
        self.assertNotIn("Remark", SHARE_INVENTORY_COLUMNS)
        self.assertNotIn("Notes", SHARE_INVENTORY_COLUMNS)
        for label, path in RAW_PATHS.items():
            with self.subTest(path=label):
                stored = [inventory_row(Remark=path, Notes=f"see {path}")]
                built = build_share_inventory_rows(stored)
                self.assertEqual([tuple(row) for row in built], [SHARE_INVENTORY_COLUMNS])
                assert_nothing_private(self, built)
                self.assertEqual(stored[0]["Remark"], path)

    def test_a_path_in_any_other_cell_is_not_copied(self):
        for column in SHARE_INVENTORY_COLUMNS:
            for label, path in RAW_PATHS.items():
                with self.subTest(column=column, path=label):
                    built = build_share_inventory_rows([inventory_row(**{column: path})])
                    assert_nothing_private(self, built)
                    expected = {"Host": HOST_PLACEHOLDER, "Share": SHARE_PLACEHOLDER}.get(column, "")
                    self.assertEqual(built[0][column], expected)

    def test_words_are_written_as_the_tool_spells_them(self):
        built = build_share_inventory_rows(
            [
                inventory_row(
                    ShareClass="admin", Type="DISK", Tested="yes", RegularRead="manual", RegularWrite="not tested",
                    EnumeratedAs="REGULAR", Expected="YES",
                )
            ]
        )[0]
        self.assertEqual(
            [built[column] for column in SHARE_INVENTORY_COLUMNS[2:8]] + [built["Expected"]],
            ["Admin", "Disk", "regular", "Yes", "Manual", "Not Tested", "Yes"],
        )

    def test_counts_are_whole_numbers_or_blank(self):
        cases = {"8": "8", "008": "8", "0": "0", "": "", "-1": "", "8.5": "", "eight": "", "1e3": "", "=1+1": ""}
        for value, shown in cases.items():
            with self.subTest(value=value):
                built = build_share_inventory_rows([inventory_row(RegularEntries=value, AdminEntries=value)])[0]
                self.assertEqual((built["RegularEntries"], built["AdminEntries"]), (shown, shown))

    def test_a_row_missing_columns_still_has_every_column(self):
        self.assertEqual(
            build_share_inventory_rows([{"Host": "FS01"}]),
            [dict({column: "" for column in SHARE_INVENTORY_COLUMNS}, Host="FS01")],
        )


class SummaryRowTests(SimpleTestCase):
    STORED = {
        "Host": "FS01",
        "Share": "Dept",
        "EntriesListed": "5000",
        "FilesOpened": "200",
        "Truncated": "yes",
        "CredentialFindings": "1",
        "PHIFindings": "0",
        "PIIFindings": "2",
        "SensitiveFileFindings": "0",
        "AccessDeniedDirs": "3",
        "Seconds": "41.2",
    }

    def test_ordinary_row_keeps_its_evidence(self):
        built = build_share_summary_rows([self.STORED])
        self.assertEqual(built, [dict(self.STORED, Truncated="Yes")])
        self.assertEqual(tuple(built[0]), SHARE_SUMMARY_COLUMNS)

    def test_a_path_in_any_cell_is_not_copied(self):
        for column in SHARE_SUMMARY_COLUMNS:
            for label, path in RAW_PATHS.items():
                with self.subTest(column=column, path=label):
                    built = build_share_summary_rows([dict(self.STORED, **{column: path}, Notes=path)])
                    assert_nothing_private(self, built)
                    self.assertEqual(tuple(built[0]), SHARE_SUMMARY_COLUMNS)

    def test_a_number_that_is_not_a_number_is_blank(self):
        stored = dict(self.STORED, Seconds="fast", FilesOpened="many", Truncated="maybe")
        built = build_share_summary_rows([stored])[0]
        self.assertEqual((built["Seconds"], built["FilesOpened"], built["Truncated"]), ("", "", ""))


class ClientArtifactTests(SimpleTestCase):
    """Every share artifact has client-facing rows, and the findings have none here."""

    def artifacts(self):
        path = RAW_PATHS["unc"]
        return {
            "shares": [inventory_row(Remark=path, Notes=path)],
            "shares_findings": [finding("FS01", "Dept", path)],
            "shares_summary": [dict(SummaryRowTests.STORED, Extra=path)],
            "shares_errors": [{"Host": "FS01", "Share": "Dept", "Stage": "read", "Error": path}],
            "shares_cleanup": [{"Host": "FS01", "Share": "Dept", "Path": path}],
            "something_else": [{"Path": path}],
        }

    def test_every_share_artifact_but_the_findings_is_projected(self):
        artifacts = self.artifacts()
        built = build_share_client_artifacts(artifacts)
        self.assertEqual(sorted(built), ["shares", "shares_cleanup", "shares_errors", "shares_summary"])
        for key, rows in built.items():
            self.assertEqual([tuple(row) for row in rows], [share_client_columns(key)])
        held = list(strings_in(built))
        for word in ("Okaforth", "zqledger", "Zephyrvault", "Finance"):
            self.assertFalse(any(word in text for text in held), word)
        # What is stored is left as it was.
        self.assertEqual(artifacts["shares"][0]["Remark"], RAW_PATHS["unc"])

    def test_only_uploaded_files_are_projected(self):
        self.assertEqual(build_share_client_artifacts({"shares": []}), {"shares": []})
        self.assertEqual(build_share_client_artifacts({}), {})
        self.assertEqual(build_share_client_artifacts(None), {})
        self.assertEqual(build_share_client_artifacts({"shares_errors": "not rows"}), {"shares_errors": []})

    def test_the_findings_have_no_client_rows_here(self):
        self.assertEqual(build_share_client_rows("shares_findings", self.artifacts()["shares_findings"]), [])
        self.assertEqual(share_client_columns("shares_findings"), ())
        self.assertEqual(build_share_client_rows("something_else", [{"Path": "x"}]), [])

    def test_no_client_column_is_a_prose_column(self):
        for key in ("shares", "shares_summary", "shares_errors", "shares_cleanup"):
            columns = share_client_columns(key)
            self.assertNotIn("Remark", columns)
            self.assertNotIn("Notes", columns)
        # The errors' ``Error`` column holds a fixed phrase, the cleanup's ``Path`` a masked path.
        self.assertEqual(SHARE_ERROR_COLUMNS, ("Host", "Share", "Stage", "Error", "Count"))
        self.assertEqual(SHARE_CLEANUP_COLUMNS, ("Host", "Share", "Path", "Count"))


class ReportBoundaryTests(SimpleTestCase):
    """The report rows and the export still name a finding alike once cells are checked."""

    def findings(self):
        rows = list(FINDINGS)
        for path in RAW_PATHS.values():
            # A path in the host, in the share, in the modified cell, and as the path itself.
            rows.append(finding(path, "Dept", r"HR\notes one.txt", Modified=path))
            rows.append(finding("FS01", path, r"HR\notes two.txt", Modified=path))
            rows.append(finding("FS09", "Dept", path, Modified=path))
        rows.append(finding("srv-2024-03-15", "jane.roe@example.org", r"HR\notes six.txt"))
        return rows

    def test_no_report_row_holds_anything_private(self):
        rows = build_share_report_rows(self.findings())
        assert_nothing_private(self, rows)
        for row in rows:
            for part in ("2024-03-15", "jane.roe", "example.org"):
                self.assertNotIn(part, row["host"] + row["share"] + row["path"])

    def test_references_and_grouping_line_up_with_the_export(self):
        findings = self.findings()
        export = {row["Reference"]: row for row in iter_share_export_rows(findings)}
        self.assertEqual(len(export), len(findings))
        self.assertEqual(sorted(export), [f"FS-{number:04d}" for number in range(1, len(findings) + 1)])
        report = build_share_report_rows(findings)
        seen = []
        groups = []
        for row in report:
            self.assertFalse(row["more"])
            self.assertEqual(len(row["references"]), row["count"])
            stored_shares = set()
            for reference in row["references"]:
                seen.append(reference)
                full = export[reference]
                stored_shares.add((full["Host"].casefold(), full["Share"].casefold()))
                self.assertEqual(full["Path as written in the report"], row["path"])
                shown = (display_host(full["Host"]), display_share(full["Share"]))
                self.assertEqual(shown, (row["host"], row["share"]))
                self.assertEqual(
                    (full["Category"], full["What matched"], full["Opened or matched on name"]),
                    (row["category"], row["what_matched"], row["matched_on"]),
                )
            # One report row never spans two stored shares, however alike they are written.
            self.assertEqual(len(stored_shares), 1)
            groups.append(stored_shares.pop())
        self.assertEqual(sorted(seen), sorted(export))
        # The rows of a share sit together, in the export's order of shares.
        distinct = list(dict.fromkeys(groups))
        self.assertEqual(distinct, sorted(distinct))
        stored_shares = {(row["Host"].casefold(), row["Share"].casefold()) for row in export.values()}
        self.assertEqual(len(distinct), len(stored_shares))

    def test_export_keeps_the_stored_host_share_and_path(self):
        row = finding(RAW_PATHS["unc"], RAW_PATHS["absolute"], RAW_PATHS["mixed separators"])
        export = build_share_export_rows([row])[0]
        self.assertEqual(
            (export["Host"], export["Share"], export["Path"]),
            (RAW_PATHS["unc"], RAW_PATHS["absolute"], RAW_PATHS["mixed separators"]),
        )
        assert_nothing_private(self, export["Path as written in the report"])

    def test_two_shares_written_alike_keep_their_own_limit(self):
        findings = [
            finding("ws1234567", "Dept", f"Folder {index:02d}\\notes {index:02d}.bak") for index in range(26)
        ] + [finding("ws7654321", "Dept", r"HR\notes one.txt")]
        rows = build_share_report_rows(findings)
        self.assertEqual({row["host"] for row in rows}, {f"ws{MASK}"})
        self.assertEqual([row["count"] for row in rows if row["more"]], [1])
        self.assertEqual(len(rows), 25 + 1 + 1)

    def test_export_rows_come_one_at_a_time(self):
        rows = iter_share_export_rows(FINDINGS)
        self.assertFalse(isinstance(rows, (list, tuple)))
        self.assertEqual(next(rows)["Reference"], "FS-0001")
        self.assertEqual(list(iter_share_export_rows(FINDINGS)), build_share_export_rows(FINDINGS))


class ShareModuleTests(SimpleTestCase):
    def test_artifact_keys_that_carry_a_raw_path(self):
        self.assertEqual(SHARE_PATH_ARTIFACT_KEYS, ("shares_findings", "shares_cleanup", "shares_errors"))

    def test_every_share_artifact_key_is_known(self):
        self.assertEqual(
            SHARE_ARTIFACT_KEYS, ("shares", "shares_findings", "shares_summary", "shares_errors", "shares_cleanup")
        )
        self.assertEqual(SHARE_BUNDLE_ARTIFACT_KEYS, ("shares", "shares_summary"))
        self.assertFalse(set(SHARE_BUNDLE_ARTIFACT_KEYS) & set(SHARE_PATH_ARTIFACT_KEYS))
        self.assertTrue(set(SHARE_PATH_ARTIFACT_KEYS) <= set(SHARE_ARTIFACT_KEYS))

    def test_no_helper_passes_free_text_through(self):
        # The helpers that tried to find a path inside a sentence are gone.
        self.assertFalse(hasattr(share_paths, "mask_paths_in_text"))
        self.assertFalse(hasattr(share_paths, "mask_rows"))

    def test_module_needs_no_django(self):
        source = inspect.getsource(share_paths)
        self.assertNotIn("import django", source)
        self.assertNotIn("from django", source)
        self.assertNotIn("from ghostwriter", source)
