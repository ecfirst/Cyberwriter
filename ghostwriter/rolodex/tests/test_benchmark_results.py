"""Cloud CIS benchmark results managed in the app.

The scripts' own result files are uploaded, the checks a script left Unknown
or Manual are given a final status with a note, and the supplemental
documents hold a workbook built from them. Every file here is made up, in
the shape each script writes: quoted Details over several lines with tabs
and stray quotes, UTF-16 for Azure, a Windows code page for AWS and OCI.
"""

# Standard Libraries
import io
import json
import zipfile
from unittest import mock
from urllib.parse import quote

# Django Imports
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, SimpleTestCase, TestCase
from django.urls import reverse

# 3rd Party Libraries
from openpyxl import load_workbook

# Ghostwriter Libraries
from ghostwriter.factories import MgrFactory, ProjectFactory, UserFactory
from ghostwriter.reporting.supplemental_export import SupplementalDocumentBuilder
from ghostwriter.reporting.views2.report import ReportDetailView
from ghostwriter.rolodex import benchmark_catalog as catalog
from ghostwriter.rolodex import benchmark_results as results
from ghostwriter.rolodex import option_cards, views_benchmarks
from ghostwriter.rolodex.models import Project
from ghostwriter.rolodex.models_benchmarks import (
    BenchmarkCheck,
    BenchmarkCheckEvent,
    BenchmarkCoverageNote,
    BenchmarkResultFile,
)
from ghostwriter.rolodex.scoring import benchmarks
from ghostwriter.rolodex.tests.ca_helpers import apply_scope
from ghostwriter.rolodex.tests.test_ca_remediation import answers_for

PASSWORD = "SuperNaturalReporting!"
HEADER = "Item\tStatus\tDetails\tCIS Controls"
TENANT = "example.test"
AWS_RUN = "Example--123456789012--2026-12-01"
AWS_RUN_2 = "Example--210987654321--2026-12-02"


def row(item, status, details="", controls="1.1 Establish an inventory [1,2,3]"):
    return f'{item}\t{status}\t"{details}"\t"{controls}"'


def result_text(*rows, newline="\r\n"):
    return newline.join([HEADER, *rows]) + newline


PUBLIC_GROUPS = "1.2.1 (L2) Ensure that only organizationally managed/approved public groups exist"
OCI_RUN = "Example--ocid1.tenancy.oc1..aaaa--2026-12-01"
AZ = "contoso.com-Azure"
ADMIN_ROWS = (
    row("1.1.1 (L1) Ensure Administrative accounts are cloud-only", "Compliant", "All 4 admins are cloud-only"),
    row(
        "1.1.3 (L1) Ensure that between two and four global admins are designated",
        "Not-Compliant",
        'Global admins:\n\tadmin1@example.test\n\tadmin "two"@example.test\n=SUM(1,2)\n',
        "5.1 Establish and Maintain an Inventory of Accounts [1,2,3]6.8 Define Role-Based Access Control [3]",
    ),
    row(PUBLIC_GROUPS, "Unknown", "Evidence needed"),
    row("1.3.1 (L1) Ensure the 'Password expiration policy' is set to never expire", "N/A", "E5 license required"),
)
ENTRA_ROWS = (
    row("5.1.2.1 (L1) Ensure 'Per-user MFA' is disabled", "Compliant", "Disabled"),
    row("5.1.5.1 (L2) Ensure user consent to apps is not allowed", "Unknown", "See external results"),
    row("5.2.2.1 (L1) Ensure multifactor authentication is enabled for all users", "Not-Compliant", "2 users"),
)


class _OnAnyList:
    """Equal to every title key: what a list that holds every title answers with."""

    __hash__ = None

    def __eq__(self, other):
        return True

    def __ne__(self, other):
        return False


class AnyTitle(dict):
    """A script's list of checks that holds every numbered title.

    The rows of the tests written before rows were checked against the
    scripts' lists carry made-up titles ("1.1 A check"). Those tests are
    about other things (reading, carrying decisions, limits, names), and
    they run against this list so that they go on testing them. A row with
    no number is still on no list, and two rows with one number are still
    one too many. ``test_benchmark_round4`` runs against the real lists.
    """

    def get(self, number, default=None):
        return _OnAnyList()


class _Patches:
    """Several patchers started and stopped as one."""

    def __init__(self, *patchers):
        self.patchers = patchers

    def start(self):
        for patcher in self.patchers:
            patcher.start()

    def stop(self):
        for patcher in reversed(self.patchers):
            patcher.stop()


def made_up_titles():
    """Patch the scripts' lists so that every numbered title is on them, in any area. Returns the patcher."""

    return _Patches(
        mock.patch.object(results, "known_checks", lambda platform, benchmark: AnyTitle()),
        mock.patch.object(results, "area_section", lambda platform, benchmark, area: ""),
    )


def page_body(project, platform, body):
    """A request to the records view as a page just loaded would send it.

    The page hands back the value it was shown for the file, the area or
    the benchmark, and says the rows were compared. Tests about stale pages
    pass their own ``token``; a body that is not in the form the page sends
    is left as it is.
    """

    reconcile, coverage = body.get("reconcile"), body.get("coverage")
    if isinstance(reconcile, dict) and "token" not in reconcile and isinstance(reconcile.get("file"), int):
        reconcile = dict(reconcile)
        stored = BenchmarkResultFile.objects.filter(pk=reconcile["file"]).first()
        if stored is not None:
            reconcile["token"] = results.file_token(stored)
        if reconcile.get("reset") is not True:
            reconcile.setdefault("compared", True)
            reconcile.setdefault("contract", results.RECONCILE_CONTRACT)
        return dict(body, reconcile=reconcile)
    if isinstance(coverage, dict) and "token" not in coverage and isinstance(coverage.get("run"), str):
        coverage = dict(coverage)
        run, benchmark, area = coverage.get("run"), coverage.get("benchmark"), coverage.get("area") or ""
        files = list(BenchmarkResultFile.objects.filter(project=project, platform=platform, run=run))
        record = None
        if files and isinstance(benchmark, str) and isinstance(area, str):
            record = BenchmarkCoverageNote.objects.filter(
                project=project,
                platform=platform,
                run=run,
                benchmark=benchmark,
                area=area,
                run_generation=files[0].run_generation,
            ).first()
            counted = results.coverage_revisions(project, platform, run)
            coverage["token"] = results.coverage_token(files, benchmark, area, record, counted)
        elif isinstance(benchmark, str) and isinstance(area, str):
            coverage["token"] = results.coverage_token([], benchmark, area, None)
        return dict(body, coverage=coverage)
    return body


def run_removal(project, platform, run):
    """What the card sends to remove every file of a tenant or account, as it stands now."""

    files = BenchmarkResultFile.objects.filter(project=project, platform=platform, run=run)
    return {"run": run, "token": results.run_token(files)}


def compare_files(project, user=None, platform=None, skip=()):
    """Record, for every result file that needs it, that it was compared with the script's file.

    What an analyst does before a workbook is final: each row in doubt is
    settled first, so this is for files whose rows are all checks.
    """

    files = BenchmarkResultFile.objects.filter(project=project)
    if platform:
        files = files.filter(platform=platform)
    for stored in files.exclude(pk__in=list(skip)):
        if results.needs_record(stored) and not results.record_stands(stored):
            results.reconcile_file(
                project,
                stored.platform,
                stored.pk,
                "Compared with the script's file, row by row.",
                rows=results.kept_rows(stored),
                compared=True,
                contract=results.RECONCILE_CONTRACT,
                user=user,
            )


_titles = made_up_titles()


def setUpModule():
    _titles.start()


def tearDownModule():
    _titles.stop()


def m365_name(area, tenant=TENANT):
    return f"{tenant}-M365_CIS_Benchmark-{area}.tsv"


def upload(name, text, encoding="utf-8"):
    data = text if isinstance(text, bytes) else text.encode(encoding)
    return SimpleUploadedFile(name, data, content_type="text/plain")


def cloud_project(**scope):
    answers = answers_for("Hybrid", "comprehensive", q9=True, providers={"azure": True, "aws": True})
    answers.update(scope)
    # Every provider after the first is an added one at Comprehensive.
    answers.setdefault("extraProviders", dict(answers.get("providers") or {}))
    project = ProjectFactory()
    apply_scope(project, {"form": answers, "adjustments": {}})
    project.save()
    return Project.objects.get(pk=project.pk)


def keep(project, platform, name, text, user=None, encoding="utf-8"):
    raw = text if isinstance(text, bytes) else text.encode(encoding)
    match = catalog.match_file(catalog.get_platform(platform), name)
    parsed = results.parse_upload(raw, name, match)
    digest = results.file_digest(raw)
    return results.store_result_file(project, match, parsed, file_name=name, sha256=digest, user=user)


def rebuilt(project):
    project.rebuild_data_artifacts()
    project.save()
    return Project.objects.get(pk=project.pk)


class CatalogTests(SimpleTestCase):
    def test_each_platform_reads_its_own_file_names(self):
        cases = (
            ("m365", "contoso.com-M365_CIS_Benchmark-5Entra.tsv", "foundations", "5entra", "contoso.com"),
            ("azure", f"{AZ}_CIS_Benchmark-6Log_monitor.tsv", "foundations", "6log_monitor", "contoso.com"),
            (
                "azure",
                "contoso.com--Prod--0000-1111-Azure_Storage_CIS_Benchmark-16StorageAccounts.tsv",
                "storage",
                "16storageaccounts",
                "contoso.com--Prod--0000-1111",
            ),
            ("azure", f"{AZ}_Compute_CIS_Benchmark-2AppService.tsv", "compute", "2appservice", "contoso.com"),
            ("azure", f"{AZ}_Database_CIS_Benchmark-9SQLDatabase.tsv", "database", "9sqldatabase", "contoso.com"),
            ("aws", f"{AWS_RUN}--AWS_CIS_Benchmark-IAM.csv", "foundations", "iam", AWS_RUN),
            ("oci", f"{OCI_RUN}--OCI_CIS_Benchmark-LogMon.csv", "foundations", "logmon", OCI_RUN),
            (
                "gcp",
                "Example--1234567--2026-12-01--GCP_CIS_Benchmark-CloudSQL.csv",
                "foundations",
                "cloudsql",
                "Example--1234567--2026-12-01",
            ),
        )
        for platform, name, benchmark, area, run in cases:
            with self.subTest(name=name):
                match = catalog.match_file(catalog.get_platform(platform), name)
                self.assertEqual((match.benchmark, match.area, match.run), (benchmark, area, run))

    def test_a_name_that_is_not_the_platforms_is_refused_with_the_names_expected(self):
        m365 = catalog.get_platform("m365")
        for name in (
            "results.tsv",
            "contoso.com-M365_CIS_Benchmark-10Other.tsv",
            "contoso.com-Azure_CIS_Benchmark-5IAM.tsv",
            "-M365_CIS_Benchmark-5Entra.tsv",
            "contoso.com-M365_CIS_Benchmark-5Entra.xlsx",
        ):
            with self.subTest(name=name):
                with self.assertRaises(catalog.UnknownResultFile):
                    catalog.match_file(m365, name)
        with self.assertRaises(catalog.UnknownResultFile) as raised:
            catalog.match_file(m365, "results.tsv")
        self.assertIn("M365_CIS_Benchmark-1AdminCenter.tsv", str(raised.exception))

    def test_the_files_a_script_writes_beside_its_results_are_recognised(self):
        azure = catalog.get_platform("azure")
        self.assertTrue(catalog.is_ignored_file(azure, "contoso.com-Azure_CIS_Benchmark-scope.log"))
        self.assertTrue(catalog.is_ignored_file(azure, "contoso.com-Azure_Storage_CIS_Benchmark-includes.txt"))
        self.assertFalse(catalog.is_ignored_file(azure, "contoso.com-Azure_CIS_Benchmark-5IAM.tsv"))

    def test_every_tab_fits_a_sheet_name_and_is_used_once(self):
        expected = {"m365": 9, "azure": 28, "aws": 5, "oci": 5, "gcp": 8}
        for key, platform in catalog.PLATFORMS.items():
            tabs = [area.tab for benchmark in platform.benchmarks for area in benchmark.areas]
            with self.subTest(platform=key):
                self.assertEqual(len(tabs), expected[key])
                self.assertEqual(len(set(tabs)), len(tabs))
                for tab in tabs:
                    self.assertLessEqual(len(tab), 31)
                    self.assertNotRegex(tab, r"[\[\]:*?/\\]")
        azure_tabs = [area.tab for area in catalog.get_platform("azure").benchmarks[1].areas]
        self.assertEqual(azure_tabs[0], "CMP-AppServices")


class ParserTests(SimpleTestCase):
    def parse(self, text, encoding="utf-8"):
        return results.parse_result_file(text if isinstance(text, bytes) else text.encode(encoding))

    def test_details_keep_their_lines_tabs_and_stray_quotes(self):
        parsed = self.parse(result_text(*ADMIN_ROWS))
        self.assertEqual([check["script_status"] for check in parsed.checks],
                         ["Compliant", "Not-Compliant", "Unknown", "N/A"])
        second = parsed.checks[1]
        self.assertEqual(second["item_number"], "1.1.3")
        self.assertEqual(second["level"], "L1")
        self.assertEqual(
            second["details"], 'Global admins:\n\tadmin1@example.test\n\tadmin "two"@example.test\n=SUM(1,2)'
        )
        self.assertTrue(second["cis_controls"].startswith("5.1 Establish"))
        self.assertEqual(parsed.checks[2]["level"], "L2")
        self.assertEqual((parsed.unread_statuses, parsed.warnings), (0, []))

    def test_a_line_inside_details_that_looks_like_a_row_is_not_one(self):
        text = result_text(
            row("2.1 Ensure a thing", "Compliant", "Hosts:\n10 hosts\tok\tfine\n3.3 see\tbelow\tfor more\n"),
            row("2.2 Ensure another", "Not-Compliant", "x"),
        )
        parsed = self.parse(text)
        self.assertEqual([check["item_number"] for check in parsed.checks], ["2.1", "2.2"])
        self.assertIn("10 hosts\tok\tfine", parsed.checks[0]["details"])

    def test_utf16_with_a_mark_as_the_azure_scripts_write_it(self):
        text = result_text(
            row("2.1.1 Ensure Azure Databricks is in a customer-managed VNet", "Manual", "Check\nthe portal")
        )
        parsed = self.parse(text, encoding="utf-16")
        self.assertEqual(parsed.checks[0]["script_status"], "Manual")
        self.assertEqual(parsed.checks[0]["details"], "Check\nthe portal")

    def test_a_utf16_header_followed_by_rows_in_another_encoding(self):
        header = (HEADER + "\r\n").encode("utf-16")
        rows = (row("2.1.1 Ensure a thing é", "Compliant", "détails") + "\r\n").encode("utf-8")
        parsed = self.parse(header + rows)
        self.assertEqual(parsed.checks[0]["item"], "2.1.1 Ensure a thing é")
        self.assertEqual(parsed.checks[0]["details"], "détails")

    def test_a_windows_code_page_as_the_python_scripts_write_on_windows(self):
        text = result_text(row("1.4 Ensure no root key", "Compliant", "Clé absente – ok"))
        parsed = self.parse(text, encoding="cp1252")
        self.assertEqual(parsed.checks[0]["details"], "Clé absente – ok")

    def test_a_misspelt_unknown_is_unknown_and_any_other_status_waits_for_review(self):
        parsed = self.parse(result_text(row("1.1 a", "Unknwon"), row("1.2 b", "Error"), row("1.3 c", "compliant")))
        self.assertEqual([check["script_status"] for check in parsed.checks], ["Unknown", "Unknown", "Compliant"])
        self.assertEqual(parsed.unread_statuses, 1)
        self.assertTrue(any("held as Unknown" in warning for warning in parsed.warnings))

    def test_controls_that_end_on_a_new_line_before_the_quote(self):
        text = HEADER + '\n1.1 Ensure admins\tCompliant\t"ok"\t"4 Controlled Use of Administrative Privileges\n"\n'
        self.assertEqual(self.parse(text).checks[0]["cis_controls"], "4 Controlled Use of Administrative Privileges")

    def test_a_row_the_scripts_would_not_write_is_still_a_check_of_its_own(self):
        good = row("1.1 A", "Compliant", "ok", "c1")
        cases = {
            "no status": '1.2 B\t\t"boom"\t"c2"',
            "a sentence for a status": '1.2 B\tError: could not connect to the tenant, try again\t"boom"\t"c2"',
            "nothing after the status": "1.2 B\tNot-Compliant",
            "an item with no number": 'Ensure B\tNot-Compliant\t"boom"\t"c2"',
        }
        for case, odd in cases.items():
            with self.subTest(case=case):
                parsed = self.parse(result_text(good, odd, row("1.3 C", "N/A")))
                self.assertEqual(len(parsed.checks), 3)
                first, second, third = parsed.checks
                self.assertEqual(
                    (first["script_status"], first["details"], first["cis_controls"]), ("Compliant", "ok", "c1")
                )
                # Never read as met: it is not met, or it waits for an analyst.
                self.assertIn(second["script_status"], ("Unknown", "Not-Compliant"))
                self.assertEqual(third["script_status"], "N/A")
        quoted = self.parse(result_text(good, '1.2 B\t"Not-Compliant"\t"boom"\t"c2"'))
        self.assertEqual([check["script_status"] for check in quoted.checks], ["Compliant", "Not-Compliant"])
        unread = self.parse(result_text(good, cases["no status"]))
        self.assertEqual((unread.checks[1]["script_status"], unread.unread_statuses), ("Unknown", 1))

    def test_a_details_line_with_a_status_word_in_it_is_not_a_check(self):
        details = "Admins found:\n3 admins\tCompliant\tok\n4 guests\tNot-Compliant\tsee list"
        parsed = self.parse(result_text(row("1.1 A", "Unknown", details, "c1"), row("1.2 B", "Compliant")))
        self.assertEqual([check["item"] for check in parsed.checks], ["1.1 A", "1.2 B"])
        self.assertEqual((parsed.checks[0]["details"], parsed.checks[0]["cis_controls"]), (details, "c1"))
        # The same in a file of one check, where no later check shows how checks end.
        alone = self.parse(result_text(row("1.1 A", "Unknown", details, "c1")))
        self.assertEqual([(check["item"], check["script_status"]) for check in alone.checks], [("1.1 A", "Unknown")])

    def test_a_line_that_may_be_a_lost_check_is_counted_for_the_analyst(self):
        text = result_text(row("1.1 A", "Compliant", "ok"), 'Ensure B\tmaybe\t"boom"\t"c2"', row("1.3 C", "N/A"))
        parsed = self.parse(text)
        self.assertEqual([check["item"] for check in parsed.checks], ["1.1 A", "1.3 C"])
        self.assertIn("Ensure B", parsed.checks[0]["cis_controls"] + parsed.checks[0]["details"])
        self.assertTrue(any("1 line(s) between two checks" in warning for warning in parsed.warnings))
        # The rows on either side of it are not taken at their word: an analyst decides them.
        self.assertEqual(
            [(check["script_status"], check["status_as_read"], check["boundary_doubt"]) for check in parsed.checks],
            [("Unknown", "Compliant", True), ("Unknown", "N/A", True)],
        )
        self.assertEqual((parsed.notes["stray_lines"], parsed.notes["doubtful_checks"]), (1, 2))

    def test_a_file_written_without_quotes_is_read_a_line_at_a_time_and_held(self):
        text = HEADER + "\n1.1 A\tCompliant\tok\tc1\n1.2 B\tNot-Compliant\tbad\tc2\n1.3 C\tUnknown\t\tc3\n"
        parsed = self.parse(text)
        self.assertEqual(
            [(check["item"], check["status_as_read"], check["details"]) for check in parsed.checks],
            [("1.1 A", "Compliant", "ok"), ("1.2 B", "Not-Compliant", "bad"), ("1.3 C", "Unknown", "")],
        )
        # The scripts quote Details and CIS Controls in every row. A row with
        # neither is not one they wrote, so what it says is not taken as
        # their answer: each is held as Unknown for an analyst.
        self.assertEqual({check["script_status"] for check in parsed.checks}, {"Unknown"})
        self.assertTrue(all(check["boundary_doubt"] for check in parsed.checks))
        self.assertEqual(parsed.notes, {"doubtful_checks": 3, "odd_rows": 3})
        self.assertTrue(any("not laid out as the scripts write them" in warning for warning in parsed.warnings))

    def test_a_file_with_a_null_character_is_refused_whatever_its_encoding(self):
        text = result_text(row("1.1 A", "Compliant", "o\x00k"))
        for raw in (b"\xef\xbb\xbf" + text.encode("utf-8"), text.encode("utf-8")):
            with self.assertRaises(results.ResultFileError):
                results.parse_result_file(raw)

    def test_the_words_that_point_to_a_file_are_kept_exactly(self):
        parsed = self.parse(result_text(row("1.1 A", "Unknown", "\n See external results \n")))
        self.assertEqual(parsed.checks[0]["details"], results.EXTERNAL_MARKER)

    def test_files_that_are_not_full_results_are_refused(self):
        cases = {
            "first line": "Name,Status\n1.1 a,Compliant\n",
            "no check": HEADER + "\r\n",
            "preview run": result_text(row("1.1 a", "Compliant", results.PREVIEW_MARKER, results.PREVIEW_MARKER)),
        }
        for expected, text in cases.items():
            with self.subTest(case=expected):
                with self.assertRaises(results.ResultFileError) as raised:
                    self.parse(text)
                self.assertIn(expected, str(raised.exception))
        with self.assertRaises(results.ResultFileError):
            results.decode_result_bytes(b"\xff\xfeI\x00t\x00\x00\x00\x00\x00")

    def test_controls_run_together_are_put_on_lines_for_the_workbook(self):
        joined = "3.3 Configure Data Access Control Lists [1,2,3]6.8 Define Role-Based Access Control [3]"
        self.assertEqual(
            results.controls_for_display(joined),
            "3.3 Configure Data Access Control Lists [1,2,3]\n6.8 Define Role-Based Access Control [3]",
        )


class StoredResultTests(TestCase):
    def setUp(self):
        self.project = cloud_project()
        self.user = MgrFactory(password=PASSWORD)

    def check(self, number, **filters):
        return BenchmarkCheck.objects.get(result_file__project=self.project, item_number=number, **filters)

    def review(self, number, status="Compliant", note="Confirmed with the client on a call"):
        check = self.check(number)
        results.apply_reviews(
            self.project, check.result_file.platform, [{"check": check.pk, "status": status, "note": note}], self.user
        )
        return self.check(number)

    def test_a_file_is_kept_with_its_checks_and_counted(self):
        stored = keep(self.project, "m365", m365_name("1AdminCenter"), result_text(*ADMIN_ROWS), self.user)
        self.assertEqual((stored.run, stored.row_count, stored.uploaded_by), (TENANT, 4, self.user.username))
        summary = results.summary(self.project)["m365"]
        self.assertEqual(
            {key: summary[key] for key in results.COUNT_KEYS},
            {"compliant": 1, "not_compliant": 1, "na": 1, "unknown": 1, "manual": 0},
        )
        self.assertEqual((summary["unresolved"], summary["failed_refs"], summary["level2_rows"]), (1, ["1.1.3"], 1))
        benchmark = summary["runs"][0]["benchmarks"][0]
        self.assertEqual([area["tab"] for area in benchmark["areas"]], ["AdminCenter"])
        self.assertEqual(len(benchmark["missing_areas"]), 8)
        # Counts and names only: no check's text.
        self.assertNotIn("admin1@example.test", json.dumps(summary))

    def test_only_a_check_the_script_left_open_can_be_decided(self):
        keep(self.project, "m365", m365_name("1AdminCenter"), result_text(*ADMIN_ROWS))
        decided = self.check("1.1.1")
        for entry, message in (
            ({"check": decided.pk, "status": "N/A", "note": "x"}, "reported this check as Compliant"),
            ({"check": self.check("1.2.1").pk, "status": "N/A", "note": "  "}, "Give the evidence"),
            ({"check": self.check("1.2.1").pk, "status": "Unknown", "note": "x"}, "Choose Compliant"),
            ({"check": self.check("1.2.1").pk, "status": "Manual", "note": "x"}, "Choose Compliant"),
            ({"check": 987654321, "status": "N/A", "note": "x"}, "no longer part"),
        ):
            with self.subTest(message=message):
                with self.assertRaises(results.ReviewError) as raised:
                    results.apply_reviews(self.project, "m365", [entry], self.user)
                self.assertIn(message, str(raised.exception))
        self.assertFalse(BenchmarkCheckEvent.objects.exists())

    def test_one_bad_entry_saves_none(self):
        keep(self.project, "m365", m365_name("1AdminCenter"), result_text(*ADMIN_ROWS))
        entries = [
            {"check": self.check("1.2.1").pk, "status": "Compliant", "note": "Seen in the portal"},
            {"check": self.check("1.1.1").pk, "status": "N/A", "note": "x"},
        ]
        with self.assertRaises(results.ReviewError):
            results.apply_reviews(self.project, "m365", entries, self.user)
        self.assertEqual(self.check("1.2.1").review_status, "")

    def test_a_decision_is_stamped_logged_and_can_be_changed_and_reset(self):
        keep(self.project, "m365", m365_name("1AdminCenter"), result_text(*ADMIN_ROWS))
        check = self.review("1.2.1", "Not-Compliant", "Two public groups found")
        self.assertEqual((check.final_status, check.reviewed_by), ("Not-Compliant", self.user.username))
        self.assertIsNotNone(check.reviewed_at)
        self.assertEqual(results.summary(self.project)["m365"]["failed_refs"], ["1.1.3", "1.2.1"])
        # Posting the same again changes nothing and logs nothing.
        same = [{"check": check.pk, "status": "Not-Compliant", "note": "Two public groups found"}]
        self.assertEqual(results.apply_reviews(self.project, "m365", same, self.user), 0)
        self.review("1.2.1", "N/A", "No public groups feature in this tenant")
        results.apply_reviews(self.project, "m365", [{"check": check.pk, "reset": True}], self.user)
        check = self.check("1.2.1")
        self.assertEqual((check.final_status, check.review_note, check.reviewed_by), ("Unknown", "", ""))
        self.assertIsNone(check.reviewed_at)
        self.assertEqual(
            list(BenchmarkCheckEvent.objects.values_list("action", "from_status", "to_status")),
            [("set", "Unknown", "Not-Compliant"), ("changed", "Not-Compliant", "N/A"), ("reset", "N/A", "Unknown")],
        )

    def test_a_new_file_keeps_a_decision_only_while_the_check_is_still_open(self):
        keep(self.project, "m365", m365_name("1AdminCenter"), result_text(*ADMIN_ROWS))
        self.review("1.2.1", "Compliant", "Reviewed the list of groups")
        keep(self.project, "m365", m365_name("1AdminCenter"), result_text(*ADMIN_ROWS), self.user)
        self.assertEqual(BenchmarkResultFile.objects.filter(project=self.project).count(), 1)
        carried = self.check("1.2.1")
        self.assertEqual((carried.final_status, carried.review_note), ("Compliant", "Reviewed the list of groups"))
        # A newer run decides the check itself: the script's answer stands.
        newer = list(ADMIN_ROWS)
        newer[2] = row(PUBLIC_GROUPS, "Not-Compliant")
        keep(self.project, "m365", m365_name("1AdminCenter"), result_text(*newer), self.user)
        replaced = self.check("1.2.1")
        self.assertEqual((replaced.final_status, replaced.review_status), ("Not-Compliant", ""))
        actions = list(BenchmarkCheckEvent.objects.values_list("action", flat=True))
        self.assertEqual(actions, ["set", "carried over", "dropped"])

    def test_two_checks_of_the_same_title_each_keep_their_own_decision(self):
        same = "1.9 Ensure a setting is configured"
        rows = [row(same, "Unknown", "first"), row(same, "Unknown", "second"), row("1.10 Other", "Unknown")]
        keep(self.project, "m365", m365_name("1AdminCenter"), result_text(*rows))
        mine = BenchmarkCheck.objects.filter(result_file__project=self.project, item=same)
        first, second = mine.order_by("position")
        results.apply_reviews(
            self.project,
            "m365",
            [
                {"check": first.pk, "status": "Compliant", "note": "for the first"},
                {"check": second.pk, "status": "Not-Compliant", "note": "for the second"},
            ],
            self.user,
        )
        keep(self.project, "m365", m365_name("1AdminCenter"), result_text(*rows), self.user)
        kept = BenchmarkCheck.objects.filter(result_file__project=self.project, item=same).order_by("position")
        self.assertEqual(
            [(check.details, check.review_status, check.review_note) for check in kept],
            [("first", "Compliant", "for the first"), ("second", "Not-Compliant", "for the second")],
        )
        # One of the two is gone from a newer file. Both were rows with one number, which no script
        # writes, so nothing says which of them the row left is: neither decision is applied or offered.
        keep(self.project, "m365", m365_name("1AdminCenter"), result_text(rows[0], rows[2]), self.user)
        kept = BenchmarkCheck.objects.filter(result_file__project=self.project, item=same)
        self.assertEqual(
            [(check.review_status, check.prior_status, check.prior_note) for check in kept],
            [("", "", "")],
        )
        held = BenchmarkCheckEvent.objects.filter(action="not carried").order_by("id")
        self.assertEqual([event.from_status for event in held], ["Compliant", "Not-Compliant"])
        self.assertTrue(held[1].note.startswith("for the second\n[Not carried over: the new file holds this title"))

    def test_a_decision_cannot_be_posted_in_a_shape_the_page_does_not_send(self):
        keep(self.project, "m365", m365_name("1AdminCenter"), result_text(*ADMIN_ROWS))
        check = self.check("1.2.1")
        for entry in (
            {"check": float("inf"), "status": "N/A", "note": "x"},
            {"check": float(check.pk), "status": "N/A", "note": "x"},
            {"check": str(check.pk), "status": "N/A", "note": "x"},
            {"check": 2**70, "status": "N/A", "note": "x"},
            {"check": check.pk, "status": "N/A", "note": "\u200b\x07 \u200d"},
            {"check": check.pk, "status": "N/A", "note": ["x"]},
            "not an entry",
        ):
            with self.subTest(entry=entry):
                with self.assertRaises(results.ReviewError):
                    results.apply_reviews(self.project, "m365", [entry], self.user)
        self.assertEqual(self.check("1.2.1").review_status, "")

    def test_failed_items_of_a_platform_with_several_benchmarks_name_their_benchmark(self):
        failed = result_text(row("2.1 a", "Not-Compliant"), row("2.2 b", "Compliant"))
        keep(self.project, "azure", "example.test-Azure_CIS_Benchmark-5IAM.tsv", failed, encoding="utf-16")
        compute = "example.test-Azure_Compute_CIS_Benchmark-2AppService.tsv"
        keep(self.project, "azure", compute, failed, encoding="utf-16")
        summary = results.summary(self.project)["azure"]
        self.assertEqual(summary["not_compliant"], 2)
        self.assertEqual(summary["failed_refs"], ["Foundations 2.1", "Compute Services 2.1"])

    def test_removing_results_and_deleting_the_project(self):
        keep(self.project, "m365", m365_name("1AdminCenter"), result_text(*ADMIN_ROWS))
        keep(self.project, "m365", m365_name("5Entra"), result_text(*ENTRA_ROWS))
        keep(self.project, "m365", m365_name("5Entra", "other.test"), result_text(*ENTRA_ROWS))
        self.assertEqual(results.runs_of(self.project, "m365"), [TENANT, "other.test"])
        first = BenchmarkResultFile.objects.get(project=self.project, run=TENANT, area="1admincenter")
        self.assertEqual(results.remove_result_files(self.project, "m365", file_id=first.pk), 1)
        self.assertEqual(results.remove_result_files(self.project, "m365", run="other.test"), 1)
        self.assertEqual(results.remove_result_files(self.project, "aws", run=TENANT), 0)
        self.assertEqual(BenchmarkResultFile.objects.filter(project=self.project).count(), 1)
        self.project.delete()
        self.assertFalse(BenchmarkCheck.objects.exists())
        self.assertFalse(BenchmarkResultFile.objects.exists())

    def test_a_long_details_file_is_matched_to_its_check_by_name(self):
        keep(self.project, "m365", m365_name("5Entra"), result_text(*ENTRA_ROWS))
        name = "5.1.5.1 (L2) Ensure user consent to apps is not allowed.txt"
        results.attach_external_details(self.project, "m365", name, "app one\napp two\n")
        check = self.check("5.1.5.1")
        self.assertEqual((check.external_file_name, check.external_details), (name, "app one\napp two\n"))
        self.assertEqual(results.summary(self.project)["m365"]["external_missing"], 0)
        with self.assertRaises(results.ResultFileError):
            results.attach_external_details(self.project, "m365", "5.2.2.1 something else.txt", "x")
        # The same check in a second tenant: the file has to say which one it is for.
        keep(self.project, "m365", m365_name("5Entra", "other.test"), result_text(*ENTRA_ROWS))
        with self.assertRaises(results.ResultFileError) as raised:
            results.attach_external_details(self.project, "m365", name, "x")
        self.assertIn("More than one tenant", str(raised.exception))
        results.attach_external_details(self.project, "m365", name, "for the other", run="other.test")
        self.assertEqual(self.check("5.1.5.1", result_file__run="other.test").external_details, "for the other")
        # The same result file again keeps the text: it is the same run.
        keep(self.project, "m365", m365_name("5Entra"), result_text(*ENTRA_ROWS))
        self.assertEqual(self.check("5.1.5.1", result_file__run=TENANT).external_details, "app one\napp two\n")

    def test_a_title_with_a_slash_leaves_its_last_part_as_the_file_name(self):
        text = result_text(row("1.19 Ensure IAM instance roles are used for AWS resource access/EC2", "Unknown",
                               "See external results"))
        keep(self.project, "aws", f"{AWS_RUN}--AWS_CIS_Benchmark-IAM.csv", text)
        results.attach_external_details(self.project, "aws", "EC2.txt", "i-0123\n")
        self.assertEqual(self.check("1.19").external_details, "i-0123\n")

    def test_the_report_model_holds_the_final_status_and_the_note(self):
        keep(self.project, "m365", m365_name("1AdminCenter"), result_text(*ADMIN_ROWS))
        self.review("1.2.1", "Compliant", "Reviewed the list of groups")
        model = results.report_model(self.project, "m365", TENANT)
        rows = model["benchmarks"][0]["areas"][0]["rows"]
        self.assertEqual(rows[2]["status"], "Compliant")
        self.assertEqual(rows[2]["details"], "Evidence needed\n\nAssessor note: Reviewed the list of groups")
        self.assertTrue(rows[2]["reviewed"])
        self.assertEqual(rows[1]["cis_controls"].count("\n"), 1)
        self.assertEqual((model["counts"]["compliant"], model["unresolved"]), (2, 0))
        self.assertIsNone(results.report_model(self.project, "m365", "nobody.test"))


class DerivedCountTests(TestCase):
    def platform(self, project, key="m365"):
        return project.workbook_data["cloud_config"]["platforms"][key]

    def test_the_counts_come_from_the_files_by_final_status(self):
        project = cloud_project()
        keep(project, "m365", m365_name("1AdminCenter"), result_text(*ADMIN_ROWS))
        keep(project, "m365", m365_name("5Entra"), result_text(*ENTRA_ROWS))
        project = rebuilt(project)
        entry = self.platform(project)
        counted = ("source", "pass", "fail", "not_applicable", "not_assessed", "manual")
        self.assertEqual(tuple(entry[key] for key in counted), ("files", 2, 2, 1, 2, 0))
        self.assertEqual((entry["checked"], entry["unresolved"]), (4, 2))
        self.assertEqual(entry["failed_cis_refs_list"], ["1.1.3", "5.2.2.1"])
        self.assertEqual(entry["benchmark"], "CIS Microsoft 365 Foundations Benchmark v7.0.0")
        self.assertTrue(any("2 check(s) are still Unknown or Manual" in line for line in entry["result_warnings"]))
        self.assertTrue(any("See external results" in line for line in entry["result_warnings"]))
        listed = next(row for row in project.workbook_data["cloud_config"]["benchmarks"] if row["platform"] == "m365")
        self.assertEqual((listed["source"], listed["pass"], listed["fail"], listed["unresolved"]), ("files", 2, 2, 2))
        # No check's text reaches the artifacts or the workbook data.
        stored = json.dumps([project.data_artifacts, project.workbook_data])
        self.assertNotIn("admin1@example.test", stored)

        check = BenchmarkCheck.objects.get(result_file__project=project, item_number="1.2.1")
        results.apply_reviews(project, "m365", [{"check": check.pk, "status": "Not-Compliant", "note": "Seen"}])
        entry = self.platform(rebuilt(project))
        self.assertEqual((entry["fail"], entry["not_assessed"], entry["unresolved"]), (3, 1, 1))

    def test_two_runs_are_added_together(self):
        project = cloud_project()
        text = result_text(row("1.4 Ensure no root key", "Compliant"), row("1.5 Ensure MFA", "Not-Compliant"))
        keep(project, "aws", f"{AWS_RUN}--AWS_CIS_Benchmark-IAM.csv", text, encoding="cp1252")
        keep(project, "aws", f"{AWS_RUN_2}--AWS_CIS_Benchmark-IAM.csv", text, encoding="cp1252")
        entry = self.platform(rebuilt(project), "aws")
        self.assertEqual((entry["pass"], entry["fail"], len(entry["runs"])), (2, 2, 2))
        self.assertEqual(entry["failed_cis_refs_list"], ["1.5"])

    def test_typed_counts_stand_until_a_file_is_uploaded_and_do_not_return_as_file_counts(self):
        project = cloud_project()
        typed = {"pass": 80, "fail": 20, "benchmark": "Mine v1"}
        project.workbook_data = {"cloud_config": {"platforms": {"m365": typed}}}
        project = rebuilt(project)
        entry = self.platform(project)
        self.assertEqual((entry["source"], entry["pass"], entry["fail"], entry["runs"]), ("typed", 80, 20, []))
        keep(project, "m365", m365_name("1AdminCenter"), result_text(*ADMIN_ROWS))
        project = rebuilt(project)
        entry = self.platform(project)
        self.assertEqual(
            (entry["source"], entry["pass"], entry["fail"], entry["benchmark"]), ("files", 1, 1, "Mine v1")
        )
        results.remove_result_files(project, "m365", run=TENANT)
        project = rebuilt(project)
        entry = self.platform(project)
        self.assertEqual(
            (entry["source"], entry["pass"], entry["fail"], entry["failed_cis_refs"]), ("typed", None, None, None)
        )
        self.assertNotIn(results.SUMMARY_KEY, project.data_artifacts)

    def test_the_area_totals_go_with_the_files_they_were_added_up_from(self):
        project = cloud_project()
        keep(project, "m365", m365_name("1AdminCenter"), result_text(*ADMIN_ROWS))
        project = rebuilt(project)
        area = project.workbook_data["cloud_config"]
        self.assertEqual((area["pass"], area["fail"], area["checked"]), (1, 1, 2))
        results.remove_result_files(project, "m365", run=TENANT)
        area = rebuilt(project).workbook_data["cloud_config"]
        self.assertEqual((area["pass"], area["fail"], area["checked"]), (None, None, None))
        # Totals nobody uploaded a file for stay as they were typed.
        typed = cloud_project()
        typed.workbook_data = {"cloud_config": {"pass": 77, "fail": 5}}
        area = rebuilt(typed).workbook_data["cloud_config"]
        self.assertEqual((area["pass"], area["fail"]), (77, 5))

    def test_the_benchmark_name_follows_the_files_until_one_is_typed(self):
        project = cloud_project()
        text = result_text(row("2.1 a", "Compliant"))
        keep(project, "azure", "example.test-Azure_CIS_Benchmark-5IAM.tsv", text, encoding="utf-16")
        project = rebuilt(project)
        foundations = "CIS Microsoft Azure Foundations Benchmark v6.0.0"
        self.assertEqual(self.platform(project, "azure")["benchmark"], foundations)
        keep(project, "azure", "example.test-Azure_Storage_CIS_Benchmark-3Backup.tsv", text, encoding="utf-16")
        project = rebuilt(project)
        self.assertEqual(
            self.platform(project, "azure")["benchmark"],
            f"{foundations}; CIS Microsoft Azure Storage Services Benchmark v2.0.0",
        )
        every = "; ".join(benchmark.title for benchmark in catalog.get_platform("azure").benchmarks)
        self.assertEqual(benchmarks.benchmark_name(every), every)
        # A name somebody typed is theirs, whatever is uploaded or removed afterwards.
        workbook = dict(project.workbook_data)
        workbook["cloud_config"]["platforms"]["azure"]["benchmark"] = "CIS Azure benchmarks, as agreed"
        project.workbook_data = workbook
        project = rebuilt(project)
        self.assertEqual(self.platform(project, "azure")["benchmark"], "CIS Azure benchmarks, as agreed")
        results.remove_result_files(project, "azure", run="example.test")
        self.assertEqual(self.platform(rebuilt(project), "azure")["benchmark"], "CIS Azure benchmarks, as agreed")
        # One nobody typed goes with the files it came from.
        keep(project, "m365", m365_name("1AdminCenter"), result_text(*ADMIN_ROWS))
        project = rebuilt(project)
        self.assertEqual(self.platform(project)["benchmark"], "CIS Microsoft 365 Foundations Benchmark v7.0.0")
        results.remove_result_files(project, "m365", run=TENANT)
        self.assertIsNone(self.platform(rebuilt(project))["benchmark"])

    def test_the_card_types_counts_only_while_no_file_is_uploaded(self):
        project = rebuilt(cloud_project())

        def card_paths(project):
            card = option_cards.build_option_cards(project)["cloud.m365"]
            fields = [f["path"] for s in card["sections"] if s["type"] == "fields" for f in s["fields"]]
            return fields, [s["type"] for s in card["sections"]], [s.get("title") for s in card["sections"]]

        fields, types, titles = card_paths(project)
        self.assertIn("platforms.m365.pass", fields)
        self.assertIn("benchmark_results", types)
        self.assertNotIn("From the result files", titles)
        keep(project, "m365", m365_name("1AdminCenter"), result_text(*ADMIN_ROWS))
        fields, types, titles = card_paths(rebuilt(project))
        self.assertEqual(fields, ["platforms.m365.cis_level", "platforms.m365.benchmark"])
        self.assertIn("From the result files", titles)

    def test_missing_data_names_what_each_benchmark_still_lacks(self):
        project = rebuilt(cloud_project())
        missing = option_cards.missing_option_evidence(project)
        for label in ("Microsoft 365", "Microsoft Azure", "Amazon Web Services"):
            self.assertIn(f"{label} benchmark result files", missing)
        self.assertFalse(any("Google" in line for line in missing))
        keep(project, "m365", m365_name("5Entra"), result_text(*ENTRA_ROWS))
        missing = option_cards.missing_option_evidence(rebuilt(project))
        self.assertNotIn("Microsoft 365 benchmark result files", missing)
        self.assertIn("Microsoft 365 benchmark: 1 check(s) still Unknown or Manual", missing)
        self.assertIn("Microsoft 365 benchmark: 1 long-details file(s) not uploaded", missing)
        self.assertIn("Microsoft 365 benchmark: 8 area(s) with no result file", missing)
        self.assertEqual(option_cards.missing_option_evidence(ProjectFactory()), [])


class BenchmarkViewTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)
        cls.outsider = UserFactory(password=PASSWORD)

    def setUp(self):
        self.project = cloud_project()
        self.http = Client()
        self.assertTrue(self.http.login(username=self.user.username, password=PASSWORD))

    def url(self, name, platform="m365", project=None):
        kwargs = {"pk": (project or self.project).pk, "platform": platform}
        return reverse(f"rolodex:project_benchmark_{name}", kwargs=kwargs)

    def send(self, *files, platform="m365", client=None, **extra):
        data = {"files": list(files)}
        data.update(extra)
        return (client or self.http).post(self.url("files", platform), data)

    def post_json(self, name, payload, platform="m365", client=None):
        http = client or self.http
        return http.post(self.url(name, platform), json.dumps(payload), content_type="application/json")

    def test_several_files_are_taken_at_once_and_each_is_answered_for(self):
        response = self.send(
            upload(m365_name("1AdminCenter"), result_text(*ADMIN_ROWS)),
            upload(m365_name("5Entra"), result_text(*ENTRA_ROWS)),
            upload("5.1.5.1 (L2) Ensure user consent to apps is not allowed.txt", "app one\n"),
            upload("notes.tsv", "hello"),
            upload(m365_name("2Defender"), "Name\tValue\n"),
        )
        self.assertEqual(response.status_code, 200, response.content)
        body = response.json()
        self.assertEqual(len(body["accepted"]), 3)
        self.assertEqual(sorted(entry["file"] for entry in body["refused"]), [m365_name("2Defender"), "notes.tsv"])
        platform = body["workbook_data"]["cloud_config"]["platforms"]["m365"]
        self.assertEqual((platform["source"], platform["pass"], platform["fail"]), ("files", 2, 2))
        self.assertEqual(platform["runs"][0]["benchmarks"][0]["areas"][0]["uploaded_by"], self.user.username)
        sections = [section["type"] for section in body["option_cards"]["cloud.m365"]["sections"]]
        self.assertIn("benchmark_results", sections)
        self.assertNotIn("admin1@example.test", json.dumps(body))
        check = BenchmarkCheck.objects.get(result_file__project=self.project, item_number="5.1.5.1")
        self.assertEqual(check.external_details, "app one\n")

    def test_the_files_azure_writes_beside_its_results_are_set_aside_not_refused(self):
        text = result_text(row("2.1 a", "Compliant"), row("2.2 b", "Manual"))
        response = self.send(
            upload("example.test-Azure_CIS_Benchmark-5IAM.tsv", text, "utf-16"),
            upload("example.test-Azure_CIS_Benchmark-scope.log", "log"),
            upload("example.test-Azure_Storage_CIS_Benchmark-includes.txt", "one\n"),
            platform="azure",
        )
        self.assertEqual(response.status_code, 200, response.content)
        body = response.json()
        self.assertEqual((len(body["accepted"]), len(body["skipped"]), body["refused"]), (1, 2, []))
        platform = body["workbook_data"]["cloud_config"]["platforms"]["azure"]
        self.assertEqual((platform["pass"], platform["manual"], platform["unresolved"]), (1, 1, 1))
        # A file of another platform is not this card's.
        wrong = self.send(upload("example.test-Azure_CIS_Benchmark-5IAM.tsv", text, "utf-16"))
        self.assertEqual(wrong.status_code, 400)

    def test_a_long_details_file_is_taken_for_the_tenant_it_is_sent_for(self):
        for tenant in (TENANT, "other.test"):
            self.send(upload(m365_name("5Entra", tenant), result_text(*ENTRA_ROWS)))
        name = "5.1.5.1 (L2) Ensure user consent to apps is not allowed.txt"
        unclear = self.send(upload(name, "apps\n"))
        self.assertEqual(unclear.status_code, 400)
        self.assertIn("Add long-details files", unclear.json()["refused"][0]["reason"])
        mine = self.send(upload(name, "apps of the other\n"), run="other.test")
        self.assertEqual(mine.status_code, 200, mine.content)
        held = {
            check.result_file.run: check.external_details
            for check in BenchmarkCheck.objects.filter(result_file__project=self.project, item_number="5.1.5.1")
        }
        self.assertEqual(held, {TENANT: "", "other.test": "apps of the other\n"})
        # Sent with the results of one tenant, it is that tenant's.
        both = self.send(upload(m365_name("5Entra"), result_text(*ENTRA_ROWS)), upload(name, "apps of the first\n"))
        self.assertEqual(both.status_code, 200, both.content)
        first = BenchmarkCheck.objects.get(
            result_file__project=self.project, result_file__run=TENANT, item_number="5.1.5.1"
        )
        self.assertEqual(first.external_details, "apps of the first\n")

    def test_requests_the_page_would_not_send_are_answered_not_crashed_on(self):
        self.send(upload(m365_name("1AdminCenter"), result_text(*ADMIN_ROWS)))
        nul = "\x00"
        for name in ("checks", "preview", "workbook"):
            response = self.http.get(self.url(name), {"run": f"x{nul}y"})
            self.assertIn(response.status_code, (200, 404), name)
        self.assertEqual(self.http.get(self.url("checks"), {"area": nul, "benchmark": nul}).status_code, 200)
        body = '{"reviews": [{"check": 1e999}]}'
        bad_id = self.http.post(self.url("reviews"), body, content_type="application/json")
        self.assertEqual(bad_id.status_code, 400)
        self.assertEqual(self.post_json("files_remove", {"file": 2**70}).status_code, 404)
        self.assertEqual(self.post_json("files_remove", {"run": nul}).status_code, 400)
        text = result_text(row("2.1 a", "Compliant", f"o{nul}k"))
        refused = self.send(upload(m365_name("2Defender"), b"\xef\xbb\xbf" + text.encode("utf-8")))
        self.assertEqual(refused.status_code, 400)
        odd_name = self.send(upload(f"exa{nul}mple.test-M365_CIS_Benchmark-2Defender.tsv", result_text(*ENTRA_ROWS)))
        self.assertIn(odd_name.status_code, (200, 400))
        with mock.patch.object(views_benchmarks, "MAX_REQUEST_BYTES", 10):
            too_much = self.send(upload(m365_name("2Defender"), result_text(*ENTRA_ROWS)))
        self.assertEqual(too_much.status_code, 413)

    def test_a_workbook_named_outside_ascii_keeps_its_name(self):
        self.project.client.name = "Clínica São José – Norte"
        self.project.client.save()
        self.send(upload(m365_name("1AdminCenter"), result_text(*ADMIN_ROWS)))
        header = self.http.get(self.url("workbook"))["Content-Disposition"]
        self.assertIn("filename*=utf-8''", header)
        self.assertIn(quote("Clínica São José – Norte Detailed Microsoft 365"), header)

    def test_nothing_usable_changes_nothing(self):
        response = self.send(upload("notes.tsv", "hello"))
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["refused"][0]["file"], "notes.tsv")
        self.assertEqual(self.http.post(self.url("files")).status_code, 400)
        self.assertFalse(BenchmarkResultFile.objects.exists())

    def test_a_platform_outside_the_scope_and_a_user_outside_the_project_are_refused(self):
        self.assertEqual(self.send(upload("x.csv", "x"), platform="gcp").status_code, 404)
        self.assertEqual(self.http.get(self.url("checks", "nonsense")).status_code, 404)
        stranger = Client()
        self.assertTrue(stranger.login(username=self.outsider.username, password=PASSWORD))
        text = upload(m365_name("1AdminCenter"), result_text(*ADMIN_ROWS))
        self.assertEqual(self.send(text, client=stranger).status_code, 403)
        for name in ("checks", "preview", "workbook"):
            self.assertEqual(stranger.get(self.url(name)).status_code, 403, name)
        self.assertEqual(self.post_json("reviews", {"reviews": []}, client=stranger).status_code, 403)
        self.assertEqual(self.post_json("files_remove", {"run": TENANT}, client=stranger).status_code, 403)
        self.assertNotEqual(Client().get(self.url("checks")).status_code, 200)
        tier = ProjectFactory()
        self.assertEqual(self.http.get(self.url("checks", project=tier)).status_code, 404)
        self.assertFalse(BenchmarkResultFile.objects.exists())

    def test_the_review_list_opens_on_what_is_left_to_decide(self):
        self.send(
            upload(m365_name("1AdminCenter"), result_text(*ADMIN_ROWS)),
            upload(m365_name("5Entra"), result_text(*ENTRA_ROWS)),
        )
        body = self.http.get(self.url("checks")).json()
        self.assertEqual(body["counts"], {"all": 7, "unresolved": 2, "resolved": 0})
        self.assertEqual([check["item_number"] for check in body["checks"]], ["1.2.1", "5.1.5.1"])
        self.assertTrue(all(check["reviewable"] for check in body["checks"]))
        self.assertEqual(body["final_statuses"], ["Compliant", "Not-Compliant", "N/A"])
        everything = self.http.get(self.url("checks"), {"state": "all", "page_size": 3, "page": 2}).json()
        self.assertEqual((everything["total"], everything["pages"], len(everything["checks"])), (7, 3, 3))
        self.assertEqual(self.http.get(self.url("checks"), {"state": "nope"}).status_code, 400)
        entra = self.http.get(self.url("checks"), {"state": "all", "area": "5entra"}).json()
        self.assertEqual(entra["total"], 3)

    def test_a_decision_is_saved_through_the_page_and_reaches_the_counts(self):
        self.send(upload(m365_name("1AdminCenter"), result_text(*ADMIN_ROWS)))
        check = BenchmarkCheck.objects.get(result_file__project=self.project, item_number="1.2.1")
        empty = {"check": check.pk, "status": "Compliant", "note": "", "evidence": results.check_token(check)}
        refused = self.post_json("reviews", {"reviews": [empty]})
        self.assertEqual((refused.status_code, refused.json()["check"]), (400, check.pk))
        decided = BenchmarkCheck.objects.get(result_file__project=self.project, item_number="1.1.1")
        fixed = {"check": decided.pk, "status": "N/A", "note": "x", "evidence": results.check_token(decided)}
        refused = self.post_json("reviews", {"reviews": [fixed]})
        self.assertEqual(refused.status_code, 400)
        garbled = self.http.post(self.url("reviews"), "not json", content_type="application/json")
        self.assertEqual(garbled.status_code, 400)

        entry = {"check": check.pk, "status": "Compliant", "note": "Seen in the portal", "by": "x"}
        # A page says which evidence a decision was made on. One that does not is not saved.
        untied = self.post_json("reviews", {"reviews": [entry]})
        self.assertEqual((untied.status_code, untied.json()["check"]), (409, check.pk))
        listed = self.http.get(self.url("checks"), {"state": "unresolved"}).json()["checks"]
        token = next(shown["evidence"] for shown in listed if shown["id"] == check.pk)
        self.assertEqual(token, results.check_token(check))
        saved = self.post_json("reviews", {"reviews": [dict(entry, evidence=token)]})
        self.assertEqual(saved.status_code, 200, saved.content)
        platform = saved.json()["workbook_data"]["cloud_config"]["platforms"]["m365"]
        self.assertEqual((platform["pass"], platform["unresolved"]), (2, 0))
        check.refresh_from_db()
        self.assertEqual((check.reviewed_by, check.review_note), (self.user.username, "Seen in the portal"))
        listed = self.http.get(self.url("checks"), {"state": "resolved"}).json()["checks"][0]
        self.assertEqual((listed["final_status"], listed["review_note"]), ("Compliant", "Seen in the portal"))

    def test_preview_download_and_remove(self):
        self.send(upload(m365_name("1AdminCenter"), result_text(*ADMIN_ROWS)))
        preview = self.http.get(self.url("preview")).json()
        self.assertEqual(
            preview["file_name"], f"{self.project.client.name} Detailed Microsoft 365 Benchmark Assessment.xlsx"
        )
        self.assertEqual((preview["run"], preview["counts"]["compliant"], preview["unresolved"]), (TENANT, 1, 1))
        area = preview["benchmarks"][0]["areas"][0]
        self.assertEqual(
            (area["tab"], area["rows_total"], area["rows"][1]["status"]), ("AdminCenter", 4, "Not-Compliant")
        )
        self.assertEqual(self.http.get(self.url("preview"), {"run": "nobody.test"}).status_code, 404)

        download = self.http.get(self.url("workbook"))
        self.assertEqual(download.status_code, 200)
        self.assertIn("Detailed Microsoft 365 Benchmark Assessment.xlsx", download["Content-Disposition"])
        workbook = load_workbook(io.BytesIO(download.content))
        self.assertEqual(workbook.sheetnames, ["ExecSummary", "AdminCenter"])

        stored = BenchmarkResultFile.objects.get(project=self.project)
        self.assertEqual(self.post_json("files_remove", {"file": "1"}).status_code, 400)
        self.assertEqual(self.post_json("files_remove", {}).status_code, 400)
        removed = self.post_json("files_remove", {"file": stored.pk})
        self.assertEqual(removed.status_code, 200, removed.content)
        self.assertEqual(removed.json()["workbook_data"]["cloud_config"]["platforms"]["m365"]["source"], "typed")
        self.assertEqual(self.post_json("files_remove", {"file": stored.pk}).status_code, 404)
        self.assertEqual(self.http.get(self.url("workbook")).status_code, 404)
        self.assertEqual(self.http.get(self.url("preview")).status_code, 404)


class MissingDataListTests(TestCase):
    """The report page's list of what the supplemental documents still lack."""

    LEGACY = ("Cloud Management Benchmark XLSX", "IAM Management Benchmark XLSX")

    def lines(self, project):
        return ReportDetailView._build_missing_supplemental_files(Project.objects.get(pk=project.pk))

    def test_a_new_model_project_is_not_asked_for_the_two_older_workbooks(self):
        project = rebuilt(cloud_project())
        lines = self.lines(project)
        for legacy in self.LEGACY:
            self.assertNotIn(legacy, lines)
        self.assertIn("Microsoft 365 benchmark result files", lines)
        self.assertIn("Amazon Web Services benchmark result files", lines)
        keep(project, "m365", m365_name("1AdminCenter"), result_text(*ADMIN_ROWS))
        lines = self.lines(rebuilt(project))
        self.assertNotIn("Microsoft 365 benchmark result files", lines)
        self.assertIn("Microsoft 365 benchmark: 1 check(s) still Unknown or Manual", lines)

    def test_a_tier_project_is_still_asked_for_them(self):
        project = ProjectFactory()
        project.scoping = {"cloud": {"selected": True, "cloud_management": True, "iam_management": True}}
        project.save()
        lines = self.lines(project)
        for legacy in self.LEGACY:
            self.assertIn(legacy, lines)
        self.assertFalse(any("result files" in line for line in lines))


class BenchmarkWorkbookTests(TestCase):
    """What the supplemental documents hold, through the real builder, read back from the bytes."""

    def bundle(self, project):
        return dict(SupplementalDocumentBuilder(Project.objects.get(pk=project.pk)).build())

    def sheet_rows(self, content, sheet):
        return [list(row) for row in load_workbook(io.BytesIO(content))[sheet].iter_rows(values_only=True)]

    def test_every_platform_gets_its_own_workbook_built_from_its_own_files(self):
        project = cloud_project(providers={"azure": True, "aws": True, "oci": True, "gcp": True})
        client = project.client.name
        files = {
            "m365": (m365_name("1AdminCenter"), "1.1 m365 check", "utf-8"),
            "azure": ("example.test-Azure_Compute_CIS_Benchmark-2AppService.tsv", "2.1 azure check", "utf-16"),
            "aws": (f"{AWS_RUN}--AWS_CIS_Benchmark-Logging.csv", "3.1 aws check", "cp1252"),
            "oci": (f"{OCI_RUN}--OCI_CIS_Benchmark-Storage.csv", "4.1 oci check", "utf-8"),
            "gcp": ("Example--1234567--2026-12-01--GCP_CIS_Benchmark-BigQuery.csv", "5.1 gcp check", "utf-8"),
        }
        for platform, (name, item, encoding) in files.items():
            text = result_text(row(item, "Compliant", f"details of {platform}"))
            keep(project, platform, name, text, encoding=encoding)
        bundle = self.bundle(rebuilt(project))
        expected = {
            "m365": ("Detailed Microsoft 365 Benchmark Assessment", "AdminCenter"),
            "azure": ("Detailed Microsoft Azure Benchmark Assessment", "CMP-AppServices"),
            "aws": ("Detailed Amazon Web Services Benchmark Assessment", "Logging"),
            "oci": ("Detailed Oracle Cloud Infrastructure Benchmark Assessment", "Storage"),
            "gcp": ("Detailed Google Cloud Platform Benchmark Assessment", "BigQuery"),
        }
        names = [name for name in bundle if "Benchmark Assessment" in name]
        self.assertEqual(sorted(names), sorted(f"{client} {label}.xlsx" for label, _tab in expected.values()))
        for platform, (label, tab) in expected.items():
            with self.subTest(platform=platform):
                content = bundle[f"{client} {label}.xlsx"]
                workbook = load_workbook(io.BytesIO(content))
                self.assertEqual(workbook.sheetnames, ["ExecSummary", tab])
                rows = self.sheet_rows(content, tab)
                self.assertEqual(rows[0], ["Item", "Status", "Details", "CIS Controls"])
                self.assertEqual(rows[1][:3], [files[platform][1], "Compliant", f"details of {platform}"])
                self.assertEqual(len(rows), 2)
                summary = workbook["ExecSummary"]
                self.assertEqual((len(summary._charts), len(summary._images)), (2, 1))
                self.assertEqual(
                    [workbook[tab].column_dimensions[letter].width for letter in "ABCD"], [60, 15, 90, 45]
                )
                self.assertEqual(workbook[tab].freeze_panes, "A2")
                self.assertEqual(len(workbook[tab].conditional_formatting), 1)
                self.assertIn(f"| {summary['H1'].value[-4:]} |", summary.oddFooter.center.text)
                self.assertIn(client, summary["H1"].value)
                self.assertEqual((summary["A3"].value, summary["A4"].value, summary["B4"].value), ("Compliant", 1, 0))
        self.assertFalse(any("Cloud Management" in name or "IAM Management" in name for name in bundle))

    def test_the_m365_summary_lists_its_areas_and_the_azure_one_its_benchmarks(self):
        project = cloud_project()
        keep(project, "m365", m365_name("1AdminCenter"), result_text(*ADMIN_ROWS))
        keep(project, "m365", m365_name("5Entra"), result_text(*ENTRA_ROWS))
        azure = result_text(row("2.1 a", "Compliant"), row("2.2 b", "Manual"), row("2.3 c", "Not-Compliant"))
        keep(project, "azure", "example.test-Azure_CIS_Benchmark-5IAM.tsv", azure, encoding="utf-16")
        keep(project, "azure", "example.test-Azure_Storage_CIS_Benchmark-3Backup.tsv", azure, encoding="utf-16")
        bundle = self.bundle(rebuilt(project))
        client = project.client.name
        m365 = self.sheet_rows(bundle[f"{client} Detailed Microsoft 365 Benchmark Assessment.xlsx"], "ExecSummary")
        table = [row[8:12] for row in m365[2:6]]
        self.assertEqual(
            table,
            [
                ["Area", "Compliant", "Not-Compliant", "N/A"],
                ["AdminCenter", 1, 1, 1],
                ["Entra", 1, 1, 0],
                ["Total", 2, 2, 1],
            ],
        )
        self.assertEqual(m365[7][8:10], ["Tenant", TENANT])
        self.assertIn("CIS Microsoft 365 Foundations Benchmark\n7.0.0 Report", m365[0][7])
        content = bundle[f"{client} Detailed Microsoft Azure Benchmark Assessment.xlsx"]
        self.assertEqual(load_workbook(io.BytesIO(content)).sheetnames, ["ExecSummary", "FND-IAM", "STG-Backup"])
        azure_rows = self.sheet_rows(content, "ExecSummary")
        self.assertEqual(
            [row[8:13] for row in azure_rows[2:6]],
            [
                ["Benchmark", "Version", "Compliant", "Not-Compliant", "N/A"],
                ["Foundations", "6.0.0", 1, 1, 0],
                ["Storage Services", "2.0.0", 1, 1, 0],
                ["Total", "", 2, 2, 0],
            ],
        )
        self.assertEqual(
            [row[8:10] for row in azure_rows[10:12]], [["Foundations", "IAM"], ["Storage Services", "Backup"]]
        )
        # An unresolved check is written as the script left it.
        self.assertEqual(self.sheet_rows(content, "FND-IAM")[2][1], "Manual")

    def test_notes_text_and_formulas_are_written_as_text_and_runs_are_kept_apart(self):
        project = cloud_project()
        keep(project, "m365", m365_name("1AdminCenter"), result_text(*ADMIN_ROWS))
        keep(project, "m365", m365_name("5Entra"), result_text(*ENTRA_ROWS))
        other_tenant = result_text(row("5.9 only in the other tenant", "Compliant"))
        keep(project, "m365", m365_name("5Entra", "other.test"), other_tenant)
        check = BenchmarkCheck.objects.get(result_file__project=project, item_number="1.2.1")
        decision = {"check": check.pk, "status": "N/A", "note": "=HYPERLINK(1) not used here"}
        results.apply_reviews(project, "m365", [decision])
        name = "5.1.5.1 (L2) Ensure user consent to apps is not allowed.txt"
        results.attach_external_details(project, "m365", name, "app one\n", run=TENANT)
        bundle = self.bundle(rebuilt(project))
        client = project.client.name
        stem = f"{client} Detailed Microsoft 365 Benchmark Assessment"
        first, second = f"{stem} - {TENANT}.xlsx", f"{stem} - other.test.xlsx"
        self.assertIn(first, bundle)
        self.assertIn(second, bundle)
        self.assertNotIn(f"{stem}.xlsx", bundle)
        beside = f"{stem} - {TENANT} - Entra row 3 {name}"
        self.assertEqual(bundle[beside], b"app one\n")
        admin = load_workbook(io.BytesIO(bundle[first]))["AdminCenter"]
        self.assertEqual(admin["B4"].value, "N/A")
        self.assertEqual(admin["C4"].value, "Evidence needed\n\nAssessor note: =HYPERLINK(1) not used here")
        for cell in ("C3", "C4"):
            self.assertEqual(admin[cell].data_type, "s", cell)
        self.assertIn("=SUM(1,2)", admin["C3"].value)
        self.assertIn("]\n6.8", admin["D3"].value)
        self.assertEqual(
            self.sheet_rows(bundle[first], "Entra")[2][2],
            f'See external results\n[The details are in "{beside}", delivered with this workbook.]',
        )
        other = load_workbook(io.BytesIO(bundle[second]))
        self.assertEqual(other.sheetnames, ["ExecSummary", "Entra"])
        self.assertEqual(self.sheet_rows(bundle[second], "Entra")[1][0], "5.9 only in the other tenant")
        self.assertEqual(self.sheet_rows(bundle[first], "ExecSummary")[3][0], 2)

    def test_details_longer_than_a_cell_keep_the_note_and_are_delivered_whole_beside(self):
        project = cloud_project()
        long_text = "line of evidence\n" * 2500
        text = result_text(row("1.1 (L1) Ensure a long thing", "Manual", long_text))
        keep(project, "m365", m365_name("1AdminCenter"), text)
        check = BenchmarkCheck.objects.get(result_file__project=project)
        results.apply_reviews(project, "m365", [{"check": check.pk, "status": "Compliant", "note": "Read all of it"}])
        bundle = self.bundle(rebuilt(project))
        stem = f"{project.client.name} Detailed Microsoft 365 Benchmark Assessment"
        cell = load_workbook(io.BytesIO(bundle[f"{stem}.xlsx"]))["AdminCenter"]["C2"].value
        self.assertLess(len(cell), 32767)
        self.assertTrue(cell.endswith("\n\nAssessor note: Read all of it"))
        beside = f"{stem} - AdminCenter row 2 1.1 (L1) Ensure a long thing (details).txt"
        self.assertIn(f'The whole text is in "{beside}"', cell)
        self.assertEqual(bundle[beside].decode("utf-8"), long_text.strip("\n"))

    def test_names_that_come_to_the_same_thing_do_not_replace_each_other(self):
        project = cloud_project()
        text = result_text(row("5.1.5.1 only here", "Unknown", "See external results"))
        for tenant in ("Contoso.test", "contoso.test"):
            keep(project, "m365", m365_name("5Entra", tenant), text)
        long_title = "5.1.5.1 " + "a very long title " * 12
        keep(project, "aws", f"{AWS_RUN}--AWS_CIS_Benchmark-IAM.csv", result_text(
            row(long_title + "one", "Unknown", "See external results"),
            row(long_title + "two", "Unknown", "See external results"),
        ))
        for tail in ("one", "two"):
            name = f"{long_title}{tail}.txt".replace("  ", " ")
            results.attach_external_details(project, "aws", name, f"text {tail}")
        names = list(self.bundle(rebuilt(project)))
        self.assertEqual(len({name.lower() for name in names}), len(names))
        m365 = [name for name in names if "Microsoft 365" in name and name.endswith(".xlsx")]
        self.assertEqual(len(m365), 2)
        aws_text = [name for name in names if "Amazon" in name and not name.endswith(".xlsx")]
        self.assertEqual(len(aws_text), 2)
        self.assertTrue(all(name.endswith(".txt") for name in aws_text))

    def test_results_kept_for_a_platform_taken_out_of_scope_are_not_delivered(self):
        project = cloud_project()
        keep(project, "aws", f"{AWS_RUN}--AWS_CIS_Benchmark-IAM.csv", result_text(row("1.4 a", "Compliant")))
        keep(project, "m365", m365_name("1AdminCenter"), result_text(*ADMIN_ROWS))
        self.assertTrue(any("Amazon" in name for name in self.bundle(rebuilt(project))))
        apply_scope(project, {"form": answers_for("Hybrid", "comprehensive"), "adjustments": {}})
        project.save()
        bundle = self.bundle(rebuilt(project))
        self.assertFalse(any("Amazon" in name for name in bundle))
        self.assertTrue(any("Microsoft 365" in name for name in bundle))
        # The files are still held, for a scope that takes the platform back.
        self.assertTrue(BenchmarkResultFile.objects.filter(project=project, platform="aws").exists())

    def test_typed_counts_alone_give_no_workbook_and_a_tier_project_none(self):
        project = cloud_project()
        project.workbook_data = {"cloud_config": {"platforms": {"m365": {"pass": 80, "fail": 20}}}}
        self.assertFalse(any("Benchmark Assessment" in name for name in self.bundle(rebuilt(project))))
        self.assertFalse(any("Benchmark Assessment" in name for name in self.bundle(ProjectFactory())))

    def test_the_bundle_is_a_zip_the_report_page_can_serve(self):
        project = cloud_project()
        keep(project, "m365", m365_name("1AdminCenter"), result_text(*ADMIN_ROWS))
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as handle:
            for name, content in SupplementalDocumentBuilder(rebuilt(project)).build():
                handle.writestr(name, content)
        names = zipfile.ZipFile(io.BytesIO(archive.getvalue())).namelist()
        self.assertEqual(len(names), len(set(names)))
