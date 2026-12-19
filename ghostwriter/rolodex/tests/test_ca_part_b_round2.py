"""Regression tests for the second review of the Part B metrics.

Four findings were left open: CW-B02 (the Active Directory Attack Paths
files were outside the project's evidence budget), CW-B03 (broken quoting
could swallow rows and still be scored), CW-B06 (access was not checked
again once a request held the project's lock) and CW-B08 (the overall grade
could outlive a change of scope).

Each class names the finding it covers. The tests look at what is stored
and what a report would read. Fixtures are made up: no client names, paths,
credentials or files.
"""

# Standard Libraries
import csv
import io
import json
import shutil
import tempfile
import threading
import time
from decimal import Decimal
from unittest import mock

# Django Imports
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection, connections, transaction
from django.test import Client, SimpleTestCase, TestCase, TransactionTestCase, override_settings
from django.urls import reverse

# Ghostwriter Libraries
from ghostwriter.factories import MgrFactory, ProjectAssignmentFactory, ProjectInviteFactory, UserFactory
from ghostwriter.modules.custom_serializers import ProjectSerializer
from ghostwriter.reporting.models import RiskScoreRangeMapping
from ghostwriter.rolodex import option_uploads, report_card_grades
from ghostwriter.rolodex import views as rolodex_views
from ghostwriter.rolodex.models import Project, ProjectAssignment, ProjectDataFile, normalize_project_scoping
from ghostwriter.rolodex.risk import build_project_risk_summary
from ghostwriter.rolodex.scoring import shares as shares_scoring
from ghostwriter.rolodex.scoring import virt_backup
from ghostwriter.rolodex.scoring.apply import (
    REPORT_CARD_MANUAL_KEY,
    REPORT_CARD_OUT_OF_SCOPE_KEY,
    ensure_report_card_provenance,
    recompute_area_totals,
)
from ghostwriter.rolodex.scoring.types import CellRule, UploadSpec
from ghostwriter.rolodex.tests.ca_helpers import apply_scope
from ghostwriter.rolodex.tests.test_ca_remediation import answers_for
from ghostwriter.rolodex.tests.test_scoring_registry import PASSWORD, ca_project, csv_file, registered, standin
from ghostwriter.rolodex.workbook_entry import (
    _as_decimal,
    _compute_overall_grade,
    _normalize_score_map,
    build_workbook_entry_payload,
    manual_report_card_grades,
)

# A value no refusal may repeat back to the page.
MARKER = "Zq9SecretCellValue"

RULED = UploadSpec(
    key="ruled",
    label="Ruled",
    artifact_key="ruled_rows",
    required_headers=("Host", "Share", "RegularRead"),
    optional_headers=("Notes",),
    cell_rules={
        "Host": CellRule(required=True),
        "RegularRead": CellRule(kind="choice", choices=("Yes", "No", "Not tested"), required=True),
    },
    free_text_headers=("Notes",),
)
INVENTORY_HEADER = "Host,Share,ShareClass,Type,Tested,RegularRead,RegularWrite,Notes\n"
TEAM = "FS,Team,standard,disk,Yes,No,No,"
PRIVATE = "FS,Private,standard,disk,Yes,Yes,No,"


def shares_inventory_spec():
    for definition in shares_scoring.DEFINITIONS:
        for spec in definition.uploads:
            if spec.key == "shares":
                return spec
    raise AssertionError("the share inventory upload was not found")


def read(text, spec=RULED, **kwargs):
    return option_uploads.read_upload(csv_file(text, **kwargs), spec)


def read_bytes(raw, spec=RULED):
    return option_uploads.read_upload(SimpleUploadedFile("rows.csv", raw, content_type="text/csv"), spec)


def refusal(text, spec=RULED, **kwargs):
    """Return the error raised for ``text``, or fail when the file is accepted."""

    try:
        read(text, spec, **kwargs)
    except option_uploads.UploadError as exc:
        return exc
    raise AssertionError("the file was accepted")


def stored_state(project):
    """Everything a refused request must leave exactly as it was."""

    project = Project.objects.get(pk=project.pk)
    return json.dumps(
        [project.data_artifacts, project.workbook_data, project.cap, project.data_responses, project.risks],
        sort_keys=True,
        default=str,
    )


def table(header, rows, delimiter=","):
    buffer = io.StringIO()
    writer = csv.writer(buffer, delimiter=delimiter, lineterminator="\n")
    writer.writerow(header)
    writer.writerows(rows)
    return buffer.getvalue()


# The Attack Paths files used below. ``dc_legacy_protocols`` names no domain;
# ``domain_settings`` names one in every row and is filtered by it;
# ``kerberoastable`` is one of the files from before the model.
LEGACY_PROTOCOLS = ("DC", "Setting", "Value", "Finding", "Detail", "ReadMethod")
DOMAIN_SETTINGS = ("Domain", "Setting", "Value", "Finding", "Detail")
KERBEROASTABLE = ("Account", "SPN", "PasswordLastSet", "LastLogonDate", "DaysSincePwdSet", "Privileged")


def legacy_protocol_rows(count, finding="Yes"):
    return table(
        LEGACY_PROTOCOLS,
        [[f"dc{index}.example.test", "LdapChannelBinding", "0", finding, "", "Registry"] for index in range(count)],
    )


def domain_setting_rows(*domains):
    return table(
        DOMAIN_SETTINGS,
        [
            [",".join(f"DC={label}" for label in domain.split(".")), "MachineAccountQuota", "10", "Yes", ""]
            for domain in domains
        ],
    )


def kerberoastable_rows(count):
    return table(
        KERBEROASTABLE,
        [
            [f"svc{index}", f"http/app{index}.example.test", "2020-01-01", "2026-01-01", "900", "No"]
            for index in range(count)
        ],
    )


class AttackPathViewBase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.project = ca_project()
        self.url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})

    def attack_upload(self, text, domain, metric="dc_legacy_protocols", client=None):
        data = {"attack_paths_csv": csv_file(text), "domain": domain, "attack_paths_metric": metric}
        return (client or self.client_auth).post(self.url, data)

    def option_upload(self, text, key="inventory", **extra):
        data = {"option_upload": csv_file(text), "option": "internal.shares", "upload_key": key}
        data.update(extra)
        return self.client_auth.post(self.url, data)

    def post_json(self, payload):
        return self.client_auth.post(self.url, json.dumps(payload), content_type="application/json")

    def attack_files(self):
        return Project.objects.get(pk=self.project.pk).data_artifacts.get("ad_attack_paths", {})

    def limits(self, **values):
        patches = [mock.patch.object(option_uploads, name, value) for name, value in values.items()]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)


# ---------------------------------------------------------------------------
# CW-B02: the Attack Paths files count against the project's budget
# ---------------------------------------------------------------------------


class AttackPathAccountingTests(SimpleTestCase):
    """The review's own measurement: rows in the Attack Paths layout were not counted at all."""

    def artifacts(self, domains=3):
        row = {"DC": "dc.test", "Setting": "LdapChannelBinding", "Value": "0", "Finding": "Yes"}
        return {
            "ad_attack_paths": {
                f"domain{index}.test": {"dc_legacy_protocols": [dict(row)], "dc_legacy_protocols_file_name": "a.csv"}
                for index in range(domains)
            }
        }

    def test_stored_attack_path_rows_are_counted_with_no_record_beside_them(self):
        rows, chars = option_uploads.evidence_totals(self.artifacts())
        self.assertEqual(rows, 3)
        self.assertGreater(chars, 3 * len("dc.test"))

    def test_the_slot_being_replaced_is_left_out_once(self):
        artifacts = self.artifacts()
        rows, _chars = option_uploads.evidence_totals(
            artifacts, skip_attack_paths=("domain1.test", "dc_legacy_protocols")
        )
        self.assertEqual(rows, 2)

    def test_option_card_files_and_attack_path_files_are_one_total_and_neither_is_counted_twice(self):
        artifacts = self.artifacts(domains=2)
        parsed = {"rows": [{"Host": "fs1", "Share": "Data", "RegularRead": "Yes"}] * 4}
        option_uploads.store_upload(artifacts, "internal.shares", RULED, parsed, file_name="a.csv")
        rows, _chars = option_uploads.evidence_totals(artifacts)
        self.assertEqual(rows, 2 + 4)

    def test_a_budget_check_names_the_limit_and_changes_nothing(self):
        artifacts = self.artifacts(domains=2)
        before = json.dumps(artifacts, sort_keys=True)
        with mock.patch.object(option_uploads, "MAX_PROJECT_ROWS", 2):
            with self.assertRaises(option_uploads.UploadError) as raised:
                option_uploads.check_attack_paths_budget(artifacts, "new.test", "dc_legacy_protocols", [{"DC": "x"}])
        self.assertEqual(raised.exception.status, 413)
        self.assertEqual(json.dumps(artifacts, sort_keys=True), before)

    def test_a_replacement_no_larger_than_what_it_replaces_is_accepted_over_budget(self):
        # A project may already hold more than the budget (files stored
        # before they were counted). It can always swap a file for a smaller one.
        artifacts = self.artifacts(domains=3)
        with mock.patch.object(option_uploads, "MAX_PROJECT_ROWS", 1):
            option_uploads.check_attack_paths_budget(artifacts, "domain0.test", "dc_legacy_protocols", [])
            option_uploads.check_attack_paths_budget(
                artifacts, "domain0.test", "dc_legacy_protocols", [{"DC": "dc.test", "Setting": "LLMNR"}]
            )
            with self.assertRaises(option_uploads.UploadError):
                option_uploads.check_attack_paths_budget(
                    artifacts, "domain0.test", "dc_legacy_protocols", [{"DC": "a"}, {"DC": "b"}]
                )

    def test_domain_names_are_put_in_one_form_and_others_are_refused(self):
        clean = option_uploads.clean_domain_name
        self.assertEqual(clean(" CORP.Example.Test. "), "corp.example.test")
        self.assertEqual(clean("CORP"), "corp")
        self.assertEqual(clean("sub_domain.example-1.test"), "sub_domain.example-1.test")
        for bad in ("", " ", "two words.test", "corp..test", ".test", "-corp.test", "corp-.test", "a/b.test",
                    "corp.test\nx", "dc=corp,dc=test", "x" * 64 + ".test", ".".join(["label"] * 60)):
            with self.subTest(bad=bad[:20]):
                self.assertEqual(clean(bad), "")

    def test_a_domain_already_held_keeps_its_key(self):
        artifacts = {"ad_attack_paths": {"old name (prod)": {"kerberoastable": []}}}
        self.assertEqual(option_uploads.attack_paths_domain_key(artifacts, "Old Name (PROD)"), "old name (prod)")
        self.assertEqual(option_uploads.attack_paths_domain_key(artifacts, "new name (prod)"), "")


class AttackPathBudgetViewTests(AttackPathViewBase):
    def test_uploads_past_the_row_budget_are_refused_and_change_nothing(self):
        self.limits(MAX_PROJECT_ROWS=4)
        self.assertEqual(self.attack_upload(legacy_protocol_rows(2), "one.example.test").status_code, 200)
        self.assertEqual(self.attack_upload(legacy_protocol_rows(2), "two.example.test").status_code, 200)
        before = stored_state(self.project)
        response = self.attack_upload(legacy_protocol_rows(1), "three.example.test")
        self.assertEqual(response.status_code, 413, response.content)
        self.assertIn("evidence", response.json()["error"])
        self.assertEqual(stored_state(self.project), before)
        self.assertEqual(sorted(self.attack_files()), ["one.example.test", "two.example.test"])

    def test_the_character_budget_applies_too(self):
        self.assertEqual(self.attack_upload(legacy_protocol_rows(2), "one.example.test").status_code, 200)
        held = option_uploads.evidence_totals(Project.objects.get(pk=self.project.pk).data_artifacts)[1]
        self.limits(MAX_PROJECT_CHARS=held + 10)
        before = stored_state(self.project)
        self.assertEqual(self.attack_upload(legacy_protocol_rows(2), "two.example.test").status_code, 413)
        self.assertEqual(stored_state(self.project), before)

    def test_the_same_file_cannot_be_filed_under_any_number_of_domains(self):
        self.limits(MAX_ATTACK_PATH_DOMAINS=2)
        for domain in ("one.example.test", "two.example.test"):
            self.assertEqual(self.attack_upload(legacy_protocol_rows(1), domain).status_code, 200)
        before = stored_state(self.project)
        response = self.attack_upload(legacy_protocol_rows(1), "three.example.test")
        self.assertEqual(response.status_code, 413, response.content)
        self.assertIn("2 domains", response.json()["error"])
        self.assertEqual(stored_state(self.project), before)
        # A domain already held can still have a file replaced or added.
        self.assertEqual(self.attack_upload(legacy_protocol_rows(1), "ONE.example.test").status_code, 200)
        settings_file = domain_setting_rows("one.example.test")
        self.assertEqual(self.attack_upload(settings_file, "one.example.test", "domain_settings").status_code, 200)
        self.assertEqual(sorted(self.attack_files()), ["one.example.test", "two.example.test"])

    def test_a_name_that_is_not_a_domain_is_refused_before_anything_is_stored(self):
        before = stored_state(self.project)
        for domain in ("two words", "x" * 300, "../../etc", "corp..test", MARKER + "!"):
            with self.subTest(domain=domain[:12]):
                response = self.attack_upload(legacy_protocol_rows(1), domain)
                self.assertEqual(response.status_code, 400, response.content)
                self.assertNotIn(MARKER, response.json()["error"])
        self.assertEqual(stored_state(self.project), before)

    def test_a_domain_is_kept_under_one_key_however_it_is_typed(self):
        self.assertEqual(self.attack_upload(legacy_protocol_rows(1), "CORP.Example.Test.").status_code, 200)
        self.assertEqual(self.attack_upload(legacy_protocol_rows(2), "corp.example.test").status_code, 200)
        files = self.attack_files()
        self.assertEqual(list(files), ["corp.example.test"])
        self.assertEqual(len(files["corp.example.test"]["dc_legacy_protocols"]), 2)
        project = Project.objects.get(pk=self.project.pk)
        self.assertEqual(len(project.workbook_data["ad_attack_paths"]["domains"]), 1)

    def test_a_file_filtered_by_domain_keeps_and_counts_only_that_domains_rows(self):
        text = domain_setting_rows("corp.example.test", "corp.example.test", "other.example.test")
        self.limits(MAX_PROJECT_ROWS=2)
        response = self.attack_upload(text, "Corp.Example.Test", "domain_settings")
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(len(self.attack_files()["corp.example.test"]["domain_settings"]), 2)
        # The same file under a domain it holds nothing for is refused, not stored empty.
        before = stored_state(self.project)
        response = self.attack_upload(text, "third.example.test", "domain_settings")
        self.assertEqual(response.status_code, 400, response.content)
        self.assertEqual(stored_state(self.project), before)
        # And the budget is full: the other domain's own row no longer fits.
        response = self.attack_upload(text, "other.example.test", "domain_settings")
        self.assertEqual(response.status_code, 413, response.content)
        self.assertEqual(stored_state(self.project), before)

    def test_option_card_files_and_attack_path_files_share_the_budget(self):
        with registered(standin()):
            self.limits(MAX_PROJECT_ROWS=4)
            self.assertEqual(self.option_upload("Host,Share,Note\nfs1,Data,open\nfs2,Data,open\n").status_code, 200)
            self.assertEqual(self.attack_upload(legacy_protocol_rows(2), "one.example.test").status_code, 200)
            before = stored_state(self.project)
            # Neither kind of file can be added now.
            self.assertEqual(self.attack_upload(legacy_protocol_rows(1), "two.example.test").status_code, 413)
            self.assertEqual(self.option_upload("IP\n10.0.0.1\n", key="per_site", scope="HQ").status_code, 413)
            self.assertEqual(stored_state(self.project), before)
            # A replacement of the same size is not counted twice.
            self.assertEqual(self.attack_upload(legacy_protocol_rows(2, "No"), "one.example.test").status_code, 200)
            self.assertEqual(self.option_upload("Host,Share,Note\nfs3,Data,open\nfs4,Data,open\n").status_code, 200)
            # Removing the Attack Paths file gives its rows back.
            removal = {"remove_attack_paths_metric": {"domain": "one.example.test", "metric": "dc_legacy_protocols"}}
            self.assertEqual(self.post_json(removal).status_code, 200)
            self.assertEqual(self.attack_files(), {})
            two_sites = "IP\n10.0.0.1\n10.0.0.2\n"
            self.assertEqual(self.option_upload(two_sites, key="per_site", scope="HQ").status_code, 200)

    def test_rows_stored_before_they_were_counted_are_counted(self):
        # As the handler stored them before the fix: rows and a file name, nothing else.
        project = Project.objects.get(pk=self.project.pk)
        rows = [{"Account": f"svc{index}", "SPN": "http/app", "Privileged": "No"} for index in range(4)]
        project.data_artifacts = {
            "ad_attack_paths": {"corp.example.test": {"kerberoastable": rows, "kerberoastable_file_name": "k.csv"}}
        }
        project.save(update_fields=["data_artifacts"])
        self.limits(MAX_PROJECT_ROWS=4)
        with registered(standin()):
            before = stored_state(self.project)
            self.assertEqual(self.option_upload("Host,Share,Note\nfs1,Data,open\n").status_code, 413)
            self.assertEqual(self.attack_upload(legacy_protocol_rows(1), "corp.example.test").status_code, 413)
            self.assertEqual(stored_state(self.project), before)
        # The stored file is not thrown away, and can be replaced by a smaller one.
        self.assertEqual(len(self.attack_files()["corp.example.test"]["kerberoastable"]), 4)
        response = self.attack_upload(kerberoastable_rows(3), "corp.example.test", "kerberoastable")
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(len(self.attack_files()["corp.example.test"]["kerberoastable"]), 3)

    def test_the_older_attack_path_files_are_bounded_too(self):
        self.limits(MAX_PROJECT_ROWS=2, MAX_ATTACK_PATH_DOMAINS=1)
        def upload(count, domain):
            return self.attack_upload(kerberoastable_rows(count), domain, "kerberoastable").status_code

        self.assertEqual(upload(2, "one.example.test"), 200)
        before = stored_state(self.project)
        self.assertEqual(upload(3, "one.example.test"), 413)
        self.assertEqual(upload(1, "two.example.test"), 413)
        self.assertEqual(stored_state(self.project), before)

    def test_a_removal_for_a_domain_with_no_files_adds_nothing(self):
        before = stored_state(self.project)
        removal = {"remove_attack_paths_metric": {"domain": "never.example.test", "metric": "dc_legacy_protocols"}}
        self.assertEqual(self.post_json(removal).status_code, 200)
        project = Project.objects.get(pk=self.project.pk)
        self.assertEqual(project.workbook_data["ad_attack_paths"]["domains"], [])
        self.assertEqual(project.data_artifacts.get("ad_attack_paths", {}), {})
        self.assertEqual(json.loads(before)[0].get("ad_attack_paths", {}), {})

    def test_an_option_card_upload_still_meets_its_own_limits(self):
        with registered(standin()):
            with mock.patch.object(option_uploads, "MAX_UPLOAD_ROWS", 2):
                response = self.option_upload("Host,Share,Note\n" + "fs1,Data,open\n" * 3)
            self.assertEqual(response.status_code, 413)
            self.assertEqual(self.option_upload("Host,Share\nfs1\n").status_code, 400)
            self.assertEqual(self.option_upload("Host,Share,Note\nfs1,Data,open\n").status_code, 200)


# ---------------------------------------------------------------------------
# CW-B03: broken quoting cannot swallow rows
# ---------------------------------------------------------------------------


class QuotingTests(SimpleTestCase):
    HEADER = "Host,Share,RegularRead,Notes\n"

    def test_the_reviews_file_is_refused_not_read_as_one_clean_row(self):
        text = INVENTORY_HEADER + TEAM + '"unclosed\n' + PRIVATE + "\n"
        error = refusal(text, shares_inventory_spec())
        self.assertEqual(error.status, 400)
        self.assertIn("line", str(error).lower())
        self.assertNotIn("Private", str(error))
        self.assertNotIn("unclosed", str(error))

    def test_the_same_rows_with_sound_quoting_keep_the_positive_row(self):
        parsed = read(INVENTORY_HEADER + TEAM + "\n" + PRIVATE + "\n", shares_inventory_spec())
        kept = [(row["Share"], row["RegularRead"]) for row in parsed["rows"]]
        self.assertEqual(kept, [("Team", "No"), ("Private", "Yes")])

    def test_quoting_that_is_sound_is_read_as_written(self):
        cases = {
            "escaped quote": ('fs1,Data,Yes,"said ""hi"""\nfs2,Data,Yes,\n', 'said "hi"'),
            "quote inside an unquoted cell": ('fs1,Data,Yes,5" disk\nfs2,Data,Yes,\n', '5" disk'),
            "separator inside quotes": ('fs1,Data,Yes,"a, b"\nfs2,Data,Yes,\n', "a, b"),
            "several lines in one cell": (
                'fs1,Data,Yes,"first line\nsecond line"\nfs2,Data,Yes,\n',
                "first line\nsecond line",
            ),
            "empty quoted cell": ('fs1,Data,Yes,""\nfs2,Data,Yes,\n', ""),
        }
        for name, (body, notes) in cases.items():
            with self.subTest(name):
                parsed = read(self.HEADER + body)
                self.assertEqual([row["Host"] for row in parsed["rows"]], ["fs1", "fs2"])
                self.assertEqual(parsed["rows"][0]["Notes"], notes)

    def test_broken_quoting_is_refused_whatever_follows_it(self):
        positive = "fs2,Private,Yes,\n"
        cases = {
            "never closed, to the end": 'fs1,Team,No,"unclosed\n' + positive,
            "never closed, many rows after": 'fs1,Team,No,"unclosed\n' + positive * 40,
            "text after the closing quote": 'fs1,Team,No,"closed"x\n' + positive,
            "closed many rows later": 'fs1,Team,No,"unclosed\n' + positive + 'fs3,Other,No,tail"\n' + positive,
            "closed on a row of its own": 'fs1,Team,No,"unclosed\n' + positive + '"\n',
            "never closed in a deciding cell": 'fs1,Team,"No,\n' + positive,
            "never closed, with a marker": 'fs1,Team,No,"' + MARKER + "\n" + positive,
        }
        for name, body in cases.items():
            with self.subTest(name):
                error = refusal(self.HEADER + body)
                self.assertEqual(error.status, 400)
                self.assertIn("quot", str(error))
                self.assertRegex(str(error), r"lines? 2\b")
                self.assertNotIn(MARKER, str(error))
                self.assertNotIn("Private", str(error))

    def test_no_corruption_makes_a_positive_row_disappear_quietly(self):
        # Whatever is done to the quoting of the row before it, the row that
        # says Yes is either read or the file is refused.
        # The damage is written where a cell of the first or the last row
        # should be: its free text, or the start of the row itself.
        damages = ('"', '""', '"x', 'x"', '"x"y', '"\n', '"x\n"', '",', ',"', '"",', '","', '"x,y', '" ')
        for damage in damages:
            for place in ("first row notes", "first row host", "last row notes", "last row host"):
                first = ["fs1", "Team", "No", ""]
                last = ["fs3", "Other", "No", ""]
                row = first if place.startswith("first") else last
                row[3 if place.endswith("notes") else 0] = damage
                lines = [",".join(first), "fs2,Private,Yes,", ",".join(last)]
                text = self.HEADER + "\n".join(lines) + "\n"
                with self.subTest(damage=damage, place=place):
                    try:
                        parsed = read(text)
                    except option_uploads.UploadError as exc:
                        self.assertIn(exc.status, (400, 413))
                        continue
                    kept = [(row["Share"], row["RegularRead"]) for row in parsed["rows"]]
                    self.assertIn(("Private", "Yes"), kept)

    def test_line_endings_and_separators_do_not_change_any_of_this(self):
        body = 'fs1,Team,No,"two\nlines"\nfs2,Private,Yes,\n'
        broken = 'fs1,Team,No,"unclosed\nfs2,Private,Yes,\n'
        for name, convert in (
            ("crlf", lambda text: text.replace("\n", "\r\n")),
            ("tabs", lambda text: text.replace(",", "\t")),
            ("semicolons", lambda text: text.replace(",", ";")),
            ("utf-16", lambda text: text),
        ):
            with self.subTest(name):
                encoding = "utf-16" if name == "utf-16" else "utf-8"
                parsed = read(convert(self.HEADER + body), encoding=encoding)
                self.assertEqual([row["RegularRead"] for row in parsed["rows"]], ["No", "Yes"])
                self.assertEqual(refusal(convert(self.HEADER + broken), encoding=encoding).status, 400)

    def test_a_header_row_with_broken_quoting_is_refused(self):
        error = refusal('Host,Share,RegularRead,"Notes\nfs1,Team,No,\nfs2,Private,Yes,\n')
        self.assertEqual(error.status, 400)
        self.assertIn("header", str(error))

    def test_the_older_upload_paths_read_as_leniently_as_before(self):
        # Documented and unchanged: the files from before the model are not
        # read strictly. (They are bounded, and counted against the budget.)
        rows, error = option_uploads.parse_delimited_text(
            'Host,Share\nfs1,"unclosed\nfs2,Data\n', {"host": "Host", "share": "Share"}
        )
        self.assertIsNone(error)
        self.assertEqual(len(rows), 1)


class QuotedTsvTests(SimpleTestCase):
    """The vSphere results file: free text in quotes, several lines to a cell, quotes not doubled."""

    HEADER = "Check\tStatus\tDetails\tSource\n"
    SPEC = virt_backup.VSPHERE_AUDIT

    def rows(self, text):
        parsed = read(self.HEADER + text, self.SPEC, encoding="utf-16")
        return parsed, [(row["Check"].split()[0], row["Status"], bool(row.get("_unparsed"))) for row in parsed["rows"]]

    def test_details_over_several_lines_are_read(self):
        parsed, rows = self.rows('VC-08 a\tNot-Compliant\t"one\ntwo\nthree"\t"src"\nVC-09 b\tCompliant\t"ok"\t"src"\n')
        self.assertEqual(rows, [("VC-08", "Not-Compliant", False), ("VC-09", "Compliant", False)])
        self.assertEqual(parsed["unparsed"], 0)

    def test_a_quote_the_script_did_not_double_keeps_the_row_and_marks_it(self):
        # Spec 5.1: the row keeps its ID and status and is counted as not read whole.
        parsed, rows = self.rows('VC-08 a\tCompliant\t"error "bad" here"\t"src"\nVC-09 b\tCompliant\t"ok"\t"src"\n')
        self.assertEqual(rows, [("VC-08", "Compliant", True), ("VC-09", "Compliant", False)])
        self.assertEqual(parsed["unparsed"], 1)
        parsed, rows = self.rows(
            'VC-08 a\tNot-Compliant\t"host one: ok\nthe server said "stop\nmore"\t"src"\n'
            'VC-09 b\tCompliant\t"ok"\t"src"\n'
        )
        self.assertEqual(rows[0], ("VC-08", "Not-Compliant", True))
        self.assertEqual(rows[-1], ("VC-09", "Compliant", False))
        self.assertGreaterEqual(parsed["unparsed"], 1)

    def test_a_cell_left_open_that_takes_in_the_next_rows_is_refused(self):
        positive = 'VC-09 b\tNot-Compliant\t"bad"\t"src"\n'
        cases = {
            "takes in a one-line row": 'VC-08 a\tCompliant\t"details\n' + positive,
            "takes in the start of a row over several lines": (
                'VC-08 a\tCompliant\t"details\nVC-09 b\tNot-Compliant\t"bad one\nbad two"\t"src"\n'
                'VC-10 c\tCompliant\t"ok"\t"src"\n'
            ),
            "runs to the end over plain rows": 'VC-08 a\tCompliant\t"details\nVC-09 b\tNot-Compliant\tplain\tsrc\n',
            "closed many rows later": (
                'VC-08 a\tCompliant\t"details\nVC-09 b\tNot-Compliant\tplain\tsrc\nVC-10 c\tCompliant\tx"\t"src"\n'
            ),
        }
        for name, body in cases.items():
            with self.subTest(name):
                error = refusal(self.HEADER + body, self.SPEC, encoding="utf-16")
                self.assertEqual(error.status, 400)
                self.assertRegex(str(error), r"lines? 2\b")
                self.assertNotIn("VC-09", str(error))

    def test_a_swallowed_finding_never_reads_as_a_whole_clean_file(self):
        # Seen on the reviewed commit: four cells, nothing marked, VC-09 gone.
        text = self.HEADER + 'VC-08 a\tCompliant\t"details\nVC-09 b\tNot-Compliant\t"bad"\t"src"\n'
        try:
            parsed = read(text, self.SPEC, encoding="utf-16")
        except option_uploads.UploadError:
            return
        ids = [row["Check"].split()[0] for row in parsed["rows"] if not row.get("_unparsed")]
        self.assertIn("VC-09", ids)


class DecodingTests(SimpleTestCase):
    TEXT = "Host,Share,RegularRead,Notes\nfs1,Team,No,caf\u00e9\nfs2,Private,Yes,\n"

    def test_the_supported_encodings_are_read(self):
        cases = {
            "utf-8": self.TEXT.encode("utf-8"),
            "utf-8 with a mark": self.TEXT.encode("utf-8-sig"),
            "utf-16 with a mark": self.TEXT.encode("utf-16"),
            "utf-16 big-endian with a mark": b"\xfe\xff" + self.TEXT.encode("utf-16-be"),
            "utf-16 little-endian, no mark": self.TEXT.encode("utf-16-le"),
            "utf-16 big-endian, no mark": self.TEXT.encode("utf-16-be"),
        }
        for name, raw in cases.items():
            with self.subTest(name):
                rows = read_bytes(raw)["rows"]
                self.assertEqual([(row["Host"], row["RegularRead"]) for row in rows], [("fs1", "No"), ("fs2", "Yes")])
                self.assertEqual(rows[0]["Notes"], "caf\u00e9")

    def test_damaged_utf16_is_refused_rather_than_read_with_rows_missing(self):
        whole = self.TEXT.encode("utf-16")
        missing_byte = bytearray(whole)
        del missing_byte[41]
        cases = {"cut short": whole[:-1], "a byte missing": bytes(missing_byte), "half a pair": whole + b"\x00\xd8"}
        for name, raw in cases.items():
            with self.subTest(name):
                with self.assertRaises(option_uploads.UploadError) as raised:
                    read_bytes(raw)
                self.assertEqual(raised.exception.status, 400)
                self.assertIn("UTF-16", str(raised.exception))

    def test_nul_characters_are_not_taken_out_to_make_a_cell_read(self):
        raw = "Host,Share,RegularRead\nfs1,Team,N\x00o\nfs2,Private,Yes\n".encode("utf-8")
        with self.assertRaises(option_uploads.UploadError):
            read_bytes(raw)

    def test_a_stray_byte_cannot_stand_in_for_a_deciding_value_or_hide_a_row(self):
        free_text = b"Host,Share,RegularRead,Notes\nfs1,Team,No,caf\xe9\nfs2,Private,Yes,\n"
        rows = read_bytes(free_text)["rows"]
        self.assertEqual([row["RegularRead"] for row in rows], ["No", "Yes"])
        self.assertEqual(rows[0]["Notes"], "caf\ufffd")
        deciding = b"Host,Share,RegularRead,Notes\nfs1,Team,N\xe9,\nfs2,Private,Yes,\n"
        with self.assertRaises(option_uploads.UploadError) as raised:
            read_bytes(deciding)
        self.assertIn("RegularRead", str(raised.exception))


class MalformedShareUploadViewTests(AttackPathViewBase):
    """CW-B03 through the endpoint, with the real File Shares option."""

    def shares_upload(self, text):
        data = {"option_upload": csv_file(text), "option": "internal.shares", "upload_key": "shares"}
        return self.client_auth.post(self.url, data)

    def shares_result(self):
        project = Project.objects.get(pk=self.project.pk)
        grades = (project.workbook_data or {}).get("external_internal_grades") or {}
        grade = (grades.get("internal") or {}).get("shares") or {}
        return grade, (project.cap or {}).get("shares", {})

    def test_the_valid_file_scores_the_readable_share_and_raises_it(self):
        response = self.shares_upload(INVENTORY_HEADER + TEAM + "\n" + PRIVATE + "\n")
        self.assertEqual(response.status_code, 200, response.content)
        grade, cap = self.shares_result()
        self.assertGreater(grade["metric_scores"]["readable_shares"], 1)
        self.assertTrue(cap, "the readable share is in the action plan")

    def test_the_reviews_file_is_refused_and_was_never_scored_clean(self):
        before = stored_state(self.project)
        response = self.shares_upload(INVENTORY_HEADER + TEAM + '"unclosed\n' + PRIVATE + "\n")
        self.assertEqual(response.status_code, 400, response.content)
        self.assertNotIn("Private", response.json()["error"])
        self.assertEqual(stored_state(self.project), before)
        grade, _cap = self.shares_result()
        self.assertNotEqual((grade.get("metric_scores") or {}).get("readable_shares"), 1)

    def test_a_malformed_replacement_leaves_the_earlier_file_and_its_results(self):
        self.assertEqual(self.shares_upload(INVENTORY_HEADER + TEAM + "\n" + PRIVATE + "\n").status_code, 200)
        before = stored_state(self.project)
        files_before = Project.objects.get(pk=self.project.pk).data_artifacts[option_uploads.OPTION_UPLOAD_FILES_KEY]
        for body in (TEAM + '"unclosed\n' + PRIVATE + "\n", TEAM + '"closed"x\n' + PRIVATE + "\n"):
            with self.subTest(body=body[:40]):
                self.assertEqual(self.shares_upload(INVENTORY_HEADER + body).status_code, 400)
                self.assertEqual(stored_state(self.project), before)
        project = Project.objects.get(pk=self.project.pk)
        self.assertEqual(project.data_artifacts[option_uploads.OPTION_UPLOAD_FILES_KEY], files_before)
        grade, cap = self.shares_result()
        self.assertGreater(grade["metric_scores"]["readable_shares"], 1)
        self.assertTrue(cap)

    def test_an_attack_path_file_with_broken_quoting_is_refused(self):
        # The free text column last, so the row left open still has six cells.
        header = "DC,Setting,Value,Finding,ReadMethod,Detail\n"
        negative = "dc1.example.test,LdapChannelBinding,2,No,Registry,"
        positive = "dc2.example.test,LLMNR,1,Yes,Registry,"
        sound = self.attack_upload(header + negative + "\n" + positive + "\n", "sound.example.test")
        self.assertEqual(sound.status_code, 200, sound.content)
        self.assertEqual(len(self.attack_files()["sound.example.test"]["dc_legacy_protocols"]), 2)
        before = stored_state(self.project)
        response = self.attack_upload(header + negative + '"unclosed\n' + positive + "\n", "corp.example.test")
        self.assertEqual(response.status_code, 400, response.content)
        self.assertEqual(stored_state(self.project), before)


# ---------------------------------------------------------------------------
# CW-B06: access is checked again once the lock is held
# ---------------------------------------------------------------------------


class AccessAfterLockTests(TransactionTestCase):
    """Two real connections. The test holds the project's row lock; the request waits for it.

    The request has passed the view's own access check when it starts to
    wait. What the test does while it waits (withdrawing an assignment,
    changing a role, deleting a file) is committed in the same transaction
    that gives up the lock, so the request sees it the moment it gets the
    lock, and at no time before.
    """

    WAIT = 20

    def setUp(self):
        self.media = tempfile.mkdtemp(prefix="cw-b06-")
        self.addCleanup(shutil.rmtree, self.media, ignore_errors=True)
        override = override_settings(MEDIA_ROOT=self.media)
        override.enable()
        self.addCleanup(override.disable)
        self.project = ca_project()
        self.analyst = UserFactory(password=PASSWORD, role="user")
        self.assignment = ProjectAssignmentFactory(project=self.project, operator=self.analyst)
        self.manager = MgrFactory(password=PASSWORD)
        project = Project.objects.get(pk=self.project.pk)
        project.workbook_file.save("workbook.json", SimpleUploadedFile("workbook.json", b"{}"), save=False)
        project.workbook_data = {"general": {"external_start": "2026-01-01"}}
        project.data_responses = {"kept": {"answer": "yes"}}
        project.save()
        self.data_file = ProjectDataFile(
            project=project, requirement_slug="made-up", requirement_label="Made up", description="evidence"
        )
        self.data_file.file.save("evidence.txt", SimpleUploadedFile("evidence.txt", b"evidence"), save=True)
        self.dashboard = reverse("home:dashboard")

    def client_for(self, user):
        client = Client()
        self.assertTrue(client.login(username=user.username, password=PASSWORD))
        return client

    @staticmethod
    def waiting_on_a_lock():
        # pg_locks, not pg_stat_activity: the statistics views are read once
        # per transaction, and this is asked from inside the transaction
        # that holds the lock. (A wait for a row lock is a wait for the
        # transaction that holds it, which belongs to no one database.)
        with connection.cursor() as cursor:
            cursor.execute("SELECT count(*) FROM pg_locks WHERE NOT granted AND pid <> pg_backend_pid()")
            return cursor.fetchone()[0] > 0

    def while_it_waits(self, user, call, change=None):
        """Hold the lock, start ``call``, see it wait, make ``change`` and let go. Returns the response."""

        result = {}

        def run():
            try:
                result["response"] = call(self.client_for(user))
            except Exception as exc:  # pylint: disable=broad-except
                result["response"] = exc
            finally:
                connections.close_all()

        thread = threading.Thread(target=run)
        with transaction.atomic():
            Project.objects.select_for_update().get(pk=self.project.pk)
            thread.start()
            deadline = time.monotonic() + self.WAIT
            while time.monotonic() < deadline and thread.is_alive() and not self.waiting_on_a_lock():
                time.sleep(0.05)
            self.assertTrue(thread.is_alive(), "the request finished without waiting for the lock")
            self.assertTrue(self.waiting_on_a_lock(), "the request never reached the lock")
            if change is not None:
                change()
        thread.join(self.WAIT)
        self.assertFalse(thread.is_alive(), "the request did not finish")
        if isinstance(result["response"], Exception):
            raise result["response"]
        return result["response"]

    @staticmethod
    def clear(url):
        return lambda client: client.post(url, {"clear_workbook": "1"})

    def withdraw(self):
        ProjectAssignment.objects.filter(project=self.project, operator=self.analyst).delete()

    def state(self):
        project = Project.objects.get(pk=self.project.pk)
        files = sorted((item.pk, item.file.name) for item in project.data_files.all())
        on_disk = sorted(
            name for item in project.data_files.all() if item.file and item.file.storage.exists(item.file.name)
            for name in [item.file.name]
        )
        workbook = project.workbook_file
        workbook_there = bool(workbook) and workbook.storage.exists(workbook.name)
        return json.dumps(
            [project.workbook_file.name, workbook_there, files, on_disk, project.workbook_data,
             project.data_artifacts, project.data_responses, project.cap, project.risks],
            sort_keys=True, default=str,
        )

    def assertDenied(self, response):
        self.assertEqual(response.status_code, 302, getattr(response, "content", b"")[:200])
        self.assertEqual(response.url, self.dashboard)

    # -- the routes the review named ----------------------------------------

    def test_clearing_the_workbook_after_access_is_withdrawn_deletes_nothing(self):
        url = reverse("rolodex:project_workbook", kwargs={"pk": self.project.pk})
        before = self.state()
        response = self.while_it_waits(self.analyst, self.clear(url), self.withdraw)
        self.assertDenied(response)
        self.assertEqual(self.state(), before)

    def test_clearing_the_workbook_still_works_for_someone_who_keeps_access(self):
        url = reverse("rolodex:project_workbook", kwargs={"pk": self.project.pk})
        response = self.while_it_waits(self.analyst, lambda client: client.post(url, {"clear_workbook": "1"}))
        self.assertEqual(response.status_code, 302)
        self.assertNotEqual(response.url, self.dashboard)
        project = Project.objects.get(pk=self.project.pk)
        self.assertFalse(project.workbook_file)
        self.assertEqual(project.data_files.count(), 0)

    def test_uploading_a_workbook_after_access_is_withdrawn_replaces_nothing(self):
        url = reverse("rolodex:project_workbook", kwargs={"pk": self.project.pk})
        before = self.state()
        upload = lambda client: client.post(  # noqa: E731
            url, {"workbook_file": SimpleUploadedFile("new.json", b'{"general": {}}', content_type="application/json")}
        )
        self.assertDenied(self.while_it_waits(self.analyst, upload, self.withdraw))
        self.assertEqual(self.state(), before)

    def test_uploading_a_supporting_file_after_access_is_withdrawn_stores_nothing(self):
        url = reverse("rolodex:project_data_file_upload", kwargs={"pk": self.project.pk})
        before = self.state()
        upload = lambda client: client.post(  # noqa: E731
            url,
            {"file": SimpleUploadedFile("other.txt", b"other"), "requirement_slug": "made-up",
             "requirement_label": "Made up", "description": "replacement"},
        )
        self.assertDenied(self.while_it_waits(self.analyst, upload, self.withdraw))
        self.assertEqual(self.state(), before)

    def test_deleting_a_supporting_file_after_access_is_withdrawn_deletes_nothing(self):
        url = reverse("rolodex:project_data_file_delete", kwargs={"pk": self.data_file.pk})
        before = self.state()
        self.assertDenied(self.while_it_waits(self.analyst, lambda client: client.post(url), self.withdraw))
        self.assertEqual(self.state(), before)

    def test_deleting_a_supporting_file_still_works_for_someone_who_keeps_access(self):
        url = reverse("rolodex:project_data_file_delete", kwargs={"pk": self.data_file.pk})
        response = self.while_it_waits(self.analyst, lambda client: client.post(url))
        self.assertEqual(response.status_code, 302)
        self.assertNotEqual(response.url, self.dashboard)
        self.assertFalse(ProjectDataFile.objects.filter(pk=self.data_file.pk).exists())

    def test_a_file_deleted_during_the_wait_is_reported_missing_and_nothing_else_is_touched(self):
        url = reverse("rolodex:project_data_file_delete", kwargs={"pk": self.data_file.pk})
        other = ProjectDataFile(
            project=self.project, requirement_slug="another", requirement_label="Another", description="kept"
        )
        other.file.save("kept.txt", SimpleUploadedFile("kept.txt", b"kept"), save=True)
        rebuilds = []
        original = Project.rebuild_data_artifacts

        def counted(project, *args, **kwargs):
            rebuilds.append(project.pk)
            return original(project, *args, **kwargs)

        with mock.patch.object(Project, "rebuild_data_artifacts", counted):
            response = self.while_it_waits(
                self.analyst,
                lambda client: client.post(url, HTTP_X_REQUESTED_WITH="XMLHttpRequest"),
                lambda: ProjectDataFile.objects.filter(pk=self.data_file.pk).delete(),
            )
        self.assertEqual(response.status_code, 404)
        self.assertEqual(rebuilds, [], "nothing was rebuilt for a file that was already gone")
        kept = ProjectDataFile.objects.get(pk=other.pk)
        self.assertTrue(kept.file.storage.exists(kept.file.name))

    def test_a_file_that_took_its_place_during_the_wait_is_not_deleted(self):
        # The request names the file by project and requirement, not by key.
        url = reverse("rolodex:project_data_file_delete", kwargs={"pk": 0})
        replacement = {}

        def replace():
            ProjectDataFile.objects.filter(pk=self.data_file.pk).delete()
            item = ProjectDataFile(
                project=self.project, requirement_slug="made-up", requirement_label="Made up", description="newer"
            )
            item.file.save("newer.txt", SimpleUploadedFile("newer.txt", b"newer"), save=True)
            replacement["pk"] = item.pk

        response = self.while_it_waits(
            self.analyst,
            lambda client: client.post(
                url,
                {"project_id": self.project.pk, "requirement_slug": "made-up"},
                HTTP_X_REQUESTED_WITH="XMLHttpRequest",
            ),
            replace,
        )
        self.assertEqual(response.status_code, 404)
        newer = ProjectDataFile.objects.get(pk=replacement["pk"])
        self.assertTrue(newer.file.storage.exists(newer.file.name))

    # -- the other locked routes ---------------------------------------------

    def test_every_other_locked_write_is_refused_after_access_is_withdrawn(self):
        pk = self.project.pk
        data_url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": pk})
        calls = {
            "typed save": (
                lambda client: client.post(
                    data_url,
                    json.dumps({"general": {"external_start": "2027-02-02"}}),
                    content_type="application/json",
                ),
                403,
            ),
            "attack paths upload": (
                lambda client: client.post(
                    data_url,
                    {"attack_paths_csv": csv_file(legacy_protocol_rows(1)), "domain": "corp.example.test",
                     "attack_paths_metric": "dc_legacy_protocols"},
                ),
                403,
            ),
            "responses": (
                lambda client: client.post(reverse("rolodex:project_data_responses", kwargs={"pk": pk}), {"x": "y"}),
                302,
            ),
            "nexpose preference": (
                lambda client: client.post(
                    reverse("rolodex:project_nexpose_distilled_update", kwargs={"pk": pk}), {"nexpose_distilled": "1"}
                ),
                302,
            ),
            "address list": (
                lambda client: client.post(
                    reverse("rolodex:project_ip_artifact_upload", kwargs={"pk": pk}),
                    {"ip_type": "external", "ip_addresses": "192.0.2.10"},
                ),
                302,
            ),
            "components": (
                lambda client: client.post(reverse("rolodex:project_component_update", kwargs={"pk": pk}), {}),
                302,
            ),
        }
        for name, (call, status) in calls.items():
            with self.subTest(name):
                if not ProjectAssignment.objects.filter(project=self.project, operator=self.analyst).exists():
                    self.assignment = ProjectAssignmentFactory(project=self.project, operator=self.analyst)
                before = self.state()
                response = self.while_it_waits(self.analyst, call, self.withdraw)
                self.assertEqual(response.status_code, status, getattr(response, "content", b"")[:200])
                if status == 302:
                    self.assertEqual(response.url, self.dashboard)
                self.assertEqual(self.state(), before)

    def test_an_option_upload_after_access_is_withdrawn_stores_nothing(self):
        url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})
        with registered(standin()):
            before = self.state()
            upload = lambda client: client.post(  # noqa: E731
                url,
                {"option_upload": csv_file("Host,Share,Note\nfs1,Data,open\n"), "option": "internal.shares",
                 "upload_key": "inventory"},
            )
            response = self.while_it_waits(self.analyst, upload, self.withdraw)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.state(), before)

    def test_an_invitation_withdrawn_during_the_wait_counts_like_an_assignment(self):
        guest = UserFactory(password=PASSWORD, role="user")
        invite = ProjectInviteFactory(project=self.project, user=guest)
        url = reverse("rolodex:project_workbook", kwargs={"pk": self.project.pk})
        before = self.state()
        response = self.while_it_waits(
            guest, self.clear(url), lambda: type(invite).objects.filter(pk=invite.pk).delete()
        )
        self.assertDenied(response)
        self.assertEqual(self.state(), before)

    def test_an_account_deactivated_during_the_wait_is_refused(self):
        url = reverse("rolodex:project_workbook", kwargs={"pk": self.project.pk})
        before = self.state()

        def deactivate():
            type(self.analyst).objects.filter(pk=self.analyst.pk).update(is_active=False)

        response = self.while_it_waits(self.analyst, self.clear(url), deactivate)
        self.assertDenied(response)
        self.assertEqual(self.state(), before)

    def test_the_project_form_is_refused_when_the_role_is_lowered_during_the_wait(self):
        project = Project.objects.get(pk=self.project.pk)
        form = {
            "start_date": project.start_date, "end_date": project.end_date, "project_type": project.project_type.pk,
            "client": project.client.pk, "codename": "changed-name", "note": "", "timezone": "America/Chicago",
            "scoping": json.dumps(project.scoping),
            "ca_scope": json.dumps({"form": answers_for("Hybrid", "express"), "adjustments": {}}),
            "assign-TOTAL_FORMS": 0, "assign-INITIAL_FORMS": 0,
            "assign-MIN_NUM_FORMS": 0, "assign-MAX_NUM_FORMS": 1000,
        }
        url = reverse("rolodex:project_update", kwargs={"pk": project.pk})
        before = self.state()

        def lower():
            type(self.manager).objects.filter(pk=self.manager.pk).update(role="user", is_staff=False)

        response = self.while_it_waits(self.manager, lambda client: client.post(url, form), lower)
        self.assertDenied(response)
        project = Project.objects.get(pk=self.project.pk)
        self.assertNotEqual(project.codename, "changed-name")
        self.assertEqual(project.ca_depth, "comprehensive")
        self.assertEqual(self.state(), before)

    def test_a_request_that_cannot_get_the_lock_still_answers_busy_and_changes_nothing(self):
        url = reverse("rolodex:project_workbook", kwargs={"pk": self.project.pk})
        before = self.state()
        result = {}

        def run():
            try:
                result["response"] = self.client_for(self.analyst).post(url, {"clear_workbook": "1"})
            finally:
                connections.close_all()

        with mock.patch("ghostwriter.rolodex.models.PROJECT_DATA_LOCK_WAIT_SECONDS", 1):
            with transaction.atomic():
                Project.objects.select_for_update().get(pk=self.project.pk)
                thread = threading.Thread(target=run)
                thread.start()
                thread.join(self.WAIT)
        self.assertFalse(thread.is_alive())
        self.assertEqual(result["response"].status_code, 302)
        self.assertNotEqual(result["response"].url, self.dashboard, "busy is not reported as access denied")
        self.assertEqual(self.state(), before)

    def test_requests_run_in_one_transaction_each(self):
        from django.conf import settings

        self.assertTrue(settings.DATABASES["default"].get("ATOMIC_REQUESTS"))
        self.assertEqual(connection.vendor, "postgresql")


class LockHelperTests(TestCase):
    """The helper every locked write goes through."""

    def setUp(self):
        self.project = ca_project()

    def test_it_reads_the_account_again_rather_than_trusting_the_request(self):
        manager = MgrFactory(password=PASSWORD)
        stale = type(manager).objects.get(pk=manager.pk)
        type(manager).objects.filter(pk=manager.pk).update(role="user", is_staff=False)
        self.assertTrue(stale.is_privileged, "the object the request carries still says manager")
        self.assertEqual(rolodex_views._lock_project_for_user(self.project, stale), rolodex_views.LOCK_DENIED)
        self.assertEqual(
            rolodex_views._lock_project_for_user(self.project, stale, privileged=True), rolodex_views.LOCK_DENIED
        )

    def test_the_project_form_needs_a_privileged_account_after_the_lock_too(self):
        analyst = UserFactory(password=PASSWORD, role="user")
        ProjectAssignmentFactory(project=self.project, operator=analyst)
        self.assertEqual(rolodex_views._lock_project_for_user(self.project, analyst), rolodex_views.LOCK_OK)
        self.assertEqual(
            rolodex_views._lock_project_for_user(self.project, analyst, privileged=True), rolodex_views.LOCK_DENIED
        )

    def test_nobody_and_an_anonymous_user_are_refused(self):
        from django.contrib.auth.models import AnonymousUser

        for user in (None, AnonymousUser()):
            self.assertEqual(rolodex_views._lock_project_for_user(self.project, user), rolodex_views.LOCK_DENIED)

    def test_no_view_takes_the_lock_without_checking_access_again(self):
        # The raw lock is for the helper itself; every view goes through the helper.
        import inspect

        source = inspect.getsource(rolodex_views)
        self.assertEqual(source.count("_lock_project_data("), 2, "one definition, one call inside the helper")
        self.assertGreaterEqual(source.count("_lock_project_for_user("), 12)


# ---------------------------------------------------------------------------
# CW-B08: the report card follows the scope
# ---------------------------------------------------------------------------


def score_map():
    return _normalize_score_map(RiskScoreRangeMapping.get_risk_score_map())


def overall_for(workbook, scoping):
    """What the stored totals give under ``scoping``: the grade the report card should hold."""

    totals = {
        key: _as_decimal(value.get("total"))
        for key, value in workbook["external_internal_grades"].items()
        if isinstance(value, dict)
    }
    return _compute_overall_grade(category_scores=totals, risk_score_map=score_map(), scoping=scoping)


class ReportCardDirectTests(TestCase):
    """The review's own reproduction, on the function a rebuild calls."""

    def setUp(self):
        self.project = ca_project()
        self.scoping = normalize_project_scoping(self.project.scoping)

    # One typed option per area: with a single option scored, the area's total is that score.
    OPTION = {"external": "osint", "wireless": "walkthru", "firewall": "os"}

    def workbook(self, **totals):
        from ghostwriter.rolodex.workbook_entry import _score_to_risk

        labels = score_map()
        grades = {}
        workbook = {"external_internal_grades": grades, "report_card": {}}
        # Scores, totals, area grades and the overall grade exactly as a save would have left them.
        for area, total in totals.items():
            risk = _score_to_risk(Decimal(str(total)), labels)
            grades[area] = {"total": total, "grade": risk, self.OPTION[area]: {"score": total, "risk": risk}}
            workbook["report_card"][area] = risk
        workbook["report_card"]["overall"] = overall_for(workbook, self.scoping)
        return workbook

    def without(self, *areas):
        scoping = json.loads(json.dumps(self.scoping))
        for area in areas:
            scoping[area]["selected"] = False
        return scoping

    def recompute(self, workbook, scoping):
        recompute_area_totals(self.project, workbook, set(workbook["external_internal_grades"]), score_map(), scoping)
        return workbook["report_card"]

    def test_the_overall_grade_rises_when_the_low_area_leaves_with_no_manual_grades(self):
        workbook = self.workbook(wireless=1.0, external=6.0)
        workbook[REPORT_CARD_MANUAL_KEY] = []
        before = workbook["report_card"]["overall"]
        scoping = self.without("wireless")
        expected = overall_for({"external_internal_grades": {"external": {"total": 6.0}}}, scoping)
        self.assertNotEqual(before, expected, "the two-area grade and the one-area grade differ")
        card = self.recompute(workbook, scoping)
        self.assertEqual(card["overall"], expected)
        self.assertIsNone(card["wireless"])
        self.assertIsNone(workbook["external_internal_grades"]["wireless"]["total"])

    def test_the_overall_grade_falls_when_the_high_area_leaves(self):
        workbook = self.workbook(firewall=6.0, external=1.0)
        workbook[REPORT_CARD_MANUAL_KEY] = []
        before = workbook["report_card"]["overall"]
        scoping = self.without("firewall")
        card = self.recompute(workbook, scoping)
        self.assertNotEqual(card["overall"], before)
        self.assertEqual(card["overall"], workbook["external_internal_grades"]["external"]["grade"])

    def test_a_workbook_with_no_record_of_manual_grades_follows_the_scope_too(self):
        workbook = self.workbook(wireless=1.0, external=6.0)
        self.assertNotIn(REPORT_CARD_MANUAL_KEY, workbook)
        scoping = self.without("wireless")
        card = self.recompute(workbook, scoping)
        self.assertEqual(card["overall"], overall_for(workbook, scoping))
        self.assertEqual(workbook[REPORT_CARD_MANUAL_KEY], [])

    def test_with_nothing_assessed_there_is_no_overall_grade_and_it_returns_with_the_area(self):
        workbook = self.workbook(wireless=1.0, firewall=6.0)
        workbook[REPORT_CARD_MANUAL_KEY] = []
        card = self.recompute(workbook, self.without("wireless", "firewall"))
        self.assertIsNone(card["overall"])
        self.assertIsNone(card["wireless"])
        self.assertIsNone(card["firewall"])

    def test_a_manual_overall_grade_is_kept_and_recorded(self):
        workbook = self.workbook(wireless=1.0, external=6.0)
        labels = list(score_map())
        chosen = next(label for label in labels if label != workbook["report_card"]["overall"])
        workbook["report_card"]["overall"] = chosen
        workbook[REPORT_CARD_MANUAL_KEY] = ["overall"]
        card = self.recompute(workbook, self.without("wireless"))
        self.assertEqual(card["overall"], chosen)
        self.assertEqual(workbook[REPORT_CARD_MANUAL_KEY], ["overall"])
        # The areas, not set by hand, still follow.
        self.assertIsNone(card["wireless"])

    def test_a_legacy_manual_overall_grade_is_recognised_as_one(self):
        workbook = self.workbook(wireless=1.0, external=6.0)
        one_area = overall_for({"external_internal_grades": {"external": {"total": 6.0}}}, self.without("wireless"))
        labels = list(score_map())
        chosen = next(label for label in labels if label not in (workbook["report_card"]["overall"], one_area))
        workbook["report_card"]["overall"] = chosen
        manual, recorded = manual_report_card_grades(workbook, score_map(), [self.scoping])
        self.assertEqual((manual, recorded), ({"overall"}, False))
        card = self.recompute(workbook, self.without("wireless"))
        self.assertEqual(card["overall"], chosen)
        self.assertEqual(workbook[REPORT_CARD_MANUAL_KEY], ["overall"])

    def test_a_manual_area_grade_is_put_aside_when_the_area_leaves_and_comes_back_with_it(self):
        workbook = self.workbook(wireless=1.0, external=6.0)
        labels = list(score_map())
        chosen = next(label for label in labels if label != workbook["report_card"]["wireless"])
        workbook["report_card"]["wireless"] = chosen
        workbook[REPORT_CARD_MANUAL_KEY] = ["wireless"]
        card = self.recompute(workbook, self.without("wireless"))
        self.assertIsNone(card["wireless"], "a grade for an area out of scope is not a current result")
        self.assertEqual(workbook[REPORT_CARD_OUT_OF_SCOPE_KEY], {"wireless": chosen})
        card = self.recompute(workbook, self.scoping)
        self.assertEqual(card["wireless"], chosen)
        self.assertNotIn(REPORT_CARD_OUT_OF_SCOPE_KEY, workbook)
        self.assertEqual(workbook[REPORT_CARD_MANUAL_KEY], ["wireless"])

    def test_the_grades_follow_a_change_of_thresholds(self):
        workbook = self.workbook(external=3.0)
        workbook[REPORT_CARD_MANUAL_KEY] = []
        before = dict(workbook["report_card"])
        labels = score_map()
        low, high = list(labels)[0], list(labels)[-1]
        self.assertNotEqual(before["external"], high)
        # Under new thresholds every score from 2 up carries the highest label.
        changed = {label: (Decimal("0"), Decimal("0")) for label in labels}
        changed[low] = (Decimal("0"), Decimal("1.99"))
        changed[high] = (Decimal("2"), Decimal("6"))
        recompute_area_totals(self.project, workbook, {"external"}, changed, self.scoping)
        self.assertEqual(workbook["report_card"]["overall"], high)


class ReportCardProjectBase(AttackPathViewBase):
    """Scope changes made through the project form, on stored projects."""

    def form(self, **answers):
        project = Project.objects.get(pk=self.project.pk)
        return {
            "start_date": project.start_date, "end_date": project.end_date, "project_type": project.project_type.pk,
            "client": project.client.pk, "codename": project.codename, "note": "", "timezone": "America/Chicago",
            "scoping": json.dumps(project.scoping),
            "ca_scope": json.dumps({"form": answers_for("Hybrid", "comprehensive", **answers), "adjustments": {}}),
            "assign-TOTAL_FORMS": 0, "assign-INITIAL_FORMS": 0,
            "assign-MIN_NUM_FORMS": 0, "assign-MAX_NUM_FORMS": 1000,
        }

    def rescope(self, **answers):
        response = self.client_auth.post(
            reverse("rolodex:project_update", kwargs={"pk": self.project.pk}), self.form(**answers)
        )
        self.assertEqual(
            response.status_code, 302, getattr(response, "context", None) and response.context["form"].errors
        )
        return Project.objects.get(pk=self.project.pk)

    def score(self, **areas):
        self.assertEqual(self.post_json({"scores": areas}).status_code, 200)
        return Project.objects.get(pk=self.project.pk)

    def expected(self, project):
        return overall_for(project.workbook_data, normalize_project_scoping(project.scoping))


class ReportCardProjectTests(ReportCardProjectBase):
    def test_the_overall_grade_follows_an_area_out_of_scope_and_back(self):
        project = self.score(external={"osint": 1.0}, firewall={"os": 6.0})
        before = project.workbook_data["report_card"]["overall"]
        self.assertEqual(project.workbook_data.get(REPORT_CARD_MANUAL_KEY), [])
        self.assertEqual(before, self.expected(project))

        project = self.rescope(q6=False, firewalls=0)
        self.assertFalse(normalize_project_scoping(project.scoping)["firewall"]["selected"])
        card = project.workbook_data["report_card"]
        self.assertEqual(card["overall"], self.expected(project))
        self.assertNotEqual(card["overall"], before, "the High area left; the grade it gave must not stay")
        self.assertIsNone(card["firewall"])
        # What is kept for the page, the summary of risks and a report all agree.
        self.assertEqual(project.risks.get("overall_risk"), card["overall"])
        self.assertNotIn("firewall", project.risks)
        context = ProjectSerializer(project).data
        self.assertEqual(context["workbook_data"]["report_card"]["overall"], card["overall"])
        self.assertIsNone(context["workbook_data"]["report_card"]["firewall"])

        project = self.rescope()
        self.assertEqual(project.workbook_data["report_card"]["overall"], self.expected(project))

    def test_a_workbook_saved_before_manual_grades_were_recorded_follows_the_scope(self):
        project = self.score(external={"osint": 1.0}, firewall={"os": 6.0})
        before = project.workbook_data["report_card"]["overall"]
        workbook = project.workbook_data
        workbook.pop(REPORT_CARD_MANUAL_KEY)
        Project.objects.filter(pk=project.pk).update(workbook_data=workbook)

        project = self.rescope(q6=False, firewalls=0)
        card = project.workbook_data["report_card"]
        self.assertEqual(card["overall"], self.expected(project))
        self.assertNotEqual(card["overall"], before)
        self.assertEqual(project.workbook_data[REPORT_CARD_MANUAL_KEY], [])

    def test_a_manual_overall_grade_survives_a_scope_change_until_it_is_handed_back(self):
        project = self.score(external={"osint": 6.0}, wireless={"walkthru": 1.0})
        computed = project.workbook_data["report_card"]["overall"]
        chosen = next(label for label in score_map() if label != computed)
        by_hand = {"grades": {"overall": chosen}, "grades_edited": ["overall"]}
        self.assertEqual(self.post_json(by_hand).status_code, 200)
        project = Project.objects.get(pk=self.project.pk)
        self.assertEqual(project.workbook_data[REPORT_CARD_MANUAL_KEY], ["overall"])

        project = self.rescope(q5=False, wifiSites=0)
        self.assertEqual(project.workbook_data["report_card"]["overall"], chosen)
        self.assertEqual(project.risks.get("overall_risk"), chosen)

        # Saving the scores hands every grade back to what the scores give.
        project = self.score(external={"osint": 6.0})
        self.assertEqual(project.workbook_data[REPORT_CARD_MANUAL_KEY], [])
        self.assertEqual(project.workbook_data["report_card"]["overall"], self.expected(project))
        project = self.rescope()
        self.assertEqual(project.workbook_data["report_card"]["overall"], self.expected(project))

    def test_a_legacy_manual_grade_is_kept_through_the_form_and_recorded(self):
        project = self.score(external={"osint": 6.0}, wireless={"walkthru": 1.0})
        workbook = project.workbook_data
        after = overall_for(workbook, {"external": {"selected": True}})
        chosen = next(label for label in score_map() if label not in (workbook["report_card"]["overall"], after))
        workbook["report_card"]["overall"] = chosen
        workbook.pop(REPORT_CARD_MANUAL_KEY)
        Project.objects.filter(pk=project.pk).update(workbook_data=workbook)

        project = self.rescope(q5=False, wifiSites=0)
        self.assertEqual(project.workbook_data["report_card"]["overall"], chosen)
        self.assertEqual(project.workbook_data[REPORT_CARD_MANUAL_KEY], ["overall"])

    def test_a_grade_the_page_only_showed_cannot_become_a_manual_grade(self):
        project = self.score(external={"osint": 6.0}, wireless={"walkthru": 1.0})
        computed = project.workbook_data["report_card"]["overall"]
        stale = next(label for label in score_map() if label != computed)
        # A page opened earlier posts what it shows; the analyst changed nothing.
        response = self.post_json({"grades": {"overall": stale, "external": stale}, "grades_edited": []})
        self.assertEqual(response.status_code, 200)
        project = Project.objects.get(pk=self.project.pk)
        self.assertEqual(project.workbook_data[REPORT_CARD_MANUAL_KEY], [])
        self.assertEqual(project.workbook_data["report_card"]["overall"], computed)
        # Changing one grade marks that one only.
        response = self.post_json({"grades": {"overall": stale, "external": stale}, "grades_edited": ["external"]})
        self.assertEqual(response.status_code, 200)
        project = Project.objects.get(pk=self.project.pk)
        self.assertEqual(project.workbook_data[REPORT_CARD_MANUAL_KEY], ["external"])
        self.assertEqual(project.workbook_data["report_card"]["external"], stale)
        self.assertEqual(project.workbook_data["report_card"]["overall"], computed)

    def test_one_option_leaving_a_selected_area_moves_the_area_and_the_overall_grade(self):
        with registered(standin()):
            self.assertEqual(self.option_upload("Host,Share,Note\nfs1,Data,open\n").status_code, 200)
            project = self.score(internal={"snmp": 1.0}, external={"osint": 1.0})
            internal_before = project.workbook_data["external_internal_grades"]["internal"]["total"]
            project = Project.objects.get(pk=self.project.pk)
            removed = {
                "int-shares": {"state": "removed", "reason": "Client asked"},
                "int-share-content": {"state": "removed", "reason": "Client asked"},
            }
            scope = {"form": answers_for("Hybrid", "comprehensive"), "adjustments": removed}
            apply_scope(project, scope, user=self.user)
            project.save()
            project.rebuild_data_artifacts(changed_file_ids=set())
            project = Project.objects.get(pk=self.project.pk)
        internal = project.workbook_data["external_internal_grades"]["internal"]
        self.assertNotEqual(internal["total"], internal_before)
        card = project.workbook_data["report_card"]
        self.assertEqual(card["internal"], internal["grade"])
        self.assertEqual(card["overall"], self.expected(project))
        self.assertEqual(project.risks.get("internal"), internal["grade"])

    def test_an_imported_workbook_cannot_claim_a_manual_grade(self):
        project = self.score(external={"osint": 6.0})
        workbook = json.loads(json.dumps(project.workbook_data))
        workbook[REPORT_CARD_MANUAL_KEY] = ["overall", "external"]
        workbook[REPORT_CARD_OUT_OF_SCOPE_KEY] = {"wireless": "Low"}
        upload = SimpleUploadedFile("workbook.json", json.dumps(workbook).encode(), content_type="application/json")
        response = self.client_auth.post(
            reverse("rolodex:project_workbook", kwargs={"pk": self.project.pk}), {"workbook_file": upload}
        )
        self.assertEqual(response.status_code, 302)
        project = Project.objects.get(pk=self.project.pk)
        # The file's grades are what its own scores give, so none was set by hand.
        self.assertEqual(project.workbook_data.get(REPORT_CARD_MANUAL_KEY), [])
        self.assertNotIn(REPORT_CARD_OUT_OF_SCOPE_KEY, project.workbook_data)
        self.assertEqual(project.workbook_data["report_card"]["overall"], self.expected(project))

    def test_saving_scores_with_nothing_assessed_leaves_no_overall_grade(self):
        project = self.score(external={"osint": 6.0})
        self.assertIsNotNone(project.workbook_data["report_card"]["external"])
        project = self.score(external={"osint": None})
        card = project.workbook_data["report_card"]
        self.assertIsNone(card["external"])
        self.assertEqual(card["overall"], self.expected(project))


class RiskSummaryTests(SimpleTestCase):
    def workbook(self):
        return {
            "report_card": {"overall": "High", "external": "High", "wireless": None, "firewall": None},
            "external_internal_grades": {
                "external": {"grade": "High", "total": 6.0, "osint": {"risk": "High", "score": 6.0}},
                "wireless": {"grade": None, "total": None},
                "firewall": {"grade": "Low", "total": 1.0, "os": {"risk": "Low", "score": 1.0}},
            },
        }

    def test_an_area_with_no_grade_does_not_borrow_the_grade_of_another(self):
        with mock.patch("ghostwriter.rolodex.risk.GradeRiskMapping.get_grade_map", return_value={}), mock.patch(
            "ghostwriter.rolodex.risk._known_risk_labels", return_value={"low", "medium", "high"}
        ):
            summary = build_project_risk_summary(self.workbook())
        self.assertEqual(summary.get("external"), "High")
        self.assertNotIn("wireless", summary)
        self.assertEqual(summary.get("firewall"), "Low")

    def test_results_for_what_is_out_of_scope_are_left_out(self):
        def in_scope(area, option=None):
            return area == "external"

        with mock.patch("ghostwriter.rolodex.risk.GradeRiskMapping.get_grade_map", return_value={}), mock.patch(
            "ghostwriter.rolodex.risk._known_risk_labels", return_value={"low", "medium", "high"}
        ):
            summary = build_project_risk_summary(self.workbook(), in_scope)
        self.assertEqual(summary.get("osint"), "High")
        self.assertEqual(summary.get("overall_risk"), "High")
        self.assertNotIn("firewall", summary)
        self.assertNotIn("wireless", summary)


# Round 3: a grade kept under an older name cannot contradict the report card.
#
# Each place a workbook could keep a grade under an older name, as a function
# that writes ``value`` there for ``key`` ("overall" or an area).
def _in_report_card_alias(workbook, key, value):
    workbook["report_card"][f"{key}_grade"] = value


def _in_nested_alias(workbook, key, value):
    workbook["report_card"].setdefault("grades", {})[f"{key}_grade"] = value


def _in_nested_name(workbook, key, value):
    workbook["report_card"].setdefault("grades", {})[key] = value


def _in_root_alias(workbook, key, value):
    workbook.setdefault("grades", {})[f"{key}_grade"] = value


def _in_root_name(workbook, key, value):
    workbook.setdefault("grades", {})[key] = value


def _in_root_nested_alias(workbook, key, value):
    workbook.setdefault("grades", {}).setdefault("grades", {})[f"{key}_grade"] = value


def _in_root_nested_name(workbook, key, value):
    workbook.setdefault("grades", {}).setdefault("grades", {})[key] = value


def _in_an_area_entry(workbook, key, value):
    workbook["external_internal_grades"]["external"][f"{key}_grade"] = value


OLDER_PLACES = {
    "report card, older name": _in_report_card_alias,
    "grades inside the report card, older name": _in_nested_alias,
    "grades inside the report card, own name": _in_nested_name,
    "grades at the top, older name": _in_root_alias,
    "grades at the top, own name": _in_root_name,
    "grades inside grades, older name": _in_root_nested_alias,
    "grades inside grades, own name": _in_root_nested_name,
    "an area's entry, older name": _in_an_area_entry,
}
SUMMARY_KEYS = {"overall": "overall_risk", "external": "external", "internal": "internal",
                "wireless": "wireless", "firewall": "firewall"}


def older_values(workbook, key):
    """Every value ``workbook`` holds for ``key`` under an older name."""

    alias = f"{key}_grade"
    found = []
    card = workbook.get("report_card") or {}
    root = workbook.get("grades") or {}
    if alias in card:
        found.append(card[alias])
    for holder in (card.get("grades") or {}, root, root.get("grades") or {}):
        found.extend(holder[name] for name in (alias, key) if name in holder and not isinstance(holder[name], dict))
    for entry in (workbook.get("external_internal_grades") or {}).values():
        if isinstance(entry, dict) and alias in entry:
            found.append(entry[alias])
    return found


def everything_in_scope(area, option=None):
    return True


class GradeAliasSummaryTests(TestCase):
    """The summary of risks reads the report card, whatever an older name for a grade says."""

    def workbook(self, **card):
        report_card = {"overall": None, "external": None, "internal": None, "wireless": None, "firewall": None}
        report_card.update(card)
        return {
            "report_card": report_card,
            "external_internal_grades": {
                "external": {"total": None, "grade": None, "osint": {"score": None, "risk": None}},
                "wireless": {"total": None, "grade": None},
                "firewall": {"total": None, "grade": None},
            },
        }

    def test_an_older_name_cannot_override_the_report_card_once_manual_grades_are_recorded(self):
        for place, write in OLDER_PLACES.items():
            for key, summary_key in SUMMARY_KEYS.items():
                with self.subTest(place=place, key=key):
                    workbook = self.workbook(**{key: "Low"})
                    workbook[REPORT_CARD_MANUAL_KEY] = []
                    write(workbook, key, "High")
                    self.assertEqual(build_project_risk_summary(workbook).get(summary_key), "Low")
                    self.assertEqual(
                        build_project_risk_summary(workbook, everything_in_scope).get(summary_key), "Low"
                    )

    def test_an_empty_report_card_entry_is_no_grade_whatever_an_older_name_holds(self):
        for place, write in OLDER_PLACES.items():
            for key, summary_key in SUMMARY_KEYS.items():
                with self.subTest(place=place, key=key):
                    workbook = self.workbook()
                    workbook[REPORT_CARD_MANUAL_KEY] = []
                    write(workbook, key, "High")
                    self.assertNotIn(summary_key, build_project_risk_summary(workbook))
                    self.assertNotIn(summary_key, build_project_risk_summary(workbook, everything_in_scope))

    def test_the_grade_stored_with_an_areas_total_does_not_stand_in_for_an_empty_entry(self):
        workbook = self.workbook()
        workbook[REPORT_CARD_MANUAL_KEY] = []
        workbook["external_internal_grades"]["wireless"]["grade"] = "High"
        workbook["external_internal_grades"]["firewall"]["grade"] = "High"
        summary = build_project_risk_summary(workbook, everything_in_scope)
        self.assertNotIn("wireless", summary)
        self.assertNotIn("firewall", summary)

    def test_a_manual_grade_is_read_over_an_older_name(self):
        workbook = self.workbook(overall="Low", wireless="Medium")
        workbook[REPORT_CARD_MANUAL_KEY] = ["overall", "wireless"]
        _in_report_card_alias(workbook, "overall", "High")
        _in_root_name(workbook, "wireless", "High")
        summary = build_project_risk_summary(workbook, everything_in_scope)
        self.assertEqual(summary.get("overall_risk"), "Low")
        self.assertEqual(summary.get("wireless"), "Medium")

    def test_a_scoped_project_with_no_record_yet_reads_the_report_card_first(self):
        for place, write in OLDER_PLACES.items():
            with self.subTest(place=place):
                workbook = self.workbook(overall="Low")
                write(workbook, "overall", "High")
                write(workbook, "external", "Medium")
                summary = build_project_risk_summary(workbook, everything_in_scope)
                # The entry that holds a grade is the grade; the empty one
                # is filled from the only grade the workbook has for it.
                self.assertEqual(summary.get("overall_risk"), "Low")
                self.assertEqual(summary.get("external"), "Medium")

    def test_a_tier_workbook_with_only_older_names_reads_as_it_always_did(self):
        letters = {"A": "low", "B": "medium", "D": "high"}
        with mock.patch("ghostwriter.rolodex.risk.GradeRiskMapping.get_grade_map", return_value=letters):
            for place, write in OLDER_PLACES.items():
                with self.subTest(place=place):
                    workbook = self.workbook()
                    write(workbook, "overall", "B")
                    write(workbook, "external", "D")
                    write(workbook, "wireless", "A")
                    summary = build_project_risk_summary(workbook)
                    self.assertEqual(summary.get("overall_risk"), "medium")
                    self.assertEqual(summary.get("external"), "high")
                    self.assertEqual(summary.get("wireless"), "low")
            # And the precedence it always had, where a tier workbook that
            # records nothing holds both spellings.
            workbook = self.workbook(overall="A")
            _in_report_card_alias(workbook, "overall", "D")
            self.assertEqual(build_project_risk_summary(workbook).get("overall_risk"), "high")
            workbook = self.workbook()
            workbook["external_internal_grades"]["firewall"]["grade"] = "B"
            self.assertEqual(build_project_risk_summary(workbook).get("firewall"), "medium")


class GradeAliasHelperTests(SimpleTestCase):
    def workbook(self):
        return {
            "report_card": {"overall": "High", "external": None, "wireless": None},
            "external_internal_grades": {
                "external": {"total": 6.0, "grade": "High", "osint": {"score": 6.0, "risk": "High"}},
                "wireless": {"total": 1.0, "grade": "Low"},
            },
        }

    def test_every_older_name_is_set_to_what_the_report_card_says(self):
        for place, write in OLDER_PLACES.items():
            with self.subTest(place=place):
                workbook = self.workbook()
                write(workbook, "overall", "Medium")
                write(workbook, "external", "Medium")
                self.assertTrue(report_card_grades.sync_grade_aliases(workbook))
                self.assertEqual(set(older_values(workbook, "overall")), {"High"})
                self.assertEqual(set(older_values(workbook, "external")), {None})
                self.assertEqual(workbook["report_card"]["overall"], "High")
                self.assertFalse(report_card_grades.sync_grade_aliases(workbook), "nothing left to change")

    def test_nothing_is_added_and_other_things_under_the_same_names_are_left_alone(self):
        workbook = self.workbook()
        workbook["grades"] = {"external": {"osint": "kept"}, "notes": "kept", "overall": "Medium"}
        before = json.loads(json.dumps(workbook))
        report_card_grades.sync_grade_aliases(workbook)
        self.assertEqual(workbook["grades"], {"external": {"osint": "kept"}, "notes": "kept", "overall": "High"})
        self.assertEqual(workbook["report_card"], before["report_card"])
        self.assertEqual(workbook["external_internal_grades"], before["external_internal_grades"])

    def test_a_grade_held_only_under_an_older_name_is_written_in_and_one_that_is_held_is_kept(self):
        for place, write in OLDER_PLACES.items():
            with self.subTest(place=place):
                workbook = self.workbook()
                write(workbook, "overall", "Medium")
                write(workbook, "external", "Medium")
                self.assertTrue(report_card_grades.adopt_legacy_grades(workbook))
                self.assertEqual(workbook["report_card"]["overall"], "High")
                self.assertEqual(workbook["report_card"]["external"], "Medium")
                # Wireless had nothing but the grade stored with its total.
                self.assertEqual(workbook["report_card"]["wireless"], "Low")

    def test_nothing_is_written_in_once_manual_grades_are_recorded(self):
        workbook = self.workbook()
        workbook[REPORT_CARD_MANUAL_KEY] = []
        _in_root_name(workbook, "external", "Medium")
        self.assertFalse(report_card_grades.adopt_legacy_grades(workbook))
        self.assertIsNone(workbook["report_card"]["external"])
        self.assertIsNone(report_card_grades.current_grade(workbook, "external"))


class GradeAliasRecomputeTests(TestCase):
    """The review's two reproductions, on the functions a rebuild calls."""

    OPTION = {"external": "osint", "internal": "shares", "wireless": "walkthru", "firewall": "os"}

    def setUp(self):
        self.project = ca_project()
        self.scoping = normalize_project_scoping(self.project.scoping)

    def workbook(self, **totals):
        from ghostwriter.rolodex.workbook_entry import _score_to_risk

        labels = score_map()
        grades = {}
        workbook = {"external_internal_grades": grades, "report_card": {}}
        for area, total in totals.items():
            risk = _score_to_risk(Decimal(str(total)), labels)
            grades[area] = {"total": total, "grade": risk, self.OPTION[area]: {"score": total, "risk": risk}}
            workbook["report_card"][area] = risk
        workbook["report_card"]["overall"] = overall_for(workbook, self.scoping)
        return workbook

    def without(self, *areas):
        scoping = json.loads(json.dumps(self.scoping))
        for area in areas:
            scoping[area]["selected"] = False
        return scoping

    def recompute(self, workbook, scoping):
        recompute_area_totals(self.project, workbook, set(workbook["external_internal_grades"]), score_map(), scoping)
        return workbook["report_card"]

    @staticmethod
    def scope_of(scoping):
        return lambda area, option=None: bool((scoping.get(area) or {}).get("selected"))

    def test_an_older_overall_grade_cannot_stand_after_the_low_area_leaves(self):
        workbook = self.workbook(internal=1.0, external=6.0)
        stale = workbook["report_card"]["overall"]
        workbook["report_card"]["overall_grade"] = stale
        workbook[REPORT_CARD_MANUAL_KEY] = []
        scoping = self.without("internal")
        expected = overall_for({"external_internal_grades": {"external": {"total": 6.0}}}, scoping)
        self.assertNotEqual(stale, expected, "the two-area grade and the one-area grade differ")

        card = self.recompute(workbook, scoping)
        self.assertEqual(card["overall"], expected)
        self.assertEqual(card["overall_grade"], expected)
        self.assertEqual(workbook[REPORT_CARD_MANUAL_KEY], [])
        for summary in (
            build_project_risk_summary(workbook, self.scope_of(scoping)),
            build_project_risk_summary(workbook),
        ):
            self.assertEqual(summary.get("overall_risk"), expected)

    def test_grades_do_not_come_back_from_an_older_dictionary_when_nothing_is_assessed(self):
        workbook = self.workbook(external=6.0)
        workbook["external_internal_grades"]["external"]["osint"] = {"score": None, "risk": None}
        workbook["grades"] = {"overall": "High", "external": "High"}
        workbook["report_card"]["grades"] = {"overall_grade": "High", "external_grade": "High"}
        workbook[REPORT_CARD_MANUAL_KEY] = []

        card = self.recompute(workbook, self.scoping)
        self.assertIsNone(card["overall"])
        self.assertIsNone(card["external"])
        self.assertEqual(workbook["grades"], {"overall": None, "external": None})
        self.assertEqual(card["grades"], {"overall_grade": None, "external_grade": None})
        for summary in (
            build_project_risk_summary(workbook, self.scope_of(self.scoping)),
            build_project_risk_summary(workbook),
        ):
            self.assertNotIn("overall_risk", summary)
            self.assertNotIn("external", summary)

    def test_every_older_name_follows_the_report_card_through_a_recompute(self):
        for place, write in OLDER_PLACES.items():
            for key in ("overall", "external", "wireless", "firewall"):
                with self.subTest(place=place, key=key):
                    workbook = self.workbook(external=6.0, wireless=1.0, firewall=3.0)
                    workbook[REPORT_CARD_MANUAL_KEY] = []
                    write(workbook, key, "Not a grade the scores give")
                    scoping = self.without("wireless")
                    card = self.recompute(workbook, scoping)
                    self.assertEqual(set(older_values(workbook, key)), {card[key]})
                    summary = build_project_risk_summary(workbook, self.scope_of(scoping))
                    self.assertEqual(summary.get(SUMMARY_KEYS[key]), card[key])

    def test_a_conflicting_older_name_is_never_taken_for_a_grade_set_by_hand(self):
        # No record of manual grades yet: the report card's grades are what the scores gave.
        for place, write in OLDER_PLACES.items():
            with self.subTest(place=place):
                workbook = self.workbook(external=6.0, firewall=1.0)
                computed = dict(workbook["report_card"])
                write(workbook, "overall", "Low")
                write(workbook, "external", "Low")
                card = self.recompute(workbook, self.scoping)
                self.assertEqual(workbook[REPORT_CARD_MANUAL_KEY], [])
                self.assertEqual(card["overall"], computed["overall"])
                self.assertEqual(card["external"], computed["external"])
                self.assertEqual(set(older_values(workbook, "overall")), {computed["overall"]})

    def test_a_grade_held_only_under_an_older_name_is_kept_as_the_workbooks_grade(self):
        # A workbook from before: no scores, no report card entry, one grade under an older name.
        workbook = {
            "report_card": {"overall": None, "overall_grade": "High", "external": None},
            "external_internal_grades": {"external": {"total": None, "grade": None, "osint": {"score": None}}},
        }
        card = self.recompute(workbook, self.scoping)
        self.assertEqual(card["overall"], "High")
        self.assertEqual(card["overall_grade"], "High")
        self.assertEqual(workbook[REPORT_CARD_MANUAL_KEY], ["overall"])
        summary = build_project_risk_summary(workbook, self.scope_of(self.scoping))
        self.assertEqual(summary.get("overall_risk"), "High")

    def test_a_grade_under_an_older_name_that_the_scores_give_follows_the_scores(self):
        workbook = self.workbook(external=6.0, firewall=1.0)
        computed = workbook["report_card"]["overall"]
        workbook["report_card"]["overall"] = None
        workbook["grades"] = {"overall": computed}
        scoping = self.without("firewall")
        card = self.recompute(workbook, scoping)
        self.assertEqual(workbook[REPORT_CARD_MANUAL_KEY], [])
        self.assertEqual(card["overall"], overall_for(workbook, scoping))
        self.assertNotEqual(card["overall"], computed)
        self.assertEqual(workbook["grades"]["overall"], card["overall"])

    def test_a_manual_grade_wins_over_an_older_name_and_can_be_handed_back(self):
        workbook = self.workbook(external=6.0, firewall=1.0)
        computed = workbook["report_card"]["overall"]
        chosen = next(label for label in score_map() if label != computed)
        other = next(label for label in score_map() if label not in (computed, chosen))
        workbook["report_card"]["overall"] = chosen
        workbook["report_card"]["overall_grade"] = other
        workbook[REPORT_CARD_MANUAL_KEY] = ["overall"]
        card = self.recompute(workbook, self.without("firewall"))
        self.assertEqual(card["overall"], chosen)
        self.assertEqual(card["overall_grade"], chosen)
        self.assertEqual(workbook[REPORT_CARD_MANUAL_KEY], ["overall"])
        # Handed back: it follows the scores, and so does the older name.
        workbook[REPORT_CARD_MANUAL_KEY] = []
        card = self.recompute(workbook, self.scoping)
        self.assertEqual(card["overall"], computed)
        self.assertEqual(card["overall_grade"], computed)

    def test_a_manual_area_grade_out_of_scope_leaves_no_older_name_behind(self):
        workbook = self.workbook(external=6.0, wireless=1.0)
        workbook["report_card"]["wireless"] = "High"
        workbook["report_card"]["wireless_grade"] = "High"
        workbook[REPORT_CARD_MANUAL_KEY] = ["wireless"]
        scoping = self.without("wireless")
        card = self.recompute(workbook, scoping)
        self.assertIsNone(card["wireless"])
        self.assertIsNone(card["wireless_grade"])
        self.assertNotIn("wireless", build_project_risk_summary(workbook, self.scope_of(scoping)))
        card = self.recompute(workbook, self.scoping)
        self.assertEqual(card["wireless"], "High")
        self.assertEqual(card["wireless_grade"], "High")

    def test_only_report_card_entries_can_be_grades_set_by_hand(self):
        workbook = self.workbook(external=6.0)
        workbook["report_card"]["overall_grade"] = "Low"
        workbook["report_card"]["grades"] = {"overall": "Low"}
        manual, recorded = manual_report_card_grades(workbook, score_map(), [self.scoping])
        self.assertFalse(recorded)
        self.assertEqual(manual, set())


class GradeAliasProjectTests(ReportCardProjectBase):
    """The same, on stored projects: the form, a save of scores, an import and the prompt for a review."""

    def older_names(self, **names):
        """Write older names for grades into the stored workbook, as an older tool left them."""

        project = Project.objects.get(pk=self.project.pk)
        workbook = project.workbook_data
        for key, value in names.items():
            workbook["report_card"][f"{key}_grade"] = value
            workbook.setdefault("grades", {})[key] = value
            workbook["report_card"].setdefault("grades", {})[f"{key}_grade"] = value
        Project.objects.filter(pk=project.pk).update(workbook_data=workbook)
        return Project.objects.get(pk=self.project.pk)

    def assert_agrees(self, project):
        """The report card, its older names, the stored risks and a report's context say one thing."""

        card = project.workbook_data["report_card"]
        scoping = normalize_project_scoping(project.scoping)
        for key, summary_key in SUMMARY_KEYS.items():
            selected = key == "overall" or scoping[key]["selected"]
            grade = card.get(key) if selected else None
            self.assertEqual(project.risks.get(summary_key), grade, key)
            self.assertEqual(set(older_values(project.workbook_data, key)) - {card.get(key)}, set(), key)
        context = ProjectSerializer(project).data
        shown = context["workbook_data"]["report_card"]
        self.assertEqual(shown["overall"], card["overall"])
        if "overall_grade" in card:
            self.assertEqual(shown["overall_grade"], card["overall"])
        self.assertEqual(context["risks"].get("overall_risk"), card["overall"])

    def test_the_stored_risks_follow_the_report_card_through_a_scope_change(self):
        project = self.score(external={"osint": 1.0}, firewall={"os": 6.0})
        before = project.workbook_data["report_card"]["overall"]
        project = self.older_names(overall=before, firewall=project.workbook_data["report_card"]["firewall"])

        project = self.rescope(q6=False, firewalls=0)
        card = project.workbook_data["report_card"]
        self.assertEqual(card["overall"], self.expected(project))
        self.assertNotEqual(card["overall"], before)
        self.assertEqual(project.risks.get("overall_risk"), card["overall"])
        self.assertNotIn("firewall", project.risks)
        self.assert_agrees(project)

        project = self.rescope()
        self.assertEqual(project.workbook_data["report_card"]["overall"], before)
        self.assert_agrees(project)

    def test_the_same_for_a_workbook_that_records_no_manual_grades_yet(self):
        project = self.score(external={"osint": 1.0}, firewall={"os": 6.0})
        before = project.workbook_data["report_card"]["overall"]
        workbook = project.workbook_data
        workbook.pop(REPORT_CARD_MANUAL_KEY)
        Project.objects.filter(pk=project.pk).update(workbook_data=workbook)
        self.older_names(overall="Low", external="High")

        project = self.rescope(q6=False, firewalls=0)
        card = project.workbook_data["report_card"]
        self.assertEqual(project.workbook_data[REPORT_CARD_MANUAL_KEY], [], "an older name is not a manual grade")
        self.assertEqual(card["overall"], self.expected(project))
        self.assertNotEqual(card["overall"], before)
        self.assert_agrees(project)

    def test_grades_do_not_come_back_when_the_scores_are_cleared(self):
        project = self.score(external={"osint": 6.0})
        grade = project.workbook_data["report_card"]["external"]
        self.older_names(overall=grade, external=grade)
        project = self.score(external={"osint": None})
        card = project.workbook_data["report_card"]
        self.assertIsNone(card["external"])
        self.assertNotIn("external", project.risks)
        # What is left of the overall grade is what the other areas give
        # (the attack paths score with no file), not the grade just cleared.
        self.assertEqual(card["overall"], self.expected(project))
        self.assertNotEqual(card["overall"], grade)
        self.assertEqual(project.risks.get("overall_risk"), card["overall"])
        self.assert_agrees(project)

    def test_a_manual_overall_grade_is_what_every_reader_gets(self):
        project = self.score(external={"osint": 1.0}, firewall={"os": 6.0})
        computed = project.workbook_data["report_card"]["overall"]
        chosen = next(label for label in score_map() if label != computed)
        self.older_names(overall=computed)
        by_hand = {"grades": {"overall": chosen}, "grades_edited": ["overall"]}
        self.assertEqual(self.post_json(by_hand).status_code, 200)
        project = Project.objects.get(pk=self.project.pk)
        self.assertEqual(project.workbook_data[REPORT_CARD_MANUAL_KEY], ["overall"])
        self.assertEqual(project.risks.get("overall_risk"), chosen)
        self.assert_agrees(project)
        project = self.rescope(q6=False, firewalls=0)
        self.assertEqual(project.risks.get("overall_risk"), chosen)
        self.assert_agrees(project)
        # Saving the scores hands every grade back to them.
        project = self.score(external={"osint": 1.0})
        self.assertEqual(project.workbook_data[REPORT_CARD_MANUAL_KEY], [])
        self.assertEqual(project.risks.get("overall_risk"), self.expected(project))
        self.assert_agrees(project)

    def test_an_imported_workbook_with_older_names_ends_with_one_grade(self):
        project = self.score(external={"osint": 6.0})
        workbook = json.loads(json.dumps(project.workbook_data))
        computed = workbook["report_card"]["overall"]
        other = next(label for label in score_map() if label != computed)
        workbook["report_card"]["overall_grade"] = other
        workbook["grades"] = {"overall": other, "external": other, "wireless": other}
        upload = SimpleUploadedFile("workbook.json", json.dumps(workbook).encode(), content_type="application/json")
        response = self.client_auth.post(
            reverse("rolodex:project_workbook", kwargs={"pk": self.project.pk}), {"workbook_file": upload}
        )
        self.assertEqual(response.status_code, 302)
        project = Project.objects.get(pk=self.project.pk)
        card = project.workbook_data["report_card"]
        self.assertEqual(card["overall"], self.expected(project))
        self.assertEqual(card["overall"], computed)
        self.assertNotIn("overall", project.workbook_data[REPORT_CARD_MANUAL_KEY])
        self.assertNotIn("external", project.workbook_data[REPORT_CARD_MANUAL_KEY])
        self.assertEqual(project.risks.get("overall_risk"), computed)
        self.assert_agrees(project)

    def test_a_tier_project_keeps_the_grades_it_holds_only_under_older_names(self):
        from ghostwriter.factories import ProjectFactory

        tier = ProjectFactory()
        self.assertFalse(tier.is_ca_model)
        tier.workbook_data = {
            "report_card": {"overall_grade": "B", "wireless_grade": "A"},
            "grades": {"external": "D"},
        }
        tier.save()
        tier = Project.objects.get(pk=tier.pk)
        self.assertNotIn(REPORT_CARD_MANUAL_KEY, tier.workbook_data)
        self.assertEqual(tier.risks.get("overall_risk"), "medium")
        self.assertEqual(tier.risks.get("wireless"), "low")
        self.assertEqual(tier.risks.get("external"), "high")
        # Once it records its manual grades, each is the report card's entry and nothing was lost.
        self.assertTrue(ensure_report_card_provenance(tier))
        tier.save()
        tier = Project.objects.get(pk=tier.pk)
        card = tier.workbook_data["report_card"]
        self.assertEqual((card["overall"], card["wireless"], card["external"]), ("B", "A", "D"))
        self.assertEqual(sorted(tier.workbook_data[REPORT_CARD_MANUAL_KEY]), ["external", "overall", "wireless"])
        self.assertEqual(tier.risks.get("overall_risk"), "medium")
        self.assertEqual(tier.risks.get("wireless"), "low")
        self.assertEqual(tier.risks.get("external"), "high")

    def test_a_save_writes_an_older_grade_into_the_report_card_only_when_it_records_the_list(self):
        from ghostwriter.factories import ProjectFactory

        tier = ProjectFactory()
        tier.workbook_data = {"report_card": {"overall_grade": "B"}, "grades": {"external": "D", "overall": "A"}}
        tier.save()
        tier = Project.objects.get(pk=tier.pk)
        # A save of something else records nothing and changes no grade.
        saved = build_workbook_entry_payload(project=tier, general={"external_start": "2027-01-04"})
        self.assertNotIn(REPORT_CARD_MANUAL_KEY, saved)
        self.assertIsNone(saved["report_card"].get("overall"))
        self.assertIsNone(saved["report_card"].get("external"))
        self.assertEqual(saved["report_card"]["overall_grade"], "B")
        self.assertEqual(saved["grades"], {"external": "D", "overall": "A"})
        # A save of grades does: the first older name read is the grade, and the rest follow it.
        saved = build_workbook_entry_payload(project=tier, grades={"wireless": "C"}, grades_edited=["wireless"])
        card = saved["report_card"]
        self.assertEqual((card["overall"], card["external"], card["wireless"]), ("B", "D", "C"))
        self.assertEqual(sorted(saved[REPORT_CARD_MANUAL_KEY]), ["external", "overall", "wireless"])
        self.assertEqual(card["overall_grade"], "B")
        self.assertEqual(saved["grades"], {"external": "D", "overall": "B"})
        tier.workbook_data = saved
        tier.save()
        risks = Project.objects.get(pk=tier.pk).risks
        self.assertEqual((risks.get("overall_risk"), risks.get("external")), ("medium", "high"))

    def test_a_review_prompt_gets_the_rating_the_project_has_now(self):
        project = self.score(external={"osint": 1.0}, firewall={"os": 6.0})
        self.assertEqual(project.risks.get("firewall"), project.workbook_data["report_card"]["firewall"])
        project = self.rescope(q6=False, firewalls=0)
        self.assertNotIn("firewall", project.risks)
        workbook = project.workbook_data
        self.assertEqual(project.build_risk_summary(workbook), project.risks)
        # The score typed for the option is set aside with the area that left: kept, and no longer a
        # current result (Part C review, CW-C01).
        retired = workbook["external_internal_grades"]["firewall"]["os"]
        self.assertEqual((retired["score"], retired["risk"]), (None, None))
        self.assertEqual(retired["out_of_scope"]["score"], 6.0)
        self.assertEqual(retired["out_of_scope"]["score_source"], "typed")
        prompt = rolodex_views._build_ai_review_prompt("firewall_rt", project, workbook, {})
        self.assertNotIn('"risk"', prompt)
        # A stale stored copy cannot bring a rating back either.
        project.risks = {"firewall": "High", "overall_risk": "High"}
        prompt = rolodex_views._build_ai_review_prompt("firewall_rt", project, workbook, {})
        self.assertNotIn('"risk"', prompt)


class ReportCostTests(TestCase):
    """A report for one project does not load the evidence the client's other projects hold."""

    def test_the_earlier_projects_are_read_without_their_evidence(self):
        from django.test.utils import CaptureQueriesContext

        from ghostwriter.rolodex.ca_report_context import prior_project_was_tier

        project = ca_project()
        earlier = ca_project()
        Project.objects.filter(pk=earlier.pk).update(
            client=project.client,
            start_date=project.start_date,
            data_artifacts={"shares_findings": [{"Path": "x" * 1000}]},
        )
        with CaptureQueriesContext(connection) as queries:
            self.assertFalse(prior_project_was_tier(project))
        read = [query["sql"] for query in queries if "rolodex_project" in query["sql"]]
        self.assertTrue(read)
        for sql in read:
            self.assertNotIn('"data_artifacts"', sql)
            self.assertNotIn('"workbook_data"', sql)


class ProvenanceHelperTests(TestCase):
    def test_provenance_is_recorded_once_and_never_rewritten(self):
        project = ca_project()
        project.workbook_data = build_workbook_entry_payload(project=project, scores={"external": {"osint": 6.0}})
        project.workbook_data.pop(REPORT_CARD_MANUAL_KEY, None)
        self.assertTrue(ensure_report_card_provenance(project))
        self.assertEqual(project.workbook_data[REPORT_CARD_MANUAL_KEY], [])
        project.workbook_data[REPORT_CARD_MANUAL_KEY] = ["overall"]
        self.assertFalse(ensure_report_card_provenance(project))
        self.assertEqual(project.workbook_data[REPORT_CARD_MANUAL_KEY], ["overall"])

    def test_a_project_with_no_report_card_is_left_alone(self):
        project = ca_project()
        project.workbook_data = {}
        self.assertFalse(ensure_report_card_provenance(project))
        self.assertEqual(project.workbook_data, {})


# ---------------------------------------------------------------------------
# CW-B02: admission to the budget under concurrency
# ---------------------------------------------------------------------------


class ConcurrentBudgetTests(TransactionTestCase):
    """Two uploads that each fit, and together do not: exactly one is stored."""

    WAIT = 20

    def setUp(self):
        self.user = MgrFactory(password=PASSWORD)
        self.project = ca_project()
        self.url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})

    def client_for(self):
        client = Client()
        self.assertTrue(client.login(username=self.user.username, password=PASSWORD))
        return client

    def test_two_attack_path_uploads_cannot_both_be_admitted_past_the_budget(self):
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

        def run(name, domain):
            try:
                data = {
                    "attack_paths_csv": csv_file(legacy_protocol_rows(2)),
                    "domain": domain,
                    "attack_paths_metric": "dc_legacy_protocols",
                }
                results[name] = self.client_for().post(self.url, data)
            except Exception as exc:  # pylint: disable=broad-except
                results[name] = exc
            finally:
                connections.close_all()

        first = threading.Thread(target=run, args=("first", "one.example.test"))
        second = threading.Thread(target=run, args=("second", "two.example.test"))
        holder["first"] = first
        with mock.patch.object(option_uploads, "MAX_PROJECT_ROWS", 3), mock.patch.object(
            Project, "rebuild_data_artifacts", paused_rebuild
        ):
            first.start()
            self.assertTrue(inside.wait(self.WAIT), "the first upload never reached its rebuild")
            second.start()
            deadline = time.monotonic() + self.WAIT
            while time.monotonic() < deadline and second.is_alive() and not AccessAfterLockTests.waiting_on_a_lock():
                time.sleep(0.05)
            waited = second.is_alive()
            release.set()
            first.join(self.WAIT)
            second.join(self.WAIT)
        for result in results.values():
            if isinstance(result, Exception):
                raise result
        self.assertTrue(waited, "the second upload did not wait for the first")
        self.assertEqual([results["first"].status_code, results["second"].status_code], [200, 413])
        stored = Project.objects.get(pk=self.project.pk).data_artifacts["ad_attack_paths"]
        self.assertEqual(list(stored), ["one.example.test"])
        self.assertEqual(option_uploads.evidence_totals({"ad_attack_paths": stored})[0], 2)
