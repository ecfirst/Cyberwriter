"""The deferred Active Directory checks D-1 to D-5 (``Docs/AD_Deferred_Checks_Spec.md``, Part B).

The files are written here as ``IAM_Audit.ps1`` writes them: tab-separated,
UTF-16 with a byte-order mark, CRLF, distinguished names in ``Domain``,
``Unknown`` for what could not be read, ``(none)`` for an empty group and
``-`` in the columns that do not apply. Every name and SID is made up.
"""

# Standard Libraries
import json
import os
import shutil
import subprocess
import tempfile
from unittest import mock, skipUnless

# Django Imports
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.serializers.json import DjangoJSONEncoder
from django.test import Client, SimpleTestCase, TestCase
from django.urls import reverse

# Ghostwriter Libraries
from ghostwriter.factories import MgrFactory, ProjectFactory
from ghostwriter.modules.linting_utils import LINTER_CONTEXT
from ghostwriter.reporting.supplemental_export import SupplementalDocumentBuilder
from ghostwriter.rolodex import ad_attack_paths_scoring as aap
from ghostwriter.rolodex import benchmark_results
from ghostwriter.rolodex.data_parsers import ATTACK_PATHS_CAP_ISSUES, build_workbook_ad_attack_paths_response
from ghostwriter.modules.custom_serializers import ProjectSerializer
from ghostwriter.rolodex.models import Project, ProjectBusyError, normalize_project_scoping
from ghostwriter.rolodex.scoring import attack_paths as attack_paths_option
from ghostwriter.rolodex.tests.test_endpoint_workbook import ENDPOINT_CSV

PASSWORD = "Synthetic-Test-Login-7"
DOMAIN = "corp.example.test"
DOMAIN_DN = "DC=corp,DC=example,DC=test"
OTHER_DN = "DC=lab,DC=example,DC=test"

D1_HEADER = ["Domain", "Member", "MemberSID", "Finding", "Severity"]
D2_HEADER = ["Forest", "dSHeuristics", "AnonymousOperations", "Finding", "Detail"]
D3_HEADER = [
    "Domain",
    "Group",
    "Member",
    "MemberType",
    "Enabled",
    "Via",
    "DaysSincePwdSet",
    "LastLogonDate",
    "Finding",
]
D4_HEADER = ["Domain", "Account", "ObjectClass", "Enabled", "InheritanceBlocked", "DaysSincePwdSet", "Finding"]
D5_HEADER = ["Source", "Domain", "Principal", "Member", "MemberType", "Enabled", "Tier0"]
TIER0_HEADER = ["Domain", "TargetType", "Target", "Principal", "Right", "AppliesTo", "Inherited"]
BACKUP_HEADER = ["Domain", "Account", "Source", "Enabled", "Flags", "DaysSincePwdSet", "LastLogonDate", "SPN"]

ALLOWED_DETAIL = (
    "The 7th character (fLDAPBlockAnonOps) is 2: anonymous LDAP operations beyond the rootDSE are allowed, "
    "limited only by object permissions (see Pre-Windows 2000 Compatible Access)"
)

D1_ROWS = [
    [DOMAIN_DN, "Authenticated Users", "S-1-5-11", "Info", "-"],
    [DOMAIN_DN, "ANONYMOUS LOGON", "S-1-5-7", "Yes", "High"],
    [OTHER_DN, "(none)", "-", "No", "-"],
]
D2_ROWS = [[DOMAIN_DN, "0000002", "Allowed", "Yes", ALLOWED_DETAIL]]
D3_ROWS = [
    [DOMAIN_DN, "Account Operators", "helpdesk01", "User", "True", "Helpdesk Staff", "120", "2026-11-02", "Yes"],
    [DOMAIN_DN, "Server Operators", "(none)", "-", "-", "-", "-", "-", "No"],
    [DOMAIN_DN, "Backup Operators", "oldbackup", "User", "False", "-", "900", "Never", "Info"],
    [DOMAIN_DN, "Print Operators", "(none)", "-", "-", "-", "-", "-", "No"],
    [
        DOMAIN_DN,
        "DnsAdmins",
        "S-1-5-21-9-9-9-1234 (S-1-5-21-9-9-9-1234)",
        "ForeignPrincipal",
        "Unknown",
        "-",
        "",
        "Never",
        "Yes",
    ],
    [DOMAIN_DN, "Schema Admins", "(none)", "-", "-", "-", "-", "-", "No"],
]
D4_ROWS = [
    [DOMAIN_DN, "former-admin", "user", "True", "True", "400", "Yes"],
    [DOMAIN_DN, "retired-admin", "user", "False", "True", "1200", "Info"],
    [DOMAIN_DN, "Old Admins", "group", "N/A", "True", "", "Yes"],
]
D5_ROWS = [
    ["Tier0ACL", DOMAIN_DN, "Helpdesk Staff (S-1-5-21-1-2-3-1105)", "helpdesk01", "User", "True", "No"],
    ["Tier0ACL", DOMAIN_DN, "Helpdesk Staff (S-1-5-21-1-2-3-1105)", "helpdesk02", "User", "False", "No"],
    ["Tier0ACL", DOMAIN_DN, "Helpdesk Staff (S-1-5-21-1-2-3-1105)", "Administrator", "User", "True", "Yes"],
    ["DCSync", DOMAIN_DN, "Sync Ops (S-1-5-21-1-2-3-1106)", "helpdesk01", "User", "True", "No"],
    ["DCSync", DOMAIN_DN, "Sync Ops (S-1-5-21-1-2-3-1106)", "syncsvc", "User", "True", "No"],
    ["DCSync", DOMAIN_DN, "Gone (S-1-5-21-1-2-3-1999)", "(not expanded: not found)", "-", "-", "-"],
    ["Tier0ACL", DOMAIN_DN, "Big Group (S-1-5-21-1-2-3-1107)", "(more than 500; not all listed)", "-", "-", "-"],
]


def script_file(header, rows, name):
    """A file as the script writes it: tab-separated UTF-16 with a byte-order mark, CRLF line ends."""

    text = "\r\n".join("\t".join(str(cell) for cell in line) for line in [header] + rows) + "\r\n"
    return SimpleUploadedFile(name, text.encode("utf-16"), content_type="text/csv")


def dict_rows(header, rows):
    return [dict(zip(header, row)) for row in rows]


DNS_CSV = "Test,Status\nSPF record,FAIL\nDMARC record,PASS\n"
REPLAY_SCRIPT = os.path.join(os.path.dirname(__file__), "js", "replay_workbook_answers.js")


def script_file_text(name, text):
    return SimpleUploadedFile(name, text.encode("utf-8"), content_type="text/csv")


def replay_on_the_page(context, answers):
    """What the page's Grades dialog shows as drawn from ``context`` and after each answer, by its own functions."""

    payload = {
        "risk_score_map": context["risk_score_map_json"],
        "scoping": context["project_scoping_json"],
        "workbook": context["workbook_data_json"],
        "answers": answers,
    }
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "replay.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, cls=DjangoJSONEncoder)
        result = subprocess.run(["node", REPLAY_SCRIPT, path], capture_output=True, text=True, timeout=60, check=False)
    if result.returncode:
        raise AssertionError(f"the replay failed: {result.stderr[-2000:]}")
    return json.loads(result.stdout)


class DeferredScorerTests(SimpleTestCase):
    """Each scoring row of the spec's table (confirmed by Ben, 2026-12-21)."""

    def test_pre_windows_2000_access(self):
        score = aap.score_pre_win2000_access
        authenticated = dict_rows(D1_HEADER, [D1_ROWS[0]])
        self.assertEqual(score([]), 1)
        self.assertEqual(score(authenticated), 1)
        self.assertEqual(score(dict_rows(D1_HEADER, D1_ROWS[:2])), 6)
        self.assertEqual(score(dict_rows(D1_HEADER, [[DOMAIN_DN, "-", "-", "Unknown", "-"]])), None)
        self.assertEqual(score(dict_rows(D1_HEADER, [[DOMAIN_DN, "(none)", "-", "No", "-"]])), 1)
        self.assertEqual(aap.count_pre_win2000_access(dict_rows(D1_HEADER, D1_ROWS)), 1)
        unknown = dict_rows(D1_HEADER, [[DOMAIN_DN, "-", "-", "Unknown", "-"], D1_ROWS[0]])
        self.assertEqual(aap.unknown_pre_win2000_access(unknown), 1)

    def test_ds_heuristics_pairs_with_the_domains_pre_windows_2000_file(self):
        score = aap.score_ds_heuristics
        allowed = dict_rows(D2_HEADER, D2_ROWS)
        blocked = dict_rows(D2_HEADER, [[DOMAIN_DN, "(not set)", "Blocked (default)", "No", "Limited to the rootDSE"]])
        unread = dict_rows(D2_HEADER, [[DOMAIN_DN, "-", "Unknown", "Unknown", "The server is not operational"]])
        # An empty file observes nothing (review CW-AD-01).
        self.assertEqual(score([]), None)
        self.assertEqual(score(blocked), 1)
        self.assertEqual(score(allowed), 5)
        self.assertEqual(score(allowed, dict_rows(D1_HEADER, [D1_ROWS[0]])), 5)
        self.assertEqual(score(allowed, dict_rows(D1_HEADER, D1_ROWS)), 6)
        self.assertEqual(score(unread), None)
        self.assertEqual((aap.count_ds_heuristics(allowed), aap.count_ds_heuristics(blocked)), (1, 0))
        self.assertEqual((aap.unknown_ds_heuristics(unread), aap.unknown_ds_heuristics(allowed)), (1, 0))

    def test_ds_heuristics_is_one_coherent_observation_or_nothing(self):
        allowed, blocked = D2_ROWS[0], [DOMAIN_DN, "(not set)", "Blocked (default)", "No", "Limited to the rootDSE"]
        cases = {
            "allowed and blocked": [allowed, blocked],
            "the same row twice": [allowed, allowed],
            "two forests": [allowed, [OTHER_DN] + blocked[1:]],
            "allowed with No": [[DOMAIN_DN, "0000002", "Allowed", "No", "x"]],
            "blocked with Yes": [[DOMAIN_DN, "(not set)", "Blocked (default)", "Yes", "x"]],
            "unknown with No": [[DOMAIN_DN, "-", "Unknown", "No", "x"]],
        }
        for case, rows in cases.items():
            with self.subTest(case=case):
                rows = dict_rows(D2_HEADER, rows)
                self.assertIsNone(aap.score_ds_heuristics(rows, dict_rows(D1_HEADER, D1_ROWS)))
                self.assertEqual(aap.count_ds_heuristics(rows), 0)
                self.assertEqual(aap.unknown_ds_heuristics(rows), len(rows))
                self.assertIsNotNone(aap.ds_heuristics_rows_error(rows))
        self.assertIsNotNone(aap.ds_heuristics_rows_error([]))
        self.assertIsNone(aap.ds_heuristics_rows_error(dict_rows(D2_HEADER, [allowed])))
        # The message names no cell value.
        self.assertNotIn("0000002", aap.ds_heuristics_rows_error(dict_rows(D2_HEADER, [allowed, blocked])))

    def test_pre_windows_2000_finding_and_severity_must_agree(self):
        self.assertIsNone(aap.pre_win2000_access_rows_error(dict_rows(D1_HEADER, D1_ROWS)))
        for row in (
            [DOMAIN_DN, "ANONYMOUS LOGON", "S-1-5-7", "Yes", "-"],
            [DOMAIN_DN, "x", "S-1-5-11", "Info", "High"],
        ):
            with self.subTest(row=row):
                self.assertIn("Row 2", aap.pre_win2000_access_rows_error(dict_rows(D1_HEADER, [row])))

    def test_operator_group_members(self):
        def row(group, enabled="True", finding="Yes", member="member1"):
            return dict(zip(D3_HEADER, [DOMAIN_DN, group, member, "User", enabled, "-", "1", "Never", finding]))

        score = aap.score_operator_group_members
        empty = [row(group, "-", "No", "(none)") for group in ("Account Operators", "Schema Admins")]
        self.assertEqual(score([]), 1)
        self.assertEqual(score(empty), 1)
        self.assertEqual(score([row("Print Operators")]), 3)
        self.assertEqual(score([row("Server Operators")]), 3)
        self.assertEqual(score([row("Account Operators")]), 4)
        self.assertEqual(score([row("Backup Operators")]), 4)
        self.assertEqual(score([row("DnsAdmins")]), 4)
        # A disabled member counts nowhere but in Schema Admins.
        self.assertEqual(score([row("Account Operators", "False", "Info")]), 1)
        self.assertEqual(score([row("Schema Admins", "False", "Info")]), 5)
        # A foreign principal's state cannot be read: the script writes Yes.
        self.assertEqual(score([row("DnsAdmins", "Unknown", "Yes", "S-1-5-21-9-9-9-1234")]), 4)
        self.assertEqual(score([row("Account Operators", "-", "Unknown", "-")]), None)
        rows = dict_rows(D3_HEADER, D3_ROWS)
        self.assertEqual(score(rows), 4)
        self.assertEqual(aap.count_operator_group_members(rows), 2)
        self.assertEqual(aap.count_operator_group_members(rows + [row("Schema Admins", "False", "Info")]), 3)
        self.assertEqual(aap.unknown_operator_group_members(rows + [row("Account Operators", "-", "Unknown")]), 1)

    def test_orphaned_admin_count(self):
        rows = dict_rows(D4_HEADER, D4_ROWS)
        self.assertEqual(aap.score_orphaned_admin_count([]), 1)
        self.assertEqual(aap.score_orphaned_admin_count(rows), 3)
        self.assertEqual(aap.score_orphaned_admin_count([rows[1]]), 1)
        unread = dict_rows(D4_HEADER, [[DOMAIN_DN, "-", "-", "-", "-", "-", "Unknown"]])
        self.assertEqual(aap.score_orphaned_admin_count(unread), None)
        self.assertEqual((aap.count_orphaned_admin_count(rows), aap.unknown_orphaned_admin_count(unread)), (2, 1))

    def test_acl_principal_members_are_counted_never_scored(self):
        counts = aap.acl_principal_member_counts(dict_rows(D5_HEADER, D5_ROWS))
        self.assertEqual(
            counts,
            {
                "acl_principal_members": 2,
                "acl_principal_members_dcsync": 2,
                "acl_principal_members_tier0": 1,
                "acl_principal_members_truncated": True,
            },
        )
        self.assertEqual(aap.unknown_acl_principal_members(dict_rows(D5_HEADER, D5_ROWS)), 2)
        self.assertEqual(set(aap.acl_principal_member_counts(None).values()), {None})

    def test_acl_principal_members_without_readable_evidence_are_not_zero(self):
        placeholders = dict_rows(D5_HEADER, D5_ROWS[5:])
        counts = aap.acl_principal_member_counts(placeholders)
        self.assertEqual([counts[key] for key in aap.ACL_PRINCIPAL_COUNT_KEYS], [None, None, None])
        self.assertTrue(counts["acl_principal_members_truncated"])
        # An empty file, or a group that expanded to nobody, is a readable zero.
        self.assertEqual(aap.acl_principal_member_counts([])["acl_principal_members"], 0)
        empty_group = [["DCSync", DOMAIN_DN, "Sync Ops (S-1-5-21-1-2-3-1106)", "(none)", "-", "-", "-"]]
        self.assertEqual(
            aap.acl_principal_member_counts(dict_rows(D5_HEADER, empty_group))["acl_principal_members"], 0
        )
        # A member that does not say whether it is enabled or tier 0 is unknown, never counted.
        undecided = [
            ["Tier0ACL", DOMAIN_DN, "Helpdesk Staff (S-1-5-21-1-2-3-1105)", "helpdesk03", "User", "Unknown", "No"],
            ["Tier0ACL", DOMAIN_DN, "Helpdesk Staff (S-1-5-21-1-2-3-1105)", "helpdesk04", "User", "True", "-"],
        ]
        rows = dict_rows(D5_HEADER, D5_ROWS[:5] + undecided)
        self.assertEqual(aap.acl_principal_member_counts(rows)["acl_principal_members"], 2)
        self.assertEqual(aap.unknown_acl_principal_members(rows), 2)
        self.assertEqual(
            aap.acl_principal_member_counts(dict_rows(D5_HEADER, undecided))["acl_principal_members"], None
        )

    def test_report_states_and_how_a_count_is_written(self):
        states = aap.deferred_report_states(
            {
                "pre_win2000_access": dict_rows(D1_HEADER, D1_ROWS[:2]),
                "ds_heuristics": dict_rows(D2_HEADER, D2_ROWS + D2_ROWS),
                "operator_group_members": dict_rows(D3_HEADER, D3_ROWS),
                "acl_principal_members": dict_rows(D5_HEADER, D5_ROWS),
            },
            {
                "operator_group_members_run_status": "2 (incomplete)",
                "orphaned_admin_count_run_status": "Skipped (AAD)",
            },
        )
        self.assertEqual(
            states,
            {
                "pre_win2000_access_state": "complete",
                "ds_heuristics_state": "not read",
                "operator_group_members_state": "incomplete",
                "orphaned_admin_count_state": "skipped",
                "acl_principal_members_state": "incomplete",
            },
        )
        self.assertEqual(aap.deferred_report_states(None)["pre_win2000_access_state"], "not assessed")
        # A run status from a log that may not be the files' run never makes a file complete.
        unknown_rows = dict_rows(D1_HEADER, [[DOMAIN_DN, "-", "-", "Unknown", "-"], D1_ROWS[0]])
        self.assertEqual(
            aap.deferred_report_states({"pre_win2000_access": unknown_rows}, {"pre_win2000_access_run_status": "1"})[
                "pre_win2000_access_state"
            ],
            "incomplete",
        )
        text = aap.deferred_count_text
        self.assertEqual(
            [text(3, "complete"), text(3, "incomplete"), text(None, "not read"), text(0, "skipped"), text(None, None)],
            ["3", "at least 3", "not read", "skipped", "not assessed"],
        )

        self.assertNotIn("acl_principal_members", aap.ATTACK_PATHS_METRIC_KEYS)
        self.assertIn("acl_principal_members", aap.ATTACK_PATHS_CONTEXT_KEYS)

    def test_tier0_operator_rows_follow_the_operator_group_file(self):
        def tier0(right="GenericAll", applies="-", sid="S-1-5-32-548"):
            return dict(
                zip(
                    TIER0_HEADER,
                    [
                        DOMAIN_DN,
                        "AdminSDHolder",
                        "AdminSDHolder",
                        f"Account Operators ({sid})",
                        right,
                        applies,
                        "False",
                    ],
                )
            )

        def operators(group, enabled="True", finding="Yes"):
            return [dict(zip(D3_HEADER, [DOMAIN_DN, group, "member1", "User", enabled, "-", "1", "Never", finding]))]

        score = aap.score_tier0_acl_exposure
        self.assertEqual(score([tier0()]), 2)
        self.assertEqual(score([tier0()], []), 2)
        self.assertEqual(score([tier0()], operators("Account Operators", "False", "Info")), 2)
        self.assertEqual(score([tier0()], operators("Print Operators")), 2)
        self.assertEqual(score([tier0()], operators("Account Operators")), 6)
        self.assertEqual(score([tier0("WriteProperty", "gPLink")], operators("Account Operators")), 5)
        self.assertEqual(score([tier0("CreateChild")], operators("Account Operators")), 4)
        self.assertEqual(score([tier0(sid="S-1-5-32-551")], operators("Backup Operators")), 6)

    def test_a_member_in_both_backup_files_does_not_raise_the_aggregate_twice(self):
        artifacts = {
            DOMAIN: {
                "backup_account_risks": dict_rows(
                    BACKUP_HEADER,
                    [
                        [
                            DOMAIN_DN,
                            "CN=svc-bkp,OU=Svc,DC=corp",
                            "BackupOperators",
                            "True",
                            "BackupOperator; Kerberoastable",
                            "100",
                            "Never",
                            "MSSQLSvc/x",
                        ]
                    ],
                ),
                "operator_group_members": dict_rows(
                    D3_HEADER, [[DOMAIN_DN, "Backup Operators", "svc-bkp", "User", "True", "-", "100", "Never", "Yes"]]
                ),
            }
        }
        result = aap.score_attack_paths_domain(artifacts, {"domain": DOMAIN}, None)
        self.assertEqual(result["metric_scores"]["backup_account_risks"], 5)
        self.assertEqual(result["metric_scores"]["operator_group_members"], 4)
        self.assertEqual(result["aggregate"], 5.0)

    def test_without_the_new_files_nothing_changes(self):
        artifacts = {DOMAIN: {"dcsync_rights": []}}
        result = aap.score_attack_paths_domain(artifacts, {"domain": DOMAIN}, None)
        for metric in ("pre_win2000_access", "ds_heuristics", "operator_group_members", "orphaned_admin_count"):
            self.assertIsNone(result["metric_scores"][metric], metric)
        self.assertEqual(result["metric_scores"]["dcsync_rights"], 1)
        self.assertEqual(result["metric_scores"]["tier0_acl_exposure"], 1)

    def test_the_option_lists_them_as_not_assessed_and_its_rules_are_versioned(self):
        area = {"domains": [{"domain": DOMAIN}]}
        artifacts = {"ad_attack_paths": {DOMAIN: {"dcsync_rights": []}}}
        result = attack_paths_option.score(area, artifacts, {})
        for metric in ("pre_win2000_access", "ds_heuristics", "operator_group_members", "orphaned_admin_count"):
            self.assertIn(metric, result.not_assessed)
        self.assertEqual(result.extra["rule_version"], "code-2")


class RunStatusTests(SimpleTestCase):
    LOG = (
        "Domain: corp.example.test\r\n\r\nAttack Path Counts:\r\nKerberoastable :\t3\r\nPreWin2000Access :\t1\r\n"
        "AnonymousDsHeuristics :\tUnknown\r\nOperatorGroupMembers :\t2 (incomplete)\r\nOrphanedAdminCount :\t0\r\n"
        "AclPrincipalMembers :\tSkipped (Azure AD)\r\n\r\n\r\nEntra Identity Baseline Counts:\r\nFoo :\t9\r\n"
    )

    def test_each_check_reads_its_status_as_text(self):
        self.assertEqual(
            aap.deferred_check_run_statuses(self.LOG),
            {
                "pre_win2000_access_run_status": "1",
                "ds_heuristics_run_status": "Unknown",
                "operator_group_members_run_status": "2 (incomplete)",
                "orphaned_admin_count_run_status": "0",
                "acl_principal_members_run_status": "Skipped (Azure AD)",
            },
        )

    def test_an_older_log_says_not_run_and_no_log_says_nothing(self):
        older = "Attack Path Counts:\r\nKerberoastable :\t3\r\nSqlSvcTier0 :\t0\r\n"
        self.assertEqual(set(aap.deferred_check_run_statuses(older).values()), {"Not Run"})
        self.assertEqual(set(aap.deferred_check_run_statuses("no section here").values()), {"Not Run"})
        self.assertEqual(set(aap.deferred_check_run_statuses(None).values()), {None})
        self.assertEqual(set(aap.deferred_check_run_statuses("").values()), {None})


class DeferredUploadCase(TestCase):
    """The five files through the project page, the rebuild, the report and the export."""

    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.http = Client()
        self.assertTrue(self.http.login(username=self.user.username, password=PASSWORD))
        self.project = ProjectFactory()
        self.url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})

    def upload(self, metric, header, rows, domain=DOMAIN):
        upload = script_file(header, rows, f"Example_AD_{metric}.csv")
        return self.http.post(self.url, {"attack_paths_csv": upload, "domain": domain, "attack_paths_metric": metric})

    def upload_all(self):
        for metric, header, rows in (
            ("pre_win2000_access", D1_HEADER, D1_ROWS),
            ("ds_heuristics", D2_HEADER, D2_ROWS),
            ("operator_group_members", D3_HEADER, D3_ROWS),
            ("orphaned_admin_count", D4_HEADER, D4_ROWS),
            ("acl_principal_members", D5_HEADER, D5_ROWS),
        ):
            response = self.upload(metric, header, rows)
            self.assertEqual(response.status_code, 200, (metric, response.content[:300]))

    def domain_entry(self, domain=DOMAIN):
        self.project.refresh_from_db()
        entries = self.project.workbook_data["ad_attack_paths"]["domains"]
        return next(entry for entry in entries if entry["domain"] == domain)

    def grade(self):
        self.project.refresh_from_db()
        return self.project.workbook_data["external_internal_grades"]["iam"]["ad_attack_paths"]


class DeferredUploadTests(DeferredUploadCase):
    """The five files through the project page, the rebuild, the report and the export."""

    def test_the_five_files_are_read_counted_scored_and_planned(self):
        self.upload_all()
        entry = self.domain_entry()
        self.assertEqual(
            [
                entry[key]
                for key in ("pre_win2000_access", "ds_heuristics", "operator_group_members", "orphaned_admin_count")
            ],
            [1, 1, 2, 2],
        )
        self.assertNotIn("acl_principal_members_score_override", entry)
        self.assertEqual(
            (
                entry["acl_principal_members"],
                entry["acl_principal_members_dcsync"],
                entry["acl_principal_members_tier0"],
            ),
            (2, 2, 1),
        )
        self.assertEqual(entry["acl_principal_members_unknown"], 2)
        # D-1 keeps only this domain's rows.
        stored = self.project.data_artifacts["ad_attack_paths"][DOMAIN]
        self.assertEqual(len(stored["pre_win2000_access"]), 2)
        scores = self.grade()["metric_scores"]
        self.assertEqual(
            [
                scores[key]
                for key in ("pre_win2000_access", "ds_heuristics", "operator_group_members", "orphaned_admin_count")
            ],
            [6, 6, 4, 3],
        )
        self.assertEqual(self.grade()["score"], 6.0)
        cap = self.project.cap["ad_attack_paths"]["ad_attack_paths_cap_map"][DOMAIN]
        for metric in (
            "pre_win2000_access",
            "ds_heuristics",
            "operator_group_members",
            "orphaned_admin_count",
            "acl_principal_members",
        ):
            self.assertIn(ATTACK_PATHS_CAP_ISSUES[metric], cap, metric)
        responses = self.project.data_responses["ad_attack_paths"]
        self.assertEqual(responses["pre_win2000_access_risk_string"], "High")
        report = build_workbook_ad_attack_paths_response(self.project.workbook_data)
        self.assertEqual(report["total_acl_principal_members_count"], 2)
        # Two principals could not be expanded and a group was capped: the count is a lower bound.
        self.assertEqual(report["acl_principal_members_dcsync_count_str"], "at least 2")
        self.assertEqual(report["total_operator_group_members_count"], 2)

    def test_the_export_writes_each_file_under_its_appendix_c_name(self):
        self.upload_all()
        self.project.refresh_from_db()
        names = [name for name, _content in SupplementalDocumentBuilder(self.project).build()]
        for label in (
            "Pre-Windows 2000 Access",
            "dSHeuristics",
            "Operator Group Members",
            "Orphaned adminCount",
            "ACL Principal Members",
        ):
            self.assertTrue(any(name.endswith(f"AAP - {label}.xlsx") for name in names), label)

    def test_a_word_the_script_does_not_write_refuses_the_file(self):
        rows = [[DOMAIN_DN, "Enterprise Admins", "someone", "User", "True", "-", "1", "Never", "Yes"]]
        response = self.upload("operator_group_members", D3_HEADER, rows)
        self.assertEqual(response.status_code, 400)
        self.project.refresh_from_db()
        self.assertNotIn("ad_attack_paths", self.project.data_artifacts or {})

    def test_another_domains_rows_only_are_refused_and_the_forest_file_is_kept_under_any_domain(self):
        response = self.upload(
            "orphaned_admin_count", D4_HEADER, [[OTHER_DN, "x", "user", "True", "True", "1", "Yes"]]
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("lab.example.test", response.json()["error"])
        response = self.upload("ds_heuristics", D2_HEADER, D2_ROWS, domain="lab.example.test")
        self.assertEqual(response.status_code, 200, response.content[:300])
        self.assertEqual(self.domain_entry("lab.example.test")["ds_heuristics"], 1)

    def test_tier0_operator_rows_change_once_the_operator_file_shows_an_enabled_member(self):
        tier0 = [
            [
                DOMAIN_DN,
                "AdminSDHolder",
                "AdminSDHolder",
                "Account Operators (S-1-5-32-548)",
                "WriteDacl",
                "-",
                "False",
            ]
        ]
        self.assertEqual(self.upload("tier0_acl_exposure", TIER0_HEADER, tier0).status_code, 200)
        self.assertEqual(self.grade()["metric_scores"]["tier0_acl_exposure"], 2)
        self.assertEqual(self.upload("operator_group_members", D3_HEADER, D3_ROWS).status_code, 200)
        self.assertEqual(self.grade()["metric_scores"]["tier0_acl_exposure"], 6)

    def test_the_audit_log_status_is_shown_beside_each_check(self):
        self.upload_all()
        log = SimpleUploadedFile("Example_AD.log", RunStatusTests.LOG.encode("utf-16"))
        response = self.http.post(self.url, {"ad_log": log, "domain": DOMAIN})
        self.assertEqual(response.status_code, 200, response.content[:300])
        entry = self.domain_entry()
        self.assertEqual(entry["operator_group_members_run_status"], "2 (incomplete)")
        self.assertEqual(entry["acl_principal_members_run_status"], "Skipped (Azure AD)")
        # A run-wide value is never the domain's count.
        self.assertEqual(entry["operator_group_members"], 2)
        page = self.http.get(reverse("rolodex:project_detail", kwargs={"pk": self.project.pk}))
        extra = page.context["attack_paths_extra_json"]
        flags = {metric["key"]: metric["run_status"] for metric in extra["metrics"]}
        self.assertTrue(flags["operator_group_members"])
        self.assertFalse(flags["dcsync_rights"])
        self.assertIn(
            {"key": "acl_principal_members", "run_status": True},
            [{"key": item["key"], "run_status": item["run_status"]} for item in extra["context"]],
        )

    def test_a_forest_file_that_is_not_one_observation_is_refused_and_the_earlier_one_stays(self):
        self.assertEqual(self.upload("ds_heuristics", D2_HEADER, D2_ROWS).status_code, 200)
        blocked = [DOMAIN_DN, "(not set)", "Blocked (default)", "No", "Limited to the rootDSE"]
        for case, rows in {
            "header only": [],
            "two answers": [D2_ROWS[0], blocked],
            "two forests": [D2_ROWS[0], [OTHER_DN] + blocked[1:]],
            "answer and finding disagree": [[DOMAIN_DN, "0000002", "Allowed", "No", "x"]],
        }.items():
            with self.subTest(case=case):
                response = self.upload("ds_heuristics", D2_HEADER, rows)
                self.assertEqual(response.status_code, 400, response.content[:200])
                self.project.refresh_from_db()
                stored = self.project.data_artifacts["ad_attack_paths"][DOMAIN]["ds_heuristics"]
                self.assertEqual([row["AnonymousOperations"] for row in stored], ["Allowed"])
        response = self.upload(
            "pre_win2000_access", D1_HEADER, [[DOMAIN_DN, "ANONYMOUS LOGON", "S-1-5-7", "Yes", "-"]]
        )
        self.assertEqual(response.status_code, 400)

    def test_report_counts_say_what_they_rest_on_across_domains(self):
        self.upload_all()
        self.assertEqual(
            self.upload("orphaned_admin_count", D4_HEADER, D4_ROWS, domain="lab.example.test").status_code, 400
        )
        lab_rows = [[OTHER_DN, "former-admin", "user", "True", "True", "400", "Yes"]]
        self.assertEqual(
            self.upload("orphaned_admin_count", D4_HEADER, lab_rows, domain="lab.example.test").status_code, 200
        )
        self.project.refresh_from_db()
        report = build_workbook_ad_attack_paths_response(self.project.workbook_data)
        domains = [entry["domain"] for entry in self.project.workbook_data["ad_attack_paths"]["domains"]]
        self.assertEqual(domains, [DOMAIN, "lab.example.test"])
        self.assertEqual(report["pre_win2000_access_count_str"], "1/not assessed")
        self.assertEqual(report["pre_win2000_access_state_str"], "complete/not assessed")
        self.assertEqual(report["total_pre_win2000_access_count"], 1)
        self.assertEqual(report["total_pre_win2000_access_count_str"], "at least 1")
        self.assertFalse(report["pre_win2000_access_total_complete"])
        self.assertEqual(report["orphaned_admin_count_count_str"], "2/1")
        self.assertEqual(report["total_orphaned_admin_count_count_str"], "3")
        self.assertTrue(report["orphaned_admin_count_total_complete"])
        # Two principals could not be expanded and a group was capped: a lower bound.
        self.assertEqual(report["acl_principal_members_count_str"], "at least 2/not assessed")
        self.assertEqual(report["acl_principal_members_dcsync_count_str"], "at least 2/not assessed")

    def test_a_count_kept_from_an_earlier_rule_follows_the_rows_on_the_next_rebuild(self):
        self.upload_all()
        self.project.refresh_from_db()
        # As stored under the earlier rule: two contradictory rows, counted as allowed.
        artifacts = dict(self.project.data_artifacts)
        artifacts["ad_attack_paths"][DOMAIN]["ds_heuristics"] = dict_rows(
            D2_HEADER, [D2_ROWS[0], [DOMAIN_DN, "(not set)", "Blocked (default)", "No", "x"]]
        )
        workbook = dict(self.project.workbook_data)
        workbook["ad_attack_paths"]["domains"][0]["ds_heuristics"] = 1
        self.project.data_artifacts = artifacts
        self.project.workbook_data = workbook
        self.project.rebuild_data_artifacts()
        self.project.save()
        entry = self.domain_entry()
        self.assertEqual((entry["ds_heuristics"], entry["ds_heuristics_state"]), (0, "not read"))
        self.assertIsNone(self.grade()["metric_scores"]["ds_heuristics"])
        cap = self.project.cap["ad_attack_paths"]["ad_attack_paths_cap_map"][DOMAIN]
        self.assertNotIn(ATTACK_PATHS_CAP_ISSUES["ds_heuristics"], cap)
        report = build_workbook_ad_attack_paths_response(self.project.workbook_data)
        self.assertEqual(report["ds_heuristics_count_str"], "not read")

    def test_removing_a_file_takes_its_counts_away(self):
        self.upload_all()
        payload = {"remove_attack_paths_metric": {"domain": DOMAIN, "metric": "acl_principal_members"}}
        response = self.http.post(self.url, json.dumps(payload), content_type="application/json")
        self.assertEqual(response.status_code, 200, response.content[:300])
        self.assertIsNone(self.domain_entry()["acl_principal_members"])


class CapSeedTests(TestCase):
    """A database that holds any general CAP mapping reads only its own rows, so the five need theirs."""

    KEYS = (
        "pre_win2000_access",
        "ds_heuristics",
        "operator_group_members",
        "orphaned_admin_count",
        "acl_principal_members",
    )

    def test_the_seed_rows_are_the_entries_the_code_raises(self):
        from ghostwriter.rolodex.migrations import _ad_deferred_cap_rows as seed

        self.assertEqual(
            seed.ROWS,
            [
                {
                    "issue_text": aap.ATTACK_PATHS_NEW_CAP_ENTRIES[key]["issue"],
                    "recommendation_text": aap.ATTACK_PATHS_NEW_CAP_ENTRIES[key]["recommendation"],
                    "score": aap.ATTACK_PATHS_NEW_CAP_ENTRIES[key]["score"],
                    "short_action": aap.ATTACK_PATHS_NEW_CAP_ENTRIES[key]["short_action"],
                }
                for key in self.KEYS
            ],
        )

    def test_the_migration_adds_them_beside_existing_rows_and_keeps_an_edited_one(self):
        import importlib

        from django.apps import apps as django_apps

        from ghostwriter.rolodex.data_parsers import load_general_cap_map
        from ghostwriter.rolodex.models import GeneralCapMapping

        migration = importlib.import_module("ghostwriter.rolodex.migrations.0119_ad_deferred_checks_cap_mappings")
        GeneralCapMapping.objects.create(issue_text="An older issue", recommendation_text="Old text", score=3)
        edited = aap.ATTACK_PATHS_NEW_CAP_ENTRIES["orphaned_admin_count"]["issue"]
        GeneralCapMapping.objects.create(issue_text=edited, recommendation_text="The assessor's own text", score=4)
        self.assertNotIn(aap.ATTACK_PATHS_NEW_CAP_ENTRIES["ds_heuristics"]["issue"], load_general_cap_map())
        migration.seed_general_caps(django_apps, None)
        migration.seed_general_caps(django_apps, None)
        loaded = load_general_cap_map()
        for key in self.KEYS:
            self.assertIn(aap.ATTACK_PATHS_NEW_CAP_ENTRIES[key]["issue"], loaded, key)
        self.assertEqual(loaded[edited]["recommendation"], "The assessor's own text")
        self.assertEqual(
            GeneralCapMapping.objects.filter(issue_text=edited).get().short_action,
            aap.ATTACK_PATHS_NEW_CAP_ENTRIES["orphaned_admin_count"]["short_action"],
        )
        self.assertEqual(GeneralCapMapping.objects.count(), 6)


class StoredPreWin2000CoherenceTests(SimpleTestCase):
    """A D-1 row the upload would refuse says nothing when it was stored before the rule (review CW-AD-03)."""

    EVERYONE_DASH = [DOMAIN_DN, "Everyone", "S-1-1-0", "Yes", "-"]
    INFO_HIGH = [DOMAIN_DN, "Authenticated Users", "S-1-5-11", "Info", "High"]
    VALID_YES = [DOMAIN_DN, "ANONYMOUS LOGON", "S-1-5-7", "Yes", "High"]
    VALID_INFO = [DOMAIN_DN, "Authenticated Users", "S-1-5-11", "Info", "-"]

    def rows(self, *rows):
        return dict_rows(D1_HEADER, list(rows))

    def test_an_incoherent_row_is_no_finding_and_raises_nothing(self):
        for row in (self.EVERYONE_DASH, self.INFO_HIGH):
            with self.subTest(row=row):
                rows = self.rows(row)
                self.assertIsNone(aap.score_pre_win2000_access(rows))
                self.assertEqual((aap.count_pre_win2000_access(rows), aap.unknown_pre_win2000_access(rows)), (0, 1))
                self.assertEqual(aap.score_ds_heuristics(dict_rows(D2_HEADER, D2_ROWS), rows), 5)
                states = aap.deferred_report_states({"pre_win2000_access": rows})
                self.assertEqual(states["pre_win2000_access_state"], "not read")

    def test_valid_rows_keep_their_meaning_beside_an_incoherent_one(self):
        mixed = self.rows(self.VALID_YES, self.EVERYONE_DASH)
        self.assertEqual(aap.score_pre_win2000_access(mixed), 6)
        self.assertEqual((aap.count_pre_win2000_access(mixed), aap.unknown_pre_win2000_access(mixed)), (1, 1))
        self.assertEqual(aap.score_ds_heuristics(dict_rows(D2_HEADER, D2_ROWS), mixed), 6)
        self.assertEqual(
            aap.deferred_report_states({"pre_win2000_access": mixed})["pre_win2000_access_state"], "incomplete"
        )
        clear = self.rows(self.VALID_INFO, self.INFO_HIGH)
        self.assertEqual(aap.score_pre_win2000_access(clear), 1)
        self.assertEqual(
            aap.deferred_report_states({"pre_win2000_access": clear})["pre_win2000_access_state"], "incomplete"
        )
        self.assertEqual(aap.score_pre_win2000_access(self.rows(self.VALID_INFO)), 1)

    def test_upload_and_scoring_use_the_same_rule(self):
        for row in (self.EVERYONE_DASH, self.INFO_HIGH, self.VALID_YES, self.VALID_INFO):
            with self.subTest(row=row):
                refused = aap.pre_win2000_access_rows_error(self.rows(row)) is not None
                self.assertEqual(refused, not aap.pre_win2000_row_coherent(dict(zip(D1_HEADER, row))))


class UnverifiedStateTests(SimpleTestCase):
    def test_a_count_without_a_state_or_a_state_without_a_count_is_not_verified(self):
        state = aap.deferred_report_state
        self.assertEqual(state(0, None), "not verified")
        self.assertEqual(state(3, ""), "not verified")
        self.assertEqual(state(None, "complete"), "not verified")
        self.assertEqual(state(None, "incomplete"), "not verified")
        self.assertEqual(state(None, None), "not assessed")
        self.assertEqual(state(2, "complete"), "complete")
        self.assertEqual(aap.deferred_count_text(0, None), "not verified")

    def test_a_legacy_workbook_entry_is_not_reported_as_complete(self):
        workbook = {
            "ad_attack_paths": {
                "domains": [
                    {
                        "domain": DOMAIN,
                        "acl_principal_members": 0,
                        "acl_principal_members_unknown": 1,
                        "ds_heuristics": 1,
                    }
                ]
            }
        }
        report = build_workbook_ad_attack_paths_response(workbook)
        self.assertEqual(report["acl_principal_members_count_str"], "not verified")
        self.assertEqual(report["acl_principal_members_state_str"], "not verified")
        self.assertFalse(report["acl_principal_members_total_complete"])
        self.assertEqual(report["total_acl_principal_members_count_str"], "not assessed")
        self.assertEqual(report["ds_heuristics_count_str"], "not verified")


class ProjectionFreshnessTests(DeferredUploadCase):
    """Values worked out by earlier rules are worked out again before a report reads them (review CW-AD-02)."""

    def as_before_the_upgrade(self):
        """The project as the previous version left it: D-5 unreadable, unqualified zeroes, no projection mark."""

        self.upload_all()
        self.project.refresh_from_db()
        artifacts = dict(self.project.data_artifacts)
        artifacts.pop(aap.AAP_PROJECTION_KEY)
        artifacts["ad_attack_paths"][DOMAIN]["acl_principal_members"] = dict_rows(D5_HEADER, D5_ROWS[5:6])
        workbook = json.loads(json.dumps(self.project.workbook_data))
        entry = workbook["ad_attack_paths"]["domains"][0]
        for key in list(entry):
            if key.endswith("_state"):
                entry.pop(key)
        entry["acl_principal_members"] = 0
        responses = json.loads(json.dumps(self.project.data_responses))
        section = responses["ad_attack_paths"]
        for key in list(section):
            if "_state" in key or "_total_complete" in key or key.startswith("total_") and key.endswith("_count_str"):
                section.pop(key)
        section["acl_principal_members_count_str"] = "0"
        section["total_acl_principal_members_count"] = 0
        Project.objects.filter(pk=self.project.pk).update(
            data_artifacts=artifacts, workbook_data=workbook, data_responses=responses
        )
        project = Project.objects.get(pk=self.project.pk)
        self.assertFalse(aap.attack_paths_projection_current(project))
        return project

    def test_the_report_reads_values_worked_out_again_without_a_save(self):
        project = self.as_before_the_upgrade()
        data = ProjectSerializer(project).data
        section = data["data_responses"]["ad_attack_paths"]
        self.assertEqual(section["acl_principal_members_count_str"], "not read")
        self.assertEqual(section["acl_principal_members_state_str"], "not read")
        self.assertNotIn(aap.AAP_PROJECTION_KEY, data["data_artifacts"])
        self.assertTrue(aap.attack_paths_projection_current(Project.objects.get(pk=self.project.pk)))

    def test_when_they_cannot_be_worked_out_again_they_are_withheld_and_nothing_stored_changes(self):
        project = self.as_before_the_upgrade()
        kept = (project.workbook_data, project.data_artifacts, project.data_responses, project.cap)
        with mock.patch.object(Project, "lock_for_data_update", side_effect=ProjectBusyError("x")):
            data = ProjectSerializer(project).data
            from ghostwriter.reporting.views2.report import ReportDetailView

            missing = ReportDetailView._build_missing_supplemental_files(Project.objects.get(pk=self.project.pk))
        section = data["data_responses"]["ad_attack_paths"]
        for key in ("acl_principal_members", "pre_win2000_access", "ds_heuristics"):
            self.assertEqual(section[f"{key}_count_str"], "not available")
            self.assertEqual(section[f"total_{key}_count_str"], "not available")
        self.assertEqual(section["pre_win2000_access_risk_string"], "")
        entry = data["workbook_data"]["ad_attack_paths"]["domains"][0]
        self.assertEqual((entry["pre_win2000_access"], entry["pre_win2000_access_state"]), (None, "not available"))
        scores = data["workbook_data"]["external_internal_grades"]["iam"]["ad_attack_paths"]["metric_scores"]
        self.assertEqual({scores[metric] for metric in aap.DEFERRED_REPORT_METRICS}, {None})
        cap = data["cap"]["ad_attack_paths"]["ad_attack_paths_cap_map"][DOMAIN]
        for metric in ("pre_win2000_access", "ds_heuristics", "operator_group_members", "orphaned_admin_count"):
            self.assertNotIn(ATTACK_PATHS_CAP_ISSUES[metric], cap)
        self.assertTrue(any(line.startswith("AD attack path results:") for line in missing), missing)
        again = Project.objects.get(pk=self.project.pk)
        self.assertEqual((again.workbook_data, again.data_artifacts, again.data_responses, again.cap), kept)

    def test_a_tier_project_and_a_project_with_no_attack_paths(self):
        self.assertFalse(Project.objects.get(pk=self.project.pk).is_ca_model)
        self.assertTrue(aap.attack_paths_projection_current(ProjectFactory()))
        project = self.as_before_the_upgrade()
        ProjectSerializer(project).data
        self.assertTrue(aap.attack_paths_projection_current(Project.objects.get(pk=self.project.pk)))

    def with_an_old_d1_finding(self):
        """Before the upgrade: an incoherent D-1 row counted, scored 6 and High, and the grades that followed."""

        project = self.as_before_the_upgrade()
        artifacts = dict(project.data_artifacts)
        artifacts["ad_attack_paths"][DOMAIN]["pre_win2000_access"] = dict_rows(
            D1_HEADER, [[DOMAIN_DN, "Everyone", "S-1-1-0", "Yes", "-"]]
        )
        workbook = json.loads(json.dumps(project.workbook_data))
        iam = workbook.setdefault("external_internal_grades", {}).setdefault("iam", {})
        grade = iam.setdefault("ad_attack_paths", {})
        grade.update(score=6.0, risk="High")
        grade.setdefault("metric_scores", {})["pre_win2000_access"] = 6
        iam.update(total=6.0, grade="F")
        workbook["report_card"] = {"iam": "F", "overall": "F"}
        workbook["report_card_manual"] = []
        Project.objects.filter(pk=project.pk).update(data_artifacts=artifacts, workbook_data=workbook)
        return Project.objects.get(pk=project.pk)

    def busy(self):
        return mock.patch.object(Project, "lock_for_data_update", side_effect=ProjectBusyError("x"))

    def stale_tier_grades(self, report_card, manual, iam_in_scope=True):
        """The old D-1 finding, with these report card grades, hand-set list (None: none kept) and scope."""

        project = self.with_an_old_d1_finding()
        workbook = json.loads(json.dumps(project.workbook_data))
        workbook["report_card"] = dict(report_card)
        if manual is None:
            workbook.pop("report_card_manual", None)
        else:
            workbook["report_card_manual"] = list(manual)
        scoping = normalize_project_scoping({"iam": {"selected": iam_in_scope, "ad_attack_paths": iam_in_scope}})
        Project.objects.filter(pk=project.pk).update(workbook_data=workbook, scoping=scoping)
        return Project.objects.get(pk=project.pk)

    def overall_from_totals(self, project):
        """The overall grade the project's stored area totals give under its scope."""

        from ghostwriter.reporting.models import RiskScoreRangeMapping
        from ghostwriter.rolodex.workbook_entry import _as_decimal, _compute_overall_grade, _normalize_score_map

        grades = project.workbook_data["external_internal_grades"]
        totals = {key: _as_decimal(value.get("total")) for key, value in grades.items() if isinstance(value, dict)}
        return _compute_overall_grade(
            category_scores=totals,
            risk_score_map=_normalize_score_map(RiskScoreRangeMapping.get_risk_score_map()),
            scoping=normalize_project_scoping(project.scoping),
        )

    def iam_and_overall(self, project):
        report_card = project.workbook_data["report_card"]
        return report_card.get("iam"), report_card.get("overall")

    def upgraded(self, project):
        """The project after a read has worked its attack-path values out again."""

        ProjectSerializer(project).data
        stored = Project.objects.get(pk=project.pk)
        self.assertTrue(aap.attack_paths_projection_current(stored))
        return stored

    def test_the_upgrade_brings_the_tier_grades_to_the_new_values(self):
        stored = self.upgraded(self.stale_tier_grades({"iam": "F", "overall": "F"}, []))
        iam = stored.workbook_data["external_internal_grades"]["iam"]
        self.assertNotEqual(iam["grade"], "F")
        self.assertIsNotNone(iam["grade"])
        self.assertEqual(stored.workbook_data["report_card"]["iam"], iam["grade"])
        self.assertIsNotNone(self.overall_from_totals(stored))
        self.assertEqual(stored.workbook_data["report_card"]["overall"], self.overall_from_totals(stored))
        self.assertEqual(stored.workbook_data["report_card_manual"], [])

    def test_grades_set_by_hand_stay_through_the_upgrade(self):
        stored = self.upgraded(self.stale_tier_grades({"iam": "F", "overall": "F"}, ["iam"]))
        self.assertEqual(stored.workbook_data["report_card"]["iam"], "F")
        self.assertEqual(stored.workbook_data["report_card"]["overall"], self.overall_from_totals(stored))
        self.assertEqual(stored.workbook_data["report_card_manual"], ["iam"])
        stored = self.upgraded(self.stale_tier_grades({"iam": "F", "overall": "Low"}, ["overall"]))
        iam = stored.workbook_data["external_internal_grades"]["iam"]
        self.assertEqual(stored.workbook_data["report_card"]["iam"], iam["grade"])
        self.assertEqual(stored.workbook_data["report_card"]["overall"], "Low")
        self.assertEqual(stored.workbook_data["report_card_manual"], ["overall"])

    def test_a_workbook_with_no_hand_set_list_is_judged_by_the_scores_its_grades_came_from(self):
        old = self.stale_tier_grades({"iam": "F", "overall": "F"}, None)
        worked_out = self.overall_from_totals(old)
        self.assertIsNotNone(worked_out)
        # Worked out from the old totals: they follow the new ones, though the IAM total moves in the rebuild.
        stored = self.upgraded(self.stale_tier_grades({"iam": "F", "overall": worked_out}, None))
        iam = stored.workbook_data["external_internal_grades"]["iam"]
        self.assertEqual(stored.workbook_data["report_card"]["iam"], iam["grade"])
        self.assertEqual(stored.workbook_data["report_card"]["overall"], self.overall_from_totals(stored))
        self.assertEqual(stored.workbook_data["report_card_manual"], [])
        # An overall grade the old totals never gave was typed: it stays, and is recorded as that.
        typed = "Low" if worked_out != "Low" else "Medium"
        stored = self.upgraded(self.stale_tier_grades({"iam": "F", "overall": typed}, None))
        self.assertEqual(stored.workbook_data["report_card"]["overall"], typed)
        self.assertEqual(stored.workbook_data["report_card"]["iam"], iam["grade"])
        self.assertEqual(stored.workbook_data["report_card_manual"], ["overall"])

    def test_iam_out_of_scope_and_a_current_projection_leave_the_tier_grades_alone(self):
        stored = self.upgraded(self.stale_tier_grades({"iam": "F", "overall": "F"}, None, iam_in_scope=False))
        self.assertEqual(self.iam_and_overall(stored), ("F", "F"))
        self.assertNotIn("report_card_manual", stored.workbook_data)
        # Values that are current: a tier project's grades follow its scores when they are saved, as before.
        stored = self.upgraded(self.stale_tier_grades({"iam": "F", "overall": "F"}, []))
        workbook = json.loads(json.dumps(stored.workbook_data))
        workbook["report_card"] = {"iam": "Low", "overall": "Low"}
        Project.objects.filter(pk=stored.pk).update(workbook_data=workbook)
        again = Project.objects.get(pk=stored.pk)
        again.rebuild_data_artifacts()
        self.assertEqual(self.iam_and_overall(Project.objects.get(pk=stored.pk)), ("Low", "Low"))

    def test_a_failed_refresh_leaves_no_stale_aggregate_in_the_report_the_page_or_the_prompt(self):
        from ghostwriter.rolodex import benchmark_results
        from ghostwriter.rolodex import views as rolodex_views

        project = self.with_an_old_d1_finding()
        with self.busy():
            data = ProjectSerializer(project).data
            page = self.http.get(reverse("rolodex:project_detail", kwargs={"pk": project.pk}))
            projections = benchmark_results.refresh_projections(Project.objects.get(pk=project.pk))
        self.assertFalse(projections.attack_paths)
        iam = data["workbook_data"]["external_internal_grades"]["iam"]
        self.assertEqual((iam["ad_attack_paths"]["score"], iam["ad_attack_paths"]["risk"]), (None, None))
        self.assertEqual((iam["total"], iam["grade"]), (None, None))
        self.assertEqual(data["workbook_data"]["report_card"], {"iam": None, "overall": None})
        self.assertNotIn("ad_attack_paths", data["risks"])
        self.assertNotIn("ad_attack_paths_rt", data["risks"])
        self.assertEqual(page.status_code, 200)
        shown_workbook = page.context["workbook_data_json"]
        shown = shown_workbook["external_internal_grades"]["iam"]["ad_attack_paths"]
        self.assertEqual((shown["score"], shown["risk"]), (None, None))
        self.assertEqual((shown[aap.SCORE_WITHHELD_KEY], shown[aap.GRADES_WITHHELD_KEY]), (True, ["iam", "overall"]))
        self.assertEqual(
            (shown_workbook["report_card"]["iam"], shown_workbook["report_card"]["overall"]), (None, None)
        )
        page_messages = [str(message) for message in page.wsgi_request._messages]
        self.assertTrue(any("worked out by an earlier version" in message for message in page_messages))
        withheld = benchmark_results.withheld_attack_paths(project, project.workbook_data, {}, {})[0]
        prompts = {"ad_attack_paths_rt": {"instruction": "Write about attack paths.", "footer": ""}}
        prompt = rolodex_views._build_ai_review_prompt("ad_attack_paths", project, withheld, {}, prompt_texts=prompts)
        self.assertNotIn("High", prompt)
        # The next read works the values out again under the rules of now: the row says nothing.
        data = ProjectSerializer(Project.objects.get(pk=project.pk)).data
        grade = data["workbook_data"]["external_internal_grades"]["iam"]["ad_attack_paths"]
        self.assertIsNone(grade["metric_scores"]["pre_win2000_access"])
        self.assertTrue(aap.attack_paths_projection_current(Project.objects.get(pk=project.pk)))

    def post_from_the_page(self, project, payload):
        url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": project.pk})
        response = self.http.post(url, data=json.dumps(payload), content_type="application/json")
        self.assertEqual(response.status_code, 200, response.content[:300])
        return response.json()["workbook_data"], Project.objects.get(pk=project.pk)

    def test_a_grades_save_from_the_withheld_page_pins_nothing_and_answers_with_what_is_current(self):
        project = self.stale_tier_grades({"iam": "F", "overall": "F"}, [])
        with self.busy():
            page = self.http.get(reverse("rolodex:project_detail", kwargs={"pk": project.pk}))
        self.assertEqual(page.context["workbook_data_json"]["report_card"]["overall"], None)
        # As the page posts it: the grades shown as not available are blank, none changed here.
        answered, stored = self.post_from_the_page(
            project, {"grades": {"iam": None, "overall": None}, "grades_edited": []}
        )
        self.assertFalse({"iam", "overall"} & set(stored.workbook_data.get("report_card_manual") or []))
        self.assertTrue(aap.attack_paths_projection_current(stored))
        iam = stored.workbook_data["external_internal_grades"]["iam"]
        self.assertIsNone(iam["ad_attack_paths"]["metric_scores"]["pre_win2000_access"])
        # No grade is set from what the page showed: the grades are what the new values give.
        self.assertEqual(stored.workbook_data["report_card"]["iam"], iam["grade"])
        self.assertEqual(stored.workbook_data["report_card"]["overall"], self.overall_from_totals(stored))
        # The answer the page draws from again holds no withheld marks.
        self.assertNotIn(aap.PROJECTION_WITHHELD_KEY, answered["external_internal_grades"]["iam"]["ad_attack_paths"])
        self.assertNotIn(aap.GRADES_WITHHELD_KEY, answered["external_internal_grades"]["iam"]["ad_attack_paths"])

    def test_a_scoring_save_from_the_withheld_page_does_not_store_the_blank_score(self):
        project = self.with_an_old_d1_finding()
        # The tier project's Attack Paths box is blank on the withheld page, and posted as it showed.
        _answered, stored = self.post_from_the_page(
            project,
            {"scores": {"iam": {"ad_attack_paths": None}}, "scores_shown": {"iam": {"ad_attack_paths": None}}},
        )
        iam = stored.workbook_data["external_internal_grades"]["iam"]
        score = iam["ad_attack_paths"]["score"]
        self.assertIsNotNone(score)
        self.assertIsNotNone(iam["total"])
        # Saving scores puts the grades to what the scores give: with Attack Paths in them.
        self.assertEqual(stored.workbook_data["report_card"]["iam"], iam["grade"])
        # What a rebuild of its own gives.
        stored.rebuild_data_artifacts()
        again = Project.objects.get(pk=project.pk)
        self.assertEqual(again.workbook_data["external_internal_grades"]["iam"]["ad_attack_paths"]["score"], score)

    def test_a_rebuild_whose_save_fails_is_not_taken_for_current_and_is_tried_again(self):
        from django.db import DatabaseError

        from ghostwriter.rolodex import benchmark_results

        project = self.as_before_the_upgrade()
        with mock.patch.object(Project, "save", side_effect=DatabaseError("x")):
            projections = benchmark_results.refresh_projections(project)
        self.assertFalse(projections.attack_paths)
        # What the failed rebuild worked out was never stored, and is not on the project either.
        self.assertNotIn(aap.AAP_PROJECTION_KEY, project.data_artifacts)
        self.assertFalse(aap.attack_paths_projection_current(Project.objects.get(pk=project.pk)))
        projections = benchmark_results.refresh_projections(Project.objects.get(pk=project.pk))
        self.assertTrue(projections.current)
        self.assertTrue(aap.attack_paths_projection_current(Project.objects.get(pk=project.pk)))

    def test_removing_the_last_domain_leaves_nothing_of_it(self):
        self.upload_all()
        self.project.refresh_from_db()
        responses = dict(self.project.data_responses)
        responses["ad_attack_paths"] = dict(responses["ad_attack_paths"], entries=["kept by the analyst"])
        workbook = dict(self.project.workbook_data)
        workbook["ad_attack_paths"] = {"domains": []}
        artifacts = dict(self.project.data_artifacts)
        artifacts.pop("ad_attack_paths")
        Project.objects.filter(pk=self.project.pk).update(
            data_responses=responses, workbook_data=workbook, data_artifacts=artifacts
        )
        project = Project.objects.get(pk=self.project.pk)
        project.rebuild_data_artifacts()
        project.save()
        project = Project.objects.get(pk=self.project.pk)
        section = project.data_responses.get("ad_attack_paths") or {}
        self.assertEqual(section, {"entries": ["kept by the analyst"]})
        self.assertNotIn(DOMAIN, json.dumps(project.data_responses))
        self.assertFalse((project.cap.get("ad_attack_paths") or {}).get("ad_attack_paths_cap_map"))
        self.assertNotIn(DOMAIN, json.dumps(ProjectSerializer(project).data["data_responses"]))

    # Round 5: every answer the page draws its workbook state from (review CW-AD-02).

    def upload_to_another_area(self, project, kind):
        """An upload that changes another area and answers with the whole workbook; neither rebuilds."""

        if kind == "endpoint":
            data = {"domain": "corp.example.test", "endpoint_csv": script_file_text("endpoint.csv", ENDPOINT_CSV)}
        else:
            data = {"domain": "example.test", "dns_csv": script_file_text("dns.csv", DNS_CSV)}
        url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": project.pk})
        response = self.http.post(url, data)
        self.assertEqual(response.status_code, 200, response.content[:300])
        return response.json(), Project.objects.get(pk=project.pk)

    def assert_answer_withheld(self, answer):
        self.assertIs(answer["attack_paths_current"], False)
        grade = answer["workbook_data"]["external_internal_grades"]["iam"]["ad_attack_paths"]
        self.assertTrue(grade[aap.PROJECTION_WITHHELD_KEY])
        self.assertEqual((grade["score"], grade["risk"]), (None, None))
        self.assertEqual(grade[aap.GRADES_WITHHELD_KEY], ["iam", "overall"])
        self.assertEqual(self.iam_and_overall_of(answer["workbook_data"]), (None, None))

    def assert_answer_current(self, answer, stored):
        self.assertIs(answer["attack_paths_current"], True)
        self.assertTrue(aap.attack_paths_projection_current(stored))
        iam = answer["workbook_data"]["external_internal_grades"]["iam"]
        self.assertNotIn(aap.PROJECTION_WITHHELD_KEY, iam["ad_attack_paths"])
        self.assertEqual(iam, stored.workbook_data["external_internal_grades"]["iam"])
        self.assertNotEqual(iam["grade"], "F")
        self.assertEqual(self.iam_and_overall_of(answer["workbook_data"]), self.iam_and_overall(stored))
        self.assertEqual(self.iam_and_overall(stored), (iam["grade"], self.overall_from_totals(stored)))

    @staticmethod
    def iam_and_overall_of(workbook):
        return workbook["report_card"].get("iam"), workbook["report_card"].get("overall")

    def stale_page(self):
        """A tier project with the old D-1 finding, whose page could not work the values out again."""

        project = self.stale_tier_grades({"iam": "F", "overall": "F"}, [])
        with self.busy():
            page = self.http.get(reverse("rolodex:project_detail", kwargs={"pk": project.pk}))
        self.assertEqual(self.iam_and_overall_of(page.context["workbook_data_json"]), (None, None))
        return project, page

    def test_an_upload_to_another_area_answers_with_the_values_worked_out_again(self):
        for kind in ("endpoint", "dns"):
            with self.subTest(kind):
                project, _page = self.stale_page()
                answer, stored = self.upload_to_another_area(project, kind)
                self.assert_answer_current(answer, stored)
                if kind == "endpoint":
                    self.assertIn("corp.example.test", stored.data_artifacts["endpoint"]["metrics"])
                else:
                    self.assertIn("example.test", json.dumps(stored.workbook_data.get("dns")))

    def test_when_they_cannot_be_worked_out_again_the_upload_answers_with_them_withheld(self):
        project, _page = self.stale_page()
        with mock.patch.object(
            Project, "rebuild_data_artifacts", side_effect=RuntimeError("synthetic cell text")
        ), mock.patch.object(benchmark_results.logger, "error") as logged:
            answer, stored = self.upload_to_another_area(project, "endpoint")
        self.assert_answer_withheld(answer)
        self.assertNotIn("synthetic cell text", repr(logged.call_args_list))
        # The upload is kept, and nothing stored is withheld or changed besides it.
        self.assertIn("corp.example.test", stored.data_artifacts["endpoint"]["metrics"])
        self.assertFalse(aap.attack_paths_projection_current(stored))
        self.assertEqual(self.iam_and_overall(stored), ("F", "F"))
        self.assertEqual(stored.workbook_data["external_internal_grades"]["iam"]["ad_attack_paths"]["score"], 6.0)
        self.assertEqual(stored.workbook_data["report_card_manual"], [])

    def test_a_score_or_grade_save_is_refused_while_they_cannot_be_worked_out_again(self):
        project, _page = self.stale_page()
        kept = Project.objects.get(pk=project.pk).workbook_data
        url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": project.pk})
        for payload in (
            {"grades": {"iam": "High", "overall": None}, "grades_edited": ["iam"]},
            {"scores": {"iam": {"ad_attack_paths": None}}, "scores_shown": {"iam": {"ad_attack_paths": None}}},
        ):
            with self.subTest(sorted(payload)), mock.patch.object(
                Project, "rebuild_data_artifacts", side_effect=RuntimeError("x")
            ):
                response = self.http.post(url, data=json.dumps(payload), content_type="application/json")
                self.assertEqual(response.status_code, 409, response.content[:300])
                self.assertIn("no score or grade was saved", response.json()["error"])
                self.assertEqual(Project.objects.get(pk=project.pk).workbook_data, kept)

    def test_the_workbook_read_after_a_background_upload_follows_the_page(self):
        project, _page = self.stale_page()
        url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": project.pk})
        with self.busy():
            answer = self.http.get(url).json()
        self.assert_answer_withheld(answer)
        self.assertFalse(aap.attack_paths_projection_current(Project.objects.get(pk=project.pk)))
        self.assertEqual(self.iam_and_overall(Project.objects.get(pk=project.pk)), ("F", "F"))
        answer = self.http.get(url).json()
        self.assert_answer_current(answer, Project.objects.get(pk=project.pk))
        # With the values current, the read works nothing out again.
        with mock.patch.object(Project, "rebuild_data_artifacts") as rebuilt:
            answer = self.http.get(url).json()
        rebuilt.assert_not_called()
        self.assertIs(answer["attack_paths_current"], True)

    def test_on_a_current_project_an_upload_works_nothing_out_again(self):
        stored = self.upgraded(self.stale_tier_grades({"iam": "F", "overall": "F"}, []))
        with mock.patch.object(Project, "rebuild_data_artifacts") as rebuilt:
            answer, _stored = self.upload_to_another_area(stored, "endpoint")
        rebuilt.assert_not_called()
        self.assertIs(answer["attack_paths_current"], True)
        self.assertNotIn(
            aap.PROJECTION_WITHHELD_KEY,
            answer["workbook_data"]["external_internal_grades"]["iam"]["ad_attack_paths"],
        )

    def test_a_refused_upload_leaves_the_project_as_it_was_the_refresh_included(self):
        project, _page = self.stale_page()
        before = Project.objects.get(pk=project.pk)
        kept = (before.workbook_data, before.data_artifacts, before.data_responses, before.cap)
        url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": project.pk})
        # Refused by its handler, after the refresh. A file with no domain is refused before it
        # (test_generated_file_storage holds the files the refresh writes to the same rule).
        refused = {
            "domain": "corp.example.test",
            "endpoint_csv": script_file_text("endpoint.csv", "Not,An,Export\n1,2,3\n"),
        }
        response = self.http.post(url, refused)
        self.assertEqual(response.status_code, 400, response.content[:300])
        again = Project.objects.get(pk=project.pk)
        self.assertEqual((again.workbook_data, again.data_artifacts, again.data_responses, again.cap), kept)
        self.assertFalse(aap.attack_paths_projection_current(again))
        with mock.patch.object(benchmark_results, "refresh_projections_held") as refresh:
            response = self.http.post(url, {"endpoint_csv": script_file_text("endpoint.csv", ENDPOINT_CSV)})
        self.assertEqual(response.status_code, 400, response.content[:300])
        refresh.assert_not_called()

    @skipUnless(shutil.which("node"), "Node.js runs the page's own functions")
    def test_the_page_keeps_the_grades_withheld_until_an_answer_is_current(self):
        project, page = self.stale_page()
        with mock.patch.object(Project, "rebuild_data_artifacts", side_effect=RuntimeError("x")):
            withheld, _stored = self.upload_to_another_area(project, "endpoint")
        # An answer such as a handler that holds to no read contract would give: the stored values.
        silent = {"workbook_data": Project.objects.get(pk=project.pk).workbook_data}
        current, stored = self.upload_to_another_area(project, "dns")
        seen = replay_on_the_page(page.context, [withheld, silent, current])
        self.assertEqual(len(seen), 4)
        for entry in seen[:3]:
            self.assertEqual(entry, {"iam": "", "iam_withheld": True, "overall": "", "overall_withheld": True})
        iam_grade, overall = self.iam_and_overall(stored)
        self.assertTrue(iam_grade and overall)
        self.assertEqual(
            seen[3], {"iam": iam_grade, "iam_withheld": False, "overall": overall, "overall_withheld": False}
        )


def stale_view_workbook(source=None, manual=None):
    """A workbook as an earlier version left it: an old D-1 finding scored 6, High, and the grades that followed."""

    grade = {
        "score": 6.0,
        "risk": "High",
        "metric_scores": {"pre_win2000_access": 6, "tier0_acl_exposure": 6, "kerberoastable": 2},
    }
    if source:
        grade.update(
            score_source=source,
            computed_score=6.0,
            explanations={"pre_win2000_access": "1 found, score 6", "kerberoastable": "3 found, score 2"},
            details={
                "domains": {
                    DOMAIN: {
                        "metric_scores": {"pre_win2000_access": 6, "tier0_acl_exposure": 6, "kerberoastable": 2},
                        "aggregate": 6.0,
                    }
                },
                "rule_version": "code-2",
            },
        )
    workbook = {
        "ad_attack_paths": {
            "domains": [
                {
                    "domain": DOMAIN,
                    "kerberoastable": 3,
                    "pre_win2000_access": 1,
                    "pre_win2000_access_state": "complete",
                    "pre_win2000_access_unknown": 0,
                    "pre_win2000_access_run_status": "1",
                    "acl_principal_members": 2,
                    "acl_principal_members_unknown": 1,
                    "acl_principal_members_truncated": True,
                    "tier0_acl_exposure_unknown": 0,
                }
            ]
        },
        "external_internal_grades": {"iam": {"ad_attack_paths": grade, "total": 6.0, "grade": "F", "iam_grade": "F"}},
        "report_card": {"iam": "F", "overall": "F", "iam_grade": "F", "overall_grade": "F"},
        "grades": {"iam": "F", "overall_grade": "F"},
    }
    if manual is not None:
        workbook["report_card_manual"] = manual
    return workbook


class StaleProjectionViewTests(TestCase):
    """What a reader is given when values of earlier rules could not be worked out again (review CW-AD-02, round 3)."""

    RESPONSES = {
        "ad_attack_paths": {
            "pre_win2000_access_risk_string": "High",
            "tier0_acl_exposure_risk_string": "High",
            "tier0_acl_exposure_risk_string_rt": "<p>High</p>",
            "kerberoastable_risk_string": "Low",
        }
    }

    def withhold(self, workbook, manual_grades=None):
        return aap.withhold_stale_attack_paths(workbook, self.RESPONSES, {}, manual_grades=manual_grades)

    def test_the_computed_aggregate_risk_and_the_grades_that_follow_it_are_withheld(self):
        from ghostwriter.rolodex.risk import build_project_risk_summary

        stored = stale_view_workbook(manual=[])
        kept = json.loads(json.dumps(stored))
        workbook, responses, _cap = self.withhold(stored)
        entry = workbook["ad_attack_paths"]["domains"][0]
        self.assertEqual((entry["pre_win2000_access"], entry["pre_win2000_access_state"]), (None, "not available"))
        for key in ("pre_win2000_access_unknown", "pre_win2000_access_run_status", "acl_principal_members_unknown"):
            self.assertIsNone(entry[key], key)
        self.assertIsNone(entry["acl_principal_members_truncated"])
        # Unrelated evidence is kept.
        self.assertEqual((entry["kerberoastable"], entry["tier0_acl_exposure_unknown"]), (3, 0))
        iam = workbook["external_internal_grades"]["iam"]
        grade = iam["ad_attack_paths"]
        self.assertEqual((grade["score"], grade["risk"]), (None, None))
        self.assertTrue(grade[aap.PROJECTION_WITHHELD_KEY])
        # What the page follows: the score was taken out, and these grades with it.
        self.assertTrue(grade[aap.SCORE_WITHHELD_KEY])
        self.assertEqual(grade[aap.GRADES_WITHHELD_KEY], ["iam", "overall"])
        self.assertEqual(grade["metric_scores"]["kerberoastable"], 2)
        self.assertEqual({grade["metric_scores"][metric] for metric in aap.STALE_PROJECTION_METRICS}, {None})
        self.assertEqual((iam["total"], iam["grade"], iam["iam_grade"]), (None, None, None))
        self.assertEqual(
            workbook["report_card"], {"iam": None, "overall": None, "iam_grade": None, "overall_grade": None}
        )
        self.assertEqual(workbook["grades"], {"iam": None, "overall_grade": None})
        section = responses["ad_attack_paths"]
        self.assertEqual(section["tier0_acl_exposure_risk_string"], "")
        self.assertNotIn("tier0_acl_exposure_risk_string_rt", section)
        self.assertEqual(section["kerberoastable_risk_string"], "Low")
        self.assertEqual(build_project_risk_summary(stored).get("ad_attack_paths"), "High")
        self.assertNotIn("ad_attack_paths", build_project_risk_summary(workbook))
        self.assertEqual(stored, kept)

    def test_a_computed_ca_score_its_details_and_explanations_are_withheld(self):
        workbook, _responses, _cap = self.withhold(stale_view_workbook(source="computed", manual=[]))
        grade = workbook["external_internal_grades"]["iam"]["ad_attack_paths"]
        self.assertEqual((grade["score"], grade["computed_score"], grade["risk"]), (None, None, None))
        self.assertEqual(grade["score_source"], "computed")
        domain = grade["details"]["domains"][DOMAIN]
        self.assertIsNone(domain["aggregate"])
        self.assertEqual(domain["metric_scores"]["kerberoastable"], 2)
        self.assertEqual({domain["metric_scores"][metric] for metric in aap.STALE_PROJECTION_METRICS}, {None})
        self.assertEqual(grade["explanations"]["pre_win2000_access"], "not available")
        self.assertEqual(grade["explanations"]["kerberoastable"], "3 found, score 2")
        self.assertIsNone(workbook["external_internal_grades"]["iam"]["total"])

    def test_an_analysts_score_is_kept_with_where_it_came_from(self):
        for source in ("override", "typed"):
            with self.subTest(source=source):
                stored = stale_view_workbook(source=source, manual=[])
                stored["external_internal_grades"]["iam"]["ad_attack_paths"]["override_reason"] = "Checked by hand"
                workbook, _responses, _cap = self.withhold(stored)
                iam = workbook["external_internal_grades"]["iam"]
                grade = iam["ad_attack_paths"]
                self.assertEqual((grade["score"], grade["risk"], grade["score_source"]), (6.0, "High", source))
                self.assertEqual(grade["override_reason"], "Checked by hand")
                self.assertIsNone(grade["computed_score"])
                self.assertIsNone(grade["metric_scores"]["pre_win2000_access"])
                self.assertNotIn(aap.SCORE_WITHHELD_KEY, grade)
                self.assertNotIn(aap.GRADES_WITHHELD_KEY, grade)
                # The area's total rests on the analyst's score, not on the withheld values.
                self.assertEqual((iam["total"], iam["grade"]), (6.0, "F"))
                self.assertEqual(workbook["report_card"]["iam"], "F")

    def test_a_grade_set_by_hand_is_kept(self):
        workbook, _responses, _cap = self.withhold(stale_view_workbook(manual=["iam"]))
        grade = workbook["external_internal_grades"]["iam"]["ad_attack_paths"]
        self.assertEqual(grade[aap.GRADES_WITHHELD_KEY], ["overall"])
        self.assertEqual(workbook["report_card"]["iam"], "F")
        self.assertEqual(workbook["report_card"]["iam_grade"], "F")
        self.assertIsNone(workbook["report_card"]["overall"])
        self.assertIsNone(workbook["report_card"]["overall_grade"])

    def test_a_workbook_that_records_no_hand_set_grades_is_judged_from_its_scores(self):
        from ghostwriter.rolodex import benchmark_results

        project = ProjectFactory()
        stored = stale_view_workbook()
        # Differs from the grade stored with the area's total: set by hand.
        stored["report_card"]["iam"] = "B"
        workbook = benchmark_results.withheld_attack_paths(project, stored, {}, {})[0]
        self.assertEqual(workbook["report_card"]["iam"], "B")
        self.assertIsNone(workbook["external_internal_grades"]["iam"]["total"])


class CaProjectionWithholdingTests(DeferredUploadCase):
    """A CA project's computed Attack Paths score, its details and the IAM grade, when a refresh fails."""

    def setUp(self):
        super().setUp()
        from ghostwriter.rolodex.tests.test_ca_followup import ca_project

        self.project = ca_project()
        self.url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})

    def make_stale(self, **grade_changes):
        project = Project.objects.get(pk=self.project.pk)
        artifacts = dict(project.data_artifacts)
        artifacts.pop(aap.AAP_PROJECTION_KEY, None)
        workbook = json.loads(json.dumps(project.workbook_data))
        workbook["external_internal_grades"]["iam"]["ad_attack_paths"].update(grade_changes)
        Project.objects.filter(pk=project.pk).update(data_artifacts=artifacts, workbook_data=workbook)
        return Project.objects.get(pk=project.pk)

    def serialized_while_busy(self, project):
        with mock.patch.object(Project, "lock_for_data_update", side_effect=ProjectBusyError("x")):
            return ProjectSerializer(project).data

    def test_the_computed_score_and_its_details_are_withheld_and_an_override_is_kept(self):
        self.assertTrue(Project.objects.get(pk=self.project.pk).is_ca_model)
        self.upload_all()
        grade = self.grade()
        self.assertEqual(grade["score_source"], "computed")
        self.assertIsNotNone(grade["computed_score"])
        self.assertIn(DOMAIN, grade["details"]["domains"])

        data = self.serialized_while_busy(self.make_stale())
        iam = data["workbook_data"]["external_internal_grades"]["iam"]
        withheld = iam["ad_attack_paths"]
        self.assertEqual((withheld["score"], withheld["computed_score"], withheld["risk"]), (None, None, None))
        domain = withheld["details"]["domains"][DOMAIN]
        self.assertEqual({domain["metric_scores"][metric] for metric in aap.STALE_PROJECTION_METRICS}, {None})
        self.assertEqual(withheld["explanations"]["tier0_acl_exposure"], "not available")
        self.assertIsNone(iam["total"])
        self.assertNotIn("ad_attack_paths", data["risks"])

        data = self.serialized_while_busy(
            self.make_stale(score=3.0, risk="Medium", score_source="override", override_reason="Checked by hand")
        )
        kept = data["workbook_data"]["external_internal_grades"]["iam"]["ad_attack_paths"]
        self.assertEqual(
            (kept["score"], kept["score_source"], kept["override_reason"]), (3.0, "override", "Checked by hand")
        )
        self.assertIsNone(kept["computed_score"])
        self.assertTrue(kept[aap.PROJECTION_WITHHELD_KEY])

    def test_a_grades_save_from_the_withheld_page_restores_the_computed_grades(self):
        self.upload_all()
        self.make_stale(score=6.0, risk="High", computed_score=6.0)
        with mock.patch.object(Project, "lock_for_data_update", side_effect=ProjectBusyError("x")):
            page = self.http.get(reverse("rolodex:project_detail", kwargs={"pk": self.project.pk}))
        shown = page.context["workbook_data_json"]
        self.assertIsNone(shown["report_card"].get("overall"))
        url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})
        response = self.http.post(
            url,
            data=json.dumps({"grades": {"iam": None, "overall": None}, "grades_edited": []}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200, response.content[:300])
        stored = Project.objects.get(pk=self.project.pk)
        self.assertTrue(aap.attack_paths_projection_current(stored))
        iam = stored.workbook_data["external_internal_grades"]["iam"]
        self.assertEqual(iam["ad_attack_paths"]["score_source"], "computed")
        self.assertEqual(iam["ad_attack_paths"]["score"], iam["ad_attack_paths"]["computed_score"])
        self.assertIsNone(shown["external_internal_grades"]["iam"]["ad_attack_paths"]["score"])
        self.assertEqual(stored.workbook_data["report_card"]["iam"], iam["grade"])
        self.assertIsNotNone(stored.workbook_data["report_card"]["overall"])
        self.assertFalse({"iam", "overall"} & set(stored.workbook_data.get("report_card_manual") or []))

    def test_an_upload_on_the_withheld_page_answers_with_the_values_worked_out_again(self):
        self.upload_all()
        self.make_stale(score=6.0, risk="High", computed_score=6.0)
        with mock.patch.object(Project, "lock_for_data_update", side_effect=ProjectBusyError("x")):
            page = self.http.get(reverse("rolodex:project_detail", kwargs={"pk": self.project.pk}))
        self.assertIsNone(page.context["workbook_data_json"]["report_card"].get("overall"))
        url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})
        response = self.http.post(
            url, {"domain": "corp.example.test", "endpoint_csv": script_file_text("endpoint.csv", ENDPOINT_CSV)}
        )
        self.assertEqual(response.status_code, 200, response.content[:300])
        answer = response.json()
        stored = Project.objects.get(pk=self.project.pk)
        self.assertIs(answer["attack_paths_current"], True)
        self.assertTrue(aap.attack_paths_projection_current(stored))
        iam = answer["workbook_data"]["external_internal_grades"]["iam"]
        self.assertNotIn(aap.PROJECTION_WITHHELD_KEY, iam["ad_attack_paths"])
        self.assertEqual(iam["ad_attack_paths"]["score"], iam["ad_attack_paths"]["computed_score"])
        self.assertEqual(answer["workbook_data"]["report_card"]["iam"], iam["grade"])
        self.assertEqual(answer["workbook_data"]["report_card"], stored.workbook_data["report_card"])


class AiReviewInputTests(TestCase):
    def test_the_ai_is_given_qualified_counts(self):
        from ghostwriter.rolodex import views as rolodex_views

        project = ProjectFactory()
        workbook = {
            "ad_attack_paths": {
                "domains": [
                    {
                        "domain": DOMAIN,
                        "operator_group_members": 2,
                        "operator_group_members_state": "incomplete",
                        "ds_heuristics": 0,
                        "ds_heuristics_state": "not read",
                        "orphaned_admin_count": 0,
                        "pre_win2000_access": None,
                        "pre_win2000_access_state": "not assessed",
                    }
                ]
            }
        }
        prompts = {"ad_attack_paths_rt": {"instruction": "Write about attack paths.", "footer": ""}}
        prompt = rolodex_views._build_ai_review_prompt("ad_attack_paths", project, workbook, {}, prompt_texts=prompts)
        self.assertIn('"Operator Group Members": "at least 2"', prompt)
        self.assertIn('"dSHeuristics": "not read"', prompt)
        self.assertIn('"Orphaned adminCount": "not verified"', prompt)
        self.assertNotIn("Pre-Windows 2000 Access", prompt)


class LintSampleTests(SimpleTestCase):
    def test_the_sample_holds_the_new_keys_and_rows(self):
        responses = LINTER_CONTEXT["project"]["data_responses"]["ad_attack_paths"]
        for key in ("pre_win2000_access", "ds_heuristics", "operator_group_members", "orphaned_admin_count"):
            for suffix in ("_string", "_count_str", "_risk_string", "_risk_string_rt"):
                self.assertIn(f"{key}{suffix}", responses)
            self.assertIn(f"total_{key}_count", responses)
        for key in aap.ACL_PRINCIPAL_COUNT_KEYS:
            self.assertIn(f"total_{key}_count", responses)
        for key in aap.DEFERRED_REPORT_STATE_KEYS:
            for suffix in ("_states", "_state_str", "_total_complete"):
                self.assertIn(f"{key}{suffix}", responses)
            self.assertIn(f"total_{key}_count_str", responses)
        rows = LINTER_CONTEXT["project"]["data_artifacts"]["ad_attack_paths"]["corp.example.com"]
        for metric, header in (
            ("pre_win2000_access", D1_HEADER),
            ("ds_heuristics", D2_HEADER),
            ("operator_group_members", D3_HEADER),
            ("orphaned_admin_count", D4_HEADER),
            ("acl_principal_members", D5_HEADER),
        ):
            self.assertEqual(list(rows[metric][0]), header, metric)
            self.assertEqual(list(aap.ATTACK_PATHS_NEW_CSV_HEADER_MAP[metric].values()), header, metric)
