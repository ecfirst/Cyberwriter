"""Tests for the File Shares option: its files, counts, scores, CAP entries and card.

The cases of the scoring spec's test table (section 8 of
``cifs_verify_ShareDiscovery_Scoring_Spec.md``) are in ``SpecTableTests``.
Every host, share, person and path here is made up.
"""

# Standard Libraries
import json

# Django Imports
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import SimpleTestCase, TestCase
from django.urls import reverse

# Ghostwriter Libraries
from ghostwriter.factories import MgrFactory
from ghostwriter.rolodex import option_cards, option_uploads
from ghostwriter.rolodex.scoring import shares
from ghostwriter.rolodex.scoring.shares import (
    DEFINITIONS,
    SHARES_CAP_DEFAULTS,
    SHARES_CAP_ISSUES,
    SHARES_METRIC_KEYS,
    cap_shares,
    derive_shares,
    score_shares,
)
from ghostwriter.rolodex.scoring.context import set_attack_path_cap_facts
from ghostwriter.rolodex.scoring.types import OptionDefinition
from ghostwriter.rolodex.share_paths import HOST_PLACEHOLDER, SHARE_PLACEHOLDER
from ghostwriter.rolodex.tests.test_scoring_registry import ca_project, registered

DEFINITION = DEFINITIONS[0]
SAMPLED_METRICS = ("exposed_credentials", "exposed_regulated_data", "sensitive_filenames")
WRITE_METRICS = ("system_share_write", "writable_shares")


def share(host, name, share_class="Standard", read="No", write="Not Tested", tested="Yes", share_type="Disk"):
    return {
        "Host": host,
        "Share": name,
        "ShareClass": share_class,
        "Type": share_type,
        "Remark": "",
        "EnumeratedAs": "admin",
        "Tested": tested,
        "RegularRead": read if tested == "Yes" else "",
        "RegularWrite": write,
        "RegularEntries": "",
        "AdminEntries": "",
        "Expected": "Yes" if name.upper() in ("SYSVOL", "NETLOGON") else "No",
        "Notes": "",
    }


def admin(host, name="C$", read="No", tested="Yes"):
    return share(host, name, "Admin", read=read, tested=tested)


def finding(path, rule, category, stage="content", matches=1, host="FS01", share_name="Dept"):
    return {
        "Host": host,
        "Share": share_name,
        "Path": path,
        "Stage": stage,
        "Category": category,
        "RuleID": rule,
        "MatchCount": str(matches),
        "SizeBytes": "1024",
        "Modified": "2026-02-03 04:05:06",
    }


def summary(host="FS01", share_name="Dept", truncated="No"):
    return {"Host": host, "Share": share_name, "Truncated": truncated, "FilesOpened": "10"}


def build(inventory=None, findings=None, summaries=None, errors=None, cleanup=None):
    """Return ``data_artifacts`` holding the given files. A file left as ``None`` is not uploaded."""

    artifacts = {}
    files = {
        "shares": inventory,
        "shares_findings": findings,
        "shares_summary": summaries,
        "shares_errors": errors,
        "shares_cleanup": cleanup,
    }
    for key, rows in files.items():
        if rows is not None:
            artifacts[key] = list(rows)
    return artifacts


# One host with nothing wrong: an admin share that was tested and refused, and a share nobody can read.
QUIET = [admin("FS01"), share("FS01", "Vault")]


def sampled(findings, inventory=None):
    """A sample run: the findings and a summary beside the inventory."""

    return build(inventory=QUIET if inventory is None else inventory, findings=findings, summaries=[summary()])


def run(artifacts, context=None, area=None):
    """Derive, then score, as a rebuild does. Returns ``(workbook values, OptionScore)``."""

    context = context or {}
    values = dict(area or {})
    values.update(derive_shares(dict(values), artifacts, context))
    return values, score_shares(values, artifacts, context)


def strings_in(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from strings_in(key)
            yield from strings_in(item)
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            yield from strings_in(item)


class SpecTableTests(SimpleTestCase):
    """Every row of the scoring spec's test table."""

    def score(self, artifacts, metric, context=None, area=None):
        return run(artifacts, context, area)[1].metric_scores[metric]

    # admin_share_access

    def test_admin_no_admin_share_readable(self):
        artifacts = build([admin("FS01"), admin("FS01", "ADMIN$"), admin("FS02")])
        self.assertEqual(self.score(artifacts, "admin_share_access"), 1)

    def test_admin_c_dollar_readable_on_one_host(self):
        artifacts = build([admin("FS01", read="Yes"), admin("FS02")])
        self.assertEqual(self.score(artifacts, "admin_share_access"), 5)

    def test_admin_readable_on_two_hosts_is_still_5(self):
        artifacts = build(
            [admin("FS01", read="Yes"), admin("FS01", "ADMIN$", read="Yes"), admin("FS02", read="Yes")]
        )
        values, result = run(artifacts)
        self.assertEqual((values["admin_shares_readable"], values["admin_share_hosts"]), (3, 2))
        self.assertEqual(result.metric_scores["admin_share_access"], 5)

    def test_admin_c_dollar_or_admin_dollar_readable_on_three_hosts(self):
        artifacts = build(
            [
                admin("FS01", read="Yes"),
                admin("FS02", "ADMIN$", read="Yes"),
                admin("FS03", read="Yes"),
                admin("FS04"),
            ]
        )
        self.assertEqual(self.score(artifacts, "admin_share_access"), 6)

    def test_admin_all_admin_rows_not_tested(self):
        artifacts = build(
            [admin("FS01", tested="No"), admin("FS02", "ADMIN$", tested="No"), share("FS01", "Dept")]
        )
        values, result = run(artifacts)
        self.assertIsNone(result.metric_scores["admin_share_access"])
        self.assertIn("admin_share_access", result.not_assessed)
        self.assertEqual(values["admin_shares_tested"], "No")

    # system_share_write

    def test_system_sysvol_writable(self):
        artifacts = build([share("DC01", "SYSVOL", "System", read="Yes", write="Yes")])
        self.assertEqual(self.score(artifacts, "system_share_write"), 6)

    def test_system_netlogon_writable_whatever_its_case(self):
        artifacts = build([share("DC01", "netlogon", "System", read="Yes", write="Yes")])
        self.assertEqual(self.score(artifacts, "system_share_write"), 6)

    def test_system_tested_and_not_writable(self):
        artifacts = build([share("DC01", "SYSVOL", "System", read="Yes", write="No")])
        self.assertEqual(self.score(artifacts, "system_share_write"), 1)

    def test_system_every_row_not_tested(self):
        artifacts = build([share("DC01", "SYSVOL", "System", read="Yes"), share("FS01", "Dept", read="Yes")])
        values, result = run(artifacts)
        self.assertEqual(values["write_tested"], "No")
        self.assertIsNone(result.metric_scores["system_share_write"])
        self.assertIsNone(result.metric_scores["writable_shares"])

    # exposed_credentials

    def test_credentials_one_passassign_content_row(self):
        artifacts = sampled([finding(r"IT\Scripts\map drives.ps1", "C-PASSASSIGN", "Credential")])
        self.assertEqual(self.score(artifacts, "exposed_credentials"), 5)

    def test_credentials_only_credname_filename_rows(self):
        artifacts = sampled(
            [
                finding(r"IT\Old\passwords.txt", "F-CREDNAME", "Credential", "filename"),
                finding(r"IT\Old\creds backup.txt", "F-CREDNAME", "Credential", "filename"),
            ]
        )
        self.assertEqual(self.score(artifacts, "exposed_credentials"), 1)

    def test_credentials_no_findings_file_uploaded(self):
        values, result = run(build(QUIET))
        self.assertEqual(values["sampled"], "No")
        self.assertIsNone(values["credential_content_files"])
        for metric in SAMPLED_METRICS:
            self.assertIsNone(result.metric_scores[metric])

    # exposed_regulated_data

    def test_regulated_one_file_ssn_two_matches(self):
        artifacts = sampled([finding(r"HR\Forms\new hire.csv", "C-SSN", "PII", matches=2)])
        self.assertEqual(self.score(artifacts, "exposed_regulated_data"), 4)

    def test_regulated_one_file_ssn_forty_matches(self):
        artifacts = sampled([finding(r"HR\Forms\new hire.csv", "C-SSN", "PII", matches=40)])
        self.assertEqual(self.score(artifacts, "exposed_regulated_data"), 5)

    def test_regulated_three_files_with_mrn(self):
        artifacts = sampled(
            [finding(f"Clinic\\Exports\\visit {number}.txt", "C-MRN", "PHI") for number in (1, 2, 3)]
        )
        self.assertEqual(self.score(artifacts, "exposed_regulated_data"), 5)

    def test_regulated_two_files_under_ten_matches_and_at_ten(self):
        two = [finding(r"HR\a.csv", "C-SSN", "PII", matches=4), finding(r"HR\b.csv", "C-DOB", "PHI", matches=5)]
        self.assertEqual(self.score(sampled(two), "exposed_regulated_data"), 4)
        two[1]["MatchCount"] = "6"
        self.assertEqual(self.score(sampled(two), "exposed_regulated_data"), 5)

    def test_regulated_none_found(self):
        self.assertEqual(self.score(sampled([]), "exposed_regulated_data"), 1)

    # writable_shares

    def test_writable_two_standard_shares(self):
        artifacts = build([share("FS01", f"Team{number}", read="Yes", write="Yes") for number in (1, 2)])
        self.assertEqual(self.score(artifacts, "writable_shares"), 4)

    def test_writable_twelve(self):
        artifacts = build([share("FS01", f"Team{number}", read="Yes", write="Yes") for number in range(12)])
        self.assertEqual(self.score(artifacts, "writable_shares"), 5)

    def test_writable_nine_and_ten(self):
        nine = [share("FS01", f"Team{number}", read="Yes", write="Yes") for number in range(9)]
        self.assertEqual(self.score(build(nine), "writable_shares"), 4)
        ten = nine + [share("FS02", "Scans", read="Yes", write="Yes")]
        self.assertEqual(self.score(build(ten), "writable_shares"), 5)

    def test_writable_print_dollar_only(self):
        artifacts = build(
            [
                share("FS01", "print$", "System", read="Yes", write="Yes"),
                share("FS01", "Dept", read="Yes", write="No"),
            ]
        )
        values, result = run(artifacts)
        self.assertEqual(values["writable_shares"], 0)
        self.assertEqual(result.metric_scores["writable_shares"], 1)
        # print$ is not SYSVOL or NETLOGON either.
        self.assertEqual(values["system_shares_writable"], 0)

    # sensitive_filenames

    def test_filenames_one_backup_row(self):
        artifacts = sampled([finding(r"IT\Dumps\site.bak", "F-BACKUP", "SensitiveFile", "filename")])
        self.assertEqual(self.score(artifacts, "sensitive_filenames"), 3)

    def test_filenames_phi_style_name_is_a_3(self):
        artifacts = sampled([finding(r"Clinic\Lists\patient list.xlsx", "F-PHINAME", "PHI", "filename")])
        values, result = run(artifacts)
        self.assertEqual(values["sensitive_filename_files"], 1)
        self.assertEqual(values["regulated_content_files"], 0)
        self.assertEqual(result.metric_scores["sensitive_filenames"], 3)
        self.assertEqual(result.metric_scores["exposed_regulated_data"], 1)

    def test_filenames_one_keepass_row(self):
        artifacts = sampled([finding(r"IT\Vault\team.kdbx", "F-KEEPASS", "Credential", "filename")])
        self.assertEqual(self.score(artifacts, "sensitive_filenames"), 4)

    def test_filenames_config_name_row_and_content_row_for_the_same_file(self):
        artifacts = sampled(
            [
                finding(r"Web\Site\web.config", "F-CONFIG", "Credential", "filename"),
                finding(r"Web\Site\web.config", "C-CONNSTR", "Credential"),
            ]
        )
        values, result = run(artifacts)
        self.assertEqual(values["credential_filename_files"], 0)
        self.assertEqual(values["credential_content_files"], 1)
        self.assertEqual(result.metric_scores["sensitive_filenames"], 1)
        self.assertEqual(result.metric_scores["exposed_credentials"], 5)

    # readable_shares

    def test_readable_only_sysvol_and_netlogon(self):
        artifacts = build(
            [share("DC01", "SYSVOL", "System", read="Yes"), share("DC01", "NETLOGON", "System", read="Yes")]
        )
        values, result = run(artifacts)
        self.assertEqual(values["readable_shares"], 0)
        self.assertEqual(result.metric_scores["readable_shares"], 1)

    def test_readable_four_standard_shares(self):
        artifacts = build([share("FS01", f"Team{number}", read="Yes") for number in range(4)])
        self.assertEqual(self.score(artifacts, "readable_shares"), 2)

    def test_readable_ten_and_eleven(self):
        ten = [share("FS01", f"Team{number}", read="Yes") for number in range(10)]
        self.assertEqual(self.score(build(ten), "readable_shares"), 2)
        self.assertEqual(self.score(build(ten + [share("FS02", "Scans", read="Yes")]), "readable_shares"), 3)

    def test_readable_twenty_five(self):
        artifacts = build([share("FS01", f"Team{number}", read="Yes") for number in range(25)])
        self.assertEqual(self.score(artifacts, "readable_shares"), 3)

    # Aggregate

    def test_aggregate_credentials_5_and_admin_share_5(self):
        artifacts = sampled(
            [finding(r"IT\Scripts\map drives.ps1", "C-PASSASSIGN", "Credential")],
            inventory=[admin("FS01", read="Yes"), share("FS01", "Vault")],
        )
        _, result = run(artifacts)
        self.assertEqual(result.metric_scores["exposed_credentials"], 5)
        self.assertEqual(result.metric_scores["admin_share_access"], 5)
        self.assertEqual(result.aggregate, 5.5)

    def test_aggregate_discover_only_no_write_test_four_readable_shares(self):
        inventory = [admin("FS01")] + [share("FS01", f"Team{number}", read="Yes") for number in range(4)]
        _, result = run(build(inventory, errors=[]))
        self.assertEqual(result.aggregate, 2.0)
        self.assertEqual(
            result.metric_scores,
            {
                "admin_share_access": 1,
                "system_share_write": None,
                "exposed_credentials": None,
                "exposed_regulated_data": None,
                "writable_shares": None,
                "sensitive_filenames": None,
                "readable_shares": 2,
            },
        )
        self.assertEqual(len(result.not_assessed), 5)

    def test_aggregate_override_on_one_metric_wins(self):
        inventory = [admin("FS01")] + [share("FS01", f"Team{number}", read="Yes") for number in range(4)]
        _, result = run(build(inventory), area={"readable_shares_score_override": 4})
        self.assertEqual(result.metric_scores["readable_shares"], 4)
        self.assertEqual(result.aggregate, 4.0)
        self.assertEqual(result.explanations["readable_shares"], "Set to 4 by the assessor.")

    def test_override_of_a_metric_that_was_not_assessed_counts(self):
        _, result = run(build(QUIET), area={"writable_shares_score_override": 5})
        self.assertEqual(result.metric_scores["writable_shares"], 5)
        self.assertNotIn("writable_shares", result.not_assessed)
        self.assertEqual(result.aggregate, 5.0)


class DeriveTests(SimpleTestCase):
    def full_run(self):
        inventory = [
            admin("FS01", read="Yes"),
            admin("FS01", "ADMIN$"),
            admin("FS02", tested="No"),
            share("FS01", "Dept", read="Yes", write="Yes"),
            share("FS01", "Scans", read="Yes", write="No"),
            share("FS02", "Apps", read="Manual"),
            share("FS02", "Vault"),
            share("DC01", "SYSVOL", "System", read="Yes", write="Yes"),
            share("DC01", "NETLOGON", "System", read="Yes", write="No"),
            share("DC01", "IPC$", "System", share_type="IPC"),
            share("PRN1", "Laser", share_type="Printer", read="Yes", write="Yes"),
        ]
        findings = [
            finding(r"IT\Scripts\map drives.ps1", "C-PASSASSIGN", "Credential"),
            finding(r"IT\Scripts\map drives.ps1", "C-NETUSE", "Credential", matches=3),
            finding(r"IT\Scripts\map drives.ps1", "F-CREDNAME", "Credential", "filename"),
            finding(r"IT\Vault\team.kdbx", "F-KEEPASS", "Credential", "filename"),
            finding(r"HR\Forms\new hire.csv", "C-SSN", "PII", matches=4),
            finding(r"HR\Forms\new hire.csv", "C-DOB", "PHI", matches=2),
            finding(r"Clinic\Exports\visit.hl7", "C-HL7", "PHI", matches=7),
            finding(r"Clinic\Exports\visit.hl7", "F-PHINAME", "PHI", "filename"),
            finding(r"IT\Dumps\site.bak", "F-BACKUP", "SensitiveFile", "filename"),
            finding(r"it\dumps\SITE.BAK", "F-BACKUP", "SensitiveFile", "filename"),
        ]
        summaries = [summary(), summary(share_name="Scans", truncated="Yes"), summary("DC01", "SYSVOL", "yes")]
        errors = [
            {"Host": "FS09", "Share": "", "Stage": "reachability", "Error": "unreachable"},
            {"Host": "FS08", "Share": "", "Stage": "reachability", "Error": "unreachable"},
            {"Host": "FS07", "Share": "", "Stage": "enumerate", "Error": "regular account: ACCESS_DENIED"},
            {"Host": "FS01", "Share": "Dept", "Stage": "read", "Error": "STATUS_SHARING_VIOLATION"},
        ]
        cleanup = [
            {"Host": "FS01", "Share": "Dept", "Path": r"\\FS01\Dept\ecfirst-0a1b2c3d.txt"},
            {"Host": "fs01", "Share": "dept", "Path": r"\\FS01\Dept\ecfirst-4e5f6a7b.txt"},
        ]
        return build(inventory, findings, summaries, errors, cleanup)

    def test_counts_carry_the_spec_names(self):
        values = derive_shares({}, self.full_run(), {})
        expected = {
            "hosts_enumerated": 4,
            "hosts_unreachable": 2,
            "total_shares": 9,
            "readable_shares": 2,
            "readable_hosts": 1,
            "write_tested": "Yes",
            "writable_shares": 1,
            "admin_shares_readable": 1,
            "admin_share_hosts": 1,
            "system_shares_writable": 1,
            "manual_shares": 1,
            "sampled": "Yes",
            "shares_sampled": 3,
            "shares_truncated": 2,
            "credential_content_files": 1,
            "credential_filename_files": 1,
            "regulated_content_files": 2,
            "regulated_match_total": 13,
            "sensitive_filename_files": 2,
            "cleanup_files": 2,
            "enumerate_errors": 1,
            "admin_shares_tested": "Yes",
            "system_shares_write_tested": "Yes",
            "cleanup_action_required": True,
            "cleanup_shares": [{"host": "FS01", "share": "Dept", "files": 2}],
        }
        self.assertEqual({key: values[key] for key in expected}, expected)
        self.assertEqual(sorted(values), sorted(list(expected) + ["warnings"]))

    def test_one_file_with_several_rows_is_counted_once(self):
        findings = [
            finding(r"IT\Scripts\map drives.ps1", "C-PASSASSIGN", "Credential"),
            finding(r"IT\Scripts\map drives.ps1", "C-NETUSE", "Credential"),
            finding(r"IT\Scripts\map drives.ps1", "C-PSSECURE", "Credential"),
            finding(r"IT\Scripts\map drives.ps1", "C-PASSASSIGN", "Credential", host="FS02"),
            finding(r"IT\Scripts\map drives.ps1", "C-PASSASSIGN", "Credential", share_name="Apps"),
        ]
        values = derive_shares({}, sampled(findings), {})
        self.assertEqual(values["credential_content_files"], 3)

    def test_nothing_uploaded_gives_no_silent_zero(self):
        values = derive_shares({}, {}, {})
        for key, value in values.items():
            if key in ("sampled", "cleanup_action_required", "cleanup_shares", "warnings"):
                continue
            self.assertIsNone(value, key)
        self.assertEqual(values["sampled"], "No")
        self.assertEqual(values["warnings"], [])
        self.assertIs(values["cleanup_action_required"], False)
        result = score_shares(values, {}, {})
        self.assertIsNone(result.aggregate)
        self.assertEqual(result.not_assessed, list(SHARES_METRIC_KEYS))

    def test_a_removed_file_takes_its_counts_away(self):
        artifacts = self.full_run()
        before = derive_shares({}, artifacts, {})
        artifacts.pop("shares_findings")
        artifacts.pop("shares_summary")
        after = derive_shares(dict(before), artifacts, {})
        self.assertEqual(after["sampled"], "No")
        for key in ("credential_content_files", "regulated_match_total", "shares_sampled", "shares_truncated"):
            self.assertIsNone(after[key])

    def test_inventory_with_no_rows_scores_nothing(self):
        values, result = run(build([], errors=[]))
        self.assertEqual(values["hosts_enumerated"], 0)
        self.assertIsNone(result.aggregate)
        self.assertIn("The share inventory lists no hosts, so nothing is scored.", values["warnings"])

    def test_no_cleanup_file_means_nothing_to_remove_once_the_inventory_is_in(self):
        self.assertEqual(derive_shares({}, build(QUIET), {})["cleanup_files"], 0)
        self.assertIsNone(derive_shares({}, build(findings=[]), {})["cleanup_files"])

    def test_no_system_share_in_the_inventory_is_not_a_clean_result(self):
        values, result = run(build([share("FS01", "Dept", read="Yes", write="No")]))
        self.assertEqual(values["write_tested"], "Yes")
        self.assertEqual(values["system_shares_write_tested"], "No")
        self.assertIsNone(result.metric_scores["system_share_write"])
        self.assertEqual(result.metric_scores["writable_shares"], 1)

    def test_no_admin_share_in_the_inventory_is_not_a_clean_result(self):
        _, result = run(build([share("NAS1", "Media", read="Yes")]))
        self.assertIsNone(result.metric_scores["admin_share_access"])
        self.assertEqual(result.metric_scores["readable_shares"], 2)

    def test_summary_without_findings_file_is_sampled_but_not_scored(self):
        values, result = run(build(QUIET, summaries=[summary()]))
        self.assertEqual(values["sampled"], "Yes")
        self.assertIsNone(values["credential_content_files"])
        for metric in SAMPLED_METRICS:
            self.assertIsNone(result.metric_scores[metric])
        self.assertTrue(any("findings file has not been uploaded" in note for note in values["warnings"]))

    def test_sample_run_that_sampled_no_share_is_not_a_clean_result(self):
        values, result = run(build(QUIET, findings=[], summaries=[]))
        self.assertEqual(
            (values["sampled"], values["shares_sampled"], values["credential_content_files"]), ("Yes", 0, 0)
        )
        for metric in SAMPLED_METRICS:
            self.assertIsNone(result.metric_scores[metric])

    def test_findings_alone_are_scored(self):
        _, result = run(build(QUIET, findings=[]))
        for metric in SAMPLED_METRICS:
            self.assertEqual(result.metric_scores[metric], 1)

    def test_blank_match_count_counts_as_one(self):
        rows = [finding(r"HR\a.csv", "C-SSN", "PII"), finding(r"HR\b.csv", "C-SSN", "PII")]
        rows[0]["MatchCount"] = ""
        rows[1].pop("MatchCount")
        self.assertEqual(derive_shares({}, sampled(rows), {})["regulated_match_total"], 2)

    def test_every_scored_metric_has_a_one_sentence_explanation(self):
        values, result = run(self.full_run())
        self.assertEqual(
            result.metric_scores,
            {
                "admin_share_access": 5,
                "system_share_write": 6,
                "exposed_credentials": 5,
                "exposed_regulated_data": 5,
                "writable_shares": 4,
                "sensitive_filenames": 4,
                "readable_shares": 2,
            },
        )
        self.assertEqual(result.aggregate, 6.0)
        self.assertEqual(result.not_assessed, [])
        self.assertEqual(sorted(result.explanations), sorted(SHARES_METRIC_KEYS))
        for text in result.explanations.values():
            self.assertTrue(text.endswith("."), text)
        self.assertEqual(
            result.explanations["readable_shares"],
            "A regular domain user can read 2 standard shares on 1 host.",
        )
        self.assertEqual(
            result.explanations["exposed_regulated_data"],
            "Health or personal information patterns were found in 2 files (13 matches in all).",
        )


class CoverageTests(SimpleTestCase):
    def warnings(self, artifacts, context=None):
        return derive_shares({}, artifacts, context or {})["warnings"]

    def test_discover_only_run_says_what_was_not_tested(self):
        notes = self.warnings(build([admin("FS01", tested="No"), share("FS01", "Dept", read="Yes")], errors=[]))
        self.assertEqual(
            notes,
            [
                "No administrative share was tested, so administrative share access is not scored.",
                "Write access was not tested, so writable shares and write access to SYSVOL and NETLOGON are "
                "not scored.",
                "File contents were not sampled, so credentials, regulated data and sensitive file names are "
                "not scored.",
            ],
        )

    def test_truncation_unreachable_hosts_referrals_and_cleanup_are_flagged(self):
        notes = self.warnings(DeriveTests().full_run())
        self.assertEqual(
            notes,
            [
                "2 write-test files were left on a share and must be removed by hand. This is an action for "
                "the assessor, not a finding against the client.",
                "2 hosts could not be reached.",
                "The shares of a host could not be listed 1 time (errors while enumerating).",
                "1 share is a DFS referral and needs manual verification.",
                # What each count could not cover: the DFS referral, and an administrative share left untested.
                "Read access could not be judged for 1 of 4 standard shares (not tested, an error or a DFS "
                "referral). The count of those found readable covers the rest.",
                "Read access could not be judged for 1 of 3 administrative shares (not tested, an error or a "
                "DFS referral). The count of those found readable covers the rest.",
                "Write access could not be judged for 1 of 4 standard shares (not tested, an error or a DFS "
                "referral). The count of those found writable covers the rest.",
                "2 of 3 sampled shares were cut short by a depth, entry, file-count or time limit. A share "
                "that was cut short and has no findings was not fully sampled; it is not clean.",
            ],
        )

    def test_truncation_does_not_change_a_score(self):
        findings = [finding(r"HR\Forms\new hire.csv", "C-SSN", "PII", matches=2)]
        whole = run(build(QUIET, findings, [summary(truncated="No")]))[1]
        cut = run(build(QUIET, findings, [summary(truncated="Yes")]))[1]
        self.assertEqual(whole.metric_scores, cut.metric_scores)
        self.assertEqual(whole.aggregate, cut.aggregate)

    def test_missing_errors_and_summary_files_are_said(self):
        notes = self.warnings(build(QUIET, findings=[]))
        self.assertIn(
            "The errors file has not been uploaded, so hosts that could not be reached are not counted.", notes
        )
        self.assertIn(
            "The sampling summary has not been uploaded, so it is not known how many shares were cut short.",
            notes,
        )
        values = derive_shares({}, build(QUIET, findings=[]), {})
        self.assertIsNone(values["hosts_unreachable"])
        self.assertIsNone(values["shares_truncated"])


class ScopeTests(SimpleTestCase):
    """Sampling file contents is a Comprehensive item with its own flag."""

    COMPREHENSIVE = {
        "is_ca_model": True,
        "is_express": False,
        "depth": "comprehensive",
        "option_flags": {"internal.shares": {"content_sampling": True}},
    }
    EXPRESS = {
        "is_ca_model": True,
        "is_express": True,
        "depth": "express",
        "option_flags": {"internal.shares": {"content_sampling": False}},
    }
    FINDINGS = [finding(r"IT\Scripts\map drives.ps1", "C-PASSASSIGN", "Credential")]

    def test_findings_and_summary_are_comprehensive_only_and_flagged(self):
        by_key = {spec.key: spec for spec in DEFINITION.uploads}
        self.assertEqual(list(by_key), ["shares", "findings", "summary", "errors", "cleanup"])
        for key in ("findings", "summary"):
            self.assertTrue(by_key[key].comprehensive_only)
            self.assertEqual(by_key[key].flag, "content_sampling")
            self.assertFalse(option_cards.upload_allowed(by_key[key], DEFINITION, self.EXPRESS))
            self.assertTrue(option_cards.upload_allowed(by_key[key], DEFINITION, self.COMPREHENSIVE))
        for key in ("shares", "errors", "cleanup"):
            self.assertTrue(option_cards.upload_allowed(by_key[key], DEFINITION, self.EXPRESS))
        self.assertTrue(by_key["shares"].required)
        self.assertEqual([key for key, spec in by_key.items() if spec.required], ["shares"])

    def test_comprehensive_without_the_sampling_item_is_not_sampled(self):
        context = dict(self.COMPREHENSIVE, option_flags={"internal.shares": {"content_sampling": False}})
        spec = DEFINITION.uploads[1]
        self.assertFalse(option_cards.upload_allowed(spec, DEFINITION, context))
        values, result = run(sampled(self.FINDINGS), context)
        self.assertEqual(values["sampled"], "No")
        self.assertIsNone(result.metric_scores["exposed_credentials"])

    def test_rows_left_from_another_scope_are_not_counted_on_an_express(self):
        values, result = run(sampled(self.FINDINGS), self.EXPRESS)
        self.assertEqual(values["sampled"], "No")
        self.assertIsNone(values["credential_content_files"])
        self.assertIsNone(values["shares_sampled"])
        self.assertIsNone(result.metric_scores["exposed_credentials"])
        self.assertIn(
            "File contents were not sampled: content sampling is not in this project's scope.",
            values["warnings"],
        )
        self.assertEqual(cap_shares(values, result, sampled(self.FINDINGS), self.EXPRESS), [])

    def test_comprehensive_counts_them(self):
        values, result = run(sampled(self.FINDINGS), self.COMPREHENSIVE)
        self.assertEqual(values["credential_content_files"], 1)
        self.assertEqual(result.metric_scores["exposed_credentials"], 5)

    def test_card_hides_the_sampling_counts_on_an_express(self):
        def titles(context):
            return [section.get("title") for section in option_cards.filtered_sections(DEFINITION, context)]

        self.assertIn("Content sampling", titles(self.COMPREHENSIVE))
        self.assertNotIn("Content sampling", titles(self.EXPRESS))
        self.assertIn("Share inventory", titles(self.EXPRESS))


class UploadContractTests(SimpleTestCase):
    def read(self, text, key):
        spec = next(spec for spec in DEFINITION.uploads if spec.key == key)
        upload = SimpleUploadedFile("rows.csv", text.encode("utf-8-sig"), content_type="text/csv")
        return option_uploads.read_upload(upload, spec)["rows"]

    def test_artifact_keys_are_top_level(self):
        self.assertEqual(
            [(spec.key, spec.artifact_key, spec.artifact_subkey) for spec in DEFINITION.uploads],
            [
                ("shares", "shares", None),
                ("findings", "shares_findings", None),
                ("summary", "shares_summary", None),
                ("errors", "shares_errors", None),
                ("cleanup", "shares_cleanup", None),
            ],
        )
        self.assertTrue(all(spec.fmt == "delimited" and spec.scope is None for spec in DEFINITION.uploads))

    def test_snippet_is_dropped_when_the_findings_file_is_read(self):
        text = (
            "Host,Share,Path,Stage,Category,RuleID,MatchCount,Snippet,SizeBytes,Modified\r\n"
            'FS01,Dept,IT\\Scripts\\map drives.ps1,content,Credential,C-PASSASSIGN,1,"password = hu****r2",'
            "512,2026-02-03 04:05:06\r\n"
        )
        rows = self.read(text, "findings")
        self.assertEqual(
            rows,
            [
                {
                    "Host": "FS01",
                    "Share": "Dept",
                    "Path": r"IT\Scripts\map drives.ps1",
                    "Stage": "content",
                    "Category": "Credential",
                    "RuleID": "C-PASSASSIGN",
                    "MatchCount": "1",
                    "SizeBytes": "512",
                    "Modified": "2026-02-03 04:05:06",
                }
            ],
        )
        self.assertFalse(any("hu****r2" in text for text in strings_in(rows)))

    def test_findings_file_without_the_snippet_column_parses(self):
        text = (
            "Host,Share,Path,Stage,Category,RuleID,MatchCount,SizeBytes,Modified\n"
            "FS01,Dept,HR\\Forms\\new hire.csv,content,PII,C-SSN,2,900,2026-02-03 04:05:06\n"
        )
        rows = self.read(text, "findings")
        self.assertEqual(len(rows), 1)
        values, result = run(build(QUIET, rows, [summary()]))
        self.assertEqual(values["regulated_match_total"], 2)
        self.assertEqual(result.metric_scores["exposed_regulated_data"], 4)

    def test_no_upload_names_the_snippet_column(self):
        for spec in DEFINITION.uploads:
            headers = [header.lower() for header in spec.required_headers + spec.optional_headers]
            self.assertNotIn("snippet", headers)

    def test_inventory_file_as_the_tool_writes_it(self):
        text = (
            "Host,Share,ShareClass,Type,Remark,EnumeratedAs,Tested,RegularRead,RegularWrite,RegularEntries,"
            "AdminEntries,Expected,Notes\n"
            "FS01,C$,Admin,Disk,Default share,admin,Yes,No,Not Tested,,14,No,\n"
            "FS01,Dept,Standard,Disk,,admin,Yes,Yes,Not Tested,8,8,No,\n"
            "DC01,SYSVOL,System,Disk,Logon server share,admin,Yes,Yes,Not Tested,2,2,Yes,\n"
        )
        rows = self.read(text, "shares")
        self.assertEqual(len(rows), 3)
        self.assertEqual(len(rows[0]), 13)
        values, result = run(build(rows))
        self.assertEqual((values["total_shares"], values["readable_shares"]), (3, 1))
        self.assertEqual(result.aggregate, 2.0)

    def test_a_missing_required_column_is_named(self):
        with self.assertRaises(option_uploads.UploadError) as raised:
            text = "Host,Share,ShareClass,Type,Tested,RegularRead\nFS01,Dept,Standard,Disk,Yes,Yes\n"
            self.read(text, "shares")
        self.assertIn("RegularWrite", str(raised.exception))
        with self.assertRaises(option_uploads.UploadError) as raised:
            text = "Host,Share,Stage,Category,RuleID,MatchCount\nFS01,Dept,content,PII,C-SSN,1\n"
            self.read(text, "findings")
        self.assertIn("Path", str(raised.exception))

    def test_summary_errors_and_cleanup_files_as_the_tool_writes_them(self):
        summary_rows = self.read(
            "Host,Share,EntriesListed,FilesOpened,Truncated,CredentialFindings,PHIFindings,PIIFindings,"
            "SensitiveFileFindings,AccessDeniedDirs,Seconds\nFS01,Dept,5000,200,Yes,1,0,2,0,3,41.2\n",
            "summary",
        )
        error_rows = self.read("Host,Share,Stage,Error\nFS09,,reachability,unreachable\n", "errors")
        cleanup_rows = self.read("Host,Share,Path\nFS01,Dept,\\\\FS01\\Dept\\ecfirst-0a1b2c3d.txt\n", "cleanup")
        values = derive_shares({}, build(QUIET, [], summary_rows, error_rows, cleanup_rows), {})
        self.assertEqual(
            (values["shares_truncated"], values["hosts_unreachable"], values["cleanup_files"]), (1, 1, 1)
        )


class CellRuleTests(SimpleTestCase):
    """What each column of the five files may hold (section 4 of the scoring spec)."""

    BY_KEY = {spec.key: spec for spec in DEFINITION.uploads}
    INVENTORY_HEADER = "Host,Share,ShareClass,Type,Tested,RegularRead,RegularWrite"
    FINDINGS_HEADER = "Host,Share,Path,Stage,Category,RuleID,MatchCount,SizeBytes,Modified"

    def read(self, text, key):
        upload = SimpleUploadedFile("rows.csv", text.encode("utf-8"), content_type="text/csv")
        return option_uploads.read_upload(upload, self.BY_KEY[key])["rows"]

    def refused(self, text, key, *named):
        with self.assertRaises(option_uploads.UploadError) as raised:
            self.read(text, key)
        message = str(raised.exception)
        for name in named:
            self.assertIn(name, message)
        return message

    def rule(self, key, column):
        return self.BY_KEY[key].cell_rules[column]

    def test_words_are_the_ones_the_spec_lists(self):
        words = {
            ("shares", "ShareClass"): ("Standard", "Admin", "System"),
            ("shares", "Type"): ("Disk", "Printer", "Device", "IPC", "Unknown"),
            ("shares", "Tested"): ("Yes", "No"),
            ("shares", "RegularRead"): ("Yes", "No", "Manual", "Error"),
            ("shares", "RegularWrite"): ("Yes", "No", "Not Tested"),
            ("shares", "EnumeratedAs"): ("admin", "regular"),
            ("shares", "Expected"): ("Yes", "No"),
            ("findings", "Stage"): ("filename", "content"),
            ("findings", "Category"): ("Credential", "PHI", "PII", "SensitiveFile"),
            ("summary", "Truncated"): ("Yes", "No"),
            ("errors", "Stage"): ("reachability", "enumerate", "read", "write", "sample"),
        }
        for (key, column), choices in words.items():
            with self.subTest(file=key, column=column):
                rule = self.rule(key, column)
                self.assertEqual((rule.kind, rule.choices), ("choice", choices))
        rule_ids = self.rule("findings", "RuleID")
        self.assertEqual(rule_ids.kind, "choice")
        self.assertEqual(
            sorted(rule_ids.choices),
            sorted(
                (
                    "F-KEEPASS F-PRIVKEY F-CREDNAME F-CONFIG F-DIRDUMP C-PASSASSIGN C-CONNSTR C-NETUSE "
                    "C-PSSECURE C-PRIVKEY C-AWSKEY C-CPASSWORD C-BEARER F-PHINAME C-MRN C-DOB C-HL7 C-PATIENT "
                    "C-SSN C-CARD F-BACKUP F-DISK F-MAIL"
                ).split()
            ),
        )

    def test_counts_sizes_and_dates_are_typed(self):
        kinds = {
            ("shares", "RegularEntries"): "count",
            ("shares", "AdminEntries"): "count",
            ("findings", "MatchCount"): "count",
            ("findings", "SizeBytes"): "number",
            ("findings", "Modified"): "date",
            ("summary", "EntriesListed"): "count",
            ("summary", "FilesOpened"): "count",
            ("summary", "CredentialFindings"): "count",
            ("summary", "PHIFindings"): "count",
            ("summary", "PIIFindings"): "count",
            ("summary", "SensitiveFileFindings"): "count",
            ("summary", "AccessDeniedDirs"): "count",
            ("summary", "Seconds"): "number",
        }
        for (key, column), kind in kinds.items():
            with self.subTest(file=key, column=column):
                self.assertEqual(self.rule(key, column).kind, kind)

    def test_cells_every_row_must_have(self):
        required = {
            "shares": ["Host", "Share", "ShareClass", "Type", "Tested", "RegularWrite"],
            "findings": ["Host", "Share", "Path", "Stage", "Category", "RuleID", "MatchCount"],
            "summary": ["Host", "Share", "Truncated"],
            # An error about a whole host has no share.
            "errors": ["Host", "Stage"],
            "cleanup": ["Host", "Share", "Path"],
        }
        for key, columns in required.items():
            spec = self.BY_KEY[key]
            self.assertEqual([name for name, rule in spec.cell_rules.items() if rule.required], columns, key)
            listed = set(spec.required_headers) | set(spec.optional_headers)
            self.assertTrue(set(spec.cell_rules) <= listed, key)
        # Blank on a share that was not tested.
        self.assertFalse(self.rule("shares", "RegularRead").required)

    def test_prose_columns_are_marked(self):
        self.assertEqual(
            {key: spec.free_text_headers for key, spec in self.BY_KEY.items()},
            {"shares": ("Remark", "Notes"), "findings": (), "summary": (), "errors": ("Error",), "cleanup": ()},
        )
        for spec in DEFINITION.uploads:
            for header in spec.free_text_headers:
                self.assertNotIn(header, spec.cell_rules)

    # The two files of the review.

    def test_a_row_with_too_few_cells_is_refused(self):
        self.refused(self.INVENTORY_HEADER + "\nFS,Team,standard,disk,Yes\n", "shares")

    def test_a_column_named_twice_is_refused(self):
        self.refused(self.INVENTORY_HEADER + ",RegularRead\nFS,Team,standard,disk,Yes,Yes,No,No\n", "shares")
        self.refused(self.INVENTORY_HEADER + ", regularread \nFS,Team,standard,disk,Yes,Yes,No,No\n", "shares")

    def test_a_row_with_too_many_cells_is_refused(self):
        self.refused(self.INVENTORY_HEADER + "\nFS,Team,standard,disk,Yes,Yes,No,Yes\n", "shares")

    def test_a_word_the_tool_does_not_write_is_refused_and_not_repeated(self):
        cases = {
            "ShareClass": "FS,Team,Hidden-zq,Disk,Yes,Yes,No",
            "Type": "FS,Team,Standard,Folder-zq,Yes,Yes,No",
            "Tested": "FS,Team,Standard,Disk,Maybe-zq,Yes,No",
            "RegularRead": "FS,Team,Standard,Disk,Yes,True-zq,No",
            "RegularWrite": "FS,Team,Standard,Disk,Yes,Yes,Unknown-zq",
        }
        for column, row in cases.items():
            with self.subTest(column=column):
                message = self.refused(self.INVENTORY_HEADER + "\n" + row + "\n", "shares", column)
                self.assertNotIn("zq", message)

    def test_a_blank_in_a_cell_every_row_must_have_is_refused(self):
        rows = (",Team,Standard,Disk,Yes,Yes,No", "FS,,Standard,Disk,Yes,Yes,No", "FS,Team,Standard,Disk,Yes,Yes,")
        for row in rows:
            with self.subTest(row=row):
                self.refused(self.INVENTORY_HEADER + "\n" + row + "\n", "shares")

    def test_findings_cells_are_checked(self):
        good = "FS01,Dept,HR\\a.csv,content,PII,C-SSN,2,900,2026-02-03 04:05:06"
        self.assertEqual(len(self.read(self.FINDINGS_HEADER + "\n" + good + "\n", "findings")), 1)
        bad = {
            "Stage": good.replace(",content,", ",opened,"),
            "Category": good.replace(",PII,", ",Secret,"),
            "RuleID": good.replace(",C-SSN,", ",C-NEWRULE,"),
            "MatchCount": good.replace(",2,900,", ",two,900,"),
            "SizeBytes": good.replace(",2,900,", ",2,-900,"),
            "Modified": good.replace("2026-02-03 04:05:06", "HR/Reviews/Smith"),
            "Path": good.replace("HR\\a.csv", ""),
        }
        for column, row in bad.items():
            with self.subTest(column=column):
                message = self.refused(self.FINDINGS_HEADER + "\n" + row + "\n", "findings", column)
                self.assertNotIn("Smith", message)

    def test_summary_and_errors_cells_are_checked(self):
        self.refused("Host,Share,Truncated\nFS01,Dept,Partly\n", "summary", "Truncated")
        self.refused("Host,Share,Truncated\nFS01,Dept,\n", "summary", "Truncated")
        self.refused("Host,Share,Truncated,FilesOpened\nFS01,Dept,Yes,-3\n", "summary", "FilesOpened")
        self.refused("Host,Share,Stage,Error\nFS01,Dept,listing,denied\n", "errors", "Stage")
        self.refused("Host,Share,Stage,Error\n,Dept,read,denied\n", "errors", "Host")
        rows = self.read("Host,Share,Stage,Error\nFS09,,reachability,unreachable\nFS01,Dept,sample,\n", "errors")
        self.assertEqual(len(rows), 2)

    def test_files_that_hold_nothing_are_valid(self):
        self.assertEqual(self.read(self.INVENTORY_HEADER + "\n", "shares"), [])
        self.assertEqual(self.read(self.FINDINGS_HEADER + "\n", "findings"), [])
        self.assertEqual(self.read("Host,Share,Truncated\n", "summary"), [])
        self.assertEqual(self.read("Host,Share,Stage,Error\n", "errors"), [])
        self.assertEqual(self.read("Host,Share,Path\n", "cleanup"), [])

    def test_words_are_read_without_regard_to_case_or_spacing(self):
        rows = self.read(self.INVENTORY_HEADER + "\nFS,Team,STANDARD,disk,yes,YES,not tested\n", "shares")
        values, result = run(build(rows))
        self.assertEqual(values["readable_shares"], 1)
        self.assertEqual(result.metric_scores["readable_shares"], 2)


class AnswerTests(SimpleTestCase):
    """Shown, refused when tested, and not known are three things. Only the first two are answers."""

    def scores(self, artifacts, context=None):
        return run(artifacts, context)[1].metric_scores

    def raised(self, artifacts, context=None):
        values, result = run(artifacts, context or {})
        return cap_shares(values, result, artifacts, context or {})

    # The two files of the review, as rows stored before such files were refused.

    def test_blank_read_and_write_cells_are_not_a_clean_result(self):
        row = {"Host": "FS", "Share": "Team", "ShareClass": "standard", "Type": "disk", "Tested": "Yes",
               "RegularRead": "", "RegularWrite": ""}
        artifacts = build([row])
        values, result = run(artifacts)
        self.assertEqual(values["readable_shares"], 0)
        self.assertIsNone(result.metric_scores["readable_shares"])
        self.assertIn("readable_shares", result.not_assessed)
        self.assertIsNone(result.aggregate)
        self.assertEqual(self.raised(artifacts), [])
        self.assertEqual(
            result.explanations["readable_shares"],
            "Read access could not be judged for 1 of 1 standard share (not tested, an error or a DFS referral), "
            "and none was found readable.",
        )
        self.assertIn(
            "Read access could not be judged for 1 of 1 standard share (not tested, an error or a DFS referral) "
            "and none was found readable, so readable shares are not scored.",
            values["warnings"],
        )

    def test_every_unknown_read_word_is_unknown(self):
        for word in ("", "Manual", "Error", "Not Tested", "n/a", "unknown", "?"):
            with self.subTest(word=word):
                inventory = [share("FS01", "Dept", read=word), share("FS01", "Apps", read="No")]
                self.assertIsNone(self.scores(build(inventory))["readable_shares"])
        # A "No" on a row that was not tested is no answer either.
        untested = dict(share("FS01", "Dept"), Tested="No", RegularRead="No")
        self.assertIsNone(self.scores(build([untested]))["readable_shares"])
        blank_tested = dict(share("FS01", "Dept", read="No"), Tested="")
        self.assertIsNone(self.scores(build([blank_tested]))["readable_shares"])

    def test_every_share_tested_and_refused_is_a_clean_result(self):
        inventory = [share("FS01", "Dept", read="No"), share("FS01", "Apps", read="No"), admin("FS01")]
        values, result = run(build(inventory))
        self.assertEqual(result.metric_scores["readable_shares"], 1)
        self.assertEqual(result.metric_scores["admin_share_access"], 1)
        self.assertFalse(any("could not be judged" in note for note in values["warnings"]))

    def test_positive_beside_unknown_is_scored_and_the_gap_is_said(self):
        inventory = [
            share("FS01", "Dept", read="Yes"),
            share("FS01", "Apps", read="Error"),
            share("FS02", "Scans", read=""),
            share("FS02", "Vault", read="No"),
        ]
        artifacts = build(inventory)
        values, result = run(artifacts)
        self.assertEqual(values["readable_shares"], 1)
        self.assertEqual(result.metric_scores["readable_shares"], 2)
        self.assertEqual(
            result.explanations["readable_shares"], "A regular domain user can read 1 standard share on 1 host."
        )
        self.assertIn(
            "Read access could not be judged for 2 of 4 standard shares (not tested, an error or a DFS "
            "referral). The count of those found readable covers the rest.",
            values["warnings"],
        )
        self.assertEqual(self.raised(artifacts), ["File shares readable by all domain users"])

    def test_inventory_with_no_standard_share_has_nothing_readable(self):
        # Nothing of the kind exists, which is an answer (the spec's "only SYSVOL / NETLOGON" row).
        self.assertEqual(self.scores(build([admin("FS01")]))["readable_shares"], 1)

    def test_admin_share_access(self):
        mixed = [admin("FS01"), admin("FS02", tested="No")]
        values, result = run(build(mixed))
        self.assertEqual(values["admin_shares_tested"], "Yes")
        self.assertIsNone(result.metric_scores["admin_share_access"])
        self.assertIn(
            "Read access could not be judged for 1 of 2 administrative shares (not tested, an error or a DFS "
            "referral) and none was found readable, so administrative share access is not scored.",
            values["warnings"],
        )
        errored = [admin("FS01", read="Error"), admin("FS02", "ADMIN$", read="")]
        self.assertIsNone(self.scores(build(errored))["admin_share_access"])
        found = [admin("FS01", read="Yes"), admin("FS02", tested="No"), admin("FS03", read="Error")]
        values, result = run(build(found))
        self.assertEqual(result.metric_scores["admin_share_access"], 5)
        self.assertIn(
            "Read access could not be judged for 2 of 3 administrative shares (not tested, an error or a DFS "
            "referral). The count of those found readable covers the rest.",
            values["warnings"],
        )
        self.assertEqual(self.raised(build(found)), ["Domain users have administrative share access"])
        self.assertEqual(self.scores(build([admin("FS01"), admin("FS02", "ADMIN$")]))["admin_share_access"], 1)
        # A share shown readable is a finding even on a row that says it was not tested.
        odd = dict(admin("FS01", tested="No"), RegularRead="Yes")
        values, result = run(build([odd]))
        self.assertEqual((values["admin_shares_tested"], values["admin_shares_readable"]), ("No", 1))
        self.assertEqual(result.metric_scores["admin_share_access"], 5)
        self.assertFalse(any("No administrative share was tested" in note for note in values["warnings"]))

    def test_writable_shares(self):
        # Write-tested: a readable share with no written answer is a gap.
        gap = [share("FS01", "Dept", read="Yes", write="No"), share("FS01", "Apps", read="Yes")]
        values, result = run(build(gap))
        self.assertEqual(values["write_tested"], "Yes")
        self.assertIsNone(result.metric_scores["writable_shares"])
        self.assertIn(
            "Write access could not be judged for 1 of 2 standard shares (not tested, an error or a DFS "
            "referral) and none was found writable, so writable shares are not scored.",
            values["warnings"],
        )
        for word in ("", "Not Tested", "maybe"):
            rows = [share("FS01", "Dept", read="Yes", write="No"), share("FS01", "Apps", read="Yes", write=word)]
            self.assertIsNone(self.scores(build(rows))["writable_shares"], word)
        # So is a share whose read access is itself not known.
        for word in ("Error", "Manual", ""):
            rows = [share("FS01", "Dept", read="Yes", write="No"), share("FS01", "Apps", read=word)]
            self.assertIsNone(self.scores(build(rows))["writable_shares"], word)
        # The tool write-tests only what the user can list: a share that refused the listing is not writable.
        refused = [share("FS01", "Dept", read="Yes", write="No"), share("FS01", "Vault", read="No")]
        values, result = run(build(refused))
        self.assertEqual(result.metric_scores["writable_shares"], 1)
        self.assertFalse(any("Write access could not be judged" in note for note in values["warnings"]))
        # A positive is scored whatever else is missing, and the gap is said.
        found = gap + [share("FS02", "Scans", read="Yes", write="Yes")]
        values, result = run(build(found))
        self.assertEqual(result.metric_scores["writable_shares"], 4)
        self.assertIn(
            "Write access could not be judged for 1 of 3 standard shares (not tested, an error or a DFS "
            "referral). The count of those found writable covers the rest.",
            values["warnings"],
        )
        self.assertIn("File shares writable by all domain users", self.raised(build(found)))

    def test_system_share_write(self):
        sysvol = share("DC01", "SYSVOL", "System", read="Yes", write="No")
        netlogon = share("DC01", "NETLOGON", "System", read="Yes")
        values, result = run(build([sysvol, netlogon]))
        self.assertEqual(values["system_shares_write_tested"], "Yes")
        self.assertIsNone(result.metric_scores["system_share_write"])
        self.assertIn(
            "Write access could not be judged for 1 of 2 SYSVOL or NETLOGON shares (not tested, an error or a "
            "DFS referral) and none was found writable, so write access to SYSVOL and NETLOGON is not scored.",
            values["warnings"],
        )
        # A system share that refused the listing still needs a written answer: it is readable by design.
        hidden = share("DC02", "SYSVOL", "System", read="No")
        self.assertIsNone(self.scores(build([sysvol, hidden]))["system_share_write"])
        both = [sysvol, dict(netlogon, RegularWrite="No")]
        self.assertEqual(self.scores(build(both))["system_share_write"], 1)
        found = [dict(sysvol, RegularWrite="Yes"), netlogon]
        values, result = run(build(found))
        self.assertEqual(result.metric_scores["system_share_write"], 6)
        self.assertIn(
            "Write access could not be judged for 1 of 2 SYSVOL or NETLOGON shares (not tested, an error or a "
            "DFS referral). The count of those found writable covers the rest.",
            values["warnings"],
        )
        self.assertIn("Domain users can modify SYSVOL or NETLOGON", self.raised(build(found)))

    def test_a_row_whose_type_or_class_cannot_be_read_is_not_a_clean_result(self):
        quiet = share("FS01", "Vault", read="No")
        for cell in ({"Type": ""}, {"Type": "Folder"}, {"ShareClass": ""}, {"ShareClass": "Hidden"}):
            with self.subTest(cell=cell):
                odd = dict(share("FS01", "Dept", read="No"), **cell)
                values, result = run(build([quiet, admin("FS01"), odd]))
                self.assertIsNone(result.metric_scores["readable_shares"])
                self.assertIsNone(result.metric_scores["admin_share_access"])
                self.assertIn(
                    "1 row of the share inventory has a share type or class that could not be read, so the "
                    "access recorded there is not counted.",
                    values["warnings"],
                )
        # A share type the tool itself calls unknown is not a disk share, as the spec counts them.
        unknown_type = share("FS01", "Odd", share_type="Unknown", tested="No")
        self.assertEqual(self.scores(build([quiet, admin("FS01"), unknown_type]))["readable_shares"], 1)

    def test_sampled_metrics_with_rows_that_cannot_be_read(self):
        odd = dict(finding(r"HR\a.csv", "C-SSN", "PII"), Stage="x", Category="x")
        values, result = run(sampled([odd]))
        for metric in SAMPLED_METRICS:
            self.assertIsNone(result.metric_scores[metric], metric)
            self.assertEqual(
                result.explanations[metric],
                "1 row of the findings file has a stage or category that could not be read, and no other "
                "finding counts here.",
            )
        self.assertIn(
            "1 row of the findings file has a stage or category that could not be read and is not counted, "
            "so a metric with no other finding is not scored.",
            values["warnings"],
        )
        self.assertEqual(self.raised(sampled([odd])), [])
        for cell in ({"Stage": ""}, {"Category": ""}, {"Stage": "opened"}, {"Category": "Secret"}):
            row = dict(finding(r"HR\a.csv", "C-SSN", "PII"), **cell)
            self.assertIsNone(self.scores(sampled([row]))["exposed_regulated_data"], cell)
        # A finding that can be read is scored; the metrics with none stay unassessed.
        credential = finding(r"IT\Scripts\map drives.ps1", "C-PASSASSIGN", "Credential")
        scores = self.scores(sampled([odd, credential]))
        self.assertEqual(scores["exposed_credentials"], 5)
        self.assertIsNone(scores["exposed_regulated_data"])
        self.assertIsNone(scores["sensitive_filenames"])

    def test_empty_findings_file_means_nothing_found(self):
        scores = self.scores(sampled([]))
        for metric in SAMPLED_METRICS:
            self.assertEqual(scores[metric], 1)

    def test_truncation_and_error_stages_that_cannot_be_read_are_said(self):
        summaries = [summary(), summary(share_name="Scans", truncated=""), summary(share_name="Apps", truncated="?")]
        errors = [
            {"Host": "FS09", "Share": "", "Stage": "reachability", "Error": "unreachable"},
            {"Host": "FS08", "Share": "", "Stage": "", "Error": "unreachable"},
        ]
        values = derive_shares({}, build(QUIET, [], summaries, errors), {})
        self.assertEqual(
            (values["shares_sampled"], values["shares_truncated"], values["hosts_unreachable"]), (3, 0, 1)
        )
        self.assertIn("It is not known whether 2 sampled shares were cut short.", values["warnings"])
        self.assertIn(
            "1 row of the errors file has a stage that could not be read and is not counted.", values["warnings"]
        )

    def test_an_override_still_wins_over_a_metric_that_could_not_be_judged(self):
        artifacts = build([share("FS01", "Dept", read="Error")])
        _, result = run(artifacts, area={"readable_shares_score_override": 3})
        self.assertEqual(result.metric_scores["readable_shares"], 3)

    def test_nothing_about_coverage_names_a_host_a_share_or_a_cell(self):
        inventory = [
            share("FS-zq01", "Dept-zq", read="Error-zq"),
            dict(share("FS-zq02", "Apps-zq"), Type="Folder-zq", Notes="see-zq", Remark="rem-zq"),
            dict(admin("FS-zq03"), RegularRead="odd-zq"),
        ]
        errors = [{"Host": "FS-zq", "Share": "", "Stage": "st-zq", "Error": "e-zq"}]
        values, result = run(build(inventory, errors=errors))
        text = json.dumps({"values": values, "notes": result.explanations})
        self.assertNotIn("zq", text)


class CleanupShareTests(SimpleTestCase):
    """The shares listed for cleanup carry a host and share name, never a cell that is not one."""

    def test_ordinary_names_are_kept(self):
        rows = [{"Host": "FS01", "Share": "Dept", "Path": r"\\FS01\Dept\ecfirst-0a1b2c3d.txt"}]
        values = derive_shares({}, build(QUIET, cleanup=rows), {})
        self.assertEqual(values["cleanup_shares"], [{"host": "FS01", "share": "Dept", "files": 1}])

    def test_a_path_or_identifier_in_the_host_or_share_cell_is_not_copied(self):
        rows = [
            {"Host": r"FS01\Dept\HR\Okafor Ngozi", "Share": "C:/Users/Okafor", "Path": "x.txt"},
            {"Host": "srv-2024-03-15", "Share": "jane.roe@example.org", "Path": "x.txt"},
        ]
        values = derive_shares({}, build(QUIET, cleanup=rows), {})
        self.assertEqual(
            sorted(values["cleanup_shares"], key=lambda row: row["host"]),
            [
                {"host": HOST_PLACEHOLDER, "share": SHARE_PLACEHOLDER, "files": 1},
                {"host": "srv-\u2022\u2022\u2022", "share": "\u2022\u2022\u2022", "files": 1},
            ],
        )
        text = json.dumps(values, ensure_ascii=False)
        for word in ("Okafor", "Users", "2024-03-15", "jane.roe", "example.org"):
            self.assertNotIn(word, text)


class CapTests(SimpleTestCase):
    SPEC = [
        (
            "Domain users can modify SYSVOL or NETLOGON",
            "Restrict write access on SYSVOL and NETLOGON to Domain Admins and review existing scripts and "
            "policies for unauthorized changes.",
            10,
        ),
        (
            "Domain users have administrative share access",
            "Remove Domain Users and other broad groups from the local Administrators group on the affected "
            "systems.",
            9,
        ),
        (
            "Credentials stored in files readable by all domain users",
            "Remove the files or restrict access to them, and change every credential they contain.",
            9,
        ),
        (
            "Sensitive data stored in file shares readable by all domain users",
            "Restrict the affected shares to the workforce members who need the data and move regulated "
            "data to a managed repository.",
            8,
        ),
        (
            "File shares writable by all domain users",
            "Limit write access to the groups that need it and remove Everyone, Authenticated Users and Domain "
            "Users from share and NTFS write permissions.",
            6,
        ),
        (
            "Potentially sensitive files stored in broadly accessible file shares",
            "Review the identified password stores, key files, backups and archives, and remove or restrict "
            "them.",
            5,
        ),
        (
            "File shares readable by all domain users",
            "Review each share that any domain user can read and restrict access according to least privilege.",
            4,
        ),
    ]

    def raised(self, artifacts, context=None):
        context = context or {}
        values, result = run(artifacts, context)
        return cap_shares(values, result, artifacts, context)

    def test_seven_entries_with_the_spec_text_and_scores(self):
        self.assertEqual(list(SHARES_CAP_ISSUES), [issue for issue, _, _ in self.SPEC])
        self.assertEqual(list(DEFINITION.cap_defaults), list(SHARES_CAP_ISSUES))
        for issue, recommendation, score in self.SPEC:
            entry = SHARES_CAP_DEFAULTS[issue]
            self.assertEqual((entry["recommendation"], entry["score"]), (recommendation, score))
            self.assertTrue(0 < len(entry["short_action"]) <= 140, issue)
            self.assertTrue(entry["short_action"].endswith("."), issue)

    def test_all_seven_are_raised_in_order(self):
        self.assertEqual(self.raised(DeriveTests().full_run()), list(SHARES_CAP_ISSUES))

    def test_nothing_found_raises_nothing(self):
        self.assertEqual(self.raised(sampled([])), [])
        self.assertEqual(self.raised({}), [])

    def test_each_entry_is_raised_from_its_own_count(self):
        cases = {
            "Domain users can modify SYSVOL or NETLOGON": build(
                [share("DC01", "SYSVOL", "System", write="Yes")]
            ),
            "Domain users have administrative share access": build([admin("FS01", read="Yes")]),
            "Credentials stored in files readable by all domain users": sampled(
                [finding(r"IT\Scripts\map drives.ps1", "C-PASSASSIGN", "Credential")]
            ),
            "Sensitive data stored in file shares readable by all domain users": sampled(
                [finding(r"HR\Forms\new hire.csv", "C-SSN", "PII")]
            ),
            "File shares writable by all domain users": build([share("FS01", "Dept", write="Yes")]),
            "Potentially sensitive files stored in broadly accessible file shares": sampled(
                [finding(r"IT\Dumps\site.bak", "F-BACKUP", "SensitiveFile", "filename")]
            ),
            "File shares readable by all domain users": build([share("FS01", "Dept", read="Yes")]),
        }
        self.assertEqual(sorted(cases), sorted(SHARES_CAP_ISSUES))
        for issue, artifacts in cases.items():
            with self.subTest(issue=issue):
                self.assertEqual(self.raised(artifacts), [issue])

    def test_credential_named_file_raises_the_filename_entry(self):
        artifacts = sampled([finding(r"IT\Vault\team.kdbx", "F-KEEPASS", "Credential", "filename")])
        self.assertEqual(
            self.raised(artifacts), ["Potentially sensitive files stored in broadly accessible file shares"]
        )

    # A Group Policy Preferences password is the gpp_passwords issue of AD Attack Paths. The
    # credentials entry is left to that one only when it is really raised for the same domain.

    GPP = finding(
        r"corp.example\Policies\{31B2}\Machine\Preferences\Groups\Groups.xml",
        "C-CPASSWORD",
        "Credential",
        host="DC01",
        share_name="SYSVOL",
    )
    CREDENTIALS = "Credentials stored in files readable by all domain users"
    GPP_ISSUE = "Plaintext Credentials Recoverable from Group Policy Preferences on SYSVOL"
    SAME_DOMAIN = {"facts": {"gpp_passwords_cap_domains": ["corp.example"]}}
    AAP_IN_SCOPE = {"iam": {"selected": True, "ad_attack_paths": True}}
    AAP_OUT_OF_SCOPE = {"iam": {"selected": True, "ad_attack_paths": False}}

    def built_context(self, scoping, cap_map):
        """The context as a rebuild builds it from the attack-path action plan it has just made."""

        context = {"scoping": scoping, "facts": {}}
        set_attack_path_cap_facts(context, cap_map)
        return context

    def test_cpassword_alone_is_not_raised_when_the_same_domain_has_the_attack_path_entry(self):
        self.assertNotIn(self.CREDENTIALS, self.raised(sampled([self.GPP]), self.SAME_DOMAIN))
        # The count and the score still show it.
        values, result = run(sampled([self.GPP]), self.SAME_DOMAIN)
        self.assertEqual(values["credential_content_files"], 1)
        self.assertEqual(result.metric_scores["exposed_credentials"], 5)

    def test_domain_names_are_compared_without_regard_to_case_or_a_closing_dot(self):
        for listed in (["CORP.EXAMPLE"], ["corp.example."], ("  corp.example  ",), {"corp.example"}):
            context = {"facts": {"gpp_passwords_cap_domains": listed}}
            self.assertNotIn(self.CREDENTIALS, self.raised(sampled([self.GPP]), context), listed)
        upper = dict(self.GPP, Path=self.GPP["Path"].upper(), Share="sysvol")
        self.assertNotIn(self.CREDENTIALS, self.raised(sampled([upper]), self.SAME_DOMAIN))
        forward = dict(self.GPP, Path=self.GPP["Path"].replace("\\", "/"))
        self.assertNotIn(self.CREDENTIALS, self.raised(sampled([forward]), self.SAME_DOMAIN))
        in_full = dict(self.GPP, Path="\\\\DC01\\SYSVOL\\" + self.GPP["Path"])
        self.assertNotIn(self.CREDENTIALS, self.raised(sampled([in_full]), self.SAME_DOMAIN))

    def test_cpassword_alone_is_raised_when_no_domain_has_the_attack_path_entry(self):
        contexts = (
            {},
            {"facts": {}},
            {"facts": {"gpp_passwords_cap_domains": []}},
            {"facts": {"gpp_passwords_cap_domains": None}},
            {"facts": {"gpp_passwords_cap_domains": "corp.example"}},
            {"facts": {"gpp_passwords_cap_domains": [None, "", 7]}},
        )
        for context in contexts:
            self.assertIn(self.CREDENTIALS, self.raised(sampled([self.GPP]), context), context)

    def test_the_retired_fact_is_never_read(self):
        # ``gpp_passwords_raised`` said only that some kept attack-path value was above zero.
        for context in (
            {"facts": {"gpp_passwords_raised": True}},
            {"facts": {"gpp_passwords_raised": True, "gpp_passwords_cap_domains": []}},
            {"facts": {"gpp_passwords_raised": True, "gpp_passwords_cap_domains": ["other.example"]}},
        ):
            self.assertIn(self.CREDENTIALS, self.raised(sampled([self.GPP]), context), context)
        quiet = {"facts": {"gpp_passwords_raised": False, "gpp_passwords_cap_domains": ["corp.example"]}}
        self.assertNotIn(self.CREDENTIALS, self.raised(sampled([self.GPP]), quiet))

    def test_cpassword_in_a_different_domain_is_raised(self):
        context = {"facts": {"gpp_passwords_cap_domains": ["other.example", "corp.example.com", "example"]}}
        self.assertIn(self.CREDENTIALS, self.raised(sampled([self.GPP]), context))
        # Two domains found, one covered: the other still raises the entry.
        second = dict(self.GPP, Path=self.GPP["Path"].replace("corp.example", "lab.example"))
        self.assertIn(self.CREDENTIALS, self.raised(sampled([self.GPP, second]), self.SAME_DOMAIN))
        both = {"facts": {"gpp_passwords_cap_domains": ["corp.example", "lab.example"]}}
        self.assertNotIn(self.CREDENTIALS, self.raised(sampled([self.GPP, second]), both))

    def test_cpassword_that_cannot_be_tied_to_the_domain_is_raised(self):
        elsewhere = [
            dict(self.GPP, Share="Deploy"),
            dict(self.GPP, Share="SYSVOL2"),
            dict(self.GPP, Path=r"corp.example\scripts\old\Groups.xml"),
            dict(self.GPP, Path=r"Policies\{31B2}\Machine\Preferences\Groups\Groups.xml"),
            dict(self.GPP, Path=r"backup\corp.example\Policies\{31B2}\Groups.xml"),
            dict(self.GPP, Path=r"corp.example\Policies"),
            dict(self.GPP, Path=r"other.example\..\corp.example\Policies\{31B2}\Groups.xml"),
            dict(self.GPP, Path=r"corp.example\Policies\..\..\other.example\Groups.xml"),
            dict(self.GPP, Path=r"\\DC01\Deploy\corp.example\Policies\{31B2}\Groups.xml"),
            dict(self.GPP, Path=""),
            # NETLOGON is the scripts folder of one domain: its paths name no domain.
            dict(self.GPP, Share="NETLOGON", Path=r"old\Groups.xml"),
        ]
        for row in elsewhere:
            with self.subTest(share=row["Share"], path=row["Path"]):
                self.assertIn(self.CREDENTIALS, self.raised(sampled([row]), self.SAME_DOMAIN))

    def test_cpassword_with_another_credential_is_raised(self):
        other = finding(r"IT\Scripts\map drives.ps1", "C-NETUSE", "Credential")
        self.assertIn(self.CREDENTIALS, self.raised(sampled([self.GPP, other]), self.SAME_DOMAIN))
        # Another rule on the same file as the cpassword counts too.
        same_file = dict(self.GPP, RuleID="C-PASSASSIGN")
        self.assertIn(self.CREDENTIALS, self.raised(sampled([self.GPP, same_file]), self.SAME_DOMAIN))
        # So does a second credential beside it in the same policy folder.
        beside = dict(self.GPP, Path=r"corp.example\Policies\{31B2}\Machine\Scripts\startup.ps1", RuleID="C-NETUSE")
        self.assertIn(self.CREDENTIALS, self.raised(sampled([self.GPP, beside]), self.SAME_DOMAIN))

    def test_cpassword_name_match_does_not_stand_in_for_content(self):
        name_row = finding(r"IT\Old\passwords.txt", "F-CREDNAME", "Credential", "filename")
        raised = self.raised(sampled([self.GPP, name_row]), self.SAME_DOMAIN)
        self.assertNotIn(self.CREDENTIALS, raised)
        self.assertIn("Potentially sensitive files stored in broadly accessible file shares", raised)

    # The fact as the rebuild builds it, from the attack-path action plan and the project's scope.

    def test_kept_attack_path_data_with_the_option_out_of_scope_keeps_the_entry(self):
        cap_map = {"corp.example": {self.GPP_ISSUE: {"recommendation": "x", "score": 9}}}
        context = self.built_context(self.AAP_OUT_OF_SCOPE, cap_map)
        self.assertEqual(context["facts"]["gpp_passwords_cap_domains"], [])
        self.assertIn(self.CREDENTIALS, self.raised(sampled([self.GPP]), context))

    def test_domain_with_no_raised_attack_path_entry_keeps_the_entry(self):
        # In scope, but the action plan holds no Group Policy password entry (or one with no domain).
        for cap_map in ({}, {"corp.example": {"Another issue": {"score": 5}}}, {"": {self.GPP_ISSUE: {"score": 9}}}):
            context = self.built_context(self.AAP_IN_SCOPE, cap_map)
            self.assertEqual(context["facts"]["gpp_passwords_cap_domains"], [])
            self.assertIn(self.CREDENTIALS, self.raised(sampled([self.GPP]), context))

    def test_same_domain_in_scope_in_both_is_raised_once_by_attack_paths(self):
        cap_map = {"CORP.example": {self.GPP_ISSUE: {"recommendation": "x", "score": 9}}}
        context = self.built_context(self.AAP_IN_SCOPE, cap_map)
        self.assertEqual(context["facts"]["gpp_passwords_cap_domains"], ["corp.example"])
        self.assertNotIn(self.CREDENTIALS, self.raised(sampled([self.GPP]), context))
        # A second credential that is not a Group Policy password keeps the File Shares entry.
        other = finding(r"IT\Scripts\map drives.ps1", "C-PASSASSIGN", "Credential")
        self.assertIn(self.CREDENTIALS, self.raised(sampled([self.GPP, other]), context))

    def test_different_domain_in_scope_keeps_the_entry(self):
        cap_map = {"other.example": {self.GPP_ISSUE: {"recommendation": "x", "score": 9}}}
        context = self.built_context(self.AAP_IN_SCOPE, cap_map)
        self.assertEqual(context["facts"]["gpp_passwords_cap_domains"], ["other.example"])
        self.assertIn(self.CREDENTIALS, self.raised(sampled([self.GPP]), context))


class NoRawPathTests(SimpleTestCase):
    """A path from a share reaches no count, explanation, warning or CAP text."""

    def test_nothing_built_here_holds_a_path(self):
        artifacts = DeriveTests().full_run()
        context = {"facts": {"gpp_passwords_raised": False}}
        values, result = run(artifacts, context)
        issues = cap_shares(values, result, artifacts, context)
        built = {
            "values": values,
            "explanations": result.explanations,
            "extra": result.extra,
            "issues": issues,
            "cap": {issue: SHARES_CAP_DEFAULTS[issue] for issue in issues},
            "card": DEFINITION.card,
            "labels": DEFINITION.metric_labels,
        }
        serialised = json.dumps(built, ensure_ascii=False)
        held = list(strings_in(built))
        paths = [row["Path"] for key in ("shares_findings", "shares_cleanup") for row in artifacts[key]]
        self.assertEqual(len(paths), 12)
        for path in paths:
            parts = [part for part in path.split("\\") if part]
            for needle in {path, parts[-1], json.dumps(path)[1:-1]}:
                with self.subTest(needle=needle):
                    self.assertNotIn(needle, serialised)
                    self.assertFalse(any(needle in text for text in held))
        # The deeper folders of the fixture paths are not there either.
        for folder in ("Scripts", "Forms", "Exports", "Dumps", "0a1b2c3d"):
            self.assertNotIn(folder, serialised)
        self.assertNotIn("\\\\", serialised)


class DefinitionTests(SimpleTestCase):
    def test_definition(self):
        self.assertEqual(len(DEFINITIONS), 1)
        self.assertIsInstance(DEFINITION, OptionDefinition)
        self.assertEqual(
            (DEFINITION.option_id, DEFINITION.workbook_key, DEFINITION.cap_section, DEFINITION.label),
            ("internal.shares", "shares", "shares", "File Shares"),
        )
        self.assertEqual(
            DEFINITION.metric_keys,
            (
                "admin_share_access",
                "system_share_write",
                "exposed_credentials",
                "exposed_regulated_data",
                "writable_shares",
                "sensitive_filenames",
                "readable_shares",
            ),
        )
        self.assertEqual(DEFINITION.metric_keys, SHARES_METRIC_KEYS)
        self.assertEqual(sorted(DEFINITION.metric_labels), sorted(SHARES_METRIC_KEYS))
        self.assertIs(DEFINITION.derive, derive_shares)
        self.assertIs(DEFINITION.score, score_shares)
        self.assertIs(DEFINITION.cap, cap_shares)

    def test_card_shows_only_values_that_derive_gives(self):
        values = derive_shares({}, {}, {})
        sections = DEFINITION.card["sections"]
        self.assertEqual(
            [section["type"] for section in sections],
            ["uploads", "notice", "table", "warnings", "metrics", "metrics", "download", "scores"],
        )
        for section in sections:
            for item in section.get("items", []):
                self.assertIn(item["path"], values)
            if section.get("path"):
                self.assertIn(section["path"], values)
            if section.get("show_if"):
                self.assertIn(section["show_if"]["path"], values)
        shown = [item["path"] for section in sections for item in section.get("items", [])]
        for key in (
            "hosts_enumerated hosts_unreachable total_shares readable_shares readable_hosts write_tested "
            "writable_shares admin_shares_readable admin_share_hosts system_shares_writable manual_shares "
            "sampled shares_sampled shares_truncated credential_content_files credential_filename_files "
            "regulated_content_files regulated_match_total sensitive_filename_files cleanup_files"
        ).split():
            self.assertIn(key, shown)

    def test_cleanup_notice_is_for_the_assessor_and_shows_only_with_rows(self):
        notice = next(section for section in DEFINITION.card["sections"] if section["type"] == "notice")
        self.assertIn("action for the assessor", notice["text"])
        self.assertEqual(notice["show_if"], {"path": "cleanup_action_required", "equals": True})
        self.assertIs(derive_shares({}, build(QUIET), {})["cleanup_action_required"], False)
        self.assertIs(derive_shares({}, build(QUIET, cleanup=[]), {})["cleanup_action_required"], False)
        left_behind = {"Host": "FS01", "Share": "Dept", "Path": r"\\FS01\Dept\ecfirst-0a1b2c3d.txt"}
        with_rows = build(QUIET, cleanup=[left_behind])
        self.assertIs(derive_shares({}, with_rows, {})["cleanup_action_required"], True)

    def test_card_offers_the_full_path_findings_list_where_contents_are_sampled(self):
        section = next(section for section in DEFINITION.card["sections"] if section["type"] == "download")
        self.assertEqual(section["action"], "share_findings_export")
        self.assertEqual(section["label"], "Export findings list (full paths)")
        self.assertIn("Send only through a protected channel.", section["text"])
        self.assertEqual(section["show_if"], {"path": "sampled", "equals": "Yes"})
        express = option_cards.filtered_sections(DEFINITION, ScopeTests.EXPRESS)
        full = option_cards.filtered_sections(DEFINITION, ScopeTests.COMPREHENSIVE)
        self.assertNotIn("download", [item["type"] for item in express])
        self.assertIn("download", [item["type"] for item in full])

    def test_card_has_no_typed_field(self):
        payload = {
            "readable_shares": 99,
            "warnings": ["x"],
            "readable_shares_score_override": 3,
            "readable_shares_score_override_note": "Read access is by design here.",
        }
        values = option_cards.normalize_card_payload(DEFINITION, payload, {}, {})
        self.assertEqual(values["readable_shares_score_override"], 3)
        self.assertNotIn("readable_shares", values)
        self.assertNotIn("warnings", values)

    def test_derive_returns_separate_lists_each_time(self):
        first = derive_shares({}, {}, {})
        first["cleanup_shares"].append("x")
        first["warnings"].append("x")
        second = derive_shares({}, {}, {})
        self.assertEqual((second["cleanup_shares"], second["warnings"]), ([], []))
        self.assertEqual(shares._NOTHING_UPLOADED["cleanup_shares"], [])


class RebuildTests(TestCase):
    """The definition run by a project's rebuild, through the upload view."""

    @classmethod
    def setUpTestData(cls):
        cls.password = "SuperNaturalReporting!"
        cls.user = MgrFactory(password=cls.password)

    def upload(self, project, key, text):
        url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": project.pk})
        upload = SimpleUploadedFile("rows.csv", text.encode("utf-8"), content_type="text/csv")
        return self.client.post(url, {"option_upload": upload, "option": "internal.shares", "upload_key": key})

    def test_upload_is_scored_and_raises_cap_entries_without_a_path_on_the_page(self):
        self.assertTrue(self.client.login(username=self.user.username, password=self.password))
        inventory = (
            "Host,Share,ShareClass,Type,Tested,RegularRead,RegularWrite\n"
            "FS01,C$,Admin,Disk,Yes,No,Not Tested\n"
            "FS01,Dept,Standard,Disk,Yes,Yes,Yes\n"
            "DC01,SYSVOL,System,Disk,Yes,Yes,No\n"
        )
        findings = (
            "Host,Share,Path,Stage,Category,RuleID,MatchCount,Snippet,SizeBytes,Modified\n"
            "FS01,Dept,HR\\Reviews\\Jones Amy\\review notes.txt,content,Credential,C-PASSASSIGN,1,pw=hu****r2,"
            "10,2026-02-03 04:05:06\n"
        )
        with registered(*DEFINITIONS):
            project = ca_project()
            response = self.upload(project, "shares", inventory)
            self.assertEqual(response.status_code, 200, response.content)
            response = self.upload(project, "findings", findings)
            self.assertEqual(response.status_code, 200, response.content)
            body = response.content.decode("utf-8")
            self.assertNotIn("Jones Amy", body)
            self.assertNotIn("review notes", body)
            self.assertNotIn("hu****r2", body)

            project.refresh_from_db()
            self.assertNotIn("Snippet", project.data_artifacts["shares_findings"][0])
            area = project.workbook_data["shares"]
            self.assertEqual((area["readable_shares"], area["credential_content_files"]), (1, 1))
            self.assertNotIn("Jones Amy", json.dumps(project.workbook_data))
            grade = project.workbook_data["external_internal_grades"]["internal"]["shares"]
            self.assertEqual(grade["metric_scores"]["exposed_credentials"], 5)
            self.assertEqual(grade["metric_scores"]["writable_shares"], 4)
            self.assertEqual(grade["metric_scores"]["system_share_write"], 1)
            self.assertEqual(grade["computed_score"], 5.0)
            cap_map = project.cap["shares"]["shares_cap_map"]
            self.assertEqual(
                sorted(cap_map),
                [
                    "Credentials stored in files readable by all domain users",
                    "File shares readable by all domain users",
                    "File shares writable by all domain users",
                ],
            )
            self.assertEqual(cap_map["File shares writable by all domain users"]["score"], 6)
            self.assertNotIn("Jones Amy", json.dumps(project.cap))

            express = ca_project(depth="express")
            self.assertEqual(self.upload(express, "findings", findings).status_code, 400)
