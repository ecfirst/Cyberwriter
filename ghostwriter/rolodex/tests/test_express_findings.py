"""Tests for the Express findings summary and the shared CAP row collection."""

# Standard Libraries
import json
from pathlib import Path

# Django Imports
from django.test import SimpleTestCase, TestCase

# Ghostwriter Libraries
from ghostwriter.factories import ProjectFactory
from ghostwriter.modules.reportwriter.cap_rows import collect_cap_rows
from ghostwriter.modules.reportwriter.report.xlsx import ExportReportXlsx
from ghostwriter.rolodex import ca_scope
from ghostwriter.rolodex.express_findings import (
    EXPRESS_AREA_LIMIT,
    EXPRESS_TOP_LIMIT,
    SHORT_ACTION_MAX_LENGTH,
    build_express_findings,
    nexpose_scan_rows,
    rank_express_rows,
    shorten_action,
)
from ghostwriter.rolodex.models import GeneralCapMapping, VulnerabilityMatrixEntry
from ghostwriter.rolodex.tests.ca_helpers import apply_scope

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "cap"


def load(name):
    with open(FIXTURES / name, encoding="utf-8") as handle:
        return json.load(handle)


def row(section, issue, score, systems=None, recommendation="Fix it. Then check it.", **extra):
    data = {
        "section": section,
        "score": score,
        "numeric_score": None if score is None else float(score),
        "system": ", ".join(systems or []),
        "systems": list(systems or []),
        "issue": issue,
        "recommendation": recommendation,
    }
    data.update(extra)
    return data


def scan(*issues):
    """Scan metrics as ``data_artifacts`` holds them: (title, severity, action, systems)."""

    return {
        "unique_issues": [
            {"issue": title, "severity": severity, "remediation": action}
            for title, severity, action, _systems in issues
        ],
        "cap_systems": [
            {"key": title.lower(), "title": title, "systems": list(systems)}
            for title, _severity, _action, systems in issues
        ],
    }


# The scans behind the vulnerability entries of ``cap_sample.json``.
SAMPLE_SCANS = {
    "external_nexpose_metrics": scan(("TLS 1.0 enabled", 4, "Disable TLS 1.0 and 1.1.", ["203.0.113.10"])),
    "internal_nexpose_metrics": scan(
        (
            "Unsupported Windows Server",
            9,
            "Replace unsupported operating systems.",
            ["10.0.0.5", "10.0.0.6", "10.0.0.7"],
        )
    ),
}


def scope_for(preset="On-Premises", depth="express"):
    answers = dict(ca_scope.CA_PRESETS[preset])
    answers.update({"depth": depth, "users": 600})
    return ca_scope.build_scope(answers)


class CapRowTests(SimpleTestCase):
    """The CAP spreadsheet must list what it listed before the rows were shared."""

    def test_spreadsheet_rows_are_unchanged(self):
        exporter = ExportReportXlsx.__new__(ExportReportXlsx)
        rows = exporter._collect_cap_entries(load("cap_sample.json"))  # pylint: disable=protected-access
        self.assertEqual(json.loads(json.dumps(rows, default=str)), load("cap_sheet_rows_at_head.json"))

    def test_empty_cap(self):
        self.assertEqual(collect_cap_rows(None), [])
        self.assertEqual(collect_cap_rows({}), [])
        self.assertEqual(collect_cap_rows([]), [])

    def test_text_only_entries_are_returned_only_on_request(self):
        cap = load("cap_sample.json")
        self.assertEqual([r for r in collect_cap_rows(cap) if r["section"] == "dns"], [])
        dns = [r for r in collect_cap_rows(cap, include_unscored_text=True) if r["section"] == "dns"]
        self.assertEqual(len(dns), 3)
        self.assertTrue(all(r["numeric_score"] is None for r in dns))
        self.assertEqual(sorted({r["system"] for r in dns}), ["example.com", "example.org"])

    def test_systems_are_split_into_names(self):
        rows = {r["issue"]: r for r in collect_cap_rows(load("cap_sample.json"))}
        self.assertEqual(rows["Unsupported Windows Server"]["systems"], ["10.0.0.5", "10.0.0.6", "10.0.0.7"])
        self.assertEqual(rows["Any-to-any rule"]["systems"], ["FW-EDGE", "FW-CORE"])
        self.assertEqual(rows["Weak database credentials"]["systems"], [])


class ShortenActionTests(SimpleTestCase):
    def test_first_sentence(self):
        self.assertEqual(shorten_action("Disable TLS 1.0. Then test clients."), "Disable TLS 1.0.")

    def test_version_numbers_do_not_end_the_sentence(self):
        self.assertEqual(shorten_action("Upgrade to 2.4.1 or later."), "Upgrade to 2.4.1 or later.")

    def test_long_text_is_cut_at_a_word(self):
        text = "Replace " + "every unsupported system " * 20
        shortened = shorten_action(text)
        self.assertLessEqual(len(shortened), SHORT_ACTION_MAX_LENGTH)
        self.assertTrue(shortened.endswith("..."))
        self.assertNotIn("  ", shortened)

    def test_empty(self):
        self.assertEqual(shorten_action(None), "")
        self.assertEqual(shorten_action("  \n "), "")


class RankingTests(SimpleTestCase):
    def test_score_orders_first_and_unscored_last(self):
        ranked = rank_express_rows(
            [
                row("dns", "No DMARC", None, ["a.com"]),
                row("sql", "Weak creds", 9),
                row("snmp", "Default strings", 5),
                row("osint", "Buckets", 10),
            ]
        )
        self.assertEqual([f["issue"] for f in ranked], ["Buckets", "Weak creds", "Default strings", "No DMARC"])

    def test_tie_goes_to_the_area_with_the_higher_total(self):
        rows = [row("osint", "External issue", 7), row("sql", "Internal issue", 7)]
        ranked = rank_express_rows(rows, area_totals={"external": 3.0, "internal": 6.5})
        self.assertEqual([f["issue"] for f in ranked], ["Internal issue", "External issue"])
        ranked = rank_express_rows(rows, area_totals={"external": 8.0, "internal": 6.5})
        self.assertEqual([f["issue"] for f in ranked], ["External issue", "Internal issue"])

    def test_then_the_larger_affected_count(self):
        ranked = rank_express_rows(
            [
                row("ad", "One domain", 6, ["a.example.com"]),
                row("ad", "Two domains", 6, ["a.example.com"]),
                row("ad", "Two domains", 6, ["b.example.com"]),
            ]
        )
        self.assertEqual([f["issue"] for f in ranked], ["Two domains", "One domain"])

    def test_then_issue_text(self):
        ranked = rank_express_rows([row("ad", "Zebra", 6, ["a"]), row("ad", "apple", 6, ["a"])])
        self.assertEqual([f["issue"] for f in ranked], ["apple", "Zebra"])

    def test_one_entry_per_issue_with_worst_score_and_count(self):
        ranked = rank_express_rows(
            [
                row("password", "Administrator passwords cracked", 8, ["lab"], recommendation="Lower."),
                row("password", "Administrator passwords cracked", 10, ["corp"], recommendation="Worst."),
                row("password", "administrator passwords cracked ", 3, ["corp"], recommendation="Lowest."),
            ]
        )
        self.assertEqual(len(ranked), 1)
        finding = ranked[0]
        self.assertEqual(finding["affected"], 2)
        self.assertEqual(finding["risk"], "High")
        self.assertEqual(finding["action"], "Worst.")
        self.assertEqual((finding["area"], finding["option"]), ("iam", "password"))

    def test_an_issue_naming_no_system_has_no_count(self):
        finding = rank_express_rows([row("sql", "Weak creds", 9)])[0]
        self.assertIsNone(finding["affected"])
        self.assertFalse(finding["affected_known"])
        self.assertEqual(finding["affected_label"], "Not recorded")

    def test_a_count_is_exact_only_when_every_row_names_its_systems(self):
        exact = rank_express_rows([row("password", "Weak", 8, ["a.com"]), row("password", "Weak", 8, ["b.com"])])[0]
        self.assertEqual((exact["affected"], exact["affected_known"], exact["affected_label"]), (2, True, "2"))
        floor = rank_express_rows([row("password", "Weak", 8, ["a.com"]), row("password", "Weak", 8)])[0]
        self.assertEqual((floor["affected"], floor["affected_known"], floor["affected_label"]), (1, False, "At least 1"))

    def test_risk_uses_the_cap_sheet_bands(self):
        ranked = {f["issue"]: f["risk"] for f in rank_express_rows(
            [
                row("firewall", "Seven on a firewall", 7, source_type="Config"),
                row("sql", "Seven elsewhere", 7),
                row("web", "Four on the web", 4),
                row("sql", "Four elsewhere", 4),
                row("dns", "No score", None, ["a.com"]),
            ]
        )}
        self.assertEqual(ranked["Seven on a firewall"], "High")
        self.assertEqual(ranked["Seven elsewhere"], "Medium")
        self.assertEqual(ranked["Four on the web"], "Low")
        self.assertEqual(ranked["Four elsewhere"], "Medium")
        self.assertEqual(ranked["No score"], "Low")

    def test_scan_decides_the_area_of_a_vulnerability(self):
        rows = [
            row("nexpose", "TLS 1.0 enabled", 4, ["203.0.113.10"], title="TLS 1.0 enabled"),
            row("nexpose", "Old camera firmware", 6, ["10.9.0.4"], title="Old camera firmware"),
            row("nexpose", "Unknown", 2, ["10.0.0.9"], title="Unknown"),
        ]
        ranked = {f["issue"]: f for f in rank_express_rows(
            rows,
            title_scopes={
                "tls 1.0 enabled": ("external", "nexpose"),
                "old camera firmware": ("internal", "iot_iomt"),
            },
        )}
        self.assertEqual((ranked["TLS 1.0 enabled"]["area"], ranked["TLS 1.0 enabled"]["option"]), ("external", "nexpose"))
        self.assertEqual(ranked["Old camera firmware"]["option"], "iot_iomt")
        # A title no scan is known for is not given one.
        self.assertNotIn("Unknown", ranked)

    def test_reviewed_short_action_wins_and_is_never_too_long(self):
        ranked = rank_express_rows(
            [row("sql", "Weak creds", 9), row("snmp", "Default strings", 5, recommendation="word " * 100)],
            short_actions={("", "weak creds"): "Change default database passwords."},
        )
        self.assertEqual(ranked[0]["action"], "Change default database passwords.")
        for finding in ranked:
            self.assertLessEqual(len(finding["action"]), SHORT_ACTION_MAX_LENGTH)

    def test_rows_without_an_issue_are_skipped(self):
        self.assertEqual(rank_express_rows([row("sql", "", 9), row("unknown", "Something", 9)]), [])


class BuildExpressFindingsTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.cap = load("cap_sample.json")

    def project(self, preset="On-Premises", depth="express", **fields):
        project = ProjectFactory()
        apply_scope(project, scope_for(preset, depth))
        project.cap = self.cap
        project.data_artifacts = SAMPLE_SCANS
        for key, value in fields.items():
            setattr(project, key, value)
        project.save()
        return project

    def test_empty_on_comprehensive_and_legacy(self):
        empty = {"top": [], "by_area": {}, "unclassified": 0, "identifiers_omitted": 0}
        self.assertEqual(build_express_findings(self.project(depth="comprehensive")), empty)
        legacy = ProjectFactory()
        legacy.cap = self.cap
        self.assertEqual(build_express_findings(legacy), empty)

    def test_limits_and_shape(self):
        findings = build_express_findings(self.project())
        self.assertEqual(len(findings["top"]), EXPRESS_TOP_LIMIT)
        for finding in findings["top"]:
            self.assertEqual(
                sorted(finding),
                ["action", "affected", "affected_known", "affected_label", "area", "issue", "option", "risk",
                 "vulnerability_id"],
            )
            self.assertLessEqual(len(finding["action"]), SHORT_ACTION_MAX_LENGTH)
            self.assertTrue(finding["affected"] is None or finding["affected"] >= 1)
            self.assertEqual(finding["affected_known"], finding["affected_label"].isdigit())
        for area, rows in findings["by_area"].items():
            self.assertLessEqual(len(rows), EXPRESS_AREA_LIMIT)
            self.assertTrue(all(finding["area"] == area for finding in rows))

    def test_worst_first_and_grouped(self):
        findings = build_express_findings(self.project())
        top = findings["top"]
        self.assertEqual(top[0]["issue"], "Administrator passwords cracked")
        self.assertEqual(top[0]["affected"], 2)
        self.assertEqual(top[0]["risk"], "High")
        self.assertEqual(len([f for f in top if f["issue"] == "Administrator passwords cracked"]), 1)
        nexpose = [f for f in top if f["issue"] == "Unsupported Windows Server"][0]
        self.assertEqual(nexpose["affected"], 3)

    def test_every_in_scope_area_is_listed_even_when_empty(self):
        findings = build_express_findings(self.project())
        self.assertEqual(sorted(findings["by_area"]), ["external", "firewall", "iam", "internal", "wireless"])
        project = self.project()
        project.cap = {}
        project.data_artifacts = {}
        findings = build_express_findings(project)
        self.assertEqual(findings["top"], [])
        self.assertEqual(findings["by_area"]["external"], [])

    def test_out_of_scope_areas_are_left_out(self):
        # Cloud-Native has no firewall, wireless or Active Directory.
        findings = build_express_findings(self.project(preset="Cloud-Native"))
        areas = {finding["area"] for finding in findings["top"]}
        self.assertNotIn("firewall", areas)
        self.assertNotIn("wireless", areas)
        self.assertNotIn("firewall", findings["by_area"])

    def test_text_only_dns_findings_rank_last(self):
        findings = build_express_findings(self.project())
        external = findings["by_area"]["external"]
        self.assertEqual(len(external), 3)
        scored = [f["issue"] for f in external]
        self.assertNotIn("No SPF record found", scored[:1])
        self.assertNotIn("No DMARC record found", [f["issue"] for f in findings["top"]])

    def test_scan_metrics_place_a_vulnerability_in_its_area(self):
        findings = build_express_findings(self.project())
        by_issue = {f["issue"]: f for rows in findings["by_area"].values() for f in rows}
        self.assertEqual(by_issue["Unsupported Windows Server"]["area"], "internal")
        everything = {f["issue"]: f["area"] for f in findings["top"]}
        self.assertEqual(everything.get("Unsupported Windows Server"), "internal")

    def test_area_total_breaks_a_tie(self):
        # Kerberoastable administrators (iam) and SQL injection (external) both score 8.
        project = self.project(
            workbook_data={"external_internal_grades": {"external": {"total": 9.0}, "iam": {"total": 2.0}}}
        )
        order = [f["issue"] for f in build_express_findings(project)["top"]]
        self.assertLess(order.index("SQL injection"), order.index("Kerberoastable administrators"))
        project.workbook_data = {"external_internal_grades": {"external": {"total": 1.0}, "iam": {"total": 7.0}}}
        order = [f["issue"] for f in build_express_findings(project)["top"]]
        self.assertLess(order.index("Kerberoastable administrators"), order.index("SQL injection"))

    def test_short_action_from_the_mappings(self):
        GeneralCapMapping.objects.create(
            issue_text="Weak database credentials",
            recommendation_text="Change default database passwords.",
            score=9,
            short_action="Change every default database password.",
        )
        VulnerabilityMatrixEntry.objects.create(
            vulnerability="Unsupported Windows Server",
            action_required="Replace unsupported operating systems.",
            remediation_impact="None",
            vulnerability_threat="Threat",
            category="Out of Date",
            short_action="Replace or isolate unsupported Windows servers.",
        )
        by_issue = {f["issue"]: f for f in build_express_findings(self.project())["top"]}
        self.assertEqual(by_issue["Weak database credentials"]["action"], "Change every default database password.")
        self.assertEqual(
            by_issue["Unsupported Windows Server"]["action"], "Replace or isolate unsupported Windows servers."
        )
        # No reviewed action: the first sentence of the recommendation.
        self.assertEqual(by_issue["SQL injection"]["action"], "Use parameterized queries.")


class ScanProvenanceTests(TestCase):
    """CW-04: a vulnerability belongs to the scan that found it, with that scan's systems."""

    SHARED = "OpenSSH is out of date"

    def project(self, artifacts, cap=None, preset="On-Premises", untick=()):
        project = ProjectFactory()
        apply_scope(project, scope_for(preset))
        for category, option in untick:
            project.scoping[category][option] = False
        project.cap = cap if cap is not None else {}
        project.data_artifacts = artifacts
        project.save()
        return project

    def shared_scans(self):
        return {
            "external_nexpose_metrics": scan((self.SHARED, 6, "Upgrade OpenSSH.", ["203.0.113.5"])),
            "internal_nexpose_metrics": scan(
                (self.SHARED, 6, "Upgrade OpenSSH.", ["10.0.0.5", "10.0.0.6", "203.0.113.5"])
            ),
            "iot_iomt_nexpose_metrics": scan((self.SHARED, 8, "Upgrade OpenSSH.", ["10.9.0.4", "10.9.0.5"])),
        }

    def by_scope(self, findings):
        return {
            (f["area"], f["option"]): f
            for rows in findings["by_area"].values()
            for f in rows
            if f["issue"] == self.SHARED
        }

    def test_one_vulnerability_in_three_scans_is_three_findings(self):
        found = self.by_scope(build_express_findings(self.project(self.shared_scans())))
        self.assertEqual(sorted(found), [("external", "nexpose"), ("internal", "iot_iomt"), ("internal", "nexpose")])
        self.assertEqual(found[("external", "nexpose")]["affected"], 1)
        # The host both scans saw counts once in each, never twice in one.
        self.assertEqual(found[("internal", "nexpose")]["affected"], 3)
        self.assertEqual(found[("internal", "iot_iomt")]["affected"], 2)
        # Each carries its own scan's severity.
        self.assertEqual(found[("internal", "iot_iomt")]["risk"], "High")
        self.assertEqual(found[("external", "nexpose")]["risk"], "Medium")

    def test_a_system_listed_twice_in_one_scan_counts_once(self):
        scans = {
            "internal_nexpose_metrics": {
                "unique_issues": [
                    {"issue": self.SHARED, "severity": 6, "remediation": "Upgrade OpenSSH."},
                    {"issue": self.SHARED, "severity": 4, "remediation": "Upgrade OpenSSH."},
                ],
                "cap_systems": [{"key": self.SHARED.lower(), "systems": ["10.0.0.5", "10.0.0.6"]}],
            }
        }
        found = self.by_scope(build_express_findings(self.project(scans)))
        self.assertEqual(found[("internal", "nexpose")]["affected"], 2)
        self.assertEqual(found[("internal", "nexpose")]["risk"], "Medium")

    def test_a_scan_that_is_not_in_scope_is_left_out_and_not_relabelled(self):
        project = self.project(self.shared_scans(), untick=[("internal", "iot_iomt")])
        found = self.by_scope(build_express_findings(project))
        self.assertEqual(sorted(found), [("external", "nexpose"), ("internal", "nexpose")])
        # The IoT systems did not move to the internal finding.
        self.assertEqual(found[("internal", "nexpose")]["affected"], 3)

    def test_an_excluded_web_option_leaves_no_web_findings_under_external(self):
        cap = load("cap_sample.json")
        project = self.project(SAMPLE_SCANS, cap=cap, untick=[("external", "web")])
        findings = build_express_findings(project)
        everything = findings["top"] + [f for rows in findings["by_area"].values() for f in rows]
        self.assertTrue(project.scoping["external"]["selected"])
        self.assertEqual([f for f in everything if f["option"] == "web"], [])
        self.assertTrue([f for f in findings["by_area"]["external"] if f["option"] != "web"])
        # With the option ticked the same CAP does report them.
        ticked = build_express_findings(self.project(SAMPLE_SCANS, cap=cap))
        self.assertTrue([f for f in ticked["top"] if f["option"] == "web"])

    def test_an_option_ticked_by_hand_is_reported(self):
        # Cloud-Native sells no firewall. The analyst ticks it on purpose.
        project = self.project(SAMPLE_SCANS, cap=load("cap_sample.json"), preset="Cloud-Native")
        self.assertNotIn("firewall", build_express_findings(project)["by_area"])
        project.scoping["firewall"]["selected"] = True
        project.scoping["firewall"]["configuration"] = True
        project.save()
        self.assertTrue(build_express_findings(project)["by_area"]["firewall"])

    def test_older_scan_records_without_systems(self):
        cap = {"nexpose": {"nexpose_cap_map": [
            {"issue": "Only internal", "action": "Fix.", "score": 5, "systems": "10.0.0.1\n10.0.0.2"},
            {"issue": self.SHARED, "action": "Upgrade OpenSSH.", "score": 6, "systems": "10.0.0.5\n203.0.113.5"},
        ]}}
        scans = {
            "external_nexpose_metrics": {"unique_issues": [{"issue": self.SHARED, "severity": 6}]},
            "internal_nexpose_metrics": {
                "unique_issues": [{"issue": self.SHARED, "severity": 6}, {"issue": "Only internal", "severity": 5}]
            },
        }
        findings = build_express_findings(self.project(scans, cap=cap))
        found = self.by_scope(findings)
        # Which scan saw which system is not recorded, so no count is given:
        # not one, and not the CAP's, which merges every scan.
        for scope in (("external", "nexpose"), ("internal", "nexpose")):
            self.assertIsNone(found[scope]["affected"])
            self.assertFalse(found[scope]["affected_known"])
            self.assertEqual(found[scope]["affected_label"], "Not recorded")
        only = [f for f in findings["by_area"]["internal"] if f["issue"] == "Only internal"][0]
        self.assertIsNone(only["affected"])
        self.assertEqual(findings["unclassified"], 0)

    def test_a_cap_entry_no_scan_reports_is_not_guessed(self):
        cap = {"nexpose": {"nexpose_cap_map": [{"issue": "Orphan", "action": "Fix.", "score": 9, "systems": "10.0.0.1"}]}}
        findings = build_express_findings(self.project({}, cap=cap))
        self.assertEqual(findings["unclassified"], 1)
        self.assertEqual(findings["top"], [])
        # One scan in scope today does not say where an old finding came
        # from: an internal one must not turn external, or the reverse.
        for untick in (
            [("internal", "nexpose"), ("internal", "iot_iomt")],
            [("external", "nexpose"), ("internal", "iot_iomt")],
            [("external", "nexpose"), ("internal", "nexpose")],
        ):
            with self.subTest(untick=untick):
                findings = build_express_findings(self.project({}, cap=cap, untick=untick))
                self.assertEqual(findings["unclassified"], 1)
                self.assertEqual(findings["top"], [])
                self.assertEqual([f for rows in findings["by_area"].values() for f in rows], [])

    def test_a_cap_entry_another_scan_no_longer_reports_is_not_moved(self):
        # The internal scan found "Orphan" once; only an external scan is stored now.
        cap = {"nexpose": {"nexpose_cap_map": [
            {"issue": "Orphan", "action": "Fix.", "score": 9, "systems": "10.0.0.1"},
            {"issue": "TLS 1.0 enabled", "action": "Disable.", "score": 4, "systems": "203.0.113.10"},
        ]}}
        scans = {"external_nexpose_metrics": scan(("TLS 1.0 enabled", 4, "Disable.", ["203.0.113.10"]))}
        findings = build_express_findings(self.project(scans, cap=cap))
        self.assertEqual([f["issue"] for f in findings["top"]], ["TLS 1.0 enabled"])
        self.assertEqual(findings["unclassified"], 1)

    def test_two_identifiers_with_one_title_stay_apart(self):
        metrics = scan((self.SHARED, 6, "Upgrade OpenSSH.", ["10.0.0.5", "10.0.0.6", "10.0.0.7"]))
        metrics["unique_issues"][0]["ids"] = ["ssh-openssh-cve-1", "ssh-openssh-cve-2"]
        metrics["cap_systems"][0]["ids"] = {
            "ssh-openssh-cve-1": ["10.0.0.5", "10.0.0.6"],
            "ssh-openssh-cve-2": ["10.0.0.6", "10.0.0.7"],
        }
        findings = build_express_findings(self.project({"internal_nexpose_metrics": metrics}))
        found = {f["vulnerability_id"]: f for f in findings["by_area"]["internal"]}
        self.assertEqual(sorted(found), ["ssh-openssh-cve-1", "ssh-openssh-cve-2"])
        self.assertEqual([f["affected"] for f in found.values()], [2, 2])
        self.assertTrue(all(f["affected_known"] and f["issue"] == self.SHARED for f in found.values()))

    def test_one_identifier_is_carried_and_none_is_blank(self):
        metrics = scan((self.SHARED, 6, "Upgrade OpenSSH.", ["10.0.0.5"]))
        metrics["cap_systems"][0]["ids"] = {"ssh-openssh-cve-1": ["10.0.0.5"]}
        with_id = build_express_findings(self.project({"internal_nexpose_metrics": metrics}))["top"][0]
        self.assertEqual((with_id["vulnerability_id"], with_id["affected"]), ("ssh-openssh-cve-1", 1))
        without = build_express_findings(self.project(self.shared_scans()))["top"][0]
        self.assertEqual(without["vulnerability_id"], "")

    def test_the_scan_metrics_record_identifiers_and_their_systems(self):
        from ghostwriter.rolodex import data_parsers

        def found(vulnerability_id, address):
            return {
                "Vulnerability Title": self.SHARED, "Vulnerability ID": vulnerability_id,
                "Asset IP Address": address, "Vulnerability Severity Level": "6", "Solution": "Upgrade OpenSSH.",
            }

        metrics = data_parsers._build_nexpose_metrics_payload(  # pylint: disable=protected-access
            [found("id-1", "10.0.0.5"), found("id-2", "10.0.0.6"), found("id-1", "10.0.0.7")]
        )
        self.assertEqual(metrics["unique_issues"][0]["ids"], ["id-1", "id-2"])
        ids = metrics["cap_systems"][0]["ids"]
        self.assertEqual(sorted(ids), ["id-1", "id-2"])
        self.assertEqual(len(ids["id-1"]), 2)
        self.assertEqual(len(metrics["cap_systems"][0]["systems"]), 3)
        project = self.project({"internal_nexpose_metrics": metrics})
        found_ids = sorted(f["vulnerability_id"] for f in build_express_findings(project)["by_area"]["internal"])
        self.assertEqual(found_ids, ["id-1", "id-2"])


class ActivityProvenanceTests(TestCase):
    """CW-04: a firewall or wireless finding is reported only with the activity it came from."""

    FIREWALL_CAP = {"firewall": {
        "firewall_cap_map": [
            {"issue": "CVE-2024-0001", "solution": "Patch.", "score": 9, "devices": "FW-1", "type": "Vuln"},
            {"issue": "Telnet enabled", "solution": "Disable Telnet.", "score": 8, "devices": "FW-1", "type": "Config"},
            {"issue": "Any-to-any rule", "solution": "Tighten.", "score": 7, "devices": "FW-1", "type": "Rule"},
            {"issue": "Rules with no comments", "solution": "Comment.", "score": 6, "devices": "FW-1",
             "type": "Complexity"},
            {"issue": "Came from somewhere", "solution": "Look.", "score": 5, "devices": "FW-1"},
        ],
        "global": {"Business justification for firewall rules": {"recommendation": "Review.", "score": 4}},
    }}
    WIRELESS_CAP = {"wireless": {"wireless_cap_map": {"example.com": {
        "Weak PSK's in use": {"recommendation": "Use a long key.", "score": 7},
        "PSK\u2019s in use on wireless networks": {"recommendation": "Use 802.1x.", "score": 5},
        "Open wireless network connected to the Internal network": {"recommendation": "Separate it.", "score": 9},
        "Something a later version raises": {"recommendation": "Look.", "score": 3},
    }}}}

    def findings(self, cap, category, **options):
        project = ProjectFactory()
        apply_scope(project, scope_for("On-Premises"))
        for option in project.scoping[category]:
            project.scoping[category][option] = False
        project.scoping[category]["selected"] = True
        project.scoping[category].update(options)
        project.cap = cap
        project.data_artifacts = {}
        project.save()
        result = build_express_findings(project)
        return {f["issue"]: f["option"] for f in result["by_area"].get(category, [])}, result["unclassified"]

    def test_firewall_findings_follow_their_own_option(self):
        question = "Business justification for firewall rules"
        cases = (
            ({"configuration": True}, {"Telnet enabled": "configuration", question: "selected"}),
            ({"os": True}, {"CVE-2024-0001": "os", question: "selected"}),
            ({"rules": True}, {"Any-to-any rule": "rules", "Rules with no comments": "rules", question: "selected"}),
            ({}, {question: "selected"}),
        )
        for options, expected in cases:
            with self.subTest(options=options):
                found, unclassified = self.findings(self.FIREWALL_CAP, "firewall", **options)
                self.assertEqual(found, expected)
                # The finding with no audit recorded is never placed.
                self.assertEqual(unclassified, 1)

    def test_wireless_findings_follow_their_own_option(self):
        walk = {"Weak PSK's in use": "walkthru", "PSK\u2019s in use on wireless networks": "walkthru"}
        segmentation = {"Open wireless network connected to the Internal network": "segmentation"}
        for options, expected in (
            ({"walkthru": True}, walk),
            ({"segmentation": True}, segmentation),
            ({"walkthru": True, "segmentation": True}, dict(walk, **segmentation)),
            ({}, {}),
        ):
            with self.subTest(options=options):
                found, unclassified = self.findings(self.WIRELESS_CAP, "wireless", **options)
                self.assertEqual(found, expected)
                self.assertEqual(unclassified, 1)

    def test_the_spreadsheet_rows_do_not_carry_the_origin(self):
        exporter = ExportReportXlsx.__new__(ExportReportXlsx)
        rows = exporter._collect_cap_entries(self.FIREWALL_CAP)  # pylint: disable=protected-access
        self.assertTrue(rows)
        self.assertFalse([row for row in rows if "source_type" in row or "type" in row])


    def test_distilled_groups_by_action_within_a_scan(self):
        scans = {
            "internal_nexpose_metrics": scan(
                ("Old Apache", 7, "Apply vendor patches.", ["10.0.0.1"]),
                ("Old PHP", 5, "Apply vendor patches.", ["10.0.0.1", "10.0.0.2"]),
            ),
            "external_nexpose_metrics": scan(("Old Apache", 7, "Apply vendor patches.", ["203.0.113.9"])),
        }
        rows, unplaced = nexpose_scan_rows(scans, [], distilled=True)
        self.assertEqual(unplaced, [])
        ranked = {(f["area"], f["issue"]): f for f in rank_express_rows(rows)}
        self.assertEqual(ranked[("internal", "Action needed: Apply vendor patches.")]["affected"], 2)
        self.assertEqual(ranked[("external", "Action needed: Apply vendor patches.")]["affected"], 1)


def scanned(title, vulnerability_id, address, severity=6, solution="Fix it.", **extra):
    """One finding as the Nexpose parser hands it to the metrics builder."""

    finding = {
        "Vulnerability Title": title, "Vulnerability ID": vulnerability_id, "Asset IP Address": address,
        "Vulnerability Severity Level": str(severity), "Solution": solution,
    }
    finding.update(extra)
    return finding


def built(*findings):
    from ghostwriter.rolodex import data_parsers

    return data_parsers._build_nexpose_metrics_payload(list(findings))  # pylint: disable=protected-access


class IdentifierProvenanceTests(TestCase):
    """CW-04, third review: an identifier keeps only what is recorded for it."""

    project = ScanProvenanceTests.project

    def rows(self, metrics, distilled=False):
        rows, unplaced = nexpose_scan_rows({"internal_nexpose_metrics": metrics}, [], distilled=distilled)
        self.assertEqual(unplaced, [])
        return rows

    def test_an_identifier_without_systems_is_not_given_anothers(self):
        metrics = {
            "unique_issues": [
                {"issue": "Same title", "severity": 9, "remediation": "Update A", "ids": ["id-a"], "count": 1},
                {"issue": "Same title", "severity": 5, "remediation": "Update B", "ids": ["id-b"], "count": 1},
            ],
            "cap_systems": [
                {"title": "Same title", "systems": ["10.0.0.1", "10.0.0.2"], "ids": {"id-a": ["10.0.0.1"]}},
            ],
        }
        rows = {row["vulnerability_id"]: row for row in self.rows(metrics)}
        self.assertEqual(sorted(rows), ["id-a", "id-b"])
        self.assertEqual((rows["id-a"]["systems"], rows["id-a"]["systems_known"]), (["10.0.0.1"], True))
        self.assertEqual((rows["id-a"]["numeric_score"], rows["id-a"]["recommendation"]), (9.0, "Update A"))
        self.assertEqual((rows["id-b"]["systems"], rows["id-b"]["systems_known"]), ([], False))
        self.assertEqual((rows["id-b"]["numeric_score"], rows["id-b"]["recommendation"]), (5.0, "Update B"))
        # The mapping the scan stored is not added to.
        self.assertEqual(metrics["cap_systems"][0]["ids"], {"id-a": ["10.0.0.1"]})
        ranked = {f["vulnerability_id"]: f for f in rank_express_rows(self.rows(metrics))}
        self.assertEqual((ranked["id-a"]["affected"], ranked["id-a"]["affected_known"]), (1, True))
        self.assertEqual(
            (ranked["id-b"]["affected"], ranked["id-b"]["affected_known"], ranked["id-b"]["affected_label"]),
            (None, False, "Not recorded"),
        )
        self.assertEqual((ranked["id-a"]["risk"], ranked["id-b"]["risk"]), ("High", "Medium"))

    def test_distilled_actions_are_not_split_by_identifier(self):
        metrics = {
            "unique_issues": [
                {"issue": "Old Apache", "severity": 7, "remediation": "Patch", "ids": ["apache"], "count": 1},
                {"issue": "Old PHP", "severity": 5, "remediation": "Patch", "ids": ["php"], "count": 1},
            ],
            "cap_systems": [
                {"title": "Old Apache", "systems": ["10.0.0.1"], "ids": {"apache": ["10.0.0.1"]}},
                {"title": "Old PHP", "systems": ["10.0.0.2"], "ids": {"php": ["10.0.0.2"]}},
            ],
        }
        ranked = rank_express_rows(self.rows(metrics, distilled=True))
        self.assertEqual(len(ranked), 1)
        self.assertEqual(
            (ranked[0]["issue"], ranked[0]["affected"], ranked[0]["affected_known"], ranked[0]["vulnerability_id"]),
            ("Action needed: Patch", 2, True, ""),
        )
        self.assertEqual(ranked[0]["risk"], "Medium")
        # Not distilled, the same scan is two findings, each with its identifier.
        apart = {f["vulnerability_id"]: f["affected"] for f in rank_express_rows(self.rows(metrics))}
        self.assertEqual(apart, {"apache": 1, "php": 1})

    def test_distilled_counts_a_system_once_across_vulnerabilities(self):
        metrics = built(
            scanned("Old Apache", "apache", "10.0.0.1", 7, "Patch"),
            scanned("Old Apache", "apache", "10.0.0.2", 7, "Patch"),
            scanned("Old PHP", "php", "10.0.0.2", 5, "Patch"),
            # The same host again, as a potential result.
            scanned("Old Lib", "lib", "10.0.0.2", 5, "Patch", **{"Vulnerability Test Result Code": "vp"}),
            scanned("Old Lib", "lib", "10.0.0.3", 5, "Patch"),
            scanned("Weak cipher", "cipher", "10.0.0.3", 4, "Reconfigure"),
        )
        ranked = {f["issue"]: f for f in rank_express_rows(self.rows(metrics, distilled=True))}
        self.assertEqual(sorted(ranked), ["Action needed: Patch", "Action needed: Reconfigure"])
        self.assertEqual(ranked["Action needed: Patch"]["affected"], 3)
        self.assertEqual(ranked["Action needed: Reconfigure"]["affected"], 1)

    def test_identifiers_with_one_title_and_severity_keep_their_own_fix(self):
        metrics = built(
            scanned("TLS weakness", "tls-a", "10.0.0.1", 6, "Disable TLS 1.0.", Impact="Downgrade"),
            scanned("TLS weakness", "tls-b", "10.0.0.2", 6, "Remove RC4 suites.", Impact="Decryption"),
            scanned("TLS weakness", "tls-b", "10.0.0.3", 6, "Remove RC4 suites.", Impact="Decryption"),
        )
        # One record for the title and severity, as the workbook counts it...
        self.assertEqual(len(metrics["unique_issues"]), 1)
        self.assertEqual(metrics["unique_issues"][0]["ids"], ["tls-a", "tls-b"])
        # ...and each identifier's own details beside it.
        details = metrics["cap_systems"][0]["id_details"]
        self.assertEqual(details["tls-a"]["remediation"], "Disable TLS 1.0.")
        self.assertEqual(details["tls-b"]["remediation"], "Remove RC4 suites.")
        self.assertEqual((details["tls-a"]["impact"], details["tls-b"]["impact"]), ("Downgrade", "Decryption"))
        rows = {row["vulnerability_id"]: row for row in self.rows(metrics)}
        self.assertEqual(rows["tls-a"]["recommendation"], "Disable TLS 1.0.")
        self.assertEqual(rows["tls-b"]["recommendation"], "Remove RC4 suites.")
        self.assertEqual(len(rows["tls-b"]["systems"]), 2)
        found = build_express_findings(self.project({"internal_nexpose_metrics": metrics}))["by_area"]["internal"]
        self.assertEqual(
            {f["vulnerability_id"]: (f["action"], f["affected"]) for f in found},
            {"tls-a": ("Disable TLS 1.0.", 1), "tls-b": ("Remove RC4 suites.", 2)},
        )
        # Distilled, each is its own action, with its own systems.
        actions = {f["issue"]: f["affected"] for f in rank_express_rows(self.rows(metrics, distilled=True))}
        self.assertEqual(
            actions, {"Action needed: Disable TLS 1.0.": 1, "Action needed: Remove RC4 suites.": 2}
        )

    def test_an_identifier_seen_at_two_severities_is_one_finding(self):
        metrics = built(
            scanned("SMB signing", "smb-1", "10.0.0.1", 9, "Require signing."),
            scanned("SMB signing", "smb-1", "10.0.0.2", 5, "Require signing."),
            scanned("SMB signing", "smb-2", "10.0.0.3", 5, "Require signing on clients."),
        )
        self.assertEqual(len(metrics["unique_issues"]), 2)
        ranked = {f["vulnerability_id"]: f for f in rank_express_rows(self.rows(metrics))}
        self.assertEqual(sorted(ranked), ["smb-1", "smb-2"])
        self.assertEqual((ranked["smb-1"]["affected"], ranked["smb-1"]["risk"]), (2, "High"))
        self.assertEqual((ranked["smb-2"]["affected"], ranked["smb-2"]["risk"]), (1, "Medium"))
        self.assertEqual(ranked["smb-2"]["action"], "Require signing on clients.")

    def test_systems_under_no_identifier_stay_with_the_title(self):
        metrics = built(
            scanned("Default page", "page-1", "10.0.0.1", 4, "Remove it."),
            scanned("Default page", "", "10.0.0.2", 4, "Remove it."),
        )
        rows = {row["vulnerability_id"]: row for row in self.rows(metrics)}
        self.assertEqual(rows["page-1"]["systems"], ["10.0.0.1"])
        self.assertEqual((rows[""]["systems"], rows[""]["systems_known"]), (["10.0.0.2"], True))

    def test_metrics_from_before_identifiers_were_kept(self):
        old = scan(("Same title", 6, "Fix it.", ["10.0.0.1", "10.0.0.2"]))
        rows = self.rows(old)
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["vulnerability_id"], len(rows[0]["systems"])), ("", 2))
        # Identifiers named, with no systems kept for any of them.
        named = scan(("Same title", 6, "Fix it.", ["10.0.0.1", "10.0.0.2"]))
        named["unique_issues"][0]["ids"] = ["id-a", "id-b"]
        rows = self.rows(named)
        self.assertEqual([(r["vulnerability_id"], r["systems"], r["systems_known"]) for r in rows],
                         [("id-a", [], False), ("id-b", [], False)])

    def test_identifiers_past_the_bound_are_counted_not_dropped(self):
        from ghostwriter.rolodex import data_parsers

        bound = data_parsers._NEXPOSE_IDS_PER_TITLE_MAX  # pylint: disable=protected-access
        findings = [scanned("Missing patch", f"kb-{n:03d}", f"10.0.1.{n}", 5, "Patch.") for n in range(bound)]
        findings += [
            scanned("Missing patch", "kb-late-1", "10.0.2.1", 9, "Patch now."),
            scanned("Missing patch", "kb-late-2", "10.0.2.2", 5, "Patch."),
            # Also on a host a kept identifier already covers.
            scanned("Missing patch", "kb-late-2", "10.0.1.0", 5, "Patch."),
        ]
        metrics = built(*findings)
        entry = metrics["cap_systems"][0]
        self.assertEqual(len(entry["ids"]), bound)
        self.assertEqual(entry["ids_omitted"], {"count": 2, "severity": 9})
        self.assertEqual(len(entry["systems"]), bound + 2)
        # Nothing is lost from the scan's own totals.
        self.assertEqual(metrics["summary"]["total"], bound + 3)
        rows = self.rows(metrics)
        self.assertEqual(len(rows), bound + 1)
        rest = [row for row in rows if not row["vulnerability_id"]]
        self.assertEqual(len(rest), 1)
        self.assertEqual(sorted(rest[0]["systems"]), ["10.0.2.1", "10.0.2.2"])
        self.assertFalse(rest[0]["systems_known"])
        self.assertEqual((rest[0]["numeric_score"], rest[0]["identifiers_omitted"]), (9.0, 2))
        self.assertFalse([row for row in rows if row["vulnerability_id"].startswith("kb-late")])
        ranked = [f for f in rank_express_rows(rows) if not f["vulnerability_id"]]
        self.assertEqual((ranked[0]["affected"], ranked[0]["affected_known"], ranked[0]["affected_label"]),
                         (2, False, "At least 2"))
        # Said on the summary while that scan is in scope, and only then.
        findings = build_express_findings(self.project({"internal_nexpose_metrics": metrics}))
        self.assertEqual(findings["identifiers_omitted"], 2)
        out = build_express_findings(
            self.project({"internal_nexpose_metrics": metrics}, untick=[("internal", "nexpose")])
        )
        self.assertEqual((out["identifiers_omitted"], out["top"]), (0, []))
        # Distilled, they are not counted toward a fix that is not known to be theirs.
        distilled = [row for row in self.rows(metrics, distilled=True) if row.get("identifiers_omitted")]
        self.assertEqual(distilled[0]["issue"], "Missing patch")


DISTILLED_CAP = {"nexpose": {"distilled": True}}


def matrix_entry(title, short_action):
    return VulnerabilityMatrixEntry.objects.create(
        vulnerability=title,
        action_required="Reviewed action.",
        remediation_impact="None",
        vulnerability_threat="Threat",
        category="Insecure System Configuration",
        short_action=short_action,
    )


class RemediationAttributionTests(TestCase):
    """CW-04, fourth review: a fix is reported only for the identifier it was recorded for."""

    project = ScanProvenanceTests.project
    TITLE = "TLS weakness"

    def rows(self, metrics, distilled=False):
        rows, unplaced = nexpose_scan_rows({"internal_nexpose_metrics": metrics}, [], distilled=distilled)
        self.assertEqual(unplaced, [])
        return rows

    def internal(self, metrics, distilled=False):
        """The internal findings of the finished summary, as a report is given them."""

        project = self.project({"internal_nexpose_metrics": metrics}, cap=DISTILLED_CAP if distilled else None)
        summary = build_express_findings(project)
        found = summary["by_area"]["internal"]
        # ``top`` is the same findings again; nothing appears there that the area does not hold.
        self.assertEqual([f for f in summary["top"] if f["area"] == "internal"][: len(found)], found)
        return found

    def actions(self, findings):
        return " | ".join(f"{f['issue']} => {f['action']}" for f in findings)

    def one_blank(self):
        return built(
            scanned(self.TITLE, "tls-a", "10.0.0.1", 6, "Fix A."),
            scanned(self.TITLE, "tls-b", "10.0.0.2", 6, ""),
            scanned(self.TITLE, "tls-b", "10.0.0.3", 6, ""),
        )

    def overflowing(self):
        """More identifiers than a scan keeps one by one. The kept ones have a fix the rest do not share."""

        from ghostwriter.rolodex import data_parsers

        bound = data_parsers._NEXPOSE_IDS_PER_TITLE_MAX  # pylint: disable=protected-access
        findings = [scanned("Missing patch", "kb-first", "10.0.1.200", 5, "Fix A.")]
        findings += [scanned("Missing patch", f"kb-{n:03d}", f"10.0.1.{n}", 5, "Fix A.") for n in range(bound - 1)]
        findings += [
            scanned("Missing patch", "kb-late-1", "10.0.2.1", 9, "Rebuild the host."),
            scanned("Missing patch", "kb-late-2", "10.0.2.2", 5, "Remove the package."),
        ]
        return bound, built(*findings)

    # -- each identifier's own fix --------------------------------------------

    def test_two_identifiers_with_different_fixes_each_report_their_own(self):
        metrics = built(
            scanned(self.TITLE, "tls-a", "10.0.0.1", 6, "Disable TLS 1.0."),
            scanned(self.TITLE, "tls-b", "10.0.0.2", 6, "Remove RC4 suites."),
        )
        self.assertEqual(len(metrics["unique_issues"]), 1)
        found = self.internal(metrics)
        self.assertEqual(
            {f["vulnerability_id"]: f["action"] for f in found},
            {"tls-a": "Disable TLS 1.0.", "tls-b": "Remove RC4 suites."},
        )
        distilled = self.internal(metrics, distilled=True)
        self.assertEqual(
            {f["issue"]: (f["action"], f["affected"]) for f in distilled},
            {
                "Action needed: Disable TLS 1.0.": ("Disable TLS 1.0.", 1),
                "Action needed: Remove RC4 suites.": ("Remove RC4 suites.", 1),
            },
        )

    def test_an_identifier_recorded_with_no_fix_does_not_take_anothers(self):
        """The reviewed defect: the title's record holds "Fix A.", and the blank one was given it."""
        metrics = self.one_blank()
        self.assertEqual(metrics["unique_issues"][0]["remediation"], "Fix A.")
        details = metrics["cap_systems"][0]["id_details"]
        self.assertEqual((details["tls-a"]["remediation"], details["tls-b"]["remediation"]), ("Fix A.", ""))

        rows = {row["vulnerability_id"]: row for row in self.rows(metrics)}
        self.assertEqual((rows["tls-a"]["recommendation"], rows["tls-b"]["recommendation"]), ("Fix A.", ""))

        found = {f["vulnerability_id"]: f for f in self.internal(metrics)}
        self.assertEqual(sorted(found), ["tls-a", "tls-b"])
        self.assertEqual((found["tls-a"]["action"], found["tls-a"]["affected"]), ("Fix A.", 1))
        self.assertEqual((found["tls-b"]["action"], found["tls-b"]["affected"]), ("", 2))
        self.assertEqual((found["tls-b"]["issue"], found["tls-b"]["risk"]), (self.TITLE, "Medium"))

    def test_distilled_an_identifier_with_no_fix_counts_toward_no_action(self):
        found = self.internal(self.one_blank(), distilled=True)
        by_issue = {f["issue"]: f for f in found}
        self.assertEqual(sorted(by_issue), ["Action needed: Fix A.", self.TITLE])
        # Only the system the fix was recorded for, not the two it was not.
        self.assertEqual(
            (by_issue["Action needed: Fix A."]["action"], by_issue["Action needed: Fix A."]["affected"]),
            ("Fix A.", 1),
        )
        self.assertEqual((by_issue[self.TITLE]["action"], by_issue[self.TITLE]["affected"]), ("", 2))
        self.assertTrue(by_issue[self.TITLE]["affected_known"])

    def test_every_identifier_blank_reports_no_fix(self):
        metrics = built(
            scanned(self.TITLE, "tls-a", "10.0.0.1", 6, ""),
            scanned(self.TITLE, "tls-b", "10.0.0.2", 6, ""),
        )
        for distilled in (False, True):
            with self.subTest(distilled=distilled):
                self.assertEqual({f["action"] for f in self.internal(metrics, distilled=distilled)}, {""})

    def test_a_fix_is_taken_from_the_title_record_only_when_it_names_that_identifier_alone(self):
        """Metrics with identifiers and no details for them, as a scan stored before those were kept."""
        shared = {
            "unique_issues": [
                {"issue": self.TITLE, "severity": 6, "remediation": "Fix A.", "ids": ["id-a", "id-b"], "count": 2},
            ],
            "cap_systems": [
                {"title": self.TITLE, "systems": ["10.0.0.1", "10.0.0.2"],
                 "ids": {"id-a": ["10.0.0.1"], "id-b": ["10.0.0.2"]}},
            ],
        }
        # One record, two identifiers: whose fix it holds cannot be told.
        self.assertEqual({row["vulnerability_id"]: row["recommendation"] for row in self.rows(shared)},
                         {"id-a": "", "id-b": ""})
        self.assertEqual({f["action"] for f in self.internal(shared)}, {""})
        self.assertEqual([f["issue"] for f in self.internal(shared, distilled=True)], [self.TITLE])

        apart = {
            "unique_issues": [
                {"issue": self.TITLE, "severity": 9, "remediation": "Fix A.", "ids": ["id-a"], "count": 1},
                {"issue": self.TITLE, "severity": 5, "remediation": "Fix B.", "ids": ["id-b"], "count": 1},
            ],
            "cap_systems": shared["cap_systems"],
        }
        self.assertEqual({f["vulnerability_id"]: f["action"] for f in self.internal(apart)},
                         {"id-a": "Fix A.", "id-b": "Fix B."})

        # Systems recorded under an identifier that no record of the title names.
        stray = {
            "unique_issues": [
                {"issue": self.TITLE, "severity": 6, "remediation": "Fix A.", "ids": ["id-a"], "count": 1},
            ],
            "cap_systems": shared["cap_systems"],
        }
        self.assertEqual({row["vulnerability_id"]: row["recommendation"] for row in self.rows(stray)},
                         {"id-a": "Fix A.", "id-b": ""})
        # A record of more than one finding that names it alone may hold others too.
        stray["unique_issues"][0]["count"] = 2
        self.assertEqual({row["vulnerability_id"]: row["recommendation"] for row in self.rows(stray)},
                         {"id-a": "", "id-b": ""})

    def test_findings_without_an_identifier_keep_their_own_fix_and_never_an_identifiers(self):
        both = built(
            scanned("Default page", "page-1", "10.0.0.1", 4, "Remove it."),
            scanned("Default page", "", "10.0.0.2", 4, "Restrict it."),
        )
        # One record for the title and severity; the scan records the two apart beside it.
        self.assertEqual(len(both["unique_issues"]), 1)
        self.assertEqual(
            both["cap_systems"][0]["unnamed"],
            {"systems": ["10.0.0.2"], "severity": 4, "remediation": "Restrict it."},
        )
        rows = {row["vulnerability_id"]: row for row in self.rows(both)}
        self.assertEqual((rows["page-1"]["systems"], rows["page-1"]["recommendation"]), (["10.0.0.1"], "Remove it."))
        self.assertEqual((rows[""]["systems"], rows[""]["recommendation"]), (["10.0.0.2"], "Restrict it."))

        apart = built(
            scanned("Default page", "page-1", "10.0.0.1", 6, "Remove it."),
            scanned("Default page", "", "10.0.0.2", 4, "Restrict it."),
        )
        rows = {row["vulnerability_id"]: row for row in self.rows(apart)}
        self.assertEqual((rows[""]["recommendation"], rows[""]["numeric_score"]), ("Restrict it.", 4.0))
        self.assertEqual((rows["page-1"]["recommendation"], rows["page-1"]["numeric_score"]), ("Remove it.", 6.0))

    def test_an_identifier_keeps_its_own_fix_whichever_finding_was_read_first(self):
        """A finding with no identifier, read first, puts its fix in the title's record."""
        metrics = built(
            scanned("Default page", "", "10.0.0.2", 4, "Restrict it."),
            scanned("Default page", "page-1", "10.0.0.1", 4, "Remove it."),
        )
        self.assertEqual(metrics["unique_issues"][0]["remediation"], "Restrict it.")
        self.assertEqual(metrics["cap_systems"][0]["id_details"]["page-1"]["remediation"], "Remove it.")
        rows = {row["vulnerability_id"]: row for row in self.rows(metrics)}
        self.assertEqual((rows["page-1"]["recommendation"], rows["page-1"]["systems"]), ("Remove it.", ["10.0.0.1"]))
        self.assertEqual((rows[""]["recommendation"], rows[""]["systems"]), ("Restrict it.", ["10.0.0.2"]))
        # On the same system both are reported, each with its own fix: sharing a system proves nothing.
        same_host = built(
            scanned("Default page", "", "10.0.0.1", 4, "Restrict it."),
            scanned("Default page", "page-1", "10.0.0.1", 4, "Remove it."),
        )
        self.assertEqual(
            [(row["vulnerability_id"], row["recommendation"], row["systems"]) for row in self.rows(same_host)],
            [("page-1", "Remove it.", ["10.0.0.1"]), ("", "Restrict it.", ["10.0.0.1"])],
        )
        # A title with one identifier and nothing else keeps no separate details: the scan
        # says its records hold nothing else, so they are that identifier's.
        alone = built(scanned("Default page", "page-1", "10.0.0.1", 4, "Remove it."))
        self.assertNotIn("id_details", alone["cap_systems"][0])
        self.assertIs(alone["cap_systems"][0]["itemized"], True)
        self.assertEqual([row["recommendation"] for row in self.rows(alone)], ["Remove it."])

    # -- identifiers past the bound -------------------------------------------

    def test_identifiers_past_the_bound_report_no_fix(self):
        """The reviewed defect: the row for them carried "Fix A.", a kept identifier's."""
        bound, metrics = self.overflowing()
        self.assertEqual(metrics["cap_systems"][0]["ids_omitted"], {"count": 2, "severity": 9})
        rows = self.rows(metrics)
        self.assertEqual(len(rows), bound + 1)
        rest = [row for row in rows if row.get("identifiers_omitted")]
        self.assertEqual(len(rest), 1)
        self.assertEqual((rest[0]["recommendation"], rest[0]["issue"], rest[0]["reviewed_action"]),
                         ("", "Missing patch", False))
        # What is kept about them is unchanged: the title, how many, the worst severity, a floor of systems.
        self.assertEqual((rest[0]["identifiers_omitted"], rest[0]["numeric_score"]), (2, 9.0))
        self.assertEqual((sorted(rest[0]["systems"]), rest[0]["systems_known"]), (["10.0.2.1", "10.0.2.2"], False))

        project = self.project({"internal_nexpose_metrics": metrics})
        summary = build_express_findings(project)
        self.assertEqual(summary["identifiers_omitted"], 2)
        # Severity 9: it is the first finding of the area and of the summary.
        first = summary["by_area"]["internal"][0]
        self.assertEqual(first, summary["top"][0])
        self.assertEqual(
            (first["issue"], first["vulnerability_id"], first["action"], first["risk"]),
            ("Missing patch", "", "", "High"),
        )
        self.assertEqual((first["affected"], first["affected_known"], first["affected_label"]), (2, False, "At least 2"))
        # The kept identifiers still report the fix that is theirs.
        kept = [f for f in summary["top"] if f["vulnerability_id"]]
        self.assertEqual(len(kept), EXPRESS_TOP_LIMIT - 1)
        self.assertEqual({f["action"] for f in kept}, {"Fix A."})

    def test_distilled_identifiers_past_the_bound_count_toward_no_action(self):
        bound, metrics = self.overflowing()
        found = {f["issue"]: f for f in self.internal(metrics, distilled=True)}
        self.assertEqual(sorted(found), ["Action needed: Fix A.", "Missing patch"])
        # Exactly the systems of the identifiers the fix was recorded for.
        self.assertEqual(
            (found["Action needed: Fix A."]["affected"], found["Action needed: Fix A."]["affected_known"]),
            (bound, True),
        )
        self.assertEqual(
            (found["Missing patch"]["action"], found["Missing patch"]["affected_label"], found["Missing patch"]["risk"]),
            ("", "At least 2", "High"),
        )
        self.assertNotIn("Rebuild the host", self.actions(found.values()))

    # -- reviewed one-line actions --------------------------------------------

    def test_a_reviewed_action_for_the_title_is_not_given_to_identifiers_with_different_fixes(self):
        matrix_entry(self.TITLE, "Reviewed: harden TLS.")
        GeneralCapMapping.objects.create(
            issue_text=self.TITLE, recommendation_text="General.", score=5, short_action="General: harden TLS.",
        )
        for distilled in (False, True):
            with self.subTest(distilled=distilled):
                text = self.actions(self.internal(self.one_blank(), distilled=distilled))
                self.assertNotIn("Reviewed", text)
                self.assertNotIn("General", text)
        found = {f["vulnerability_id"]: f["action"] for f in self.internal(self.one_blank())}
        self.assertEqual(found, {"tls-a": "Fix A.", "tls-b": ""})

        different = built(
            scanned(self.TITLE, "tls-a", "10.0.0.1", 6, "Disable TLS 1.0."),
            scanned(self.TITLE, "tls-b", "10.0.0.2", 6, "Remove RC4 suites."),
        )
        self.assertEqual(
            {f["vulnerability_id"]: f["action"] for f in self.internal(different)},
            {"tls-a": "Disable TLS 1.0.", "tls-b": "Remove RC4 suites."},
        )

    def test_a_reviewed_action_for_the_title_is_not_given_to_identifiers_past_the_bound(self):
        matrix_entry("Missing patch", "Reviewed: patch it.")
        _bound, metrics = self.overflowing()
        for distilled in (False, True):
            with self.subTest(distilled=distilled):
                found = self.internal(metrics, distilled=distilled)
                rest = [f for f in found if f["issue"] == "Missing patch" and not f["vulnerability_id"]]
                self.assertEqual([f["action"] for f in rest], [""])
                self.assertNotIn("Reviewed", self.actions(found))

    def test_a_reviewed_action_still_stands_for_a_title_that_is_one_thing_to_fix(self):
        matrix_entry(self.TITLE, "Reviewed: harden TLS.")
        cases = {
            "one identifier": built(
                scanned(self.TITLE, "tls-a", "10.0.0.1", 6, "Disable TLS 1.0."),
                scanned(self.TITLE, "tls-a", "10.0.0.2", 6, "Disable TLS 1.0."),
            ),
            "identifiers with the same fix": built(
                scanned(self.TITLE, "tls-a", "10.0.0.1", 6, "Disable TLS 1.0."),
                scanned(self.TITLE, "tls-b", "10.0.0.2", 6, "Disable TLS 1.0."),
            ),
            "no identifiers kept": scan((self.TITLE, 6, "Disable TLS 1.0.", ["10.0.0.1", "10.0.0.2"])),
        }
        for name, metrics in cases.items():
            for distilled in (False, True):
                with self.subTest(case=name, distilled=distilled):
                    found = self.internal(metrics, distilled=distilled)
                    self.assertTrue(found)
                    self.assertEqual({f["action"] for f in found}, {"Reviewed: harden TLS."})
                    # Both systems are reported, under one action or under each identifier.
                    self.assertEqual(sum(f["affected"] for f in found), 2)

    def test_other_titles_in_the_same_scan_keep_their_reviewed_actions(self):
        matrix_entry(self.TITLE, "Reviewed: harden TLS.")
        matrix_entry("Old Apache", "Reviewed: upgrade Apache.")
        metrics = built(
            scanned(self.TITLE, "tls-a", "10.0.0.1", 6, "Fix A."),
            scanned(self.TITLE, "tls-b", "10.0.0.2", 6, ""),
            scanned("Old Apache", "apache", "10.0.0.3", 8, "Upgrade."),
        )
        found = {(f["issue"], f["vulnerability_id"]): f["action"] for f in self.internal(metrics)}
        self.assertEqual(
            found,
            {
                ("Old Apache", "apache"): "Reviewed: upgrade Apache.",
                (self.TITLE, "tls-a"): "Fix A.",
                (self.TITLE, "tls-b"): "",
            },
        )

    # -- what has not changed -------------------------------------------------

    def test_ranking_scope_and_counts_are_as_before(self):
        metrics = self.one_blank()
        first = self.internal(metrics)
        self.assertEqual(first, self.internal(metrics))
        # Same severity: the identifier found on more systems is first.
        self.assertEqual([f["vulnerability_id"] for f in first], ["tls-b", "tls-a"])
        out = build_express_findings(
            self.project({"internal_nexpose_metrics": metrics}, untick=[("internal", "nexpose")])
        )
        self.assertEqual((out["top"], out["by_area"]["internal"]), ([], []))
        # The same host again as a potential result is still one system.
        again = built(
            scanned(self.TITLE, "tls-a", "10.0.0.1", 6, "Fix A."),
            scanned(self.TITLE, "tls-b", "10.0.0.2", 6, ""),
            scanned(self.TITLE, "tls-b", "10.0.0.2", 6, "", **{"Vulnerability Test Result Code": "vp"}),
        )
        found = {f["vulnerability_id"]: f["affected"] for f in self.internal(again)}
        self.assertEqual(found, {"tls-a": 1, "tls-b": 1})
        # The workbook's own figures for the scan are not touched by any of this.
        self.assertEqual(metrics["summary"]["total"], 3)
        self.assertEqual(metrics["summary"]["unique"], 1)

    def test_a_comprehensive_project_still_gets_no_summary(self):
        project = ProjectFactory()
        apply_scope(project, scope_for("On-Premises", "comprehensive"))
        project.data_artifacts = {"internal_nexpose_metrics": self.one_blank()}
        project.save()
        self.assertEqual(build_express_findings(project)["top"], [])


def general_action(title, short_action):
    return GeneralCapMapping.objects.create(
        issue_text=title, recommendation_text="General.", score=5, short_action=short_action,
    )


def told(findings):
    """What a reader is told for each finding: issue, identifier, action, systems, risk."""

    return sorted(
        (f["issue"], f["vulnerability_id"], f["action"], f["affected_label"], f["risk"]) for f in findings
    )


class MixedIdentifierTests(TestCase):
    """CW-04-A, fifth review: a title is one thing to fix only if everything found under it is."""

    project = ScanProvenanceTests.project
    rows = RemediationAttributionTests.rows
    internal = RemediationAttributionTests.internal
    actions = RemediationAttributionTests.actions
    TITLE = "Shared title"

    def mixed(self):
        """The reviewed case: an identifier, and a finding without one that needs something else."""

        return built(
            scanned(self.TITLE, "id-a", "10.0.0.1", 9, "Upgrade A."),
            scanned(self.TITLE, "", "10.0.0.2", 5, "Remove B."),
        )

    def assert_each_keeps_its_own(self, metrics=None):
        metrics = metrics or self.mixed()
        self.assertEqual(
            told(self.internal(metrics)),
            [
                (self.TITLE, "", "Remove B.", "1", "Medium"),
                (self.TITLE, "id-a", "Upgrade A.", "1", "High"),
            ],
        )
        # Distilled, the action a finding is named for is the action it reports.
        self.assertEqual(
            told(self.internal(metrics, distilled=True)),
            [
                ("Action needed: Remove B.", "", "Remove B.", "1", "Medium"),
                ("Action needed: Upgrade A.", "", "Upgrade A.", "1", "High"),
            ],
        )

    def test_without_a_reviewed_action(self):
        self.assert_each_keeps_its_own()

    def test_a_reviewed_vulnerability_action_does_not_replace_the_identifiers_fix(self):
        """The reviewed defect: id-a was told "Reviewed: remove B."."""
        matrix_entry(self.TITLE, "Reviewed: remove B.")
        self.assert_each_keeps_its_own()

    def test_a_reviewed_general_action_does_not_replace_the_identifiers_fix(self):
        general_action(self.TITLE, "Reviewed: remove B.")
        self.assert_each_keeps_its_own()

    def test_at_one_severity_on_one_system_or_two_in_either_order(self):
        matrix_entry(self.TITLE, "Reviewed: remove B.")
        named = scanned(self.TITLE, "id-a", "10.0.0.1", 6, "Upgrade A.")
        for address in ("10.0.0.1", "10.0.0.2"):
            unnamed = scanned(self.TITLE, "", address, 6, "Remove B.")
            for order in ((named, unnamed), (unnamed, named)):
                with self.subTest(address=address, first=order[0]["Vulnerability ID"] or "unnamed"):
                    metrics = built(*order)
                    # One record for the title, holding whichever fix was read first.
                    self.assertEqual(len(metrics["unique_issues"]), 1)
                    self.assertEqual(
                        told(self.internal(metrics)),
                        [
                            (self.TITLE, "", "Remove B.", "1", "Medium"),
                            (self.TITLE, "id-a", "Upgrade A.", "1", "Medium"),
                        ],
                    )
                    self.assertEqual(
                        told(self.internal(metrics, distilled=True)),
                        [
                            ("Action needed: Remove B.", "", "Remove B.", "1", "Medium"),
                            ("Action needed: Upgrade A.", "", "Upgrade A.", "1", "Medium"),
                        ],
                    )

    def test_a_finding_without_an_identifier_or_a_fix(self):
        matrix_entry(self.TITLE, "Reviewed: remove B.")
        metrics = built(
            scanned(self.TITLE, "id-a", "10.0.0.1", 9, "Upgrade A."),
            scanned(self.TITLE, "", "10.0.0.2", 5, ""),
        )
        self.assertEqual(
            told(self.internal(metrics)),
            [(self.TITLE, "", "", "1", "Medium"), (self.TITLE, "id-a", "Upgrade A.", "1", "High")],
        )
        # Its system counts toward no action.
        self.assertEqual(
            told(self.internal(metrics, distilled=True)),
            [("Action needed: Upgrade A.", "", "Upgrade A.", "1", "High"), (self.TITLE, "", "", "1", "Medium")],
        )

    def test_findings_without_an_identifier_that_need_different_fixes(self):
        matrix_entry(self.TITLE, "Reviewed: remove B.")
        metrics = built(
            scanned(self.TITLE, "id-a", "10.0.0.1", 9, "Upgrade A."),
            scanned(self.TITLE, "", "10.0.0.2", 5, "Remove B."),
            scanned(self.TITLE, "", "10.0.0.3", 5, "Remove C."),
        )
        # Which of their systems needs which was not kept, so the scan records no fix for them.
        self.assertEqual(metrics["cap_systems"][0]["unnamed"], {"systems": ["10.0.0.2", "10.0.0.3"], "severity": 5})
        for distilled in (False, True):
            with self.subTest(distilled=distilled):
                found = self.internal(metrics, distilled=distilled)
                rest = [f for f in found if f["issue"] == self.TITLE and not f["vulnerability_id"]]
                self.assertEqual([(f["action"], f["affected_label"]) for f in rest], [("", "2")])
                self.assertEqual([f["action"] for f in found if f not in rest], ["Upgrade A."])
                self.assertNotIn("Remove", self.actions(found))
                self.assertNotIn("Reviewed", self.actions(found))

    def test_a_title_that_is_one_thing_to_fix_keeps_its_reviewed_action(self):
        matrix_entry(self.TITLE, "Reviewed: fix it.")
        metrics = built(
            scanned(self.TITLE, "id-a", "10.0.0.1", 9, "Fix it."),
            scanned(self.TITLE, "", "10.0.0.2", 5, "Fix it."),
        )
        self.assertEqual(
            told(self.internal(metrics)),
            [
                (self.TITLE, "", "Reviewed: fix it.", "1", "Medium"),
                (self.TITLE, "id-a", "Reviewed: fix it.", "1", "High"),
            ],
        )
        self.assertEqual(
            told(self.internal(metrics, distilled=True)),
            [("Action needed: Fix it.", "", "Reviewed: fix it.", "2", "High")],
        )

    def test_several_identifiers_with_no_fix_are_not_known_to_share_one(self):
        matrix_entry(self.TITLE, "Reviewed: fix it.")
        blank = built(
            scanned(self.TITLE, "id-a", "10.0.0.1", 6, ""),
            scanned(self.TITLE, "id-b", "10.0.0.2", 6, ""),
        )
        for distilled in (False, True):
            with self.subTest(distilled=distilled):
                self.assertEqual({f["action"] for f in self.internal(blank, distilled=distilled)}, {""})
        # One identifier with no fix is one thing, and the action reviewed for its title is its.
        alone = built(scanned(self.TITLE, "id-a", "10.0.0.1", 6, ""))
        self.assertEqual(told(self.internal(alone)), [(self.TITLE, "id-a", "Reviewed: fix it.", "1", "Medium")])

    def test_records_of_a_title_without_identifiers_that_name_different_fixes(self):
        matrix_entry(self.TITLE, "Reviewed: fix it.")
        different = scan(
            (self.TITLE, 9, "Fix X.", ["10.0.0.1"]),
            (self.TITLE, 5, "Fix Y.", ["10.0.0.2"]),
        )
        self.assertEqual(told(self.internal(different)), [(self.TITLE, "", "Fix X.", "2", "High")])
        self.assertNotIn("Reviewed", self.actions(self.internal(different, distilled=True)))
        same = scan(
            (self.TITLE, 9, "Fix X.", ["10.0.0.1"]),
            (self.TITLE, 5, "Fix X.", ["10.0.0.2"]),
        )
        self.assertEqual(told(self.internal(same)), [(self.TITLE, "", "Reviewed: fix it.", "2", "High")])

    def test_identifiers_past_the_bound_beside_a_finding_without_one(self):
        from ghostwriter.rolodex import data_parsers

        bound = data_parsers._NEXPOSE_IDS_PER_TITLE_MAX  # pylint: disable=protected-access
        matrix_entry("Missing patch", "Reviewed: patch it.")
        findings = [scanned("Missing patch", f"kb-{n:03d}", f"10.0.1.{n}", 5, "Fix A.") for n in range(bound)]
        findings += [
            scanned("Missing patch", "kb-late", "10.0.2.1", 9, "Rebuild the host."),
            scanned("Missing patch", "", "10.0.3.1", 7, "Remove B."),
        ]
        metrics = built(*findings)
        entry = metrics["cap_systems"][0]
        self.assertEqual(entry["ids_omitted"], {"count": 1, "severity": 9})
        self.assertEqual(entry["unnamed"], {"systems": ["10.0.3.1"], "severity": 7, "remediation": "Remove B."})
        # One row for both, so neither is told the other's fix: it has none.
        rest = [row for row in self.rows(metrics) if not row["vulnerability_id"]]
        self.assertEqual(len(rest), 1)
        self.assertEqual((rest[0]["recommendation"], rest[0]["reviewed_action"]), ("", False))
        self.assertEqual((sorted(rest[0]["systems"]), rest[0]["systems_known"]), (["10.0.2.1", "10.0.3.1"], False))
        self.assertEqual((rest[0]["numeric_score"], rest[0]["identifiers_omitted"]), (9.0, 1))
        for distilled in (False, True):
            with self.subTest(distilled=distilled):
                found = self.internal(metrics, distilled=distilled)
                first = found[0]
                self.assertEqual(
                    (first["issue"], first["action"], first["affected_label"], first["risk"]),
                    ("Missing patch", "", "At least 2", "High"),
                )
                self.assertNotIn("Reviewed", self.actions(found))
                self.assertNotIn("Remove B", self.actions(found))
                self.assertEqual({f["action"] for f in found[1:]}, {"Fix A."})

    def test_a_finding_distilled_from_several_titles_takes_no_one_titles_reviewed_action(self):
        matrix_entry("Old Apache", "Reviewed: upgrade Apache.")
        metrics = built(
            scanned("Old Apache", "apache", "10.0.0.1", 7, "Apply vendor patches."),
            scanned("Old PHP", "php", "10.0.0.2", 5, "Apply vendor patches."),
        )
        # Apart, each title has its own: the reviewed one, and the scan's.
        self.assertEqual(
            told(self.internal(metrics)),
            [
                ("Old Apache", "apache", "Reviewed: upgrade Apache.", "1", "Medium"),
                ("Old PHP", "php", "Apply vendor patches.", "1", "Medium"),
            ],
        )
        # As one action for both, it is the action they share, not the one reviewed for Apache.
        self.assertEqual(
            told(self.internal(metrics, distilled=True)),
            [("Action needed: Apply vendor patches.", "", "Apply vendor patches.", "2", "Medium")],
        )
        matrix_entry("Old PHP", "Reviewed: upgrade Apache.")
        self.assertEqual(
            told(self.internal(metrics, distilled=True)),
            [("Action needed: Apply vendor patches.", "", "Reviewed: upgrade Apache.", "2", "Medium")],
        )

    def test_each_scan_is_reported_in_its_own_area_and_only_while_in_scope(self):
        matrix_entry(self.TITLE, "Reviewed: remove B.")
        project = self.project({"external_nexpose_metrics": self.mixed()})
        summary = build_express_findings(project)
        self.assertEqual(summary["by_area"]["internal"], [])
        self.assertEqual(
            told(summary["by_area"]["external"]),
            [(self.TITLE, "", "Remove B.", "1", "Medium"), (self.TITLE, "id-a", "Upgrade A.", "1", "High")],
        )
        self.assertEqual({(f["area"], f["option"]) for f in summary["top"]}, {("external", "nexpose")})
        out = build_express_findings(
            self.project({"external_nexpose_metrics": self.mixed()}, untick=[("external", "nexpose")])
        )
        self.assertEqual(out["top"], [])

    def test_what_a_scan_records_for_a_title(self):
        metrics = built(
            scanned("No identifier", "", "10.0.0.1", 6, "Fix it."),
            scanned("One identifier", "one", "10.0.0.1", 6, "Fix it."),
            scanned("Two identifiers", "two-a", "10.0.0.1", 6, "Fix A."),
            scanned("Two identifiers", "two-b", "10.0.0.2", 6, "Fix B."),
            scanned(self.TITLE, "id-a", "10.0.0.1", 9, "Upgrade A."),
            scanned(self.TITLE, "", "10.0.0.2", 5, "Remove B."),
            scanned(self.TITLE, "", "10.0.0.2", 7, "Remove B."),
        )
        by_title = {entry["title"]: entry for entry in metrics["cap_systems"]}
        # A title with no identifier is its own records, as it always was.
        self.assertEqual(sorted(by_title["No identifier"]), ["key", "systems", "title"])
        self.assertEqual(sorted(by_title["One identifier"]), ["ids", "itemized", "key", "systems", "title"])
        self.assertEqual(
            sorted(by_title["Two identifiers"]), ["id_details", "ids", "itemized", "key", "systems", "title"]
        )
        mixed = by_title[self.TITLE]
        self.assertEqual(sorted(mixed), ["id_details", "ids", "itemized", "key", "systems", "title", "unnamed"])
        self.assertEqual(mixed["unnamed"], {"systems": ["10.0.0.2"], "severity": 7, "remediation": "Remove B."})
        self.assertEqual(mixed["id_details"]["id-a"]["remediation"], "Upgrade A.")
        self.assertEqual([entry["itemized"] for entry in metrics["cap_systems"] if "ids" in entry], [True] * 3)
        # The workbook's own figures do not depend on any of it.
        self.assertEqual((metrics["summary"]["total"], metrics["summary"]["unique"]), (7, 6))


HISTORICAL = Path(__file__).resolve().parent / "fixtures" / "express" / "nexpose_metrics_0ff78f40.json"


class HistoricalMetricsTests(TestCase):
    """CW-04-B, fifth review: metrics stored before a scan recorded what each fix belongs to.

    The fixture holds what the parser stored at 0ff78f40, unedited, beside the
    findings it was built from. Nothing in such a record says whether a
    finding without an identifier shares it, so the fix it holds is reported
    for an identifier only where the record can be shown to be that
    identifier's alone.
    """

    project = ScanProvenanceTests.project
    rows = RemediationAttributionTests.rows
    internal = RemediationAttributionTests.internal
    actions = RemediationAttributionTests.actions
    TITLE = "Shared title"
    # The record names one identifier and counts two findings: the second may be anything.
    AMBIGUOUS = (
        "unnamed_first_same_severity",
        "named_first_same_severity",
        "unnamed_other_system_same_severity",
        "one_identifier_twice_on_one_system",
    )

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        with open(HISTORICAL, encoding="utf-8") as handle:
            cls.cases = json.load(handle)["cases"]

    def stored(self, name):
        return json.loads(json.dumps(self.cases[name]["metrics"]))

    def processed_again(self, name):
        return built(*json.loads(json.dumps(self.cases[name]["findings"])))

    def test_the_fixture_is_what_was_stored(self):
        self.assertEqual(
            self.stored("unnamed_first_same_severity"),
            {
                "unique_issues": [
                    {
                        "risk": "Medium", "issue": "Shared title", "impact": "", "remediation": "Remove B.",
                        "category": "", "severity": 6, "count": 2, "ids": ["id-a"],
                    }
                ],
                "cap_systems": [
                    {
                        "key": "shared title", "title": "Shared title", "systems": ["10.0.0.1"],
                        "ids": {"id-a": ["10.0.0.1"]},
                    }
                ],
            },
        )
        for name in self.cases:
            for entry in self.stored(name)["cap_systems"]:
                self.assertNotIn("itemized", entry)
                self.assertNotIn("unnamed", entry)

    def test_an_identifier_is_not_told_the_fix_in_a_record_it_may_share(self):
        """The reviewed defect: id-a was told "Remove B.", the fix of a finding without an identifier."""
        for reviewed in (None, matrix_entry, general_action):
            if reviewed:
                reviewed(self.TITLE, "Reviewed: remove B.")
            for name in self.AMBIGUOUS:
                with self.subTest(case=name, reviewed=getattr(reviewed, "__name__", "none")):
                    found = self.internal(self.stored(name))
                    named = [f for f in found if f["vulnerability_id"] == "id-a"]
                    self.assertEqual(
                        [(f["issue"], f["action"], f["affected_label"], f["risk"]) for f in named],
                        [(self.TITLE, "", "1", "Medium")],
                    )
                    self.assertEqual({f["action"] for f in found}, {""})
                    # Distilled, it counts toward no action: it stays under its title.
                    distilled = self.internal(self.stored(name), distilled=True)
                    self.assertEqual({(f["issue"], f["action"]) for f in distilled}, {(self.TITLE, "")})
                    self.assertEqual(sum(f["affected"] for f in distilled), sum(f["affected"] for f in found))

    def test_the_same_systems_do_not_make_a_record_an_identifiers(self):
        """Whichever finding was read first, and so whichever fix the record holds."""
        first = self.stored("unnamed_first_same_severity")
        second = self.stored("named_first_same_severity")
        self.assertEqual(
            (first["unique_issues"][0]["remediation"], second["unique_issues"][0]["remediation"]),
            ("Remove B.", "Upgrade A."),
        )
        self.assertEqual(first["cap_systems"], second["cap_systems"])
        self.assertEqual(self.internal(first), self.internal(second))
        self.assertEqual(told(self.internal(first)), [(self.TITLE, "id-a", "", "1", "Medium")])

    def test_systems_under_no_identifier_are_reported_without_a_fix(self):
        rows = {row["vulnerability_id"]: row for row in self.rows(self.stored("unnamed_other_system_same_severity"))}
        self.assertEqual((rows["id-a"]["systems"], rows["id-a"]["recommendation"]), (["10.0.0.1"], ""))
        self.assertEqual(
            (rows[""]["systems"], rows[""]["systems_known"], rows[""]["recommendation"]), (["10.0.0.2"], True, "")
        )
        self.assertFalse(rows["id-a"]["reviewed_action"] or rows[""]["reviewed_action"])

    def test_a_record_of_one_finding_that_names_an_identifier_is_that_identifiers(self):
        metrics = self.stored("unnamed_other_severity")
        self.assertEqual([entry["count"] for entry in metrics["unique_issues"]], [1, 1])
        expected = [(self.TITLE, "", "", "1", "Medium"), (self.TITLE, "id-a", "Upgrade A.", "1", "High")]
        self.assertEqual(told(self.internal(metrics)), expected)
        # The title also holds a finding whose fix is not known, so no action reviewed for it applies.
        matrix_entry(self.TITLE, "Reviewed: remove B.")
        self.assertEqual(told(self.internal(metrics)), expected)
        self.assertEqual(
            told(self.internal(metrics, distilled=True)),
            [("Action needed: Upgrade A.", "", "Upgrade A.", "1", "High"), (self.TITLE, "", "", "1", "Medium")],
        )

    def test_a_title_that_holds_one_identifier_and_nothing_else_keeps_its_fix(self):
        """Two findings on two systems: there is no room in the record for anything else."""
        metrics = self.stored("one_identifier_alone")
        self.assertEqual(told(self.internal(metrics)), [(self.TITLE, "id-a", "Upgrade A.", "2", "Medium")])
        self.assertEqual(
            told(self.internal(metrics, distilled=True)),
            [("Action needed: Upgrade A.", "", "Upgrade A.", "2", "Medium")],
        )
        matrix_entry(self.TITLE, "Reviewed: upgrade A.")
        self.assertEqual(told(self.internal(metrics)), [(self.TITLE, "id-a", "Reviewed: upgrade A.", "2", "Medium")])

    def test_details_kept_for_an_identifier_are_still_its_own(self):
        matrix_entry(self.TITLE, "Reviewed: remove B.")
        apart = self.stored("two_identifiers")
        self.assertEqual(
            told(self.internal(apart)),
            [(self.TITLE, "id-a", "Upgrade A.", "1", "Medium"), (self.TITLE, "id-b", "Remove B.", "1", "Medium")],
        )
        # Three findings, two identifiers with one system each: something else shares the title.
        beside = self.stored("two_identifiers_and_unnamed")
        self.assertEqual(beside["unique_issues"][0]["count"], 3)
        self.assertEqual(
            told(self.internal(beside)),
            [(self.TITLE, "id-a", "Upgrade A.", "1", "Medium"), (self.TITLE, "id-b", "Upgrade A.", "1", "Medium")],
        )
        self.assertEqual(
            told(self.internal(beside, distilled=True)),
            [("Action needed: Upgrade A.", "", "Upgrade A.", "2", "Medium")],
        )

    def test_the_same_findings_processed_again_say_whose_fix_is_whose(self):
        matrix_entry(self.TITLE, "Reviewed: remove B.")
        for name, case in self.cases.items():
            unnamed = [f for f in case["findings"] if not f["Vulnerability ID"]]
            with self.subTest(case=name):
                metrics = self.processed_again(name)
                self.assertTrue(all(entry["itemized"] is True for entry in metrics["cap_systems"]))
                found = self.internal(metrics)
                own = {f["vulnerability_id"]: f["action"] for f in found if f["vulnerability_id"]}
                expected = {
                    f["Vulnerability ID"]: f["Solution"] for f in case["findings"] if f["Vulnerability ID"]
                }
                if not unnamed and len(set(expected.values())) == 1:
                    # One thing to fix, and now known to be: the reviewed action stands.
                    expected = dict.fromkeys(expected, "Reviewed: remove B.")
                self.assertEqual(own, expected)
                rest = [(f["action"], f["affected_label"]) for f in found if not f["vulnerability_id"]]
                self.assertEqual(rest, [("Remove B.", "1")] if unnamed else [])
        # The reviewed case, in both orders: each finding with its own fix.
        for name in ("unnamed_first_same_severity", "named_first_same_severity"):
            with self.subTest(distilled=name):
                self.assertEqual(
                    told(self.internal(self.processed_again(name), distilled=True)),
                    [
                        ("Action needed: Remove B.", "", "Remove B.", "1", "Medium"),
                        ("Action needed: Upgrade A.", "", "Upgrade A.", "1", "Medium"),
                    ],
                )

    def test_stored_metrics_are_read_not_rewritten(self):
        for name in self.cases:
            with self.subTest(case=name):
                metrics = self.stored(name)
                project = self.project({"internal_nexpose_metrics": metrics})
                build_express_findings(project)
                project.refresh_from_db()
                self.assertEqual(project.data_artifacts["internal_nexpose_metrics"], self.stored(name))
