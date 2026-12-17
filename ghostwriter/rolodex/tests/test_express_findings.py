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

    def test_an_issue_naming_no_system_counts_as_one(self):
        ranked = rank_express_rows([row("sql", "Weak creds", 9)])
        self.assertEqual(ranked[0]["affected"], 1)

    def test_risk_uses_the_cap_sheet_bands(self):
        ranked = {f["issue"]: f["risk"] for f in rank_express_rows(
            [
                row("firewall", "Seven on a firewall", 7),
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
        self.assertEqual((ranked["Unknown"]["area"], ranked["Unknown"]["option"]), ("internal", "nexpose"))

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
        project.apply_ca_scope(scope_for(preset, depth))
        project.cap = self.cap
        project.data_artifacts = SAMPLE_SCANS
        for key, value in fields.items():
            setattr(project, key, value)
        project.save()
        return project

    def test_empty_on_comprehensive_and_legacy(self):
        empty = {"top": [], "by_area": {}, "unclassified": 0}
        self.assertEqual(build_express_findings(self.project(depth="comprehensive")), empty)
        legacy = ProjectFactory()
        legacy.cap = self.cap
        self.assertEqual(build_express_findings(legacy), empty)

    def test_limits_and_shape(self):
        findings = build_express_findings(self.project())
        self.assertEqual(len(findings["top"]), EXPRESS_TOP_LIMIT)
        for finding in findings["top"]:
            self.assertEqual(sorted(finding), ["action", "affected", "area", "issue", "option", "risk"])
            self.assertLessEqual(len(finding["action"]), SHORT_ACTION_MAX_LENGTH)
            self.assertGreaterEqual(finding["affected"], 1)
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
        project.apply_ca_scope(scope_for(preset))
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
        # Which scan saw which system is not known, so neither is credited with both.
        self.assertEqual(found[("external", "nexpose")]["affected"], 1)
        self.assertEqual(found[("internal", "nexpose")]["affected"], 1)
        only = [f for f in findings["by_area"]["internal"] if f["issue"] == "Only internal"][0]
        self.assertEqual(only["affected"], 2)
        self.assertEqual(findings["unclassified"], 0)

    def test_a_cap_entry_no_scan_reports_is_not_guessed(self):
        cap = {"nexpose": {"nexpose_cap_map": [{"issue": "Orphan", "action": "Fix.", "score": 9, "systems": "10.0.0.1"}]}}
        findings = build_express_findings(self.project({}, cap=cap))
        self.assertEqual(findings["unclassified"], 1)
        self.assertEqual(findings["top"], [])
        # With one vulnerability scan in scope there is nothing to guess.
        project = self.project({}, cap=cap, untick=[("internal", "nexpose"), ("internal", "iot_iomt")])
        findings = build_express_findings(project)
        self.assertEqual(findings["unclassified"], 0)
        self.assertEqual((findings["top"][0]["area"], findings["top"][0]["option"]), ("external", "nexpose"))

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
