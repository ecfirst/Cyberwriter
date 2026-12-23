"""Part C: the starting rules of the CA model spec, section 9, and the values they read.

Every seeded rule is fired at least once on values made for it, each
option's inputs are read from synthetic project data, and the calibration
command is run over a tier project and one scoped by profile, depth and
size. No real client data.
"""

import csv
import importlib
import io
import json
import os
import tempfile

from django.apps import apps as django_apps
from django.core.management import call_command
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management.base import CommandError
from django.test import Client, SimpleTestCase, TestCase
from django.urls import reverse

from ghostwriter.factories import MgrFactory, ProjectFactory
from ghostwriter.modules.linting_utils import LINTER_CONTEXT
from ghostwriter.rolodex.migrations._ca_part_c_rules import SCORING_RULES as FIRST_SEED_RULES
from ghostwriter.rolodex.migrations._ca_part_c_rules_v2 import SCORING_RULES
from ghostwriter.rolodex.models import OptionScoringMode, Project, ScoringRule, ScoringRuleRevision
from ghostwriter.rolodex.option_cards import build_option_cards, build_option_scoring
from ghostwriter.rolodex.scoring import calibration, registry, rule_inputs
from ghostwriter.rolodex.scoring.rule_defaults import DEFAULT_SCORING_RULES
from ghostwriter.rolodex.scoring.rules import (
    DEFAULT_RULES_VERSION,
    NOT_IN_SCOPE,
    NOTES_KEY,
    default_rules,
    default_rules_version,
    load_scoring_rules,
    score_from_rules,
    validate_rule,
)
from ghostwriter.rolodex.tests.test_scoring_registry import ca_project

PASSWORD = "SuperNaturalReporting!"
seed_migration = importlib.import_module("ghostwriter.rolodex.migrations.0110_seed_scoring_rules")
upgrade_migration = importlib.import_module("ghostwriter.rolodex.migrations.0111_upgrade_seeded_scoring_rules")

SEVERITY_CLEAN = {"unique_high": 0, "unique_medium": 0, "unique_low": 0}
PASS_FAIL_CLEAN = {"checked": 100, "passed": 97, "failed": 3, "pass_pct": 97.0, "fail_pct": 3.0}
NEXPOSE_CLEAN = dict(
    SEVERITY_CLEAN,
    any_findings=False,
    hosts_scanned=100,
    hosts_scanned_source="typed",
    scanned_text="100 hosts scanned",
    is_sample=False,
    high_hosts=0,
    medium_hosts=0,
    high_host_pct=0.0,
    medium_host_pct=0.0,
    # Validation is not part of the scope these values stand for.
    validated_exploitable=NOT_IN_SCOPE,
    validated_on_required=NOT_IN_SCOPE,
)
SEVERITY_CASES_FIVE = [
    ({"unique_high": 1, "unique_medium": 9}, 5, 1),
    ({"unique_medium": 5}, 4, 2),
    ({"unique_medium": 4}, 3, 3),
    ({"unique_medium": 1}, 3, 3),
    ({"unique_low": 2}, 2, 4),
    ({}, 1, 5),
]
FAIL_RATE_CASES = [
    ({"fail_pct": 50.1}, 5, 1),
    ({"fail_pct": 50.0}, 4, 2),
    ({"fail_pct": 30.1}, 4, 2),
    ({"fail_pct": 30.0}, 3, 3),
    ({"fail_pct": 15.1}, 3, 3),
    ({"fail_pct": 15.0}, 2, 4),
    ({"fail_pct": 5.1}, 2, 4),
    ({"fail_pct": 5.0}, 1, 5),
    ({"fail_pct": 0.0}, 1, 5),
]

# option: (values that score 1, [(changes, score, position of the rule that fires), ...])
CASES = {
    ("external", "nexpose"): (
        dict(SEVERITY_CLEAN, validated_exploitable=0, is_comprehensive=True),
        [
            ({"validated_exploitable": 1}, 6, 1),
            ({"unique_high": 2, "validated_exploitable": 0}, 5, 2),
            ({"unique_medium": 10}, 4, 3),
            ({"unique_medium": 9}, 3, 4),
            ({"unique_medium": 1}, 3, 4),
            ({"unique_low": 3}, 2, 5),
            ({}, 1, 6),
        ],
    ),
    ("external", "web"): (dict(SEVERITY_CLEAN), SEVERITY_CASES_FIVE),
    ("external", "dns"): (
        {"zone_transfer": False, "dmarc_missing": False, "spf_missing": False, "dmarc_none": False,
         "issue_count": 0, "domains": 2},
        [
            ({"zone_transfer": True, "issue_count": 3}, 5, 1),
            ({"dmarc_missing": True, "issue_count": 1}, 4, 2),
            ({"spf_missing": True, "issue_count": 1}, 4, 2),
            ({"dmarc_none": True, "issue_count": 1}, 3, 3),
            ({"issue_count": 2}, 2, 4),
            ({}, 1, 5),
        ],
    ),
    ("external", "osint"): (
        {"open_buckets": 0, "leaks": 0, "exposure_count": 0, "breach_with_password": NOT_IN_SCOPE,
         "is_comprehensive": False},
        [
            ({"open_buckets": 1, "leaks": 4}, 5, 1),
            ({"breach_with_password": 3, "leaks": 4}, 4, 2),
            ({"leaks": 2, "breach_with_password": 0}, 3, 3),
            ({"exposure_count": 9}, 2, 4),
            ({}, 1, 5),
        ],
    ),
    ("internal", "nexpose"): (
        NEXPOSE_CLEAN,
        [
            ({"validated_on_required": True, "validated_exploitable": 1, "any_findings": True}, 6, 1),
            ({"validated_on_required": False, "validated_exploitable": 1, "any_findings": True}, 5, 2),
            ({"high_host_pct": 25.1, "high_hosts": 26, "any_findings": True}, 5, 2),
            ({"high_host_pct": 25.0, "high_hosts": 25, "any_findings": True}, 4, 3),
            ({"high_host_pct": 5.0, "high_hosts": 5, "any_findings": True}, 4, 3),
            ({"high_host_pct": 4.9, "high_hosts": 4, "any_findings": True}, 3, 4),
            ({"medium_host_pct": 25.1, "medium_hosts": 26, "any_findings": True}, 3, 4),
            ({"medium_host_pct": 25.0, "medium_hosts": 25, "any_findings": True}, 2, 5),
            ({"medium_host_pct": None, "high_host_pct": None, "hosts_scanned": None, "any_findings": True}, 2, 6),
            ({}, 1, 7),
        ],
    ),
    ("internal", "iot_iomt"): (
        dict(SEVERITY_CLEAN, devices_scanned=12),
        [
            ({"unique_high": 1}, 5, 1),
            ({"unique_medium": 1}, 3, 2),
            ({"unique_low": 1}, 2, 3),
            ({}, 1, 4),
        ],
    ),
    ("internal", "endpoint"): (
        {"computers_assessed": 200, "unprotected": 0, "unprotected_pct": 0.0},
        [
            ({"unprotected_pct": 25.1, "unprotected": 51}, 6, 1),
            ({"unprotected_pct": 25.0, "unprotected": 50}, 5, 2),
            ({"unprotected_pct": 10.1, "unprotected": 21}, 5, 2),
            ({"unprotected_pct": 10.0, "unprotected": 20}, 4, 3),
            ({"unprotected_pct": 5.1, "unprotected": 11}, 4, 3),
            ({"unprotected_pct": 5.0, "unprotected": 10}, 3, 4),
            ({"unprotected_pct": 2.1, "unprotected": 5}, 3, 4),
            ({"unprotected_pct": 2.0, "unprotected": 4}, 2, 5),
            ({"unprotected_pct": 0.5, "unprotected": 1}, 2, 5),
            ({}, 1, 6),
        ],
    ),
    ("internal", "snmp"): (
        {"read_write": False, "systems": 0, "strings_found": 0},
        [
            ({"read_write": True, "systems": 1}, 6, 1),
            ({"systems": 11, "strings_found": 2}, 4, 2),
            ({"systems": 10, "strings_found": 2}, 3, 3),
            ({"systems": 1, "strings_found": 1}, 3, 3),
            ({}, 1, 4),
        ],
    ),
    ("internal", "sql"): (
        {"weak_creds": 0, "open_data_stores": 0, "sql_elevated": 0, "internet_exposed": 0, "unsupported": 0,
         "unencrypted": 0, "sql_login_allowed": 0, "listeners": 0},
        [
            ({"weak_creds": 1, "listeners": 4}, 6, 1),
            ({"open_data_stores": 1, "listeners": 4}, 6, 1),
            ({"sql_elevated": 1, "listeners": 4}, 6, 1),
            ({"internet_exposed": 1, "listeners": 4}, 5, 2),
            ({"unsupported": 1, "listeners": 4}, 4, 3),
            ({"unencrypted": 1, "listeners": 4}, 3, 4),
            ({"sql_login_allowed": 1, "listeners": 4}, 3, 4),
            ({"listeners": 4}, 2, 5),
            ({}, 1, 6),
        ],
    ),
    ("internal", "system_configuration"): (
        dict(PASS_FAIL_CLEAN),
        [
            ({"pass_pct": 49.9}, 5, 1),
            ({"pass_pct": 50.0}, 4, 2),
            ({"pass_pct": 69.9}, 4, 2),
            ({"pass_pct": 70.0}, 3, 3),
            ({"pass_pct": 84.9}, 3, 3),
            ({"pass_pct": 85.0}, 2, 4),
            ({"pass_pct": 94.9}, 2, 4),
            ({"pass_pct": 95.0}, 1, 5),
        ],
    ),
    ("internal", "db_benchmark"): (dict(PASS_FAIL_CLEAN), FAIL_RATE_CASES),
    ("iam", "password"): (
        {"privileged_cracked": False, "cracked": 0, "hashes_tested": 500, "cracked_pct": 0.0,
         "any_cracked": False, "min_length": 14, "lockout_set": True, "policy_meets_reference": True,
         "domains": 1},
        [
            ({"privileged_cracked": True, "cracked": 1, "any_cracked": True}, 6, 1),
            ({"cracked_pct": 50.1, "any_cracked": True}, 6, 1),
            ({"cracked_pct": 50.0, "any_cracked": True}, 5, 2),
            ({"cracked_pct": 25.1, "any_cracked": True}, 5, 2),
            ({"min_length": 7, "policy_meets_reference": False}, 5, 2),
            ({"cracked_pct": 25.0, "any_cracked": True}, 4, 3),
            ({"cracked_pct": 10.1, "any_cracked": True}, 4, 3),
            ({"min_length": 11, "lockout_set": False, "policy_meets_reference": False}, 4, 3),
            ({"min_length": 11, "lockout_set": True, "policy_meets_reference": False}, 3, 4),
            ({"cracked_pct": 10.0, "any_cracked": True}, 3, 4),
            ({"policy_meets_reference": False}, 3, 4),
            ({}, 1, 5),
            # Cracking is not in the scope: the policy alone decides.
            ({"privileged_cracked": NOT_IN_SCOPE, "cracked": NOT_IN_SCOPE, "cracked_pct": NOT_IN_SCOPE,
              "any_cracked": NOT_IN_SCOPE, "hashes_tested": NOT_IN_SCOPE}, 1, 5),
        ],
    ),
    ("wireless", "walkthru"): (
        {"open_networks": 0, "open_not_guest": 0, "psk_networks": 2, "weak_psk": False, "hidden": 0, "rogue": 0,
         "rogue_confirmed": NOT_IN_SCOPE, "rogue_unconfirmed": 0, "psk_recovered": NOT_IN_SCOPE,
         "undeclared": NOT_IN_SCOPE},
        [
            ({"rogue_confirmed": 1, "rogue": 1}, 6, 1),
            ({"psk_recovered": 1}, 6, 1),
            ({"open_not_guest": 1, "open_networks": 2}, 5, 2),
            ({"weak_psk": True}, 4, 3),
            ({"rogue_unconfirmed": 2, "rogue": 2}, 4, 3),
            ({"rogue_unconfirmed": 2, "rogue": 2, "rogue_confirmed": 0}, 4, 3),
            ({"undeclared": 1}, 4, 3),
            ({"hidden": 2}, 3, 4),
            ({}, 1, 5),
            # An open network that is a captive guest network is not a finding.
            ({"open_networks": 1, "open_not_guest": 0}, 1, 5),
        ],
    ),
    ("wireless", "segmentation"): (
        {"reach": "isolated"},
        [
            ({"reach": "dc_or_database"}, 6, 1),
            ({"reach": "internal"}, 5, 2),
            ({"reach": "management"}, 3, 3),
            ({}, 1, 4),
        ],
    ),
    ("firewall", "os"): (
        {"known_exploited": 0, "cve_high": 0, "cve_medium": 0, "cve_low": 0},
        [
            ({"known_exploited": 1, "cve_medium": 1}, 6, 1),
            ({"cve_high": 1, "known_exploited": 0}, 5, 2),
            ({"cve_medium": 1}, 3, 3),
            ({"cve_low": 1}, 2, 4),
            ({}, 1, 5),
        ],
    ),
    ("firewall", "configuration"): (dict(SEVERITY_CLEAN), SEVERITY_CASES_FIVE),
    ("firewall", "rules"): (
        {
            "rules_total": 100, "any_any": 0, "no_reason": 0, "no_reason_pct": 0.0, "complexity_count": 0,
            # Counted from the rule review file only (CA collection additions B.3); no default rule reads them.
            "rules_any_any_untrusted": 0, "rules_reason_mismatch": 0, "rules_too_broad": 0, "rules_disabled": 0,
        },
        [
            ({"any_any": 1}, 5, 1),
            ({"no_reason_pct": 25.1, "no_reason": 26}, 4, 2),
            ({"no_reason_pct": 25.0, "no_reason": 25}, 3, 3),
            ({"no_reason_pct": 5.0, "no_reason": 5}, 3, 3),
            ({"complexity_count": 2}, 3, 3),
            ({"no_reason_pct": 4.9, "no_reason": 4}, 2, 4),
            ({}, 1, 5),
            # The rule review is not read at this depth: the stated reasons alone decide.
            ({"complexity_count": NOT_IN_SCOPE}, 1, 5),
        ],
    ),
}
for _platform in ("m365", "azure", "aws", "oci", "gcp"):
    CASES[("cloud", _platform)] = (dict(PASS_FAIL_CLEAN), FAIL_RATE_CASES)

# Values no rule may turn into a score: something that matters is not known.
UNKNOWN_CASES = {
    ("external", "nexpose"): [
        {"unique_high": None, "unique_medium": None, "unique_low": None},
        # In scope and not recorded: "no findings" cannot be said (the floor would be 1).
        {"validated_exploitable": None},
        {"unique_high": None},
        {"unique_medium": None},
        {"unique_low": None},
    ],
    ("external", "web"): [{"unique_high": None}, {"unique_medium": None}, {"unique_low": None}],
    ("external", "dns"): [{"zone_transfer": None}, {"issue_count": None}, {"dmarc_missing": None},
                          {"spf_missing": None}, {"dmarc_none": None}],
    ("external", "osint"): [{"exposure_count": None}, {"breach_with_password": None}, {"open_buckets": None},
                            {"leaks": None}],
    ("internal", "nexpose"): [
        {"any_findings": True, "high_hosts": 3, "high_host_pct": None, "medium_host_pct": None},
        {"any_findings": None},
        {"validated_exploitable": None, "validated_on_required": None},
        {"high_host_pct": None},
        {"medium_host_pct": None},
    ],
    ("internal", "iot_iomt"): [{"unique_high": None}, {"unique_medium": None}, {"unique_low": None}],
    ("internal", "endpoint"): [{"unprotected": None, "unprotected_pct": None}, {"unprotected_pct": None}],
    ("internal", "snmp"): [{"systems": None}, {"read_write": None}],
    ("internal", "sql"): [{"listeners": None}, {"weak_creds": None}, {"open_data_stores": None},
                          {"sql_elevated": None}, {"internet_exposed": None}, {"unsupported": None},
                          {"unencrypted": None}, {"sql_login_allowed": None}],
    ("iam", "password"): [
        {"policy_meets_reference": None},
        # Cracking is in scope and nothing is recorded for it.
        {"privileged_cracked": None, "cracked": None, "cracked_pct": None, "any_cracked": None},
        {"privileged_cracked": None},
        {"cracked_pct": None},
        {"min_length": None},
    ],
    ("wireless", "walkthru"): [{"weak_psk": None}, {"hidden": None}, {"rogue_confirmed": None},
                               {"psk_recovered": None}, {"undeclared": None}, {"open_not_guest": None},
                               {"rogue_unconfirmed": None}],
    ("firewall", "os"): [{"cve_low": None}, {"cve_high": None}, {"cve_medium": None}, {"known_exploited": None}],
    ("firewall", "configuration"): [{"unique_high": None}, {"unique_medium": None}, {"unique_low": None}],
    ("firewall", "rules"): [{"no_reason_pct": None, "no_reason": None, "rules_total": None},
                            {"complexity_count": None}, {"any_any": None}],
    ("cloud", "m365"): [{"fail_pct": None}],
}


class SeededRuleTests(SimpleTestCase):
    """One test per seeded rule: each fires on values made for it, and on nothing else."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.rules = default_rules()

    def test_every_option_scored_from_the_table_ships_rules_and_has_cases(self):
        rule_scored = {
            (definition.area, definition.option)
            for definition in registry.all_definitions()
            if definition.rule_scored
        }
        self.assertEqual(set(self.rules), rule_scored)
        self.assertEqual(set(CASES), rule_scored)
        self.assertEqual(len(rule_scored), 22)

    def test_every_condition_and_explanation_reads_only_names_the_option_declares(self):
        for (area, option), rules in self.rules.items():
            definition = registry.get_definition(area, option)
            for rule in rules:
                with self.subTest(option=definition.option_id, position=rule["position"]):
                    self.assertEqual(
                        validate_rule(definition.input_names, rule["condition"], rule["explanation"]), []
                    )
                    self.assertTrue(rule["explanation"])
                    self.assertIn(rule["score"], (1, 2, 3, 4, 5, 6))

    def test_the_cases_use_the_names_the_inputs_function_declares(self):
        for key, (clean, _cases) in CASES.items():
            with self.subTest(option=key):
                self.assertEqual(set(clean), set(registry.get_definition(*key).input_names))

    def test_each_rule_fires_on_its_case(self):
        for key, (clean, cases) in CASES.items():
            fired = set()
            for changes, score, position in cases:
                with self.subTest(option=key, changes=changes):
                    result = score_from_rules(dict(clean, **changes), self.rules[key], "rules-1")
                    self.assertEqual(result.aggregate, float(score))
                    self.assertEqual(result.extra["matched"]["score"], position)
                    self.assertNotIn("{", result.explanations["score"])
                    fired.add(position)
            with self.subTest(option=key, check="every rule covered"):
                self.assertEqual(fired, {rule["position"] for rule in self.rules[key]})

    def test_no_list_ends_in_a_catch_all(self):
        # Nothing known must never end in a score of 1.
        for key, rules in self.rules.items():
            definition = registry.get_definition(*key)
            with self.subTest(option=key):
                unknown = {name: None for name in definition.input_names}
                result = score_from_rules(unknown, rules, "rules-1")
                self.assertIsNone(result.aggregate)
                self.assertEqual(result.not_assessed, ["score"])

    def test_a_value_that_is_not_known_gives_no_score(self):
        for key, cases in UNKNOWN_CASES.items():
            clean = CASES[key][0]
            for changes in cases:
                with self.subTest(option=key, changes=changes):
                    result = score_from_rules(dict(clean, **changes), self.rules[key], "rules-1")
                    self.assertIsNone(result.aggregate)

    def test_nothing_to_assess_is_not_assessed(self):
        for key, rules in self.rules.items():
            with self.subTest(option=key):
                result = score_from_rules(None, rules, "rules-1")
                self.assertIsNone(result.aggregate)
                self.assertEqual(result.not_assessed, ["score"])

    def test_every_rule_scored_option_starts_advisory(self):
        for definition in registry.all_definitions():
            if definition.rule_scored:
                with self.subTest(option=definition.option_id):
                    self.assertEqual(definition.default_mode, "advisory")
        # The four scored in code before Part C still pre-fill.
        for key in (("internal", "shares"), ("internal", "virt_backup"), ("iam", "entra_identity"),
                    ("iam", "ad_attack_paths")):
            self.assertEqual(registry.get_definition(*key).default_mode, "prefill")

    def test_the_migration_copy_is_the_shipped_rules(self):
        def plain(rules):
            return tuple((area, option, tuple(tuple(rule) for rule in entries)) for area, option, entries in rules)

        # The copy migration 0111 leaves is the rules the code ships.
        self.assertEqual(plain(SCORING_RULES), plain(DEFAULT_SCORING_RULES))
        # Between the two seeds only wording changed: every condition and score is the same.
        self.assertEqual(
            [(area, option, [(rule[0], rule[1]) for rule in rules]) for area, option, rules in FIRST_SEED_RULES],
            [(area, option, [(rule[0], rule[1]) for rule in rules]) for area, option, rules in SCORING_RULES],
        )
        self.assertNotEqual(plain(FIRST_SEED_RULES), plain(SCORING_RULES))


CONTEXT = {
    "is_ca_model": True,
    "depth": "comprehensive",
    "is_express": False,
    "option_flags": {
        "external.nexpose": {"validation": True},
        "external.osint": {"depth_pass": True},
        "internal.nexpose": {"validation": True},
        "iam.password": {"hashes_cracked": True},
        "wireless.walkthru": {"rogue_validation": True, "client_networks": True, "psk_crack": True},
    },
}
EXPRESS = {"is_ca_model": True, "depth": "express", "is_express": True, "option_flags": {}}
TIER = {"is_ca_model": False, "depth": None, "is_express": False, "option_flags": {}}


def summary(high=0, med=0, low=0):
    return {"summary": {"unique_high": high, "unique_med": med, "unique_low": low, "unique": high + med + low}}


class InputTests(TestCase):
    """What each option's rules are given, from synthetic project data."""

    def test_readers(self):
        self.assertEqual([rule_inputs.count(value) for value in (0, 3, "4", "1,200", 2.0)], [0, 3, 4, 1200, 2])
        for bad in (None, "", "x", -1, True, float("nan")):
            self.assertIsNone(rule_inputs.count(bad))
        self.assertEqual([rule_inputs.yes_no(value) for value in ("Yes", "no", True, "TRUE", "maybe", None)],
                         [True, False, True, True, None, None])
        self.assertEqual(rule_inputs.share(1, 3), 33.3)
        self.assertEqual(rule_inputs.share(3, 3), 100.0)
        # More than the whole is a mistake in one of the two, not 100%.
        for part, whole in ((None, 3), (1, None), (1, 0), (9, 3), (-1, 3)):
            self.assertIsNone(rule_inputs.share(part, whole))

    def test_external_nexpose(self):
        artifacts = {"external_nexpose_metrics": summary(2, 11, 4)}
        values = rule_inputs.external_nexpose_inputs({"validated_exploitable": 1}, artifacts, CONTEXT)
        self.assertEqual(
            values,
            {"unique_high": 2, "unique_medium": 11, "unique_low": 4, "validated_exploitable": 1,
             "is_comprehensive": True},
        )
        # Validation is not in an Express scope: a count left from before says nothing.
        express = rule_inputs.external_nexpose_inputs({"validated_exploitable": 1}, artifacts, EXPRESS)
        self.assertIs(express["validated_exploitable"], NOT_IN_SCOPE)
        self.assertFalse(express["is_comprehensive"])
        # No scan uploaded: nothing to assess, whatever was typed.
        self.assertIsNone(rule_inputs.external_nexpose_inputs({"validated_exploitable": 1}, {}, CONTEXT))

    def test_external_web(self):
        area = {"combined_unique_high": 1, "combined_unique_med": 0, "combined_unique_low": None}
        self.assertEqual(rule_inputs.external_web_inputs(area, {}, CONTEXT),
                         {"unique_high": 1, "unique_medium": 0, "unique_low": None})
        empty = {"combined_unique_high": None, "combined_unique_med": None, "combined_unique_low": None}
        self.assertIsNone(rule_inputs.external_web_inputs(empty, {}, CONTEXT))
        self.assertIsNone(rule_inputs.external_web_inputs(None, {}, CONTEXT))

    def test_external_dns(self):
        area = {"records": [{"domain": "example.test", "zone_transfer": "no"},
                            {"domain": "example.org", "zone_transfer": "yes"}]}
        issues = [
            {"domain": "example.test", "issues": [
                {"issue": "The domain does not have an SPF record"},
                {"issue": "DMARC policy is p=none"},
            ]},
            {"domain": "example.org", "issues": []},
        ]
        values = rule_inputs.external_dns_inputs(area, {"dns_issues": issues}, CONTEXT)
        self.assertEqual(
            values,
            {"zone_transfer": True, "dmarc_missing": False, "spf_missing": True, "dmarc_none": True,
             "issue_count": 2, "domains": 2},
        )
        clean = rule_inputs.external_dns_inputs(
            {"records": [{"domain": "example.test", "zone_transfer": "no"}]},
            {"dns_issues": [{"domain": "example.test", "issues": []}]},
            CONTEXT,
        )
        self.assertEqual((clean["zone_transfer"], clean["issue_count"], clean["dmarc_missing"]), (False, 0, False))
        missing_dmarc = rule_inputs.external_dns_inputs(
            {}, {"dns_issues": [{"domain": "example.test", "issues": [{"issue": "No DMARC record found"}]}]}, CONTEXT
        )
        self.assertTrue(missing_dmarc["dmarc_missing"])
        self.assertIsNone(missing_dmarc["zone_transfer"])
        # One domain with no answer leaves the question open.
        mixed = rule_inputs.external_dns_inputs(
            {"records": [{"domain": "example.test", "zone_transfer": "no"},
                         {"domain": "example.org", "zone_transfer": None}]},
            {"dns_issues": [{"domain": "example.test", "issues": [{"issue": "x"}]},
                            {"domain": "example.org", "issues": []}]},
            CONTEXT,
        )
        self.assertIsNone(mixed["zone_transfer"])
        # No answer and no report read: there is nothing to assess.
        self.assertIsNone(rule_inputs.external_dns_inputs(
            {"records": [{"zone_transfer": "no"}, {"zone_transfer": None}]}, {"dns_issues": []}, CONTEXT
        ))
        # Records typed with no findings uploaded: only the zone transfer is known.
        typed_only = rule_inputs.external_dns_inputs({"records": [{"zone_transfer": "yes"}]}, {}, CONTEXT)
        self.assertEqual((typed_only["zone_transfer"], typed_only["issue_count"]), (True, None))
        self.assertIsNone(rule_inputs.external_dns_inputs({"records": []}, {}, CONTEXT))

    def test_external_osint(self):
        area = {"total_buckets": 0, "total_leaks": 2, "total_ips": 5, "total_cloud": 1, "total_hostnames": None,
                "total_domains": 3, "total_squat": 40, "breach_with_password": 7}
        values = rule_inputs.external_osint_inputs(area, {}, CONTEXT)
        # One of the four exposure counts is blank: what is known is counted, and said to be partial.
        self.assertEqual(len(values.pop(NOTES_KEY)), 1)
        self.assertEqual(
            values,
            {"open_buckets": 0, "leaks": 2, "exposure_count": 9, "breach_with_password": 7,
             "is_comprehensive": True},
        )
        self.assertIs(rule_inputs.external_osint_inputs(area, {}, EXPRESS)["breach_with_password"], NOT_IN_SCOPE)
        # Look-alike domains alone are not an exposure count.
        self.assertIsNone(rule_inputs.external_osint_inputs({"total_squat": 40}, {}, CONTEXT))

    def nexpose_artifacts(self, hosts, **counts):
        metrics = summary(**counts)
        metrics["host_counts"] = hosts
        return {"internal_nexpose_metrics": metrics}

    def test_internal_nexpose_rates_use_the_hosts_scanned(self):
        hosts = [{"host": "a", "high": 2, "med": 0, "low": 0}, {"host": "b", "high": 0, "med": 1, "low": 4},
                 {"host": "c", "high": 1, "med": 3, "low": 0}]
        artifacts = self.nexpose_artifacts(hosts, high=3, med=4, low=4)
        area = {"access_full": 30, "access_limited": 6, "access_failed": 4, "access_not_assessed": 300,
                "hosts_scanned": 999}
        values = rule_inputs.internal_nexpose_inputs(area, artifacts, CONTEXT)
        self.assertEqual((values["hosts_scanned"], values["hosts_scanned_source"]),
                         (40, "the credentialed access report"))
        self.assertEqual((values["high_hosts"], values["medium_hosts"]), (2, 2))
        self.assertEqual((values["high_host_pct"], values["medium_host_pct"]), (5.0, 5.0))
        self.assertEqual((values["any_findings"], values["is_sample"], values["scanned_text"]),
                         (True, False, "40 hosts scanned"))
        typed = rule_inputs.internal_nexpose_inputs({"hosts_scanned": 200}, artifacts, CONTEXT)
        self.assertEqual((typed["hosts_scanned"], typed["hosts_scanned_source"], typed["high_host_pct"]),
                         (200, "typed", 1.0))
        unknown = rule_inputs.internal_nexpose_inputs({}, artifacts, CONTEXT)
        self.assertIsNone(unknown["hosts_scanned"])
        self.assertIsNone(unknown["high_host_pct"])
        self.assertEqual(unknown["high_hosts"], 2)
        self.assertEqual(unknown["scanned_text"], "the number of hosts scanned is not recorded")
        self.assertIsNone(rule_inputs.internal_nexpose_inputs(area, {}, CONTEXT))

    def test_an_express_result_says_it_is_a_sample(self):
        hosts = [{"host": "a", "high": 1, "med": 0, "low": 0}]
        artifacts = self.nexpose_artifacts(hosts, high=1)
        area = {"sample": {"hosts_selected": 60}, "access_full": 55, "access_limited": 3, "access_failed": 2}
        values = rule_inputs.internal_nexpose_inputs(area, artifacts, EXPRESS)
        self.assertEqual((values["is_sample"], values["hosts_scanned"], values["scanned_text"]),
                         (True, 60, "a sample of 60 hosts"))
        self.assertEqual(values["high_host_pct"], 1.7)
        result = score_from_rules(values, default_rules()[("internal", "nexpose")], "rules-1")
        self.assertEqual(result.aggregate, 3.0)
        self.assertIn("a sample of 60 hosts", result.explanations["score"])

    def test_internal_nexpose_validation(self):
        artifacts = self.nexpose_artifacts([{"host": "10.0.0.5", "high": 1, "med": 0, "low": 0}], high=1)
        artifacts["internal_scan_sample_selection"] = {
            "HQ": [{"IP": "10.0.0.5", "Bucket": "Required"}, {"IP": "10.0.0.9", "Bucket": "Random"}]
        }
        from ghostwriter.rolodex.scoring import internal_scan

        buckets = internal_scan.sample_buckets(artifacts)
        area = {"hosts_scanned": 50, "validated_exploitable": 1,
                "validated_exploitable_rows": [{"host": "10.0.0.5", "vulnerability": "x", "how_confirmed": "y"}]}
        values = rule_inputs.internal_nexpose_inputs(area, artifacts, CONTEXT)
        self.assertEqual(values["validated_exploitable"], 1)
        # Known only where the selection files name the host's bucket.
        self.assertEqual(values["validated_on_required"], True if buckets else None)
        none = rule_inputs.internal_nexpose_inputs(dict(area, validated_exploitable=0), artifacts, CONTEXT)
        self.assertIs(none["validated_on_required"], False)
        out_of_scope = rule_inputs.internal_nexpose_inputs(area, artifacts, EXPRESS)
        self.assertIs(out_of_scope["validated_exploitable"], NOT_IN_SCOPE)
        self.assertIs(out_of_scope["validated_on_required"], NOT_IN_SCOPE)

    def test_internal_iot(self):
        artifacts = {"iot_iomt_nexpose_metrics": summary(0, 2, 1)}
        self.assertEqual(rule_inputs.internal_iot_inputs({"devices_scanned": 14}, artifacts, CONTEXT),
                         {"unique_high": 0, "unique_medium": 2, "unique_low": 1, "devices_scanned": 14})
        self.assertIsNone(rule_inputs.internal_iot_inputs({"devices_scanned": 14}, {}, CONTEXT))

    def test_internal_endpoint(self):
        cloud = {"endpoint_mode": "cloud", "cloud": {"devices_total": 240, "protected": 221, "missing": 12,
                                                     "unknown": 7}}
        self.assertEqual(rule_inputs.internal_endpoint_inputs(cloud, {}, CONTEXT),
                         {"computers_assessed": 233, "unprotected": 12, "unprotected_pct": 5.2})
        classic = {"endpoint_totals": {"audited_computers": 400, "systems_ood": 0}}
        self.assertEqual(rule_inputs.internal_endpoint_inputs(classic, {}, CONTEXT)["unprotected_pct"], 0.0)
        by_domain = {"domains": [{"audited_computers": 100, "systems_ood": 10},
                                 {"audited_computers": 300, "systems_ood": 30}]}
        self.assertEqual(rule_inputs.internal_endpoint_inputs(by_domain, {}, CONTEXT)["unprotected_pct"], 10.0)
        # A domain with no count: the share is not known, and the option says why.
        partial = {"domains": [{"audited_computers": 100, "systems_ood": 10}, {"audited_computers": 300}]}
        values = rule_inputs.internal_endpoint_inputs(partial, {}, CONTEXT)
        self.assertEqual(len(values.pop(NOTES_KEY)), 1)
        self.assertEqual(values, {"computers_assessed": None, "unprotected": None, "unprotected_pct": None})
        self.assertIsNone(rule_inputs.internal_endpoint_inputs({"endpoint_mode": "cloud", "cloud": {}}, {}, CONTEXT))
        self.assertIsNone(rule_inputs.internal_endpoint_inputs({"domains": []}, {}, CONTEXT))

    def test_internal_snmp(self):
        area = {"total_systems": 15, "total_strings": 42, "read_write_access": "no"}
        self.assertEqual(rule_inputs.internal_snmp_inputs(area, {}, CONTEXT),
                         {"read_write": False, "systems": 15, "strings_found": 42})
        confirmed = rule_inputs.internal_snmp_inputs(dict(area, write_result="Confirmed"), {}, CONTEXT)
        self.assertTrue(confirmed["read_write"])
        refused = rule_inputs.internal_snmp_inputs(dict(area, write_result="Refused"), {}, CONTEXT)
        self.assertFalse(refused["read_write"])
        self.assertIsNone(rule_inputs.internal_snmp_inputs({"subnets": "3"}, {}, CONTEXT))

    def test_internal_sql(self):
        area = {"listeners": None, "total_open": 6, "weak_creds": 0, "unsupported": None,
                "unsupported_dbs": {"count": 2, "confirm": "yes"}}
        values = rule_inputs.internal_sql_inputs(area, {}, CONTEXT)
        self.assertEqual((values["listeners"], values["unsupported"], values["weak_creds"]), (6, 2, 0))
        self.assertIsNone(values["internet_exposed"])
        no = rule_inputs.internal_sql_inputs({"listeners": 1, "unsupported_dbs": {"confirm": "no"}}, {}, CONTEXT)
        self.assertEqual(no["unsupported"], 0)
        typed = rule_inputs.internal_sql_inputs(
            {"listeners": 1, "unsupported": 0, "unsupported_dbs": {"count": 9, "confirm": "yes"}}, {}, CONTEXT
        )
        self.assertEqual(typed["unsupported"], 0)
        self.assertIsNone(rule_inputs.internal_sql_inputs({"subnets": "3", "db_types": "MSSQL"}, {}, CONTEXT))

    def test_benchmarks_leave_manual_and_not_assessed_out_of_the_rate(self):
        system = {"average_pass": 145, "average_fail": 23, "manual": 400, "not_assessed": 900}
        self.assertEqual(
            rule_inputs.system_configuration_inputs(system, {}, CONTEXT),
            {"checked": 168, "passed": 145, "failed": 23, "pass_pct": 86.3, "fail_pct": 13.7},
        )
        database = {"pass_total": 61, "fail_total": 12}
        self.assertEqual(rule_inputs.db_benchmark_inputs(database, {}, CONTEXT)["fail_pct"], 16.4)
        cloud = {"platforms": {"m365": {"pass": 84, "fail": 22, "manual": 90, "not_assessed": 30},
                               "azure": {"pass": None, "fail": 4}}}
        m365 = registry.get_definition("cloud", "m365").inputs(cloud, {}, CONTEXT)
        self.assertEqual((m365["checked"], m365["fail_pct"]), (106, 20.8))
        self.assertIsNone(registry.get_definition("cloud", "azure").inputs(cloud, {}, CONTEXT))
        self.assertIsNone(registry.get_definition("cloud", "aws").inputs(cloud, {}, CONTEXT))
        for empty in ({}, {"average_pass": 0, "average_fail": 0}, {"average_pass": 5}):
            self.assertIsNone(rule_inputs.system_configuration_inputs(empty, {}, CONTEXT))

    def policy(self, **values):
        base = {"domain_name": "corp.example.test", "max_age": 90, "min_age": 1, "min_length": 14, "history": 24,
                "lockout_threshold": 5, "lockout_duration": 30, "lockout_reset": 30,
                "complexity_enabled": "yes", "enabled_accounts": 400, "passwords_cracked": 40,
                "admin_cracked": {"confirm": "no", "count": 0}}
        base.update(values)
        return base

    def test_iam_password(self):
        values = rule_inputs.iam_password_inputs({"policies": [self.policy()]}, {}, CONTEXT)
        self.assertEqual(
            (values["privileged_cracked"], values["cracked"], values["hashes_tested"], values["cracked_pct"],
             values["any_cracked"], values["min_length"], values["lockout_set"], values["domains"]),
            (False, 40, 400, 10.0, True, 14, True, 1),
        )
        # Cracking is not in an Express scope: counts left from before say nothing. A tier project cracks.
        express = rule_inputs.iam_password_inputs({"policies": [self.policy()]}, {}, EXPRESS)
        for name in ("privileged_cracked", "cracked", "hashes_tested", "cracked_pct", "any_cracked"):
            self.assertIs(express[name], NOT_IN_SCOPE)
        self.assertEqual(rule_inputs.iam_password_inputs({"policies": [self.policy()]}, {}, TIER)["cracked"], 40)
        typed = rule_inputs.iam_password_inputs({"policies": [self.policy()], "hashes_tested": 800}, {}, CONTEXT)
        self.assertEqual((typed["hashes_tested"], typed["cracked_pct"]), (800, 5.0))
        two = rule_inputs.iam_password_inputs(
            {"policies": [
                self.policy(),
                self.policy(domain_name="b.example.test", min_length=7, lockout_threshold=0,
                            admin_cracked={"confirm": "yes", "count": 2}, passwords_cracked=None),
            ]},
            {},
            CONTEXT,
        )
        self.assertEqual((two["privileged_cracked"], two["min_length"], two["lockout_set"], two["domains"]),
                         (True, 7, False, 2))
        # One domain has no cracked count: a password was cracked, and the rate of them all is not known.
        self.assertEqual((two["any_cracked"], two["cracked"], two["cracked_pct"]), (True, None, None))
        self.assertTrue(two[NOTES_KEY])
        self.assertIs(two["policy_meets_reference"], False)
        none = rule_inputs.iam_password_inputs(
            {"policies": [self.policy(passwords_cracked=None, admin_cracked=None)]}, {}, CONTEXT
        )
        self.assertEqual((none["privileged_cracked"], none["cracked"], none["cracked_pct"], none["any_cracked"]),
                         (None, None, None, None))
        self.assertIsNone(rule_inputs.iam_password_inputs({"policies": []}, {}, CONTEXT))

    def test_the_password_policy_is_judged_by_the_compliance_matrix(self):
        from ghostwriter.rolodex.scoring.rule_inputs import _policy_meets_reference

        weak, _unchecked = _policy_meets_reference([self.policy(min_length=6)])
        self.assertIs(weak, False)
        unknown, unchecked = _policy_meets_reference([{"domain_name": "corp.example.test"}])
        self.assertIsNone(unknown)
        self.assertGreater(unchecked, 0)

    def test_wireless_walkthru(self):
        area = {"open_count": 3, "psk_count": 4, "hidden_count": 1, "rogue_count": 5, "weak_psks": "no",
                "open_captive_guest_count": 2, "rogue_confirmed": 1, "psk_recovered_count": None,
                "undeclared_count": 0}
        values = rule_inputs.wireless_walkthru_inputs(area, {}, CONTEXT)
        self.assertEqual(
            values,
            {"open_networks": 3, "open_not_guest": 1, "psk_networks": 4, "weak_psk": False, "hidden": 1,
             "rogue": 5, "rogue_confirmed": 1, "rogue_unconfirmed": 4, "psk_recovered": None, "undeclared": 0},
        )
        # Blank counts as no captive guest networks. More than there are open networks is two numbers
        # that disagree: the open networks that are not guest networks are then not known, and it says so.
        self.assertEqual(rule_inputs.wireless_walkthru_inputs({"open_count": 2}, {}, CONTEXT)["open_not_guest"], 2)
        over = rule_inputs.wireless_walkthru_inputs({"open_count": 2, "open_captive_guest_count": 9}, {}, CONTEXT)
        self.assertIsNone(over["open_not_guest"])
        self.assertIn("More captive guest networks (9)", over[NOTES_KEY][0])
        # Not validated: every apparent rogue is unconfirmed, whatever count is left from before.
        express = rule_inputs.wireless_walkthru_inputs({"rogue_count": 2, "rogue_confirmed": 1}, {}, EXPRESS)
        self.assertEqual((express["rogue_confirmed"], express["rogue_unconfirmed"]), (NOT_IN_SCOPE, 2))
        self.assertIs(express["psk_recovered"], NOT_IN_SCOPE)
        self.assertIs(express["undeclared"], NOT_IN_SCOPE)
        no_psk = rule_inputs.wireless_walkthru_inputs({"psk_count": 0, "open_count": 0}, {}, CONTEXT)
        self.assertIs(no_psk["weak_psk"], False)
        self.assertIsNone(rule_inputs.wireless_walkthru_inputs({"weak_psks": "yes"}, {}, CONTEXT))

    def test_wireless_segmentation(self):
        self.assertEqual(rule_inputs.wireless_segmentation_inputs({"segmentation_reach": "internal"}, {}, CONTEXT),
                         {"reach": "internal"})
        # The item bought decides, not the depth: an Express with the test added is scored.
        self.assertEqual(
            rule_inputs.wireless_segmentation_inputs({"segmentation_reach": "internal"}, {}, EXPRESS),
            {"reach": "internal"},
        )
        self.assertEqual(rule_inputs.wireless_segmentation_inputs({"segmentation_reach": "isolated"}, {}, TIER),
                         {"reach": "isolated"})
        for blank in ({}, {"segmentation_reach": None}, {"segmentation_reach": "somewhere"}):
            self.assertIsNone(rule_inputs.wireless_segmentation_inputs(blank, {}, CONTEXT))

    def test_firewall_findings_are_split_by_type(self):
        findings = [
            {"Type": "Vuln", "Risk": "Critical", "Score": 0},
            {"Type": "Vuln", "Risk": "Low", "Score": 9.1},
            {"Type": "Vulnerability", "Risk": "Medium", "Score": ""},
            {"Type": "Config", "Risk": "High", "Score": 5.0},
            {"Type": "Configuration", "Risk": "Low", "Score": None},
            {"Type": "Rule", "Risk": "High", "Score": 9.0},
            {"Type": "Complexity", "Risk": "High", "Score": 9.0},
            "junk",
        ]
        artifacts = {"firewall_findings": findings}
        current = dict(CONTEXT, firewall_evidence={
            "state": "current", "reason": "", "audits_read": ["VULNAUDIT", "SECURITYAUDIT", "COMPLEXITY"],
            "audits_found": ["VULNAUDIT", "SECURITYAUDIT", "COMPLEXITY"],
            "audits_expected": ["VULNAUDIT", "SECURITYAUDIT", "COMPLEXITY"],
        })
        self.assertEqual(rule_inputs.firewall_os_inputs({"os_known_exploited": 1}, artifacts, current),
                         {"known_exploited": 1, "cve_high": 2, "cve_medium": 1, "cve_low": 0})
        self.assertEqual(rule_inputs.firewall_configuration_inputs({}, artifacts, current),
                         {"unique_high": 0, "unique_medium": 1, "unique_low": 1})
        # No report: nothing to assess, unless an exploited CVE was confirmed and typed.
        self.assertIsNone(rule_inputs.firewall_os_inputs({}, {}, CONTEXT))
        self.assertEqual(rule_inputs.firewall_os_inputs({"os_known_exploited": 1}, {}, CONTEXT),
                         {"known_exploited": 1, "cve_high": None, "cve_medium": None, "cve_low": None})
        self.assertIsNone(rule_inputs.firewall_configuration_inputs({}, {}, CONTEXT))
        # A report read with the audit in it, and no finding of the type: looked at and found clean.
        self.assertEqual(rule_inputs.firewall_os_inputs({}, {"firewall_findings": []}, current),
                         {"known_exploited": 0, "cve_high": 0, "cve_medium": 0, "cve_low": 0})
        # The same empty list with nothing to show the audit was run says nothing.
        unproven = rule_inputs.firewall_os_inputs({}, {"firewall_findings": []}, CONTEXT)
        self.assertTrue(unproven.pop(NOTES_KEY))
        self.assertEqual(unproven, {"known_exploited": None, "cve_high": None, "cve_medium": None,
                                    "cve_low": None})

    def test_firewall_rules(self):
        area = {"rules_total": 420, "rules_no_reason": 37, "rules_any_any": 2, "complexity_count": 5}
        # A tier project may hold the complexity count typed, with no report behind it.
        self.assertEqual(rule_inputs.firewall_rules_inputs(area, {}, TIER),
                         {"rules_total": 420, "any_any": 2, "no_reason": 37, "no_reason_pct": 8.8,
                          "complexity_count": 5, "rules_any_any_untrusted": None, "rules_reason_mismatch": None,
                          "rules_too_broad": None, "rules_disabled": None})
        # Under the CA model the count comes from the report: a stored figure with no report is not used.
        self.assertIsNone(rule_inputs.firewall_rules_inputs(area, {}, CONTEXT)["complexity_count"])
        # A scope that does not read the rule review has no complexity findings to wait for.
        shallow = dict(CONTEXT, firewall_evidence={"state": "none", "audits_expected": ["VULNAUDIT"]})
        self.assertIs(rule_inputs.firewall_rules_inputs(area, {}, shallow)["complexity_count"], NOT_IN_SCOPE)
        # The rule review is typed; complexity findings alone are not a review.
        self.assertIsNone(rule_inputs.firewall_rules_inputs({"complexity_count": 5}, {}, CONTEXT))

    def test_every_option_scores_the_template_lint_sample_or_has_nothing_to_assess(self):
        workbook = LINTER_CONTEXT["project"]["workbook_data"]
        artifacts = LINTER_CONTEXT["project"]["data_artifacts"]
        rules = default_rules()
        for definition in registry.all_definitions():
            if not definition.rule_scored:
                continue
            with self.subTest(option=definition.option_id):
                values = definition.inputs(workbook.get(definition.workbook_key) or {}, artifacts, CONTEXT)
                if values is None:
                    continue
                self.assertEqual(set(values) - {NOTES_KEY}, set(definition.input_names))
                result = score_from_rules(values, rules[(definition.area, definition.option)], "rules-1")
                self.assertIn(result.aggregate, (1.0, 2.0, 3.0, 4.0, 5.0, 6.0))

    def test_the_lint_sample_has_the_typed_values_and_the_grade_keys(self):
        workbook = LINTER_CONTEXT["project"]["workbook_data"]
        self.assertEqual(workbook["firewall"]["os_known_exploited"], 1)
        self.assertEqual(workbook["wireless"]["segmentation_reach"], "management")
        self.assertEqual(workbook["wireless"]["open_captive_guest_count"], 1)
        self.assertEqual(workbook["iot_iomt_nexpose"]["devices_scanned"], 24)
        self.assertEqual(workbook["internal_nexpose"]["hosts_scanned"], 60)
        self.assertEqual(workbook["password"]["hashes_tested"], 245)
        grades = workbook["external_internal_grades"]
        for area, option in (("external", "web"), ("firewall", "os"), ("iam", "ad"), ("iam", "ad_attack_paths")):
            with self.subTest(option=f"{area}.{option}"):
                for key in ("score", "risk", "computed_score", "score_source", "score_mode", "rule_version",
                            "explanations", "metric_scores", "not_assessed"):
                    self.assertIn(key, grades[area][option])


class SeedMigrationTests(TestCase):
    def run_seed(self, upgrade=True):
        seed_migration.seed_scoring_rules(django_apps, None)
        if upgrade:
            upgrade_migration.upgrade_seeded_rules(django_apps, None)

    def test_the_first_seed_is_version_one(self):
        self.run_seed(upgrade=False)
        self.assertEqual(ScoringRule.objects.count(), sum(len(rules) for _a, _o, rules in FIRST_SEED_RULES))
        self.assertEqual(ScoringRuleRevision.objects.count(), len(FIRST_SEED_RULES))
        self.assertEqual(set(ScoringRule.objects.values_list("version", flat=True)), {1})

    def test_a_clean_install_ends_with_the_shipped_rules(self):
        self.run_seed()
        self.assertEqual(ScoringRule.objects.count(), sum(len(rules) for _a, _o, rules in SCORING_RULES))
        for rule in ScoringRule.objects.all():
            rule.full_clean()
        reworded = {
            (area, option)
            for (area, option, first), (_a, _o, second) in zip(FIRST_SEED_RULES, SCORING_RULES)
            if tuple(first) != tuple(second)
        }
        self.assertTrue(reworded)
        stored = load_scoring_rules()
        shipped = default_rules()
        for key, rules in shipped.items():
            with self.subTest(option=key):
                # An option whose wording changed is at its second version; the others were not touched.
                self.assertEqual(stored["versions"][key], "rules-2" if key in reworded else "rules-1")
                self.assertEqual(
                    [(rule["position"], rule["condition"], rule["score"], rule["explanation"])
                     for rule in stored["rules"][key]],
                    [(rule["position"], rule["condition"], rule["score"], rule["explanation"]) for rule in rules],
                )
                self.assertEqual(
                    ScoringRuleRevision.objects.filter(area=key[0], option=key[1]).count(),
                    2 if key in reworded else 1,
                )
        revision = ScoringRuleRevision.objects.get(area="external", option="web", version=2)
        self.assertEqual(len(revision.rules), 5)
        self.assertIsNone(revision.changed_by)
        # The first version is still there to explain a score stored with it.
        first = ScoringRuleRevision.objects.get(area="external", option="web", version=1)
        self.assertIn("and no High", first.rules[1]["explanation"])

    def test_the_upgrade_leaves_rules_an_administrator_changed(self):
        self.run_seed(upgrade=False)
        # Edited: one rule's wording. The option has a second revision, by a person.
        edited = ScoringRule.objects.get(area="external", option="web", position=2)
        edited.explanation = "Ours."
        edited.save()
        from ghostwriter.rolodex.scoring.rules import record_rules_change
        record_rules_change("external", "web")
        # Changed in the table with no revision written (by hand): the rules no longer equal the seed.
        ScoringRule.objects.filter(area="external", option="dns", position=4).update(score=3)
        # Removed on purpose.
        ScoringRule.objects.filter(area="internal", option="iot_iomt").delete()
        record_rules_change("internal", "iot_iomt")
        before = {
            key: list(ScoringRule.objects.filter(area=key[0], option=key[1]).order_by("position").values_list(
                "condition", "score", "explanation", "version"))
            for key in (("external", "web"), ("external", "dns"), ("internal", "iot_iomt"))
        }
        revisions = ScoringRuleRevision.objects.count()
        upgrade_migration.upgrade_seeded_rules(django_apps, None)
        for key, rows in before.items():
            with self.subTest(option=key):
                self.assertEqual(
                    list(ScoringRule.objects.filter(area=key[0], option=key[1]).order_by("position").values_list(
                        "condition", "score", "explanation", "version")),
                    rows,
                )
        self.assertFalse(ScoringRuleRevision.objects.filter(area="external", option="dns", version=2).exists())
        self.assertEqual(ScoringRuleRevision.objects.filter(area="internal", option="iot_iomt").count(), 2)
        # The untouched options were upgraded; these three were not.
        self.assertGreater(ScoringRuleRevision.objects.count(), revisions)
        self.assertEqual(load_scoring_rules()["rules"][("internal", "iot_iomt")], [])

    def test_the_upgrade_does_nothing_before_the_seed_or_twice(self):
        upgrade_migration.upgrade_seeded_rules(django_apps, None)
        self.assertFalse(ScoringRule.objects.exists())
        self.run_seed()
        before = (ScoringRule.objects.count(), ScoringRuleRevision.objects.count())
        upgrade_migration.upgrade_seeded_rules(django_apps, None)
        self.assertEqual((ScoringRule.objects.count(), ScoringRuleRevision.objects.count()), before)

    def test_before_the_seed_the_shipped_rules_are_used(self):
        stored = load_scoring_rules()
        self.assertEqual(stored["versions"][("external", "web")], default_rules_version("external", "web"))
        self.assertEqual(len(stored["rules"][("external", "web")]), 5)

    def test_rules_already_there_and_rules_removed_on_purpose_are_left_alone(self):
        ScoringRule.objects.create(area="external", option="web", metric="score", position=1,
                                   condition="unique_high > 3", score=6, explanation="Ours.", version=4)
        ScoringRuleRevision.objects.create(area="external", option="dns", version=2, rules=[])
        self.run_seed()
        self.assertEqual(
            list(ScoringRule.objects.filter(area="external", option="web").values_list("condition", "version")),
            [("unique_high > 3", 4)],
        )
        self.assertFalse(ScoringRule.objects.filter(area="external", option="dns").exists())
        self.assertEqual(ScoringRuleRevision.objects.filter(area="external", option="dns").count(), 1)

    def test_running_it_twice_changes_nothing(self):
        self.run_seed()
        before = (ScoringRule.objects.count(), ScoringRuleRevision.objects.count())
        self.run_seed()
        self.assertEqual((ScoringRule.objects.count(), ScoringRuleRevision.objects.count()), before)


class RuleScoredOptionViewTests(TestCase):
    """The rule-scored options on a project, through the workbook view."""

    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.project = ca_project()
        self.url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})

    def post_json(self, payload):
        response = self.client_auth.post(self.url, json.dumps(payload), content_type="application/json")
        self.assertEqual(response.status_code, 200, response.content)
        return response

    def grade(self, area, option):
        return Project.objects.get(pk=self.project.pk).workbook_data["external_internal_grades"][area][option]

    def test_the_computed_score_is_advisory_and_the_typed_score_stands(self):
        self.post_json({"scores": {"internal": {"sql": 2.0}}})
        # Typed on the database card; the listener count of the uploads is empty.
        self.post_json({"areas": {"sql": {"total_open": 3, "weak_creds": 1}}})
        grade = self.grade("internal", "sql")
        self.assertEqual((grade["score"], grade["score_source"], grade["score_mode"]), (2.0, "typed", "advisory"))
        self.assertEqual(grade["computed_score"], 6.0)
        self.assertIn("Default or guessed credentials: 1", grade["explanations"]["score"])
        self.assertEqual(grade["rule_version"], default_rules_version("internal", "sql"))
        self.assertTrue(grade["rule_version"].startswith(DEFAULT_RULES_VERSION + "."))
        self.assertEqual(grade["details"]["inputs"]["listeners"], 3)
        self.assertEqual(self.grade("internal", "sql")["score"], 2.0)

    def test_nothing_entered_is_not_assessed_and_never_a_one(self):
        self.post_json({"scores": {"internal": {"snmp": 3.0}}})
        for area, option in (("internal", "sql"), ("external", "web"), ("firewall", "os"), ("cloud", "m365")):
            with self.subTest(option=f"{area}.{option}"):
                if not self.project.scoping.get(area, {}).get(option):
                    continue
                grade = self.grade(area, option)
                self.assertIsNone(grade["computed_score"])
                self.assertEqual(grade["not_assessed"], ["score"])

    def test_the_new_typed_values_are_saved_from_their_cards(self):
        cards = build_option_cards(self.project)
        self.assertIn("firewall.os", cards)
        self.assertIn("wireless.segmentation", cards)
        self.assertNotIn("external.web", cards)
        self.assertNotIn("firewall.configuration", cards)
        self.post_json({"areas": {"firewall": {"os_known_exploited": 2},
                                  "wireless": {"segmentation_reach": "internal", "open_captive_guest_count": 1}}})
        workbook = Project.objects.get(pk=self.project.pk).workbook_data
        self.assertEqual(workbook["firewall"]["os_known_exploited"], 2)
        self.assertEqual(workbook["wireless"]["segmentation_reach"], "internal")
        self.assertEqual(workbook["wireless"]["open_captive_guest_count"], 1)
        grade = self.grade("wireless", "segmentation")
        self.assertEqual((grade["computed_score"], grade["score"]), (5.0, None))
        # A value that is not one of the choices is not kept.
        self.post_json({"areas": {"wireless": {"segmentation_reach": "everywhere"}}})
        workbook = Project.objects.get(pk=self.project.pk).workbook_data
        self.assertIsNone(workbook["wireless"]["segmentation_reach"])

    def test_every_in_scope_scored_option_says_how_it_is_scored(self):
        scoring = build_option_scoring(self.project)
        self.assertEqual(scoring["internal.sql"], {"mode": "advisory", "rules": True,
                                                    "label": registry.get_definition("internal", "sql").label})
        self.assertEqual(scoring["iam.ad_attack_paths"]["mode"], "prefill")

    def test_switched_to_prefill_the_computed_score_is_the_score(self):
        OptionScoringMode.objects.create(area="internal", option="sql", mode="prefill")
        self.post_json({"areas": {"sql": {"total_open": 3, "weak_creds": 0}}})
        grade = self.grade("internal", "sql")
        self.assertEqual((grade["score"], grade["score_source"], grade["score_mode"]), (2.0, "computed", "prefill"))


class ShippedRulesScreenTests(TestCase):
    """The rule screens with the real options and the rules that ship with the code."""

    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))

    def test_the_list_shows_every_option_with_its_mode(self):
        response = self.client_auth.get(reverse("rolodex:scoring_rules"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "internal.sql")
        self.assertContains(response, "wireless.segmentation")

    def test_the_shipped_rules_download_and_upload_again_as_they_are(self):
        response = self.client_auth.get(reverse("rolodex:scoring_rule_export"))
        self.assertEqual(response.status_code, 200)
        rows = list(csv.reader(io.StringIO(response.content.decode("utf-8"))))
        total = sum(len(rules) for _area, _option, rules in DEFAULT_SCORING_RULES)
        self.assertEqual(len(rows) - 1, total)
        upload = SimpleUploadedFile("rules.csv", response.content, content_type="text/csv")
        again = self.client_auth.post(reverse("rolodex:scoring_rule_import"), {"csv_file": upload}, follow=True)
        messages = " ".join(str(message) for message in again.context["messages"])
        self.assertIn("Successfully imported", messages)
        self.assertEqual(ScoringRule.objects.count(), total)
        stored = load_scoring_rules()
        for key, rules in default_rules().items():
            with self.subTest(option=key):
                self.assertEqual(stored["versions"][key], "rules-1")
                self.assertEqual([rule["condition"] for rule in stored["rules"][key]],
                                 [rule["condition"] for rule in rules])
                self.assertEqual([rule["explanation"] for rule in stored["rules"][key]],
                                 [rule["explanation"] for rule in rules])

    def test_a_rule_that_reads_a_name_the_option_does_not_have_is_refused(self):
        response = self.client_auth.post(
            reverse("rolodex:scoring_rule_add"),
            {"option_id": "internal.sql", "metric": "score", "position": 1, "condition": "unique_high > 0",
             "score": 5, "explanation": "x", "active": "on"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertFalse(ScoringRule.objects.exists())
        self.assertContains(response, "unique_high")


class CalibrationTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.tier = ProjectFactory()
        # A tier project is compared on the options its own scoping selected.
        self.tier.scoping = {"internal": {"selected": True, "sql": True}, "iam": {"selected": True, "ad": True}}
        self.tier.workbook_data = {
            "sql": {"listeners": 4, "weak_creds": 0, "open_data_stores": 0, "sql_elevated": 0,
                    "internet_exposed": 0, "unsupported": 1, "unencrypted": 0, "sql_login_allowed": 0},
            "ad": {"domains": [{"domain": "corp.example.test", "functionality_level": "Windows2016Domain",
                                "total_accounts": 1000, "enabled_accounts": 900, "ent_admins": 1,
                                "domain_admins": 12}]},
            "external_internal_grades": {
                "internal": {"sql": {"score": 4.0, "risk": "Medium"}},
                "iam": {"ad": {"score": 1.0, "risk": "Low"}},
            },
        }
        self.tier.save()
        self.ca = ca_project()

    def test_a_tier_project_is_compared_without_being_changed(self):
        before = json.dumps(Project.objects.get(pk=self.tier.pk).workbook_data, sort_keys=True)
        rows = calibration.compare_project(self.tier, calibration.scored_definitions(["internal.sql", "iam.ad"]))
        by_option = {row["option"]: row for row in rows}
        sql = by_option["internal.sql"]
        self.assertEqual((sql["computed"], sql["typed"], sql["difference"], sql["model"], sql["typed_source"]),
                         (4.0, 4.0, 0.0, "tier", "typed"))
        self.assertIn("unsupported version", sql["explanation"])
        hygiene = by_option["iam.ad"]
        self.assertEqual((hygiene["computed"], hygiene["typed"], hygiene["difference"]), (4.0, 1.0, 3.0))
        self.assertIn("Domain Admins", hygiene["explanation"])
        self.assertEqual(json.dumps(Project.objects.get(pk=self.tier.pk).workbook_data, sort_keys=True), before)

    def test_the_summary_counts_only_scores_an_analyst_gave(self):
        rows = [
            self.row(1, 3.0, 3.0, "typed"),
            self.row(2, 2.0, 3.0, "override"),
            self.row(3, 5.0, 3.0, "typed"),
            self.row(4, 3.0, 3.0, "computed"),
            self.row(5, None, None, ""),
            self.row(1, None, None, "", option="iam.ad"),
        ]
        summaries = {summary["option"]: summary for summary in calibration.summarise(rows)}
        sql = summaries["internal.sql"]
        self.assertEqual((sql["projects"], sql["compared"], sql["within_one"], sql["review"]), (5, 3, 2, [3]))
        self.assertEqual((sql["agreement"], sql["meets_target"]), (0.667, False))
        self.assertEqual(sql["excluded"], {calibration.EXCLUDED_COMPUTED: 1,
                                           calibration.EXCLUDED_NO_ANALYST_SCORE: 1})
        self.assertEqual((summaries["iam.ad"]["compared"], summaries["iam.ad"]["agreement"]), (0, None))
        self.assertFalse(summaries["iam.ad"]["meets_target"])

    @staticmethod
    def row(project_id, computed, typed, source, option="internal.sql", in_scope=True):
        difference = None if computed is None or typed is None else round(computed - typed, 1)
        # What kind of reference the stored score is: here, one that is what its source says.
        reference = source if source in ("typed", "override") else ""
        return {"option": option, "project_id": project_id, "in_scope": in_scope, "computed": computed,
                "typed": typed, "typed_source": source, "reference": reference, "difference": difference}

    def test_the_command_prints_a_comparison_and_writes_nothing_to_a_project(self):
        before = {
            project.pk: (json.dumps(project.workbook_data, sort_keys=True, default=str),
                         json.dumps(project.data_artifacts, sort_keys=True, default=str))
            for project in Project.objects.all()
        }
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "calibration.csv")
            call_command("calibrate_scoring", "--all", "--csv", path, stdout=out)
            with open(path, newline="", encoding="utf-8") as handle:
                rows = list(csv.DictReader(handle))
        text = out.getvalue()
        self.assertIn("internal.sql: 1 of 1 (100%), meets the target.", text)
        self.assertIn(f"iam.ad: 0 of 1 (0%), below the 90% target; differ by two or more: projects {self.tier.pk}.",
                      text)
        definitions = calibration.scored_definitions()
        self.assertEqual(len(rows), 2 * len(definitions))
        self.assertEqual(set(rows[0]), set(calibration.COLUMNS))
        models = {row["project_id"]: row["model"] for row in rows}
        self.assertEqual(models[str(self.tier.pk)], "tier")
        self.assertEqual(models[str(self.ca.pk)], "profile-depth-size")
        after = {
            project.pk: (json.dumps(project.workbook_data, sort_keys=True, default=str),
                         json.dumps(project.data_artifacts, sort_keys=True, default=str))
            for project in Project.objects.all()
        }
        self.assertEqual(after, before)
        self.assertEqual(ScoringRule.objects.count(), 0)

    def test_the_command_can_be_narrowed(self):
        out = io.StringIO()
        call_command("calibrate_scoring", "--project-id", str(self.tier.pk), "--option", "internal.sql",
                     stdout=out)
        text = out.getvalue()
        self.assertIn("internal.sql", text)
        self.assertNotIn("iam.ad", text)

    def test_the_command_refuses_what_it_cannot_find(self):
        with self.assertRaises(CommandError):
            call_command("calibrate_scoring")
        with self.assertRaises(CommandError):
            call_command("calibrate_scoring", "--all", "--option", "internal.nothing")
        with self.assertRaises(CommandError):
            call_command("calibrate_scoring", "--project-id", "999999")
