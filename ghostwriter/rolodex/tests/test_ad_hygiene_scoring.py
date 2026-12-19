"""Part C: Active Directory account hygiene (CA model spec, section 9.1) and the 45-day inactive rule.

Ten metrics per domain, each scored from its own bands; the same thresholds
raise the action plan's entries. Synthetic domains only.
"""

import importlib
import json

from django.apps import apps as django_apps
from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, SimpleTestCase, TestCase
from django.urls import reverse

from ghostwriter.factories import MgrFactory, ProjectFactory
from ghostwriter.modules.linting_utils import LINTER_CONTEXT
from ghostwriter.rolodex.ad_hygiene_scoring import (
    AD_HYGIENE_METRIC_KEYS,
    AD_HYGIENE_METRICS,
    AD_RISK_WORD_FIELDS,
    COMPUTED_WORDS_KEY,
    inactive_days,
    parse_functional_level,
    prefill_risk_words,
    project_inactive_days,
    risk_word,
    score_ad_hygiene,
    score_ad_hygiene_domain,
    score_metric,
    settings_snapshot,
    settings_version,
    threshold_entry,
)
from ghostwriter.rolodex.ad_thresholds import (
    AD_THRESHOLD_DEFAULTS,
    bands_for_value,
    check_bands,
)
from ghostwriter.rolodex.data_parsers import (
    DEFAULT_GENERAL_CAP_MAP,
    build_workbook_ad_response,
    load_ad_threshold_map,
)
from ghostwriter.rolodex.models import (
    ADThresholdMapping,
    GeneralCapMapping,
    OptionScoringMode,
    Project,
)
from ghostwriter.rolodex.option_cards import build_option_scoring
from ghostwriter.rolodex.scoring import registry
from ghostwriter.rolodex.scoring.apply import drop_imported_overrides
from ghostwriter.rolodex.tests.test_scoring_registry import ca_project
from ghostwriter.rolodex.views import ProjectWorkbookDataUpdate
from ghostwriter.rolodex.workbook import AD_DOMAIN_METRICS
from ghostwriter.rolodex.workbook_entry import _normalize_score_map

PASSWORD = "SuperNaturalReporting!"
RISK_MAP = _normalize_score_map(
    {
        "Low": ("1.0", "1.9"),
        "Low-->Medium": ("2.0", "2.4"),
        "Medium-->Low": ("2.5", "2.9"),
        "Medium": ("3.0", "3.9"),
        "Medium-->High": ("4.0", "4.4"),
        "High-->Medium": ("4.5", "4.9"),
        "High": ("5.0", "6.0"),
    }
)
migration = importlib.import_module("ghostwriter.rolodex.migrations.0109_ad_hygiene_thresholds")


def domain(name="corp.example.test", **values):
    """A domain of 1,000 accounts, 900 enabled, with every metric at its best."""

    entry = {
        "domain": name,
        "functionality_level": "Windows2016Domain",
        "total_accounts": 1000,
        "enabled_accounts": 900,
        "ent_admins": 1,
        "domain_admins": 2,
        "generic_logins": 0,
        "generic_accounts": 0,
        "exp_passwords": 0,
        "passwords_never_exp": 0,
        "old_passwords": 0,
        "inactive_accounts": 0,
    }
    entry.update(values)
    return entry


def bands(metric):
    return AD_THRESHOLD_DEFAULTS[dict((m, k) for m, k, _ in AD_HYGIENE_METRICS)[metric]]["bands"]


class DefaultThresholdTests(SimpleTestCase):
    def test_the_ten_weights_add_up_to_one(self):
        self.assertEqual(len(AD_THRESHOLD_DEFAULTS), 10)
        self.assertAlmostEqual(sum(meta["weight"] for meta in AD_THRESHOLD_DEFAULTS.values()), 1.0)

    def test_every_default_has_usable_bands_that_start_at_its_value(self):
        for key, meta in AD_THRESHOLD_DEFAULTS.items():
            with self.subTest(key=key):
                self.assertEqual(check_bands(meta["threshold_type"], meta["value"], meta["bands"]), [])
                self.assertEqual(meta["bands"][0][1], 1)

    def test_the_changed_and_new_thresholds(self):
        self.assertNotIn("domain_admin_pct", AD_THRESHOLD_DEFAULTS)
        self.assertEqual(AD_THRESHOLD_DEFAULTS["domain_admin_absolute"]["value"], 2)
        self.assertEqual(AD_THRESHOLD_DEFAULTS["domain_admin_absolute"]["threshold_type"], "absolute")
        self.assertEqual(AD_THRESHOLD_DEFAULTS["min_enabled_ratio"]["value"], 0.75)
        self.assertEqual(AD_THRESHOLD_DEFAULTS["old_passwords_pct"]["issue"], "Accounts with Old Passwords")
        self.assertEqual(AD_THRESHOLD_DEFAULTS["functional_level_min"]["issue"], "Domain Functional Level")
        self.assertEqual(AD_THRESHOLD_DEFAULTS["functional_level_min"]["value"], 2016)

    def test_the_migration_holds_the_same_values_as_the_code(self):
        self.assertEqual(set(migration.THRESHOLDS), set(AD_THRESHOLD_DEFAULTS))
        for key, (label, issue, threshold_type, value, weight, key_bands) in migration.THRESHOLDS.items():
            with self.subTest(key=key):
                meta = AD_THRESHOLD_DEFAULTS[key]
                self.assertEqual(
                    (label, issue, threshold_type, value, weight, key_bands),
                    (meta["label"], meta["issue"], meta["threshold_type"], meta["value"], meta["weight"],
                     meta["bands"]),
                )
        for issue, (recommendation, score, _short) in migration.NEW_CAP_ROWS.items():
            self.assertEqual(DEFAULT_GENERAL_CAP_MAP[issue], (recommendation, score))
        self.assertEqual(
            DEFAULT_GENERAL_CAP_MAP["Potentially Inactive Accounts"][0], migration.NEW_INACTIVE_TEXT
        )

    def test_bands_that_cannot_be_used_are_refused(self):
        cases = {
            "not a list": ("absolute", 1, "nope"),
            "no catch-all": ("absolute", 1, [[1, 1], [2, 3]]),
            "score out of range": ("absolute", 1, [[1, 1], [None, 7]]),
            "limits not rising": ("absolute", 1, [[1, 1], [5, 3], [3, 4], [None, 6]]),
            "first limit is not the value": ("absolute", 1, [[2, 1], [None, 6]]),
            "ratio first limit": ("min_ratio", 0.75, [[0.5, 1], [None, 3]]),
            "level limits not falling": ("level", 2016, [[2016, 1], [2008, 4], [2012, 3], [None, 5]]),
            "a limit that is not a number": ("absolute", 1, [[1, 1], ["x", 2], [None, 6]]),
        }
        for name, (threshold_type, value, case_bands) in cases.items():
            with self.subTest(name=name):
                self.assertTrue(check_bands(threshold_type, value, case_bands))

    def test_bands_follow_a_value_an_administrator_set(self):
        default = AD_THRESHOLD_DEFAULTS["generic_accounts_pct"]["bands"]
        # 12% as the threshold: the 10% band is overtaken and dropped.
        moved = bands_for_value("percent_of_enabled", 0.12, default)
        self.assertEqual(moved, [[0.12, 1], [0.15, 3], [0.25, 4], [None, 5]])
        self.assertEqual(check_bands("percent_of_enabled", 0.12, moved), [])
        ratio = bands_for_value("min_ratio", 0.9, AD_THRESHOLD_DEFAULTS["min_enabled_ratio"]["bands"])
        self.assertEqual(ratio, [[0.1, 1], [0.25, 2], [0.5, 2], [None, 3]][:1] + [[0.5, 2], [None, 3]])
        self.assertEqual(check_bands("min_ratio", 0.9, ratio), [])


class FunctionalLevelTests(SimpleTestCase):
    def test_levels_as_the_directory_reports_them_and_as_written_out(self):
        cases = {
            "Windows2016Domain": 2016.0,
            "Windows2025Domain": 2025.0,
            "Windows2012R2Domain": 2012.5,
            "Windows2012Domain": 2012.0,
            "Windows2008R2Domain": 2008.5,
            "Windows2008Domain": 2008.0,
            "Windows2003Domain": 2003.0,
            "Windows2000Domain": 2000.0,
            "Windows Server 2012 R2": 2012.5,
            "windows server 2008 r2": 2008.5,
            "Windows Server 2016": 2016.0,
            "2012": 2012.0,
            "Windows 2000 Mixed": 2000.0,
        }
        for text, level in cases.items():
            with self.subTest(text=text):
                self.assertEqual(parse_functional_level(text), level)

    def test_text_that_names_no_level_or_more_than_one_is_not_recognised(self):
        for text in ("", None, "unknown", "Windows Server 2019", "2008 or 2012", "120160", "level 7"):
            with self.subTest(text=text):
                self.assertIsNone(parse_functional_level(text))

    def test_each_level_scores_as_the_table_says(self):
        expected = {
            "Windows2025Domain": 1,
            "Windows2016Domain": 1,
            "Windows2012R2Domain": 2,
            "Windows2012Domain": 3,
            "Windows2008R2Domain": 4,
            "Windows2008Domain": 4,
            "Windows2003Domain": 5,
            "Windows2000Domain": 5,
        }
        for text, score in expected.items():
            with self.subTest(text=text):
                result = score_ad_hygiene_domain(domain(functionality_level=text))
                self.assertEqual(result["metric_scores"]["functionality_level"], score)


class BandEdgeTests(SimpleTestCase):
    """Every band edge of every metric in the 9.1 table."""

    def scores(self, metric, field, cases, **fixed):
        for value, expected in cases:
            with self.subTest(metric=metric, value=value):
                result = score_ad_hygiene_domain(domain(**{field: value}, **fixed))
                self.assertEqual(result["metric_scores"][metric], expected)

    def test_enterprise_admins(self):
        self.scores("ent_admins", "ent_admins", [(0, 1), (1, 1), (2, 3), (3, 4), (4, 5), (5, 5), (6, 6), (40, 6)])

    def test_domain_admins(self):
        self.scores(
            "domain_admins",
            "domain_admins",
            [(0, 1), (2, 1), (3, 2), (4, 2), (5, 3), (6, 3), (7, 4), (9, 4), (10, 5), (19, 5), (20, 6), (300, 6)],
        )

    def test_generic_logins(self):
        # Of 1,000 enabled accounts.
        self.scores(
            "generic_logins", "generic_logins",
            [(0, 1), (50, 1), (51, 3), (100, 3), (101, 4), (200, 4), (201, 5), (900, 5)],
            enabled_accounts=1000,
        )

    def test_generic_accounts(self):
        self.scores(
            "generic_accounts", "generic_accounts",
            [(50, 1), (51, 2), (100, 2), (101, 3), (150, 3), (151, 4), (250, 4), (251, 5)],
            enabled_accounts=1000,
        )

    def test_expired_passwords(self):
        self.scores(
            "exp_passwords", "exp_passwords",
            [(50, 1), (51, 2), (100, 2), (101, 3), (250, 3), (251, 4), (1000, 4)],
            enabled_accounts=1000,
        )

    def test_passwords_that_never_expire(self):
        self.scores(
            "passwords_never_exp", "passwords_never_exp",
            [(50, 1), (51, 2), (150, 2), (151, 3), (300, 3), (301, 4)],
            enabled_accounts=1000,
        )

    def test_old_passwords(self):
        self.scores(
            "old_passwords", "old_passwords",
            [(50, 1), (51, 2), (150, 2), (151, 3), (300, 3), (301, 4)],
            enabled_accounts=1000,
        )

    def test_inactive_accounts(self):
        self.scores(
            "inactive_accounts", "inactive_accounts",
            [(50, 1), (51, 2), (100, 2), (101, 3), (250, 3), (251, 4)],
            enabled_accounts=1000,
        )

    def test_disabled_accounts_are_a_share_of_all_accounts(self):
        for enabled, expected in ((1000, 1), (750, 1), (749, 2), (500, 2), (499, 3), (0, 3)):
            with self.subTest(enabled=enabled):
                result = score_ad_hygiene_domain(domain(total_accounts=1000, enabled_accounts=enabled))
                self.assertEqual(result["metric_scores"]["disabled_accounts"], expected)

    def test_a_value_with_no_bands_is_not_scored(self):
        self.assertIsNone(score_metric(None, bands("domain_admins")))
        self.assertIsNone(score_metric(3, []))


class DomainScoreTests(SimpleTestCase):
    def from_scores(self, scores):
        """A domain whose ten metrics score ``scores``, in the table's order."""

        ent = {1: 1, 3: 2, 4: 3, 5: 4, 6: 6}[scores[0]]
        admins = {1: 2, 2: 3, 3: 5, 4: 7, 5: 12, 6: 20}[scores[1]]
        logins = {1: 0, 3: 60, 4: 150, 5: 250}[scores[2]]
        generic = {1: 0, 2: 60, 3: 120, 4: 200, 5: 300}[scores[3]]
        expired = {1: 0, 2: 60, 3: 200, 4: 300}[scores[4]]
        never = {1: 0, 2: 100, 3: 200, 4: 400}[scores[5]]
        old = {1: 0, 2: 100, 3: 200, 4: 400}[scores[6]]
        inactive = {1: 0, 2: 60, 3: 200, 4: 300}[scores[7]]
        level = {1: "Windows2016Domain", 2: "Windows2012R2Domain", 3: "Windows2012Domain",
                 4: "Windows2008R2Domain", 5: "Windows2003Domain"}[scores[8]]
        total = {1: 1000, 2: 1500, 3: 2500}[scores[9]]
        return domain(
            ent_admins=ent, domain_admins=admins, generic_logins=logins, generic_accounts=generic,
            exp_passwords=expired, passwords_never_exp=never, old_passwords=old, inactive_accounts=inactive,
            functionality_level=level, total_accounts=total, enabled_accounts=1000,
        )

    def test_the_five_example_domains_of_the_spec(self):
        examples = [
            ((3, 4, 1, 2, 1, 3, 2, 3, 1, 2), 3.0, True),
            ((6, 1, 1, 1, 1, 1, 1, 1, 1, 1), 5.0, True),
            ((1, 5, 3, 2, 1, 2, 2, 2, 1, 2), 4.0, True),
            ((1, 1, 1, 1, 3, 4, 4, 4, 2, 3), 2.5, False),
            ((6, 6, 5, 5, 4, 4, 4, 4, 5, 3), 5.2, False),
        ]
        for scores, expected, floored in examples:
            with self.subTest(scores=scores):
                result = score_ad_hygiene_domain(self.from_scores(scores))
                self.assertEqual(tuple(result["metric_scores"][key] for key in AD_HYGIENE_METRIC_KEYS), scores)
                self.assertEqual(result["aggregate"], expected)
                self.assertEqual(result["floor"] is not None, floored)

    def test_a_clean_domain_scores_one(self):
        result = score_ad_hygiene_domain(domain())
        self.assertEqual(set(result["metric_scores"].values()), {1})
        self.assertEqual((result["aggregate"], result["floor"], result["not_assessed"]), (1.0, None, []))

    def test_a_metric_with_no_input_is_left_out_and_never_scores_one(self):
        entry = domain(domain_admins=12)
        for field in ("generic_logins", "old_passwords", "functionality_level"):
            entry[field] = None
        result = score_ad_hygiene_domain(entry)
        self.assertEqual(result["not_assessed"], ["generic_logins", "old_passwords", "functionality_level"])
        for metric in result["not_assessed"]:
            self.assertIsNone(result["metric_scores"][metric])
            self.assertIn("not scored", result["explanations"][metric])
        # The same domain with those three at their best scores lower:
        # leaving a metric out is not the same as scoring it 1.
        self.assertGreaterEqual(result["aggregate"], score_ad_hygiene_domain(domain(domain_admins=12))["aggregate"])

    def test_percentages_need_the_enabled_accounts(self):
        result = score_ad_hygiene_domain(domain(enabled_accounts=None, generic_accounts=40))
        for metric in ("generic_logins", "generic_accounts", "exp_passwords", "passwords_never_exp",
                       "old_passwords", "inactive_accounts", "disabled_accounts"):
            self.assertIsNone(result["metric_scores"][metric])
        self.assertEqual((result["metric_scores"]["ent_admins"], result["metric_scores"]["domain_admins"]), (1, 1))
        zero = score_ad_hygiene_domain(domain(enabled_accounts=0, total_accounts=0))
        self.assertIsNone(zero["metric_scores"]["generic_accounts"])
        self.assertIsNone(zero["metric_scores"]["disabled_accounts"])

    def test_a_domain_with_nothing_recorded_is_not_assessed(self):
        result = score_ad_hygiene_domain({"domain": "empty.example.test"})
        self.assertIsNone(result["aggregate"])
        self.assertEqual(len(result["not_assessed"]), 10)

    def test_an_unrecognised_functional_level_is_left_out_and_reported(self):
        result = score_ad_hygiene_domain(domain(functionality_level="Windows Server 2019"))
        self.assertIsNone(result["metric_scores"]["functionality_level"])
        self.assertEqual(result["unrecognised_level"], "Windows Server 2019")
        self.assertIn("was not recognised", result["explanations"]["functionality_level"])
        self.assertEqual(score_ad_hygiene_domain(domain(functionality_level=""))["unrecognised_level"], "")

    def test_the_floor_needs_a_privilege_score(self):
        # With neither admin count recorded there is nothing to hold the score up.
        entry = domain(ent_admins=None, domain_admins=None, exp_passwords=400)
        result = score_ad_hygiene_domain(entry)
        self.assertIsNone(result["floor"])
        self.assertIsNotNone(result["aggregate"])

    def test_explanations_say_the_count_the_band_and_the_score(self):
        result = score_ad_hygiene_domain(
            domain(domain_admins=12, ent_admins=1, generic_accounts=90, functionality_level="Windows2012Domain",
                   total_accounts=1000, enabled_accounts=900)
        )
        explanations = result["explanations"]
        self.assertEqual(explanations["domain_admins"], "Domain Admins: 12, band 10 to 19, score 5")
        self.assertEqual(explanations["ent_admins"], "Enterprise Admins: 1, band up to 1, score 1")
        self.assertEqual(
            explanations["generic_accounts"],
            "Generic accounts: 90 of 900 enabled accounts (10%), band above 5%, up to 10%, score 2",
        )
        self.assertEqual(explanations["functionality_level"], "Domain functional level: 2012, band 2012, score 3")
        self.assertEqual(
            explanations["disabled_accounts"], "Disabled accounts: 100 of 1000 accounts (10%), band up to 25%, score 1"
        )
        top = score_ad_hygiene_domain(domain(domain_admins=40))["explanations"]["domain_admins"]
        self.assertEqual(top, "Domain Admins: 40, band above 19, score 6")

    def test_an_override_replaces_the_metric_score(self):
        result = score_ad_hygiene_domain(domain(domain_admins=12, domain_admins_score_override=2))
        self.assertEqual(result["metric_scores"]["domain_admins"], 2)
        self.assertEqual(result["overridden"], ["domain_admins"])
        self.assertIn("set to 2 by the assessor", result["explanations"]["domain_admins"])
        for bad in (0, 7, "3", True, 2.5):
            with self.subTest(bad=bad):
                ignored = score_ad_hygiene_domain(domain(domain_admins=12, domain_admins_score_override=bad))
                self.assertEqual(ignored["metric_scores"]["domain_admins"], 5)

    def test_the_option_score_is_the_highest_domain(self):
        result = score_ad_hygiene(
            [domain("a.example.test"), domain("b.example.test", domain_admins=12), {"no": "name"}, "junk"]
        )
        self.assertEqual(set(result["domains"]), {"a.example.test", "b.example.test"})
        self.assertEqual(result["domains"]["a.example.test"]["aggregate"], 1.0)
        self.assertEqual(result["aggregate"], result["domains"]["b.example.test"]["aggregate"])
        self.assertEqual(result["aggregate"], 4.0)
        self.assertEqual(result["metric_scores"]["domain_admins"], 5)
        self.assertIsNone(score_ad_hygiene([], None)["aggregate"])
        self.assertIsNone(score_ad_hygiene(None, None)["aggregate"])

    def test_a_metric_with_no_stored_weight_or_bands_takes_its_defaults(self):
        stored = {
            "domain_admin_absolute": {"threshold_type": "absolute", "value": 2, "weight": None, "bands": []},
            "ent_admin_absolute": {"threshold_type": "absolute", "value": 1, "bands": [[9, 1], [None, 6]]},
        }
        admins = threshold_entry(stored, "domain_admin_absolute")
        self.assertEqual((admins["weight"], admins["bands"]),
                         (0.21, AD_THRESHOLD_DEFAULTS["domain_admin_absolute"]["bands"]))
        # Bands that do not start at the value cannot be used: defaults.
        self.assertEqual(threshold_entry(stored, "ent_admin_absolute")["bands"],
                         AD_THRESHOLD_DEFAULTS["ent_admin_absolute"]["bands"])
        self.assertEqual(threshold_entry({}, "old_passwords_pct")["weight"], 0.05)
        # A metric is still counted when its weight is missing from the table.
        self.assertEqual(score_ad_hygiene_domain(domain(domain_admins=12), stored)["aggregate"], 4.0)


class RiskWordTests(SimpleTestCase):
    def test_a_score_gives_the_first_word_of_its_range(self):
        for score, word in ((1, "low"), (2, "low"), (3, "medium"), (4, "medium"), (5, "high"), (6, "high")):
            with self.subTest(score=score):
                self.assertEqual(risk_word(score, RISK_MAP), word)
        self.assertIsNone(risk_word(None, RISK_MAP))

    def test_there_is_a_risk_question_for_every_metric(self):
        self.assertEqual(set(AD_RISK_WORD_FIELDS.values()), {key for key, _label in AD_DOMAIN_METRICS})
        self.assertEqual(set(AD_RISK_WORD_FIELDS), set(AD_HYGIENE_METRIC_KEYS))

    def results(self, **values):
        return {"corp.example.test": score_ad_hygiene_domain(domain(**values))}

    def test_empty_words_are_filled_and_a_chosen_word_is_never_replaced(self):
        section = {"entries": [{"domain": "corp.example.test", "domain_admins": "low", "slug": "ad_corp"}]}
        filled = prefill_risk_words(section, self.results(domain_admins=12, ent_admins=3), RISK_MAP)
        entry = filled["entries"][0]
        self.assertEqual(entry["domain_admins"], "low")
        self.assertEqual(entry["enterprise_admins"], "medium")
        self.assertEqual(entry["functionality_level"], "low")
        self.assertEqual(entry["slug"], "ad_corp")
        self.assertNotIn("domain_admins", entry[COMPUTED_WORDS_KEY])
        self.assertEqual(entry[COMPUTED_WORDS_KEY]["enterprise_admins"], "medium")
        # The stored answers were not changed in place.
        self.assertEqual(section["entries"][0], {"domain": "corp.example.test", "domain_admins": "low",
                                                 "slug": "ad_corp"})

    def test_a_filled_word_follows_the_score_until_the_analyst_changes_it(self):
        first = prefill_risk_words({}, self.results(ent_admins=3), RISK_MAP)
        self.assertEqual(first["entries"][0]["enterprise_admins"], "medium")
        second = prefill_risk_words(first, self.results(ent_admins=6), RISK_MAP)
        self.assertEqual(second["entries"][0]["enterprise_admins"], "high")
        chosen = json.loads(json.dumps(second))
        chosen["entries"][0]["enterprise_admins"] = "low"
        third = prefill_risk_words(chosen, self.results(ent_admins=1), RISK_MAP)
        self.assertEqual(third["entries"][0]["enterprise_admins"], "low")
        self.assertNotIn("enterprise_admins", third["entries"][0][COMPUTED_WORDS_KEY])

    def test_a_metric_that_is_not_scored_gets_no_word(self):
        first = prefill_risk_words({}, self.results(), RISK_MAP)
        self.assertEqual(first["entries"][0]["old_passwords"], "low")
        second = prefill_risk_words(first, self.results(old_passwords=None), RISK_MAP)
        self.assertNotIn("old_passwords", second["entries"][0])


class InactiveDaysTests(SimpleTestCase):
    LOG = (
        "AD audit\n\n\n\n\n\n\nWindows2016Domain\n"
        "Total Users: 1000\nEnabled Users: 900\n\n"
        "Inactive Account Counts:\nActive Accounts: 800\n{bucket}: 40\n90+ Days: 30\nNever: 5\n"
    )

    def parse(self, bucket):
        upload = SimpleUploadedFile("ad.log", self.LOG.replace("{bucket}", bucket).encode("utf-8"))
        parsed, _content, error = ProjectWorkbookDataUpdate._parse_ad_log(upload)
        self.assertIsNone(error)
        return parsed

    def test_the_parser_reads_the_45_day_log_and_the_older_30_day_log(self):
        new = self.parse("45+ Days")["inactive_account_counts"]
        self.assertEqual((new.get("45_days"), new.get("30_days"), new["90_days"], new["active"]),
                         (40, None, 30, 800))
        old = self.parse("30+ Days")["inactive_account_counts"]
        self.assertEqual((old.get("30_days"), old.get("45_days")), (40, None))
        self.assertEqual(self.parse("45+ Days")["functionality_level"], "Windows2016Domain")

    def test_which_rule_a_domain_was_collected_under(self):
        self.assertEqual(inactive_days({"inactive_days": 30}), 30)
        self.assertEqual(inactive_days({"inactive_days": 45, "inactive_account_counts": {"30_days": 4}}), 45)
        self.assertEqual(inactive_days({"inactive_account_counts": {"30_days": 4}}), 30)
        self.assertEqual(inactive_days({"inactive_account_counts": {"45_days": 4, "30_days": 4}}), 45)
        self.assertEqual(inactive_days({"inactive_account_counts": {"30_days": None}}), 45)
        for odd in ({"inactive_days": 60}, {"inactive_days": True}, {"inactive_days": "30"}, {}, None):
            with self.subTest(odd=odd):
                self.assertEqual(inactive_days(odd), 45)

    def test_the_project_value_is_the_common_value_or_45(self):
        self.assertEqual(project_inactive_days([{"inactive_days": 30}, {"inactive_days": 30}]), 30)
        self.assertEqual(project_inactive_days([{"inactive_days": 30}, {"inactive_days": 45}]), 45)
        self.assertEqual(project_inactive_days([]), 45)

    def test_the_report_context_carries_the_number(self):
        workbook = {"ad": {"domains": [
            domain("old.example.test", inactive_days=30, functionality_level="Windows2003Domain"),
            domain("new.example.test", inactive_days=45),
        ]}}
        response = build_workbook_ad_response(workbook)
        self.assertEqual(response["inactive_days"], 45)
        metrics = {entry["domain_name"]: entry for entry in response["domain_metrics"]}
        self.assertEqual(metrics["old.example.test"]["inactive_days"], 30)
        self.assertEqual(metrics["new.example.test"]["inactive_days"], 45)
        self.assertEqual(metrics["old.example.test"]["functional_level"], "2003")
        self.assertEqual(response["old_domains_count"], 1)
        only_old = build_workbook_ad_response({"ad": {"domains": [domain("old.example.test", inactive_days=30)]}})
        self.assertEqual(only_old["inactive_days"], 30)

    def test_the_lint_sample_has_the_new_values(self):
        sample = LINTER_CONTEXT["project"]["workbook_data"]["ad"]["domains"][0]
        self.assertEqual(sample["inactive_days"], 45)
        self.assertIn("45_days", sample["inactive_account_counts"])


class ThresholdStoreTests(TestCase):
    def test_a_missing_row_and_a_row_from_before_weights_take_the_defaults(self):
        ADThresholdMapping.objects.create(
            key="ent_admin_absolute", label="Enterprise Admins", issue_text="Number of Enterprise Admins",
            threshold_type="absolute", value=3,
        )
        mapping = load_ad_threshold_map()
        self.assertEqual(set(mapping), set(AD_THRESHOLD_DEFAULTS))
        self.assertEqual(mapping["ent_admin_absolute"]["value"], 3)
        self.assertEqual(mapping["ent_admin_absolute"]["weight"], 0.21)
        self.assertEqual(mapping["domain_admin_absolute"]["value"], 2)
        # Its default bands start at 1, not at the stored 3, so the scorer
        # falls back to them whole and the value still drives the action plan.
        self.assertEqual(threshold_entry(mapping, "ent_admin_absolute")["value"], 3.0)

    def test_stored_weight_and_bands_are_used(self):
        ADThresholdMapping.objects.create(
            key="domain_admin_absolute", label="Domain Admins", issue_text="Number of Domain Admins",
            threshold_type="absolute", value=4, weight=0.5, bands=[[4, 1], [8, 3], [None, 6]],
        )
        entry = threshold_entry(load_ad_threshold_map(), "domain_admin_absolute")
        self.assertEqual((entry["value"], entry["weight"], entry["bands"]), (4.0, 0.5, [[4, 1], [8, 3], [None, 6]]))
        result = score_ad_hygiene_domain(domain(domain_admins=4), load_ad_threshold_map())
        self.assertEqual(result["metric_scores"]["domain_admins"], 1)

    def test_the_model_refuses_bands_that_do_not_start_at_the_value(self):
        row = ADThresholdMapping(
            key="domain_admin_absolute", label="Domain Admins", issue_text="Number of Domain Admins",
            threshold_type="absolute", value=4, weight=0.21, bands=[[2, 1], [None, 6]],
        )
        with self.assertRaises(ValidationError) as raised:
            row.full_clean()
        self.assertIn("bands", raised.exception.message_dict)
        row.bands = [[4, 1], [None, 6]]
        row.full_clean()
        row.weight = -1
        with self.assertRaises(ValidationError):
            row.full_clean()


class HygieneMigrationTests(TestCase):
    def run_seed(self):
        migration.seed_hygiene_thresholds(django_apps, None)

    def test_an_empty_table_gets_all_ten_and_the_new_wording(self):
        self.run_seed()
        rows = {row.key: row for row in ADThresholdMapping.objects.all()}
        self.assertEqual(set(rows), set(AD_THRESHOLD_DEFAULTS))
        for key, row in rows.items():
            with self.subTest(key=key):
                meta = AD_THRESHOLD_DEFAULTS[key]
                self.assertEqual((row.value, row.weight, row.bands, row.threshold_type),
                                 (meta["value"], meta["weight"], meta["bands"], meta["threshold_type"]))
                row.full_clean()
        for issue, (_recommendation, _score, short_action) in migration.NEW_CAP_ROWS.items():
            self.assertEqual(GeneralCapMapping.objects.get(issue_text=issue).short_action, short_action)
            self.assertLessEqual(len(short_action), 140)

    def test_what_an_administrator_set_is_kept(self):
        ADThresholdMapping.objects.create(
            key="domain_admin_pct", label="Old", issue_text="Number of Domain Admins",
            threshold_type="percent_of_enabled", value=0.005,
        )
        ADThresholdMapping.objects.create(
            key="min_enabled_ratio", label="Ratio", issue_text="Number of Disabled Accounts",
            threshold_type="min_ratio", value=0.9,
        )
        ADThresholdMapping.objects.create(
            key="generic_accounts_pct", label="My label", issue_text="My issue",
            threshold_type="percent_of_enabled", value=0.12,
        )
        GeneralCapMapping.objects.create(
            issue_text="Accounts with Old Passwords", recommendation_text="Ours.", score=3,
        )
        GeneralCapMapping.objects.create(
            issue_text="Potentially Inactive Accounts", recommendation_text=migration.OLD_INACTIVE_TEXT, score=5,
        )
        self.run_seed()
        self.assertFalse(ADThresholdMapping.objects.filter(key="domain_admin_pct").exists())
        self.assertEqual(ADThresholdMapping.objects.get(key="domain_admin_absolute").value, 2)
        # The seeded 0.9 moves to 0.75.
        self.assertEqual(ADThresholdMapping.objects.get(key="min_enabled_ratio").value, 0.75)
        generic = ADThresholdMapping.objects.get(key="generic_accounts_pct")
        self.assertEqual((generic.value, generic.label, generic.issue_text), (0.12, "My label", "My issue"))
        self.assertEqual(generic.bands, [[0.12, 1], [0.15, 3], [0.25, 4], [None, 5]])
        generic.full_clean()
        old_passwords = GeneralCapMapping.objects.get(issue_text="Accounts with Old Passwords")
        self.assertEqual((old_passwords.recommendation_text, old_passwords.score), ("Ours.", 3))
        self.assertTrue(old_passwords.short_action)
        inactive = GeneralCapMapping.objects.get(issue_text="Potentially Inactive Accounts")
        self.assertEqual(inactive.recommendation_text, migration.NEW_INACTIVE_TEXT)

    def test_a_changed_ratio_and_edited_wording_are_left_alone(self):
        ADThresholdMapping.objects.create(
            key="min_enabled_ratio", label="Ratio", issue_text="Number of Disabled Accounts",
            threshold_type="min_ratio", value=0.8,
        )
        GeneralCapMapping.objects.create(
            issue_text="Potentially Inactive Accounts", recommendation_text="Our own wording.", score=5,
        )
        self.run_seed()
        ratio = ADThresholdMapping.objects.get(key="min_enabled_ratio")
        self.assertEqual(ratio.value, 0.8)
        self.assertEqual(ratio.bands[0], [0.2, 1])
        ratio.full_clean()
        self.assertEqual(
            GeneralCapMapping.objects.get(issue_text="Potentially Inactive Accounts").recommendation_text,
            "Our own wording.",
        )

    def test_running_it_twice_changes_nothing(self):
        self.run_seed()
        before = list(ADThresholdMapping.objects.order_by("key").values("key", "value", "weight", "bands"))
        self.run_seed()
        self.assertEqual(
            list(ADThresholdMapping.objects.order_by("key").values("key", "value", "weight", "bands")), before
        )
        self.assertEqual(GeneralCapMapping.objects.count(), len(migration.NEW_CAP_ROWS))


class HygieneViewBase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.project = self.make_project()
        self.url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})

    def make_project(self):
        return ca_project()

    def post_json(self, payload):
        return self.client_auth.post(self.url, json.dumps(payload), content_type="application/json")

    def save_domains(self, *domains):
        response = self.post_json({"areas": {"ad": {"domains": list(domains)}}})
        self.assertEqual(response.status_code, 200, response.content)
        return response

    def stored(self):
        return Project.objects.get(pk=self.project.pk)

    def grade(self):
        return self.stored().workbook_data["external_internal_grades"]["iam"]["ad"]

    def cap(self, name="corp.example.test"):
        return (self.stored().cap.get("ad") or {}).get("ad_cap_map", {}).get(name, {})


class HygieneAdvisoryTests(HygieneViewBase):
    def test_it_is_registered_as_scored_in_code_and_advisory(self):
        definition = registry.get_definition("iam", "ad")
        self.assertEqual((definition.default_mode, definition.risk_words, definition.has_scorer),
                         ("advisory", False, True))
        self.assertEqual(build_option_scoring(self.project)["iam.ad"]["mode"], "advisory")

    def test_the_computed_score_sits_beside_the_typed_one_and_changes_nothing(self):
        self.post_json({"scores": {"iam": {"ad": 2.0}}})
        self.save_domains(domain(domain_admins=12), domain("b.example.test"))
        grade = self.grade()
        self.assertEqual((grade["score"], grade["score_source"], grade["score_mode"]), (2.0, "typed", "advisory"))
        self.assertEqual(grade["computed_score"], 4.0)
        # The code and a digest of the thresholds in effect, with a copy of them.
        self.assertEqual(grade["rule_version"], settings_version(None))
        self.assertTrue(grade["rule_version"].startswith("code-2."))
        self.assertEqual(grade["details"]["settings"], settings_snapshot(None))
        self.assertEqual(grade["metric_scores"]["domain_admins"], 5)
        self.assertIn("corp.example.test: 12, band 10 to 19, score 5", grade["explanations"]["domain_admins"])
        self.assertIn("b.example.test: 2, band up to 2, score 1", grade["explanations"]["domain_admins"])
        details = grade["details"]["domains"]
        self.assertEqual((details["corp.example.test"]["aggregate"], details["b.example.test"]["aggregate"]),
                         (4.0, 1.0))
        self.assertEqual(details["corp.example.test"]["floor"], 4.0)
        # Advisory: no risk word is filled in for the analyst.
        entries = (self.stored().data_responses.get("ad") or {}).get("entries") or []
        self.assertFalse([entry for entry in entries if entry.get("domain_admins")])

    def test_an_unrecognised_level_is_named_in_the_details(self):
        self.save_domains(domain(functionality_level="Windows Server 2019"))
        grade = self.grade()
        self.assertEqual(grade["details"]["unrecognised_levels"], {"corp.example.test": "Windows Server 2019"})
        self.assertIn("functionality_level", grade["not_assessed"])
        self.assertNotIn("Domain Functional Level", self.cap())

    def test_a_tier_project_is_not_scored_but_reads_the_same_thresholds(self):
        tier = ProjectFactory()
        url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": tier.pk})
        payload = {"areas": {"ad": {"domains": [domain(domain_admins=3, functionality_level="Windows2008Domain")]}}}
        response = self.client_auth.post(url, json.dumps(payload), content_type="application/json")
        self.assertEqual(response.status_code, 200, response.content)
        stored = Project.objects.get(pk=tier.pk)
        grade = ((stored.workbook_data.get("external_internal_grades") or {}).get("iam") or {}).get("ad") or {}
        self.assertNotIn("computed_score", grade)
        cap_map = stored.cap["ad"]["ad_cap_map"]["corp.example.test"]
        self.assertEqual(set(cap_map), {"Number of Domain Admins", "Domain Functional Level"})


class HygieneCapTests(HygieneViewBase):
    """The action plan's entries start where each metric stops scoring 1."""

    def test_a_clean_domain_raises_nothing(self):
        self.save_domains(domain())
        self.assertEqual(self.cap(), {})

    def test_each_metric_at_and_past_its_threshold(self):
        cases = [
            ("Number of Enterprise Admins", {"ent_admins": 1}, {"ent_admins": 2}),
            ("Number of Domain Admins", {"domain_admins": 2}, {"domain_admins": 3}),
            ("Number of Systems with Logged in Generic Accounts", {"generic_logins": 45}, {"generic_logins": 46}),
            ("Number of 'Generic Accounts'", {"generic_accounts": 45}, {"generic_accounts": 46}),
            ("Accounts with Expired Passwords", {"exp_passwords": 45}, {"exp_passwords": 46}),
            ("Accounts with Passwords that Never Expire", {"passwords_never_exp": 45}, {"passwords_never_exp": 46}),
            ("Accounts with Old Passwords", {"old_passwords": 45}, {"old_passwords": 46}),
            ("Potentially Inactive Accounts", {"inactive_accounts": 45}, {"inactive_accounts": 46}),
            ("Domain Functional Level", {"functionality_level": "Windows2016Domain"},
             {"functionality_level": "Windows2012R2Domain"}),
            ("Number of Disabled Accounts", {"total_accounts": 1200}, {"total_accounts": 1201}),
        ]
        for issue, at, past in cases:
            with self.subTest(issue=issue):
                self.save_domains(domain(**at))
                self.assertEqual(self.cap(), {})
                self.save_domains(domain(**past))
                self.assertEqual(set(self.cap()), {issue})
                # The score moves off 1 at the same point.
                metric = next(m for m, key, _ in AD_HYGIENE_METRICS if AD_THRESHOLD_DEFAULTS[key]["issue"] == issue)
                self.assertGreater(self.grade()["metric_scores"][metric], 1)

    def test_the_old_functional_level_entry_is_no_longer_raised(self):
        self.save_domains(domain(functionality_level="Windows2003Domain"))
        self.assertEqual(set(self.cap()), {"Domain Functional Level"})

    def test_the_inactive_wording_carries_the_days_of_each_domain(self):
        self.save_domains(
            domain("new.example.test", inactive_accounts=200),
            domain("old.example.test", inactive_accounts=200, inactive_days=30),
        )
        new = self.cap("new.example.test")["Potentially Inactive Accounts"]["recommendation"]
        old = self.cap("old.example.test")["Potentially Inactive Accounts"]["recommendation"]
        self.assertIn("(no logon in more than 45 days)", new)
        self.assertIn("in line with CIS Controls 5.3", new)
        self.assertIn("(Account Management policy & procedures)", new)
        self.assertIn("(no logon in more than 30 days)", old)
        self.assertNotIn("{inactive_days}", new + old)

    def test_a_threshold_an_administrator_set_moves_the_entry(self):
        ADThresholdMapping.objects.create(
            key="domain_admin_absolute", label="Domain Admins", issue_text="Number of Domain Admins",
            threshold_type="absolute", value=5, weight=0.21, bands=[[5, 1], [9, 4], [None, 6]],
        )
        self.save_domains(domain(domain_admins=5))
        self.assertEqual(self.cap(), {})
        self.assertEqual(self.grade()["metric_scores"]["domain_admins"], 1)
        self.save_domains(domain(domain_admins=6))
        self.assertEqual(set(self.cap()), {"Number of Domain Admins"})
        self.assertEqual(self.grade()["metric_scores"]["domain_admins"], 4)


class InactiveDaysViewTests(HygieneViewBase):
    LOG = InactiveDaysTests.LOG

    def upload(self, bucket, name="corp.example.test"):
        log = SimpleUploadedFile("ad.log", self.LOG.replace("{bucket}", bucket).encode("utf-8"))
        response = self.client_auth.post(self.url, {"ad_log": log, "domain": name})
        self.assertEqual(response.status_code, 200, response.content)
        return self.stored().workbook_data["ad"]["domains"][0]

    def test_an_upload_records_the_rule_its_counts_were_collected_under(self):
        entry = self.upload("45+ Days")
        self.assertEqual(entry["inactive_days"], 45)
        self.assertEqual(entry["inactive_account_counts"]["45_days"], 40)
        self.assertIsNone(entry["inactive_account_counts"].get("30_days"))

    def test_an_older_log_is_30_days_and_a_newer_one_replaces_it(self):
        entry = self.upload("30+ Days")
        self.assertEqual((entry["inactive_days"], entry["inactive_account_counts"]["30_days"]), (30, 40))
        entry = self.upload("45+ Days")
        self.assertEqual(entry["inactive_days"], 45)
        self.assertEqual(entry["inactive_account_counts"]["45_days"], 40)
        self.assertIsNone(entry["inactive_account_counts"].get("30_days"))

    def test_saving_the_card_keeps_the_rule(self):
        self.upload("30+ Days")
        # The page posts the domain back without the number.
        self.save_domains(domain(inactive_account_counts={"active": 800, "30_days": 41}))
        entry = self.stored().workbook_data["ad"]["domains"][0]
        self.assertEqual((entry["inactive_days"], entry["inactive_account_counts"]["30_days"]), (30, 41))
        self.save_domains(domain(inactive_days=99))
        self.assertEqual(self.stored().workbook_data["ad"]["domains"][0]["inactive_days"], 30)

    def test_counts_typed_by_hand_are_45_days(self):
        self.save_domains(domain(inactive_account_counts={"active": 800, "45_days": 12}))
        entry = self.stored().workbook_data["ad"]["domains"][0]
        self.assertNotIn("inactive_days", entry)
        self.assertEqual(inactive_days(entry), 45)
        self.assertEqual(entry["inactive_account_counts"]["45_days"], 12)
        self.assertEqual(self.stored().data_responses["ad"]["inactive_days"], 45)


class HygienePrefillTests(HygieneViewBase):
    def setUp(self):
        super().setUp()
        OptionScoringMode.objects.create(area="iam", option="ad", mode="prefill")

    def test_the_computed_score_is_the_score_and_the_words_are_filled(self):
        self.save_domains(domain(domain_admins=12))
        grade = self.grade()
        self.assertEqual((grade["score"], grade["score_source"], grade["score_mode"]), (4.0, "computed", "prefill"))
        entry = self.stored().data_responses["ad"]["entries"][0]
        self.assertEqual((entry["domain"], entry["domain_admins"], entry["enterprise_admins"]),
                         ("corp.example.test", "high", "low"))
        self.assertEqual(entry["functionality_level"], "low")

    def test_an_override_needs_a_reason_and_is_stamped(self):
        self.save_domains(domain(domain_admins=12))
        refused = self.post_json({"areas": {"ad": {"domains": [
            domain(domain_admins=12, domain_admins_score_override=2)]}}})
        self.assertEqual(refused.status_code, 400, refused.content)
        self.assertNotIn("domain_admins_score_override", self.stored().workbook_data["ad"]["domains"][0])
        self.save_domains(domain(domain_admins=12, domain_admins_score_override=2,
                                 domain_admins_score_override_note="Ten are break-glass accounts kept offline."))
        entry = self.stored().workbook_data["ad"]["domains"][0]
        self.assertEqual(entry["domain_admins_score_override"], 2)
        self.assertEqual(entry["domain_admins_score_override_by"], self.user.username)
        self.assertTrue(entry["domain_admins_score_override_at"])
        grade = self.grade()
        self.assertEqual(grade["metric_scores"]["domain_admins"], 2)
        self.assertLess(grade["score"], 4.0)
        # Posted back without the override fields, as an upload does: kept.
        self.save_domains(domain(domain_admins=12))
        kept = self.stored().workbook_data["ad"]["domains"][0]
        self.assertEqual((kept["domain_admins_score_override"], kept["domain_admins_score_override_by"]),
                         (2, self.user.username))
        # Cleared.
        self.save_domains(domain(domain_admins=12, domain_admins_score_override=None))
        cleared = self.stored().workbook_data["ad"]["domains"][0]
        self.assertIsNone(cleared.get("domain_admins_score_override"))
        self.assertEqual(self.grade()["metric_scores"]["domain_admins"], 5)

    def test_an_imported_workbook_cannot_carry_a_domain_override(self):
        workbook = {"ad": {"domains": [domain(
            domain_admins=12, domain_admins_score_override=1, domain_admins_score_override_note="From the file.",
            domain_admins_score_override_by="someone", domain_admins_score_override_at="2026-01-01T00:00:00",
        )]}}
        cleaned = drop_imported_overrides(workbook)["ad"]["domains"][0]
        self.assertEqual([key for key in cleaned if "override" in key], [])
        self.assertEqual(cleaned["domain_admins"], 12)
