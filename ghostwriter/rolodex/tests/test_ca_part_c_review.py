"""Part C review: regression tests for findings CW-C01, C02, C05, C06, C07, C08 and CW-01.

Each class names the finding it covers. The firewall evidence tests
(CW-C03) and the rule revision tests (CW-C04) are in their own files.
Synthetic data only.
"""

import io
import json
from decimal import Decimal
from unittest import mock

from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.test import Client, SimpleTestCase, TestCase
from django.urls import reverse

from ghostwriter.factories import MgrFactory, ProjectAssignmentFactory, ProjectFactory, UserFactory
from ghostwriter.rolodex import numbers, workbook_numbers
from ghostwriter.rolodex.ad_hygiene_scoring import (
    AD_HYGIENE_METRICS,
    _count as hygiene_count,
    metric_value,
    past_threshold,
    score_ad_hygiene,
    score_ad_hygiene_domain,
    score_metric,
    settings_snapshot,
    settings_version,
    threshold_entry,
    threshold_map_from_snapshot,
)
from ghostwriter.rolodex.ad_thresholds import AD_THRESHOLD_DEFAULTS
from ghostwriter.rolodex.models import OptionScoringMode, Project
from ghostwriter.rolodex.option_cards import coerce_field
from ghostwriter.rolodex.scoring import calibration, registry, rule_inputs
from ghostwriter.rolodex.scoring.apply import OUT_OF_SCOPE_KEY, imported_grade
from ghostwriter.rolodex.scoring.common import as_int
from ghostwriter.rolodex.scoring.provenance import unattributed_scores
from ghostwriter.rolodex.scoring.rules import (
    COULD_BE_HIGHER,
    NOT_IN_SCOPE,
    NOTES_KEY,
    NOTHING_FOUND_SO_FAR,
    default_rules,
    evaluate_condition,
    score_from_rules,
    validate_rule,
)
from ghostwriter.rolodex.tests.ca_helpers import apply_scope
from ghostwriter.rolodex.tests.test_ca_remediation import answers_for
from ghostwriter.rolodex.tests.test_scoring_registry import ca_project, csv_file, registered, standin
from ghostwriter.rolodex.tests.test_scoring_rules import NAMES, add_rules, rule_option
from ghostwriter.rolodex.workbook_entry import _as_int, _as_measure, weighted_power_mean

PASSWORD = "SuperNaturalReporting!"
RULES = default_rules()
COMPREHENSIVE = {
    "is_ca_model": True,
    "depth": "comprehensive",
    "is_express": False,
    "option_flags": {
        "external.nexpose": {"validation": True},
        "external.osint": {"depth_pass": True},
        "internal.nexpose": {"validation": True},
        "internal.snmp": {"write_tested": True},
        "internal.sql": {"user_access": True},
        "iam.password": {"hashes_cracked": True},
        "wireless.walkthru": {"rogue_validation": True, "client_networks": True, "psk_crack": True},
    },
}
EXPRESS = {"is_ca_model": True, "depth": "express", "is_express": True, "option_flags": {}}
TIER = {"is_ca_model": False, "depth": None, "is_express": False, "option_flags": {}}


def scored(option_id, values):
    """Score ``values`` by the shipped rules of ``option_id``."""

    definition = registry.definition_by_id(option_id)
    return score_from_rules(values, RULES[(definition.area, definition.option)], "rules-1", definition.input_names)


# ---------------------------------------------------------------------------
# CW-C07: membership keeps the three values
# ---------------------------------------------------------------------------


class MembershipTests(SimpleTestCase):
    def holds(self, condition, **values):
        return evaluate_condition(condition, values)

    def test_a_known_value_is_in_the_list_or_is_not(self):
        self.assertIs(self.holds('reach in ("dc", "database")', reach="database"), True)
        self.assertIs(self.holds('reach in ("dc", "database")', reach="other"), False)
        self.assertIs(self.holds('reach not in ("dc", "database")', reach="other"), True)
        self.assertIs(self.holds('reach not in ("dc", "database")', reach="dc"), False)
        self.assertIs(self.holds("high in (1, 2, 3)", high=2), True)
        self.assertIs(self.holds("high not in (1, 2, 3)", high=9), True)

    def test_a_missing_value_is_not_known_either_way(self):
        for condition in ('reach in ("dc",)', 'reach not in ("dc",)', "high in (1, 2)", "high not in (1, 2)"):
            with self.subTest(condition=condition):
                self.assertIsNone(self.holds(condition, reach=None, high=None))
                self.assertIsNone(self.holds(condition))

    def test_a_value_of_another_kind_is_not_known_either_way(self):
        # The review's case: a number is not "not one of these words". It cannot be compared with them.
        self.assertIsNone(self.holds('high not in ("yes", "no")', high=3))
        self.assertIsNone(self.holds('high in ("yes", "no")', high=3))
        self.assertIsNone(self.holds("reach in (1, 2)", reach="dc"))
        self.assertIsNone(self.holds("reach not in (1, 2)", reach="dc"))

    def test_a_list_of_mixed_kinds(self):
        # A match is a match, whatever else is in the list.
        self.assertIs(self.holds('high in ("yes", 3)', high=3), True)
        self.assertIs(self.holds('high not in ("yes", 3)', high=3), False)
        # No match among the entries that can be compared, and one that cannot be: not known.
        self.assertIsNone(self.holds('high in ("yes", 4)', high=3))
        self.assertIsNone(self.holds('high not in ("yes", 4)', high=3))

    def test_yes_or_no_is_not_a_number(self):
        self.assertIsNone(self.holds("flag in (1, 0)", flag=True))
        self.assertIsNone(self.holds("flag not in (1, 0)", flag=True))
        self.assertIsNone(self.holds('flag in ("true", "yes")', flag=True))
        # A list holds numbers and quoted text; yes or no is compared with ==.
        self.assertTrue(validate_rule(NAMES, "flag in (true, false)", "x"))
        self.assertIs(self.holds("flag == true", flag=True), True)
        self.assertIsNone(self.holds("flag == 1", flag=True))
        self.assertIsNone(self.holds("high == true", high=1))

    def test_with_and_or_and_not(self):
        unknown = 'high in ("yes", "no")'
        self.assertIsNone(self.holds(f"not ({unknown})", high=3))
        self.assertIs(self.holds(f"{unknown} or medium > 0", high=3, medium=1), True)
        self.assertIsNone(self.holds(f"{unknown} or medium > 0", high=3, medium=0))
        self.assertIs(self.holds(f"{unknown} and medium > 0", high=3, medium=0), False)
        self.assertIsNone(self.holds(f"{unknown} and medium > 0", high=3, medium=1))
        self.assertIsNone(self.holds('high not in ("yes",) and medium == 0', high=3, medium=0))

    def test_membership_that_is_not_known_fires_no_rule(self):
        rules = [
            {"metric": "score", "position": 1, "condition": 'high not in ("yes", "no")', "score": 1,
             "explanation": "Clean.", "active": True},
        ]
        result = score_from_rules({"high": 3}, rules, "rules-1")
        self.assertIsNone(result.aggregate)
        self.assertEqual(result.not_assessed, ["score"])
        # The shipped rule that uses equality on words is not fired by a number either.
        self.assertIsNone(scored("wireless.segmentation", {"reach": 3}).aggregate)

    def test_membership_cannot_be_chained_with_another_comparison(self):
        for condition in ("high in (1, 2) == true", "1 < high in (1, 2)", "high in (1, 2) in (true,)",
                          "high not in (1, 2) != medium"):
            with self.subTest(condition=condition):
                problems = validate_rule(NAMES, condition, "x")
                self.assertTrue(problems)
                self.assertIn("chained", " ".join(problems))
        # Joined with "and" it is two comparisons, and is accepted.
        self.assertEqual(validate_rule(NAMES, "high in (1, 2) and medium > 0", "x"), [])


# ---------------------------------------------------------------------------
# CW-C05: counts are whole numbers from 0 up, or they are not known
# ---------------------------------------------------------------------------

BAD_COUNTS = (
    "Infinity", "-Infinity", "inf", "NaN", "nan", "1e309", "1e400", float("inf"), float("-inf"), float("nan"),
    10 ** 30, "9" * 40, -1, "-1", "-0.5", 0.9, "0.9", "12.5", 3.999, True, False, None, "", "  ", "twelve",
    "1,23", "1,2345", "12,34,567", "1 000", "0x10", "1e3", [1], {"count": 1}, "+", "-",
)
GOOD_COUNTS = ((0, 0), (7, 7), ("0", 0), (" 42 ", 42), ("1,234", 1234), ("12,345,678", 12345678), (2.0, 2),
               ("2.0", 2), ("+5", 5), (Decimal("9"), 9), (numbers.MAX_COUNT, numbers.MAX_COUNT))


class NumberReadingTests(SimpleTestCase):
    def test_a_count_is_a_whole_number_from_zero_up(self):
        for reader in (numbers.whole_number, rule_inputs.count, hygiene_count):
            for value, expected in GOOD_COUNTS:
                with self.subTest(reader=reader.__name__, value=value):
                    self.assertEqual(reader(value), expected)
                    self.assertIsInstance(reader(value), int)
            for value in BAD_COUNTS:
                with self.subTest(reader=reader.__name__, value=value):
                    # Never an error, never cut down to a whole number, never 0.
                    self.assertIsNone(reader(value))

    def test_the_reason_a_count_cannot_be_used_is_said(self):
        self.assertIsNone(numbers.whole_number_problem(12))
        self.assertIsNone(numbers.whole_number_problem(""))
        self.assertIsNone(numbers.whole_number_problem(None))
        for value in ("Infinity", "1e309", -3, 0.9, "abc", True, 10 ** 30):
            with self.subTest(value=value):
                self.assertTrue(numbers.whole_number_problem(value))

    def test_the_lenient_readers_never_raise_and_never_invent(self):
        # These read stored figures for display and for the action plan. An
        # unusable figure reads as the default; it does not stop a rebuild.
        for reader in (numbers.safe_int, as_int):
            for value in ("Infinity", "-Infinity", "NaN", "1e309", float("inf"), float("nan"), 10 ** 30, "x", None):
                with self.subTest(reader=reader.__name__, value=value):
                    self.assertEqual(reader(value, 0), 0)
            self.assertEqual(reader("12", 0), 12)

    def test_an_average_keeps_its_fraction_and_a_count_does_not_take_one(self):
        self.assertEqual(numbers.finite_number("145.5", minimum=0), 145.5)
        self.assertEqual(_as_measure("145.5"), 145.5)
        self.assertEqual(_as_measure(23), 23)
        for bad in ("Infinity", "NaN", "1e309", -1, True, "x"):
            self.assertIsNone(numbers.finite_number(bad, minimum=0))
            self.assertIsNone(_as_measure(bad))
        self.assertIsNone(_as_int("0.9"))
        self.assertIsNone(_as_int("Infinity"))
        self.assertEqual(_as_int("12"), 12)

    def test_a_share_needs_a_part_that_fits_in_a_whole(self):
        self.assertEqual(numbers.share(1, 4), 25.0)
        self.assertEqual(numbers.share(0, 4), 0.0)
        self.assertEqual(numbers.share(4, 4), 100.0)
        for part, whole in ((None, 4), (1, None), (1, 0), (0, 0), (5, 4), (-1, 4), (1, -4)):
            with self.subTest(part=part, whole=whole):
                self.assertIsNone(numbers.share(part, whole))

    def test_a_card_number_field_takes_no_fraction(self):
        field = {"path": "count", "type": "number"}
        self.assertEqual(coerce_field(field, "12"), 12)
        self.assertEqual(coerce_field(field, 3.0), 3)
        for bad in ("0.9", 12.5, "Infinity", "1e309", "NaN", -1, 10 ** 30):
            with self.subTest(value=bad):
                self.assertIsNone(coerce_field(field, bad))

    def test_the_system_configuration_rate_uses_the_averages_as_typed(self):
        values = rule_inputs.system_configuration_inputs({"average_pass": 145.5, "average_fail": 23.5}, {}, TIER)
        self.assertEqual((values["passed"], values["failed"], values["checked"]), (145.5, 23.5, 169.0))
        self.assertEqual(values["pass_pct"], 86.1)
        for bad in ("Infinity", "1e309", "NaN", -5):
            self.assertIsNone(
                rule_inputs.system_configuration_inputs({"average_pass": bad, "average_fail": 3}, {}, TIER)
            )

    def test_an_unusable_count_is_never_a_clean_score(self):
        for bad in ("Infinity", "1e309", "0.9", -1, "x", 10 ** 30):
            with self.subTest(value=bad):
                osint = rule_inputs.external_osint_inputs(
                    {"total_buckets": bad, "total_leaks": 0, "total_ips": 0, "total_cloud": 0, "total_hostnames": 0,
                     "total_domains": 0},
                    {}, EXPRESS,
                )
                self.assertIsNone(scored("external.osint", osint).aggregate)
                sql = rule_inputs.internal_sql_inputs({"listeners": bad}, {}, TIER)
                self.assertIsNone(sql if sql is None else scored("internal.sql", sql).aggregate)
                domain = {"domain": "corp.example.test", "enabled_accounts": 100, "total_accounts": 100,
                          "generic_accounts": bad, "ent_admins": bad}
                result = score_ad_hygiene_domain(domain)
                self.assertIsNone(result["metric_scores"]["generic_accounts"])
                self.assertIsNone(result["metric_scores"]["ent_admins"])
                self.assertIn("not a whole number", result["explanations"]["ent_admins"])


class WorkbookNumberCheckTests(SimpleTestCase):
    def problems(self, workbook):
        return dict(workbook_numbers.invalid_workbook_numbers(workbook))

    def test_good_numbers_and_blanks_pass(self):
        workbook = {
            "osint": {"total_ips": 4, "total_leaks": "1,200", "total_cloud": None, "total_buckets": ""},
            "ad": {"domains": [{"domain": "corp.example.test", "enabled_accounts": 900, "total_accounts": "1000",
                                "old_password_counts": {"90_days": 4}}]},
            "system_config": {"average_pass": 145.5, "average_fail": "23.25"},
            "cloud_config": {"platforms": {"m365": {"pass": 84, "fail": 22}}},
            "general": {"note": "12.5 hours", "ratio": 0.75},
        }
        self.assertEqual(self.problems(workbook), {})

    def test_each_bad_count_is_named_with_its_place(self):
        workbook = {
            "osint": {"total_ips": "Infinity", "total_leaks": 0.9},
            "ad": {"domains": [{"domain": "a"}, {"domain": "b", "enabled_accounts": -4,
                                                 "old_password_counts": {"90_days": "1e309"}}]},
            "password": {"policies": [{"passwords_cracked": "many", "admin_cracked": {"count": True}}]},
            "cloud_config": {"platforms": {"aws": {"fail": "12.5"}}},
            "system_config": {"average_pass": "NaN", "average_fail": 3},
            "db_benchmark": {"instances": [{"pass": 10 ** 30}]},
        }
        found = self.problems(workbook)
        for place in ("osint.total_ips", "osint.total_leaks", "ad.domains[2].enabled_accounts",
                      "ad.domains[2].old_password_counts.90_days", "password.policies[1].passwords_cracked",
                      "password.policies[1].admin_cracked.count", "cloud_config.platforms.aws.fail",
                      "system_config.average_pass", "db_benchmark.instances[1].pass"):
            with self.subTest(place=place):
                self.assertIn(place, found)
        self.assertNotIn("system_config.average_fail", found)

    def test_a_number_that_is_not_finite_is_refused_wherever_it_is(self):
        found = self.problems({"anything": {"deep": [{"value": float("inf")}, {"value": float("nan")}]},
                               "other": 1e300})
        self.assertEqual(set(found), {"anything.deep[1].value", "anything.deep[2].value", "other"})

    def test_the_list_of_problems_is_bounded(self):
        workbook = {"ad": {"domains": [{"enabled_accounts": -1} for _ in range(200)]}}
        self.assertEqual(len(workbook_numbers.invalid_workbook_numbers(workbook)), workbook_numbers.MAX_PROBLEMS)


class EditorBase(TestCase):
    """A project scoped by the CA model, and a user who can edit it without being a manager."""

    @classmethod
    def setUpTestData(cls):
        cls.manager = MgrFactory(password=PASSWORD)
        cls.editor = UserFactory(password=PASSWORD)

    def setUp(self):
        self.project = ca_project()
        ProjectAssignmentFactory(project=self.project, operator=self.editor)
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.editor.username, password=PASSWORD))
        self.url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})
        self.import_url = reverse("rolodex:project_workbook", kwargs={"pk": self.project.pk})

    def post_json(self, payload, status=200):
        response = self.client_auth.post(self.url, json.dumps(payload), content_type="application/json")
        self.assertEqual(response.status_code, status, response.content)
        return response

    def stored(self):
        return Project.objects.get(pk=self.project.pk)

    def grades(self, area):
        return self.stored().workbook_data["external_internal_grades"][area]

    def grade(self, area, option):
        return self.grades(area)[option]

    def import_workbook(self, workbook, raw=None, follow=True):
        content = raw if raw is not None else json.dumps(workbook).encode("utf-8")
        upload = SimpleUploadedFile("workbook.json", content, content_type="application/json")
        return self.client_auth.post(self.import_url, {"workbook_file": upload}, follow=follow)

    def messages(self, response):
        return " ".join(str(message) for message in response.context["messages"])


class WorkbookImportNumberTests(EditorBase):
    """An import with a number that cannot be used is refused whole; the project keeps what it had."""

    def setUp(self):
        super().setUp()
        good = self.import_workbook({"osint": {"total_ips": 4, "total_leaks": 1}})
        self.assertIn("Workbook uploaded successfully", self.messages(good))
        project = self.stored()
        self.before = json.dumps(project.workbook_data, sort_keys=True)
        self.file_name = project.workbook_file.name
        self.assertTrue(project.workbook_file.storage.exists(self.file_name))
        self.addCleanup(self.remove_workbook_files)

    def remove_workbook_files(self):
        project = self.stored()
        for name in {self.file_name, project.workbook_file.name if project.workbook_file else ""}:
            if name and project._meta.get_field("workbook_file").storage.exists(name):
                project._meta.get_field("workbook_file").storage.delete(name)

    def assert_unchanged(self):
        project = self.stored()
        self.assertEqual(json.dumps(project.workbook_data, sort_keys=True), self.before)
        self.assertEqual(project.workbook_file.name, self.file_name)
        self.assertTrue(project.workbook_file.storage.exists(self.file_name))

    def test_a_bad_count_is_refused_with_its_place_and_nothing_changes(self):
        for value in ("Infinity", "1e309", "NaN", 0.9, -1, "12.5", "abc", 10 ** 30, True):
            with self.subTest(value=value):
                response = self.import_workbook({"osint": {"total_ips": value, "total_leaks": 2}})
                text = self.messages(response)
                self.assertIn("osint.total_ips", text)
                self.assertIn("Nothing was changed", text)
                self.assert_unchanged()

    def test_json_that_is_not_a_number_is_refused(self):
        for raw in (b'{"osint": {"total_ips": NaN}}', b'{"osint": {"total_ips": Infinity}}',
                    b'{"osint": {"total_ips": -Infinity}}', b'{"general": {"x": 1e999}}'):
            with self.subTest(raw=raw):
                response = self.import_workbook(None, raw=raw)
                self.assertNotIn("Workbook uploaded successfully", self.messages(response))
                self.assert_unchanged()

    def test_a_fraction_is_allowed_only_where_an_average_is_kept(self):
        response = self.import_workbook({"system_config": {"average_pass": 145.5, "average_fail": 23.5}})
        self.assertIn("Workbook uploaded successfully", self.messages(response))
        project = self.stored()
        self.assertEqual(project.workbook_data["system_config"]["average_pass"], 145.5)
        # The file it replaced is removed once the import has been saved.
        self.assertNotEqual(project.workbook_file.name, self.file_name)

    def test_a_rebuild_that_fails_keeps_the_earlier_workbook_and_its_file(self):
        with mock.patch.object(Project, "rebuild_data_artifacts", side_effect=RuntimeError("stopped")):
            with self.assertRaises(RuntimeError):
                self.import_workbook({"osint": {"total_ips": 9}})
        project = self.stored()
        # The file field is as it was and the file is still there. (The row
        # itself is put back by the request's transaction, which a test
        # client call inside a TestCase does not undo.)
        storage = project._meta.get_field("workbook_file").storage
        self.assertTrue(storage.exists(self.file_name))

    def test_a_typed_fraction_is_not_cut_down_to_a_count(self):
        self.post_json({"areas": {"osint": {"total_ips": "0.9", "total_leaks": "3"}}})
        osint = self.stored().workbook_data["osint"]
        self.assertIsNone(osint.get("total_ips"))
        self.assertEqual(osint.get("total_leaks"), 3)


class StoredBadNumberTests(TestCase):
    """Values already stored that cannot be used are read as not known; a rebuild does not fail on them."""

    def test_a_rebuild_goes_through_and_nothing_is_scored_from_them(self):
        project = ca_project()
        workbook = {
            "osint": {"total_ips": "Infinity", "total_cloud": "1e309", "total_leaks": "NaN", "total_buckets": 0.9},
            "ad": {"domains": [{"domain": "corp.example.test", "enabled_accounts": "Infinity",
                                "total_accounts": "1e309", "generic_accounts": 5, "domain_admins": "Infinity",
                                "ent_admins": 0.9, "exp_passwords": -4}]},
            "sql": {"listeners": "Infinity", "weak_creds": "1e309"},
            "snmp": {"total_systems": "Infinity", "total_strings": "1e309"},
            "endpoint": {"domains": [{"domain": "corp.example.test", "audited_computers": "Infinity",
                                      "systems_ood": "1e309"}]},
            "password": {"policies": [{"domain_name": "corp.example.test", "passwords_cracked": "Infinity",
                                       "enabled_accounts": "1e309", "min_length": "Infinity"}]},
            "firewall": {"rules_total": "Infinity", "rules_no_reason": "1e309", "rules_any_any": 0.9},
            "system_config": {"average_pass": "Infinity", "average_fail": "NaN"},
        }
        Project.objects.filter(pk=project.pk).update(workbook_data=workbook)
        project = Project.objects.get(pk=project.pk)
        project.rebuild_data_artifacts()
        project = Project.objects.get(pk=project.pk)
        grades = project.workbook_data["external_internal_grades"]
        for area, options in grades.items():
            if not isinstance(options, dict):
                continue
            for option, entry in options.items():
                if isinstance(entry, dict) and "computed_score" in entry:
                    with self.subTest(option=f"{area}.{option}"):
                        self.assertIsNone(entry["computed_score"])
        # No AD action plan entry is raised from a count that is not a number.
        self.assertFalse((project.cap.get("ad") or {}).get("ad_cap_map"))
        # And a second rebuild is as uneventful.
        project.rebuild_data_artifacts()


# ---------------------------------------------------------------------------
# CW-C02: what is not known is never "nothing found"
# ---------------------------------------------------------------------------

OSINT_ZERO = {"total_buckets": 0, "total_leaks": 0, "total_ips": 0, "total_cloud": 0, "total_hostnames": 0,
              "total_domains": 0}


class FloorTests(SimpleTestCase):
    """A rule that holds while a rule above it could not be decided gives a floor, never a clean score."""

    RULES = [
        {"metric": "score", "position": 1, "condition": "high > 0", "score": 5, "explanation": "{high} high.",
         "active": True},
        {"metric": "score", "position": 2, "condition": "medium > 0", "score": 3, "explanation": "{medium} medium.",
         "active": True},
        {"metric": "score", "position": 3, "condition": "medium == 0", "score": 1, "explanation": "Clean.",
         "active": True},
    ]

    def test_everything_known(self):
        result = score_from_rules({"high": 0, "medium": 0}, self.RULES, "rules-1", NAMES)
        self.assertEqual((result.aggregate, result.explanations["score"]), (1.0, "Clean."))
        self.assertNotIn("incomplete", result.extra)

    def test_a_positive_finding_stands_and_says_what_was_not_recorded(self):
        result = score_from_rules({"high": None, "medium": 2}, self.RULES, "rules-1", NAMES)
        self.assertEqual(result.aggregate, 3.0)
        self.assertEqual(result.explanations["score"],
                         "2 medium. Not recorded: High findings. " + COULD_BE_HIGHER)
        self.assertEqual(result.extra["incomplete"], {"score": ["high"]})

    def test_a_clean_rule_does_not_fire_over_something_not_recorded(self):
        result = score_from_rules({"high": None, "medium": 0}, self.RULES, "rules-1", NAMES)
        self.assertIsNone(result.aggregate)
        self.assertEqual(result.not_assessed, ["score"])
        self.assertEqual(result.explanations["score"], NOTHING_FOUND_SO_FAR + " Not recorded: High findings.")
        self.assertEqual(result.extra["incomplete"], {"score": ["high"]})

    def test_a_rule_decided_above_needs_nothing_below(self):
        # The top rule holds: what the lower rules read does not matter.
        result = score_from_rules({"high": 2, "medium": None}, self.RULES, "rules-1", NAMES)
        self.assertEqual((result.aggregate, result.explanations["score"]), (5.0, "2 high."))
        self.assertNotIn("incomplete", result.extra)

    def test_not_in_scope_is_not_missing(self):
        result = score_from_rules({"high": NOT_IN_SCOPE, "medium": 0}, self.RULES, "rules-1", NAMES)
        self.assertEqual(result.aggregate, 1.0)
        positive = score_from_rules({"high": NOT_IN_SCOPE, "medium": 4}, self.RULES, "rules-1", NAMES)
        self.assertEqual(positive.explanations["score"], "4 medium.")

    def test_notes_reach_the_explanation(self):
        values = {"high": 0, "medium": 2, NOTES_KEY: ["One domain has no report."]}
        result = score_from_rules(values, self.RULES, "rules-1", NAMES)
        self.assertEqual(result.explanations["score"], "2 medium. One domain has no report.")
        self.assertEqual(result.extra["notes"], ["One domain has no report."])
        self.assertNotIn(NOTES_KEY, result.extra["inputs"])


class OsintPartialTests(SimpleTestCase):
    def test_all_zero_is_clean(self):
        values = rule_inputs.external_osint_inputs(dict(OSINT_ZERO), {}, EXPRESS)
        result = scored("external.osint", values)
        self.assertEqual((result.aggregate, result.explanations["score"]), (1.0, "Nothing found."))

    def test_the_reviews_case_is_not_assessed(self):
        values = rule_inputs.external_osint_inputs({"total_buckets": 0, "total_leaks": 0, "total_ips": 0}, {}, EXPRESS)
        self.assertIsNone(values["exposure_count"])
        result = scored("external.osint", values)
        self.assertIsNone(result.aggregate)
        self.assertEqual(result.not_assessed, ["score"])
        self.assertIn("exposure counts", result.explanations["score"])

    def test_each_missing_value_alone_stops_a_clean_score(self):
        for missing in OSINT_ZERO:
            with self.subTest(missing=missing):
                area = dict(OSINT_ZERO)
                area[missing] = None
                result = scored("external.osint", rule_inputs.external_osint_inputs(area, {}, EXPRESS))
                self.assertIsNone(result.aggregate)

    def test_nothing_entered_is_nothing_to_assess(self):
        self.assertIsNone(rule_inputs.external_osint_inputs({}, {}, EXPRESS))

    def test_a_known_positive_stands_with_what_is_missing_said(self):
        area = {"total_buckets": 0, "total_leaks": 0, "total_ips": 7}
        values = rule_inputs.external_osint_inputs(area, {}, EXPRESS)
        self.assertEqual(values["exposure_count"], 7)
        result = scored("external.osint", values)
        self.assertEqual(result.aggregate, 2.0)
        self.assertIn("are not recorded", result.explanations["score"])
        # A higher finding still wins, with the rest unknown.
        result = scored("external.osint", rule_inputs.external_osint_inputs({"total_buckets": 2}, {}, EXPRESS))
        self.assertEqual(result.aggregate, 5.0)

    def test_the_depth_pass_count_matters_only_where_it_is_in_scope(self):
        shallow = rule_inputs.external_osint_inputs(dict(OSINT_ZERO, breach_with_password=9), {}, EXPRESS)
        self.assertIs(shallow["breach_with_password"], NOT_IN_SCOPE)
        self.assertEqual(scored("external.osint", shallow).aggregate, 1.0)
        deep_blank = rule_inputs.external_osint_inputs(dict(OSINT_ZERO), {}, COMPREHENSIVE)
        self.assertIsNone(deep_blank["breach_with_password"])
        self.assertIsNone(scored("external.osint", deep_blank).aggregate)
        deep_zero = rule_inputs.external_osint_inputs(dict(OSINT_ZERO, breach_with_password=0), {}, COMPREHENSIVE)
        self.assertEqual(scored("external.osint", deep_zero).aggregate, 1.0)
        deep_found = rule_inputs.external_osint_inputs(dict(OSINT_ZERO, breach_with_password=3), {}, COMPREHENSIVE)
        self.assertEqual(scored("external.osint", deep_found).aggregate, 4.0)


def nexpose(hosts=None, **summary):
    metrics = {"summary": dict(summary)}
    if hosts is not None:
        metrics["host_counts"] = hosts
    return {"internal_nexpose_metrics": metrics}


FULL_ZERO = {"unique_high": 0, "unique_med": 0, "unique_low": 0}


class InternalNexposePartialTests(SimpleTestCase):
    def test_a_complete_summary_with_nothing_found_is_clean(self):
        values = rule_inputs.internal_nexpose_inputs({"hosts_scanned": 40}, nexpose([], **FULL_ZERO), EXPRESS)
        self.assertIs(values["any_findings"], False)
        self.assertEqual(scored("internal.nexpose", values).aggregate, 1.0)

    def test_the_reviews_legacy_summary_is_not_assessed(self):
        values = rule_inputs.internal_nexpose_inputs({"hosts_scanned": 40}, nexpose(unique_low=0), EXPRESS)
        self.assertIsNone(values["any_findings"])
        self.assertIsNone(scored("internal.nexpose", values).aggregate)

    def test_each_missing_severity_alone_stops_a_clean_score(self):
        for missing in FULL_ZERO:
            with self.subTest(missing=missing):
                summary = dict(FULL_ZERO)
                del summary[missing]
                values = rule_inputs.internal_nexpose_inputs({"hosts_scanned": 40}, nexpose([], **summary), EXPRESS)
                self.assertIsNone(values["any_findings"])
                self.assertIsNone(scored("internal.nexpose", values).aggregate)

    def test_a_known_finding_is_a_finding_whatever_else_is_missing(self):
        values = rule_inputs.internal_nexpose_inputs({"hosts_scanned": 40}, nexpose(unique_low=3), EXPRESS)
        self.assertIs(values["any_findings"], True)

    def test_a_host_row_that_cannot_be_read_leaves_the_host_counts_open(self):
        hosts = [{"host": "a", "high": 1, "med": 0, "low": 0}, {"host": "b", "high": None, "med": "x", "low": 0},
                 "junk"]
        artifacts = nexpose(hosts, unique_high=1, unique_med=0, unique_low=0)
        values = rule_inputs.internal_nexpose_inputs({"hosts_scanned": 40}, artifacts, EXPRESS)
        self.assertIsNone(values["high_hosts"])
        self.assertIsNone(values["high_host_pct"])
        result = scored("internal.nexpose", values)
        # No share can be said, and no "no High findings" either.
        self.assertIsNone(result.aggregate)

    def test_an_incomplete_access_report_is_not_a_host_count(self):
        hosts = [{"host": "a", "high": 1, "med": 0, "low": 0}]
        artifacts = nexpose(hosts, unique_high=1, unique_med=0, unique_low=0)
        partial = rule_inputs.internal_nexpose_inputs(
            {"access_full": 30, "access_failed": 2}, artifacts, COMPREHENSIVE
        )
        self.assertIsNone(partial["hosts_scanned"])
        self.assertIsNone(partial["high_host_pct"])
        whole = rule_inputs.internal_nexpose_inputs(
            {"access_full": 30, "access_limited": 8, "access_failed": 2}, artifacts, COMPREHENSIVE
        )
        self.assertEqual((whole["hosts_scanned"], whole["high_host_pct"]), (40, 2.5))

    def test_a_denominator_smaller_than_the_hosts_with_findings_is_not_used(self):
        hosts = [{"host": str(index), "high": 1, "med": 0, "low": 0} for index in range(5)]
        artifacts = nexpose(hosts, unique_high=1, unique_med=0, unique_low=0)
        values = rule_inputs.internal_nexpose_inputs({"hosts_scanned": 3}, artifacts, EXPRESS)
        self.assertIsNone(values["high_host_pct"])
        self.assertTrue(values[NOTES_KEY])

    def test_a_summary_and_host_rows_that_disagree_are_not_clean(self):
        hosts = [{"host": "a", "high": 2, "med": 0, "low": 0}]
        values = rule_inputs.internal_nexpose_inputs({"hosts_scanned": 40}, nexpose(hosts, **FULL_ZERO), EXPRESS)
        self.assertIsNot(values["any_findings"], False)
        self.assertNotEqual(scored("internal.nexpose", values).aggregate, 1.0)

    def test_validation_is_read_only_where_it_is_in_scope(self):
        artifacts = nexpose([], **FULL_ZERO)
        express = rule_inputs.internal_nexpose_inputs({"hosts_scanned": 40, "validated_exploitable": 2}, artifacts,
                                                      EXPRESS)
        self.assertIs(express["validated_exploitable"], NOT_IN_SCOPE)
        self.assertEqual(scored("internal.nexpose", express).aggregate, 1.0)
        # In scope with findings and no count typed: the confirmed count is not known.
        hosts = [{"host": "a", "high": 1, "med": 0, "low": 0}]
        deep = rule_inputs.internal_nexpose_inputs(
            {"hosts_scanned": 40}, nexpose(hosts, unique_high=1, unique_med=0, unique_low=0), COMPREHENSIVE
        )
        self.assertIsNone(deep["validated_exploitable"])
        result = scored("internal.nexpose", deep)
        self.assertEqual(result.aggregate, 3.0)
        self.assertIn(COULD_BE_HIGHER, result.explanations["score"])


class OtherPartialInputTests(TestCase):
    """The same rule for the other options: partial counts, rows not read, flags not looked at."""

    def test_external_nexpose_validation(self):
        clean = {"external_nexpose_metrics": {"summary": dict(FULL_ZERO)}}
        self.assertEqual(scored("external.nexpose", rule_inputs.external_nexpose_inputs({}, clean, EXPRESS)).aggregate,
                         1.0)
        # Nothing was found, so there was nothing to confirm.
        self.assertEqual(
            scored("external.nexpose", rule_inputs.external_nexpose_inputs({}, clean, COMPREHENSIVE)).aggregate, 1.0
        )
        found = {"external_nexpose_metrics": {"summary": {"unique_high": 0, "unique_med": 2, "unique_low": 0}}}
        deep = scored("external.nexpose", rule_inputs.external_nexpose_inputs({}, found, COMPREHENSIVE))
        self.assertEqual(deep.aggregate, 3.0)
        self.assertIn(COULD_BE_HIGHER, deep.explanations["score"])
        partial = {"external_nexpose_metrics": {"summary": {"unique_low": 0}}}
        self.assertIsNone(
            scored("external.nexpose", rule_inputs.external_nexpose_inputs({}, partial, EXPRESS)).aggregate
        )

    def test_dns_needs_a_report_for_every_domain_entered(self):
        records = {"records": [{"domain": "example.test", "zone_transfer": "no"},
                               {"domain": "example.org", "zone_transfer": "no"}]}
        one_report = {"dns_findings": {"example.test": [{"Status": "PASS"}]}}
        values = rule_inputs.external_dns_inputs(records, one_report, EXPRESS)
        self.assertIsNone(values["issue_count"])
        self.assertIsNone(values["dmarc_missing"])
        result = scored("external.dns", values)
        self.assertIsNone(result.aggregate)
        self.assertIn("No DNS report is stored for 1 of the 2", result.explanations["score"])
        both = {"dns_findings": {"example.test": [{"Status": "PASS"}], "Example.ORG.": [{"Status": "PASS"}]}}
        values = rule_inputs.external_dns_inputs(records, both, EXPRESS)
        self.assertEqual((values["issue_count"], values["dmarc_missing"], values["zone_transfer"]), (0, False, False))
        self.assertEqual(scored("external.dns", values).aggregate, 1.0)
        # A finding on the domain that was read still counts.
        finding = dict(one_report, dns_issues=[{"domain": "example.test", "issues": [{"issue": "x"}]}])
        result = scored("external.dns", rule_inputs.external_dns_inputs(records, finding, EXPRESS))
        self.assertEqual(result.aggregate, 2.0)

    def test_endpoint_counts_from_some_domains_are_not_the_estate(self):
        partial = {"domains": [{"audited_computers": 100, "systems_ood": 0}, {"audited_computers": 300}]}
        result = scored("internal.endpoint", rule_inputs.internal_endpoint_inputs(partial, {}, TIER))
        self.assertIsNone(result.aggregate)
        self.assertIn("do not have both", result.explanations["score"])
        contradiction = {"domains": [{"audited_computers": 10, "systems_ood": 30}]}
        result = scored("internal.endpoint", rule_inputs.internal_endpoint_inputs(contradiction, {}, TIER))
        self.assertIsNone(result.aggregate)

    def test_snmp_and_sql_follow_from_what_was_found(self):
        none = rule_inputs.internal_snmp_inputs({"total_strings": 0}, {}, TIER)
        self.assertEqual(none, {"read_write": False, "systems": 0, "strings_found": 0})
        self.assertEqual(scored("internal.snmp", none).aggregate, 1.0)
        # Systems answered and nobody recorded whether any gave write access.
        open_question = rule_inputs.internal_snmp_inputs({"total_systems": 0, "total_strings": None}, {}, TIER)
        self.assertEqual(scored("internal.snmp", open_question).aggregate, 1.0)
        some = rule_inputs.internal_snmp_inputs({"total_systems": 4, "total_strings": 2}, {}, TIER)
        result = scored("internal.snmp", some)
        self.assertEqual(result.aggregate, 3.0)
        self.assertIn(COULD_BE_HIGHER, result.explanations["score"])

        no_listeners = rule_inputs.internal_sql_inputs({"listeners": 0}, {}, TIER)
        self.assertEqual(scored("internal.sql", no_listeners).aggregate, 1.0)
        listeners_only = rule_inputs.internal_sql_inputs({"listeners": 3}, {}, dict(COMPREHENSIVE))
        result = scored("internal.sql", listeners_only)
        # Listeners were found and nothing was recorded about them: a floor, said to be one.
        self.assertEqual(result.aggregate, 2.0)
        self.assertIn(COULD_BE_HIGHER, result.explanations["score"])

    def test_a_password_policy_is_met_only_when_every_setting_was_checked(self):
        policy = {"domain_name": "corp.example.test", "min_length": 14}
        values = rule_inputs.iam_password_inputs({"policies": [policy]}, {}, EXPRESS)
        self.assertIsNone(values["policy_meets_reference"])
        self.assertIsNone(scored("iam.password", values).aggregate)

    def test_cracking_counts_from_some_domains_are_not_a_rate(self):
        policies = [
            {"domain_name": "a.example.test", "enabled_accounts": 400, "passwords_cracked": 0,
             "admin_cracked": {"confirm": "no"}},
            {"domain_name": "b.example.test", "enabled_accounts": 400, "admin_cracked": {"confirm": "no"}},
        ]
        values = rule_inputs.iam_password_inputs({"policies": policies}, {}, COMPREHENSIVE)
        self.assertIsNone(values["cracked"])
        self.assertIsNone(values["cracked_pct"])
        self.assertIsNone(values["any_cracked"])

    def test_wireless_validation_not_recorded_is_not_no_rogue(self):
        area = {"open_count": 0, "psk_count": 2, "hidden_count": 0, "rogue_count": 1, "weak_psks": "no"}
        deep = rule_inputs.wireless_walkthru_inputs(area, {}, COMPREHENSIVE)
        self.assertIsNone(deep["rogue_confirmed"])
        result = scored("wireless.walkthru", deep)
        self.assertEqual(result.aggregate, 4.0)
        self.assertIn(COULD_BE_HIGHER, result.explanations["score"])
        clean = dict(area, rogue_count=0, psk_count=0)
        express = rule_inputs.wireless_walkthru_inputs(clean, {}, EXPRESS)
        self.assertEqual(scored("wireless.walkthru", express).aggregate, 1.0)
        # In scope with pre-shared key networks and no word on whether a key was recovered.
        waiting = rule_inputs.wireless_walkthru_inputs(dict(area, rogue_count=0), {}, COMPREHENSIVE)
        self.assertIsNone(scored("wireless.walkthru", waiting).aggregate)

    def test_database_benchmark_totals_need_every_instance(self):
        area = {"instances": [{"engine": "a", "pass": 90, "fail": 2}, {"engine": "b", "pass": 40}]}
        values = rule_inputs.db_benchmark_inputs(area, {}, TIER)
        self.assertIsNone(values if values is None else scored("internal.db_benchmark", values).aggregate)


class NotAssessedTotalsTests(EditorBase):
    """An option that is not assessed is left out of its area's total, in advisory and in pre-fill."""

    def test_a_partial_option_has_no_score_and_the_area_rests_on_the_others(self):
        OptionScoringMode.objects.create(area="external", option="osint", mode="prefill")
        self.post_json({"areas": {"osint": {"total_buckets": 0, "total_leaks": 0, "total_ips": 0}}})
        grade = self.grade("external", "osint")
        self.assertEqual((grade["score"], grade["computed_score"], grade["not_assessed"]), (None, None, ["score"]))
        self.assertIn("exposure counts", grade["explanations"]["score"])
        self.assertIsNone(self.grades("external").get("total"))
        # Completed, it is clean and counts.
        self.post_json({"areas": {"osint": {"total_cloud": 0, "total_hostnames": 0, "total_domains": 0,
                                            "breach_with_password": 0}}})
        grade = self.grade("external", "osint")
        self.assertEqual((grade["score"], grade["score_source"]), (1.0, "computed"))
        self.assertEqual(self.grades("external")["total"], 1.0)

    def test_the_advisory_note_carries_the_reason(self):
        self.post_json({"areas": {"osint": {"total_buckets": 0, "total_leaks": 0, "total_ips": 3}}})
        grade = self.grade("external", "osint")
        self.assertEqual((grade["score"], grade["computed_score"], grade["score_mode"]), (None, 2.0, "advisory"))
        self.assertIn("are not recorded", grade["explanations"]["score"])
        self.assertTrue(grade["details"]["notes"])


# ---------------------------------------------------------------------------
# CW-C01: where a score came from is the server's to say
# ---------------------------------------------------------------------------

FORGED = {
    "computed_score": 1.0,
    "risk": "Low",
    "score_mode": "prefill",
    "rule_version": "rules-99",
    "metric_scores": {"score": 1, "open_shares": 1},
    "not_assessed": [],
    "explanations": {"score": "IMPORTED-EXPLANATION"},
    "details": {"inputs": {"high": 0}, "note": "IMPORTED-DETAIL"},
    "score_override_note": "IMPORTED-REASON",
    "score_override_by": "the-ciso",
    "score_override_at": "1999-01-01T00:00:00",
    "score_override_history": [{"subject": "option", "action": "set", "by": "the-ciso", "note": "IMPORTED-REASON"}],
    "score_typed_by": "the-ciso",
    "score_typed_at": "1999-01-01T00:00:00",
    "score_typed_via": "IMPORTED-VIA",
    OUT_OF_SCOPE_KEY: {"score": 1.0, "score_source": "override", "score_override_note": "IMPORTED-REASON",
                       "score_override_by": "the-ciso"},
}
CLAIMS = ("typed", "computed", "override", None, "", "analyst", "TYPED", 7)
FORGED_WORDS = ("IMPORTED", "the-ciso", "1999-01-01", "rules-99")


def forged(score, source):
    entry = dict(json.loads(json.dumps(FORGED)), score=score)
    if source is not None:
        entry["score_source"] = source
    return entry


class ImportedGradeTests(SimpleTestCase):
    def test_nothing_of_a_file_is_kept_for_a_prefill_option(self):
        for source in CLAIMS:
            with self.subTest(source=source):
                self.assertEqual(imported_grade(forged(1.0, source), "prefill"), {})

    def test_only_a_typed_score_is_kept_for_an_advisory_option(self):
        for source in ("typed", None, ""):
            with self.subTest(source=source):
                kept = imported_grade(forged(2.0, source), "advisory", None, "2026-12-18T10:00:00+00:00")
                self.assertEqual(kept, {"score": 2.0, "score_source": "typed", "score_typed_via": "import",
                                        "score_typed_at": "2026-12-18T10:00:00+00:00"})
        for source in ("computed", "override", "analyst", "TYPED", 7):
            with self.subTest(source=source):
                self.assertEqual(imported_grade(forged(2.0, source), "advisory"), {})

    def test_a_score_that_is_not_on_the_scale_is_not_kept(self):
        for score in (0, 7, 99, -1, "Infinity", "NaN", "1e309", "x", None, True, [3]):
            with self.subTest(score=score):
                self.assertEqual(imported_grade({"score": score, "score_source": "typed"}, "advisory"), {})

    def test_what_is_not_a_grade_entry_is_dropped(self):
        for entry in (None, 3, "3", [3], True):
            self.assertEqual(imported_grade(entry, "advisory"), {})


class ImportProvenanceTests(EditorBase):
    """A workbook imported by a project editor, into a code scorer and a rule scorer."""

    def setUp(self):
        super().setUp()
        add_rules()
        self.enter = registered(standin(), rule_option())
        self.enter.__enter__()
        self.addCleanup(self.enter.__exit__, None, None, None)
        # Evidence: the code scorer computes 5 from its upload, the rule scorer 5 from its typed counts.
        data = {"option_upload": csv_file("Host,Share,Note\nfs1,Data,open\n"), "option": "internal.shares",
                "upload_key": "inventory"}
        self.assertEqual(self.client_auth.post(self.url, data).status_code, 200)
        self.post_json({"areas": {"rulestand": {"high": 2}}})
        self.addCleanup(self.remove_workbook_file)

    def remove_workbook_file(self):
        project = self.stored()
        if project.workbook_file and project.workbook_file.storage.exists(project.workbook_file.name):
            project.workbook_file.storage.delete(project.workbook_file.name)

    def prefill(self):
        OptionScoringMode.objects.create(area="external", option="osint", mode="prefill")

    def claim(self, source, score=1.0):
        workbook = json.loads(json.dumps(self.stored().workbook_data))
        grades = workbook["external_internal_grades"]
        grades["internal"]["shares"] = forged(score, source)
        grades["external"]["osint"] = forged(score, source)
        response = self.import_workbook(workbook)
        self.assertIn("Workbook uploaded successfully", self.messages(response))
        return self.stored()

    def assert_nothing_forged(self, project):
        for field in ("workbook_data", "data_artifacts", "data_responses", "cap", "risks"):
            text = json.dumps(getattr(project, field), default=str)
            for word in FORGED_WORDS:
                self.assertNotIn(word, text, field)

    def test_the_setup_computes_what_the_tests_expect(self):
        self.assertEqual(self.grade("internal", "shares")["score"], 5.0)
        self.assertEqual(self.grade("external", "osint")["computed_score"], 5.0)
        self.assertFalse(self.editor.is_staff)
        self.assertNotEqual(getattr(self.editor, "role", ""), "manager")

    def test_no_claim_moves_a_prefill_score(self):
        self.prefill()
        for source in CLAIMS:
            with self.subTest(source=source):
                project = self.claim(source)
                for area, option in (("internal", "shares"), ("external", "osint")):
                    grade = self.grade(area, option)
                    self.assertEqual((grade["score"], grade["computed_score"], grade["score_source"]),
                                     (5.0, 5.0, "computed"))
                    self.assertEqual(grade["risk"], "High")
                    self.assertNotIn(OUT_OF_SCOPE_KEY, grade)
                    self.assertNotIn("score_override_history", grade)
                    self.assertNotIn("score_typed_by", grade)
                self.assert_nothing_forged(project)
                self.assertEqual(self.grades("external")["total"], 5.0)
                self.assertEqual(project.workbook_data["report_card"]["external"], "High")
                self.assertEqual(unattributed_scores(project), [])

    def test_an_advisory_option_takes_a_typed_score_and_nothing_else(self):
        for source, kept in (("typed", True), (None, True), ("", True), ("computed", False), ("override", False),
                             ("analyst", False)):
            with self.subTest(source=source):
                project = self.claim(source, score=2.0)
                grade = self.grade("external", "osint")
                self.assertEqual(grade["computed_score"], 5.0)
                self.assertEqual(grade["score_mode"], "advisory")
                if kept:
                    self.assertEqual((grade["score"], grade["score_source"]), (2.0, "typed"))
                    # Recorded as brought in by this import, by the person who imported it.
                    self.assertEqual((grade["score_typed_via"], grade["score_typed_by"]),
                                     ("import", self.editor.username))
                    self.assertTrue(grade["score_typed_at"].startswith("20"))
                else:
                    self.assertIsNone(grade["score"])
                    self.assertNotIn("score_typed_by", grade)
                self.assertNotIn("score_override_note", grade)
                self.assertNotIn("score_override_history", grade)
                # The code scorer still pre-fills: nothing of the file reaches it.
                self.assertEqual((self.grade("internal", "shares")["score"],
                                  self.grade("internal", "shares")["score_source"]), (5.0, "computed"))
                self.assert_nothing_forged(project)

    def test_an_import_resets_an_override_made_in_the_project(self):
        self.prefill()
        change = {"scores": {"external": {"osint": 3.0}}, "score_overrides": {"external": ["osint"]},
                  "score_override_notes": {"external": {"osint": "Lab network"}}}
        self.post_json(change)
        self.assertEqual(self.grade("external", "osint")["score_source"], "override")
        workbook = json.loads(json.dumps(self.stored().workbook_data))
        self.import_workbook(workbook)
        grade = self.grade("external", "osint")
        self.assertEqual((grade["score"], grade["score_source"]), (5.0, "computed"))
        self.assertNotIn("score_override_note", grade)

    def test_a_metric_override_in_a_file_is_not_taken(self):
        workbook = json.loads(json.dumps(self.stored().workbook_data))
        workbook["standin"].update({"open_shares_score_override": 1, "open_shares_score_override_note": "IMPORTED",
                                    "open_shares_score_override_by": "the-ciso"})
        self.import_workbook(workbook)
        project = self.stored()
        self.assertEqual(self.grade("internal", "shares")["metric_scores"]["open_shares"], 5)
        self.assert_nothing_forged(project)

    def test_a_tier_project_import_is_as_it_was(self):
        tier = ProjectFactory()
        ProjectAssignmentFactory(project=tier, operator=self.editor)
        workbook = {"external_internal_grades": {"internal": {"sql": {"score": 4.0, "risk": "Medium"}}}}
        upload = SimpleUploadedFile("workbook.json", json.dumps(workbook).encode(), content_type="application/json")
        url = reverse("rolodex:project_workbook", kwargs={"pk": tier.pk})
        self.assertEqual(self.client_auth.post(url, {"workbook_file": upload}).status_code, 302)
        tier = Project.objects.get(pk=tier.pk)
        self.assertEqual(tier.workbook_data["external_internal_grades"]["internal"]["sql"]["score"], 4.0)
        if tier.workbook_file:
            tier.workbook_file.storage.delete(tier.workbook_file.name)


class ModeSequenceTests(EditorBase):
    """Changes of mode through the real endpoints: a computed score is never left as a typed one."""

    def setUp(self):
        super().setUp()
        add_rules()
        self.enter = registered(rule_option())
        self.enter.__enter__()
        self.addCleanup(self.enter.__exit__, None, None, None)

    def mode(self, value):
        OptionScoringMode.objects.update_or_create(area="external", option="osint", defaults={"mode": value})

    def type_values(self, **values):
        self.post_json({"areas": {"rulestand": values}})

    def grade(self, area="external", option="osint"):
        return super().grade(area, option)

    def test_prefill_one_then_advisory_with_no_edit_then_prefill_five(self):
        self.mode("prefill")
        self.type_values(high=0, medium=0)
        grade = self.grade()
        self.assertEqual((grade["score"], grade["score_source"]), (1.0, "computed"))
        self.assertEqual(self.grades("external")["total"], 1.0)

        self.mode("advisory")
        # A rebuild with no score edit. The page posts every score box back as it was.
        self.post_json({"scores": {"external": {"osint": 1.0}}})
        grade = self.grade()
        self.assertIsNone(grade["score"])
        self.assertIsNone(grade["risk"])
        self.assertEqual(grade["computed_score"], 1.0)
        self.assertNotIn("score_typed_by", grade)
        self.assertIsNone(self.grades("external").get("total"))
        project = self.stored()
        self.assertFalse(project.workbook_data["report_card"].get("external"))
        self.assertEqual(unattributed_scores(project), [])

        self.mode("prefill")
        self.type_values(high=2)
        grade = self.grade()
        self.assertEqual((grade["score"], grade["score_source"], grade["risk"]), (5.0, "computed", "High"))
        self.assertEqual(self.grades("external")["total"], 5.0)

    def test_evidence_that_goes_away_leaves_no_stale_score(self):
        self.mode("prefill")
        self.type_values(high=0, medium=0)
        self.mode("advisory")
        self.type_values(high=0, medium=0)
        self.mode("prefill")
        self.type_values(high=None, medium=None)
        grade = self.grade()
        self.assertEqual((grade["score"], grade["computed_score"], grade["score_source"]), (None, None, "computed"))
        self.assertIsNone(self.grades("external").get("total"))

    def test_a_score_an_analyst_typed_is_recorded_as_theirs_and_survives_the_modes(self):
        self.type_values(high=2)
        self.post_json({"scores": {"external": {"osint": 2.0}}})
        grade = self.grade()
        self.assertEqual((grade["score"], grade["score_source"], grade["score_typed_by"]),
                         (2.0, "typed", self.editor.username))
        typed_at = grade["score_typed_at"]
        self.assertTrue(typed_at)
        # Posted back unchanged: not typed again.
        self.post_json({"scores": {"external": {"osint": 2.0}}})
        self.assertEqual(self.grade()["score_typed_at"], typed_at)

        self.mode("prefill")
        self.type_values(high=3)
        grade = self.grade()
        self.assertEqual((grade["score"], grade["score_source"], grade["computed_score"]), (2.0, "typed", 5.0))
        self.assertEqual(grade["score_typed_by"], self.editor.username)
        self.assertEqual(self.grades("external")["total"], 2.0)
        # Use computed hands it over, and the record of who typed goes with the typed score.
        self.post_json({"scores": {"external": {"osint": 2.0}}, "score_resets": {"external": ["osint"]}})
        grade = self.grade()
        self.assertEqual((grade["score"], grade["score_source"]), (5.0, "computed"))
        self.assertNotIn("score_typed_by", grade)

    def test_clearing_a_typed_score_leaves_no_typist(self):
        self.type_values(high=2)
        self.post_json({"scores": {"external": {"osint": 2.0}}})
        self.post_json({"scores": {"external": {"osint": None}}})
        grade = self.grade()
        self.assertIsNone(grade["score"])
        self.assertNotIn("score_typed_by", grade)

    def test_an_override_keeps_its_audit_trail_through_a_change_of_mode(self):
        self.mode("prefill")
        self.type_values(high=2)
        change = {"scores": {"external": {"osint": 3.0}}, "score_overrides": {"external": ["osint"]}}
        # Still needs a reason.
        self.post_json(change, status=400)
        change["score_override_notes"] = {"external": {"osint": "Findings are on a lab network"}}
        self.post_json(change)
        before = self.grade()
        self.assertEqual((before["score"], before["score_source"], before["score_override_by"]),
                         (3.0, "override", self.editor.username))
        self.assertEqual(len(before["score_override_history"]), 1)

        self.mode("advisory")
        self.type_values(high=2)
        during = self.grade()
        self.assertEqual((during["score"], during["score_source"], during["score_override_note"],
                          during["score_override_by"], during["score_override_at"]),
                         (3.0, "override", "Findings are on a lab network", self.editor.username,
                          before["score_override_at"]))
        self.assertEqual(during["score_override_history"], before["score_override_history"])

        self.mode("prefill")
        self.type_values(high=2)
        after = self.grade()
        self.assertEqual((after["score"], after["score_source"], after["score_override_note"]),
                         (3.0, "override", "Findings are on a lab network"))
        self.assertEqual(after["score_override_history"], before["score_override_history"])

    def test_typing_over_an_override_in_advisory_is_recorded_and_keeps_the_history(self):
        self.mode("prefill")
        self.type_values(high=2)
        self.post_json({"scores": {"external": {"osint": 3.0}}, "score_overrides": {"external": ["osint"]},
                        "score_override_notes": {"external": {"osint": "Lab network"}}})
        self.mode("advisory")
        self.post_json({"scores": {"external": {"osint": 4.0}}})
        grade = self.grade()
        self.assertEqual((grade["score"], grade["score_source"], grade["score_typed_by"]),
                         (4.0, "typed", self.editor.username))
        self.assertNotIn("score_override_note", grade)
        history = grade["score_override_history"]
        self.assertEqual([entry["action"] for entry in history], ["set", "typed"])
        self.assertEqual((history[1]["from"], history[1]["to"], history[1]["by"]), (3.0, 4.0, self.editor.username))


class ScopeRoundTripTests(EditorBase):
    """An analyst's score on an option that leaves the scope is set aside, and returns as what it was."""

    REMOVE = {"fw-rules": {"state": "removed", "reason": "Client asked"}}

    def rescope(self, adjustments):
        project = self.stored()
        apply_scope(project, {"form": answers_for("Hybrid", "comprehensive"), "adjustments": adjustments})
        project.save()
        project.rebuild_data_artifacts()

    def test_a_typed_score_goes_and_comes_back_typed(self):
        self.assertTrue(self.stored().scoping["firewall"]["rules"])
        self.post_json({"scores": {"firewall": {"rules": 4.0}}})
        grade = self.grade("firewall", "rules")
        self.assertEqual((grade["score"], grade["score_source"], grade["score_typed_by"]),
                         (4.0, "typed", self.editor.username))
        self.assertEqual(self.grades("firewall")["total"], 4.0)

        self.rescope(self.REMOVE)
        self.assertFalse(self.stored().scoping["firewall"].get("rules"))
        retired = self.grade("firewall", "rules")
        self.assertEqual((retired["score"], retired["risk"], retired["computed_score"]), (None, None, None))
        self.assertEqual(retired[OUT_OF_SCOPE_KEY]["score"], 4.0)
        self.assertEqual(retired[OUT_OF_SCOPE_KEY]["score_source"], "typed")
        # Nothing current reads it: no total, no report card grade, not in the calibration.
        project = self.stored()
        self.assertIsNone(self.grades("firewall").get("total"))
        self.assertFalse(project.workbook_data["report_card"].get("firewall"))
        rows = calibration.compare_project(project, calibration.scored_definitions(["firewall.rules"]))
        self.assertEqual((rows[0]["in_scope"], rows[0]["typed"], rows[0]["eligible"], rows[0]["excluded"]),
                         (False, None, False, calibration.EXCLUDED_OUT_OF_SCOPE))
        # A score posted for it while it is out of scope sets nothing.
        self.post_json({"scores": {"firewall": {"rules": 1.0}}})
        self.assertIsNone(self.grade("firewall", "rules")["score"])
        self.assertEqual(self.grade("firewall", "rules")[OUT_OF_SCOPE_KEY]["score"], 4.0)

        self.rescope({})
        back = self.grade("firewall", "rules")
        self.assertEqual((back["score"], back["score_source"], back["score_typed_by"]),
                         (4.0, "typed", self.editor.username))
        self.assertNotIn(OUT_OF_SCOPE_KEY, back)
        self.assertEqual(self.grades("firewall")["total"], 4.0)

    def test_it_comes_back_typed_when_the_option_has_since_become_prefill(self):
        self.post_json({"scores": {"firewall": {"rules": 4.0}}})
        self.rescope(self.REMOVE)
        OptionScoringMode.objects.create(area="firewall", option="rules", mode="prefill")
        self.rescope({})
        back = self.grade("firewall", "rules")
        self.assertEqual((back["score"], back["score_source"], back["score_mode"]), (4.0, "typed", "prefill"))


class ProvenanceReviewTests(EditorBase):
    """The read-only list of typed scores nobody is recorded as having typed."""

    def test_a_score_marked_typed_with_no_typist_is_listed_and_nothing_is_changed(self):
        self.post_json({"scores": {"firewall": {"rules": 4.0}}})
        project = self.stored()
        self.assertEqual(unattributed_scores(project), [])
        workbook = json.loads(json.dumps(project.workbook_data))
        # As a score left by the old import or the old change of mode would be stored.
        workbook["external_internal_grades"]["firewall"]["os"] = {
            "score": 1.0, "risk": "Low", "score_source": "typed", "computed_score": 6.0,
        }
        Project.objects.filter(pk=project.pk).update(workbook_data=workbook)
        project = self.stored()
        before = json.dumps(project.workbook_data, sort_keys=True)
        rows = unattributed_scores(project)
        self.assertEqual([(row["option"], row["score"], row["computed"]) for row in rows],
                         [("firewall.os", 1.0, 6.0)])
        self.assertIn("differs from the computed score", rows[0]["reason"])
        out = io.StringIO()
        call_command("review_score_provenance", "--project-id", str(project.pk), stdout=out)
        self.assertIn("firewall.os", out.getvalue())
        self.assertIn("1 score(s) to review", out.getvalue())
        self.assertNotIn("firewall.rules", out.getvalue())
        self.assertEqual(json.dumps(self.stored().workbook_data, sort_keys=True), before)

    def test_a_tier_project_is_not_listed(self):
        self.assertEqual(unattributed_scores(ProjectFactory()), [])


# ---------------------------------------------------------------------------
# CW-C06: the AD action plan and the score read one measurement
# ---------------------------------------------------------------------------

PERCENT_METRICS = [(metric, key) for metric, key, _label in AD_HYGIENE_METRICS
                   if AD_THRESHOLD_DEFAULTS[key]["threshold_type"] == "percent_of_enabled"]
ABSOLUTE_METRICS = [(metric, key) for metric, key, _label in AD_HYGIENE_METRICS
                    if AD_THRESHOLD_DEFAULTS[key]["threshold_type"] == "absolute"]


def past(metric, key, **domain):
    return past_threshold(metric, domain, threshold_entry(None, key))[0]


class PastThresholdTests(SimpleTestCase):
    def test_the_lists_cover_every_metric(self):
        self.assertEqual(len(PERCENT_METRICS) + len(ABSOLUTE_METRICS) + 2, len(AD_HYGIENE_METRICS))
        self.assertTrue(PERCENT_METRICS)
        self.assertTrue(ABSOLUTE_METRICS)

    def test_a_share_of_enabled_accounts_needs_the_enabled_accounts(self):
        for metric, key in PERCENT_METRICS:
            limit = AD_THRESHOLD_DEFAULTS[key]["value"]
            at = int(round(1000 * limit))
            with self.subTest(metric=metric):
                # The review's case: a count and no denominator is not "past the threshold".
                self.assertIsNone(past(metric, key, **{metric: 2}))
                for enabled in (None, "", 0, "x", "Infinity", -5, 0.5, True):
                    self.assertIsNone(past(metric, key, **{metric: 2, "enabled_accounts": enabled}))
                # No count, or a count that is not one.
                for count in (None, "", "x", "Infinity", -1, 0.9):
                    self.assertIsNone(past(metric, key, **{metric: count, "enabled_accounts": 1000}))
                # Measured: zero, under, exactly at, and over.
                self.assertIs(past(metric, key, **{metric: 0, "enabled_accounts": 1000}), False)
                self.assertIs(past(metric, key, **{metric: 1, "enabled_accounts": 100000}), False)
                self.assertIs(past(metric, key, **{metric: at, "enabled_accounts": 1000}), False)
                self.assertIs(past(metric, key, **{metric: at + 1, "enabled_accounts": 1000}), True)
                # More enabled accounts than accounts: neither figure is used.
                self.assertIsNone(past(metric, key, **{metric: at + 1, "enabled_accounts": 1000,
                                                       "total_accounts": 900}))

    def test_an_absolute_count_needs_only_the_count(self):
        for metric, key in ABSOLUTE_METRICS:
            limit = int(AD_THRESHOLD_DEFAULTS[key]["value"])
            with self.subTest(metric=metric):
                self.assertIs(past(metric, key, **{metric: limit}), False)
                self.assertIs(past(metric, key, **{metric: limit + 1}), True)
                self.assertIs(past(metric, key, **{metric: 0}), False)
                for count in (None, "", "x", "Infinity", "1e309", -1, 2.5, True):
                    self.assertIsNone(past(metric, key, **{metric: count}))

    def test_disabled_accounts_need_both_totals(self):
        metric, key = "disabled_accounts", "min_enabled_ratio"
        # The review's case: a total and no enabled count is not "0% enabled".
        self.assertIsNone(past(metric, key, total_accounts=100))
        self.assertIsNone(past(metric, key, enabled_accounts=100))
        self.assertIsNone(past(metric, key, total_accounts=0, enabled_accounts=0))
        self.assertIsNone(past(metric, key, total_accounts="x", enabled_accounts=10))
        self.assertIsNone(past(metric, key, total_accounts=100, enabled_accounts=120))
        self.assertIs(past(metric, key, total_accounts=100, enabled_accounts=100), False)
        # 75% enabled is the threshold: exactly there is not past it.
        self.assertIs(past(metric, key, total_accounts=100, enabled_accounts=75), False)
        self.assertIs(past(metric, key, total_accounts=100, enabled_accounts=74), True)
        # Measured: no account is enabled at all.
        self.assertIs(past(metric, key, total_accounts=100, enabled_accounts=0), True)

    def test_other_minimum_ratios_are_exact_at_the_threshold(self):
        for limit in (0.9, 0.7, 0.6, 0.55, 0.3, 0.1):
            threshold = dict(threshold_entry(None, "min_enabled_ratio"), value=limit)
            enabled = int(round(1000 * limit))
            with self.subTest(limit=limit):
                at = past_threshold("disabled_accounts", {"total_accounts": 1000, "enabled_accounts": enabled},
                                    threshold)[0]
                under = past_threshold("disabled_accounts",
                                       {"total_accounts": 1000, "enabled_accounts": enabled - 1}, threshold)[0]
                self.assertEqual((at, under), (False, True))

    def test_the_functional_level(self):
        metric, key = "functionality_level", "functional_level_min"
        self.assertIs(past(metric, key, functionality_level="Windows2016Domain"), False)
        self.assertIs(past(metric, key, functionality_level="Windows2012R2Domain"), True)
        self.assertIs(past(metric, key, functionality_level="Windows2025Domain"), False)
        for text in (None, "", "Windows", "2012 or 2016"):
            self.assertIsNone(past(metric, key, functionality_level=text))

    def test_past_the_threshold_is_exactly_out_of_the_first_band(self):
        # The action plan and the score cannot disagree: an entry is raised
        # when, and only when, the metric scores above its first band.
        domains = [
            {"enabled_accounts": 1000, "total_accounts": 1200, "functionality_level": "Windows2016Domain"},
            {"enabled_accounts": 800, "total_accounts": 1200, "functionality_level": "Windows2008Domain"},
            {"enabled_accounts": 40, "total_accounts": 41, "functionality_level": "Windows2012R2Domain"},
        ]
        for domain in domains:
            for metric, key, _label in AD_HYGIENE_METRICS:
                threshold = threshold_entry(None, key)
                for count in (0, 1, 2, 3, 5, 9, 20, 50, 51, 99, 100, 101, 250, 600):
                    entry = dict(domain, **({} if metric in ("functionality_level", "disabled_accounts")
                                            else {metric: count}))
                    value, _shown = metric_value(metric, entry, threshold["threshold_type"])
                    score = score_metric(value, threshold["bands"], threshold["threshold_type"])
                    result, _measured = past_threshold(metric, entry, threshold)
                    with self.subTest(metric=metric, count=count, enabled=domain["enabled_accounts"]):
                        self.assertEqual(result, None if score is None else score > 1)


def cap_issues(project, domain):
    return set(((project.cap.get("ad") or {}).get("ad_cap_map") or {}).get(domain, {}))


class AdActionPlanTests(TestCase):
    """The rebuild's action plan, on a tier project and on one scoped by the CA model."""

    ISSUES = {key: AD_THRESHOLD_DEFAULTS[key]["issue"] for _metric, key, _label in AD_HYGIENE_METRICS}

    def rebuilt(self, project, domains):
        workbook = dict(project.workbook_data or {})
        workbook["ad"] = {"domains": domains}
        Project.objects.filter(pk=project.pk).update(workbook_data=workbook)
        project = Project.objects.get(pk=project.pk)
        project.rebuild_data_artifacts()
        return Project.objects.get(pk=project.pk)

    def projects(self):
        return (("tier", ProjectFactory()), ("ca", ca_project()))

    def test_a_count_with_no_denominator_raises_nothing(self):
        for label, project in self.projects():
            with self.subTest(model=label):
                project = self.rebuilt(project, [
                    {"domain": "missing.example.test", "generic_accounts": 2, "exp_passwords": 9,
                     "inactive_accounts": 40, "total_accounts": 100},
                    {"domain": "zero.example.test", "generic_accounts": 2, "enabled_accounts": 0,
                     "total_accounts": 0},
                    {"domain": "words.example.test", "generic_accounts": 2, "enabled_accounts": "many",
                     "total_accounts": "Infinity"},
                    {"domain": "upside.example.test", "generic_accounts": 90, "enabled_accounts": 120,
                     "total_accounts": 100},
                ])
                for domain in ("missing.example.test", "zero.example.test", "words.example.test",
                               "upside.example.test"):
                    self.assertEqual(cap_issues(project, domain), set(), domain)

    def test_a_measured_metric_past_its_threshold_is_raised(self):
        for label, project in self.projects():
            with self.subTest(model=label):
                project = self.rebuilt(project, [
                    {"domain": "over.example.test", "enabled_accounts": 700, "total_accounts": 1000,
                     "generic_accounts": 400, "domain_admins": 12, "functionality_level": "Windows2008Domain"},
                    {"domain": "fine.example.test", "enabled_accounts": 900, "total_accounts": 1000,
                     "generic_accounts": 1, "domain_admins": 2, "ent_admins": 0, "exp_passwords": 0,
                     "passwords_never_exp": 0, "old_passwords": 0, "inactive_accounts": 0, "generic_logins": 0,
                     "functionality_level": "Windows2016Domain"},
                ])
                over = cap_issues(project, "over.example.test")
                for key in ("generic_accounts_pct", "domain_admin_absolute", "functional_level_min",
                            "min_enabled_ratio"):
                    self.assertIn(self.ISSUES[key], over)
                # Not recorded for this domain, so not raised.
                self.assertNotIn(self.ISSUES["exp_passwords_pct"], over)
                self.assertEqual(cap_issues(project, "fine.example.test"), set())

    def test_exactly_at_the_threshold_raises_nothing_and_one_more_does(self):
        key = "generic_accounts_pct"
        at = int(round(1000 * AD_THRESHOLD_DEFAULTS[key]["value"]))
        for label, project in self.projects():
            with self.subTest(model=label):
                project = self.rebuilt(project, [
                    {"domain": "at.example.test", "enabled_accounts": 1000, "total_accounts": 1000,
                     "generic_accounts": at},
                    {"domain": "over.example.test", "enabled_accounts": 1000, "total_accounts": 1000,
                     "generic_accounts": at + 1},
                ])
                self.assertNotIn(self.ISSUES[key], cap_issues(project, "at.example.test"))
                self.assertIn(self.ISSUES[key], cap_issues(project, "over.example.test"))

    def test_clearing_a_measured_value_takes_its_entry_away(self):
        project = ca_project()
        domain = {"domain": "corp.example.test", "enabled_accounts": 1000, "total_accounts": 1000,
                  "generic_accounts": 900}
        project = self.rebuilt(project, [domain])
        self.assertIn(self.ISSUES["generic_accounts_pct"], cap_issues(project, "corp.example.test"))
        project = self.rebuilt(project, [dict(domain, enabled_accounts=None)])
        self.assertEqual(cap_issues(project, "corp.example.test"), set())
        project = self.rebuilt(project, [dict(domain, generic_accounts=None)])
        self.assertEqual(cap_issues(project, "corp.example.test"), set())

    def test_the_score_and_the_action_plan_agree_on_a_ca_project(self):
        project = self.rebuilt(ca_project(), [
            {"domain": "corp.example.test", "enabled_accounts": 1000, "total_accounts": 1000,
             "generic_accounts": 900, "exp_passwords": 3},
            {"domain": "blank.example.test", "generic_accounts": 900, "exp_passwords": 3},
        ])
        grade = project.workbook_data["external_internal_grades"]["iam"]["ad"]
        domains = grade["details"]["domains"]
        self.assertGreater(domains["corp.example.test"]["metric_scores"]["generic_accounts"], 1)
        self.assertIn(self.ISSUES["generic_accounts_pct"], cap_issues(project, "corp.example.test"))
        self.assertIsNone(domains["blank.example.test"]["metric_scores"]["generic_accounts"])
        self.assertEqual(cap_issues(project, "blank.example.test"), set())


class HygieneVersionTests(SimpleTestCase):
    """CW-C04: a hygiene score names the settings it was worked out with, and can be worked out again."""

    DOMAIN = {"domain": "corp.example.test", "enabled_accounts": 1000, "total_accounts": 1100, "domain_admins": 12,
              "ent_admins": 1, "generic_accounts": 80, "functionality_level": "Windows2012R2Domain"}

    def test_the_version_follows_every_setting(self):
        base = settings_version(None)
        self.assertEqual(base, settings_version({}))
        self.assertTrue(base.startswith("code-2."))
        default = AD_THRESHOLD_DEFAULTS["domain_admin_absolute"]
        for change in (
            {"weight": 0.5},
            {"value": 4, "bands": [[4, 1], [6, 3], [None, 6]]},
            {"bands": [[2, 1], [4, 2], [6, 3], [9, 4], [19, 6], [None, 6]]},
        ):
            with self.subTest(change=change):
                changed = {"domain_admin_absolute": dict(default, **change)}
                self.assertNotEqual(settings_version(changed), base)
        # The same settings written another way are the same settings.
        same = {"domain_admin_absolute": dict(default, value=Decimal("2"), weight="0.21")}
        self.assertEqual(settings_version(same), base)
        # A label is not a setting the score depends on.
        self.assertEqual(settings_version({"domain_admin_absolute": dict(default, label="Renamed")}), base)

    def test_a_stored_score_can_be_worked_out_again_after_the_settings_change(self):
        earlier = {"domain_admin_absolute": dict(AD_THRESHOLD_DEFAULTS["domain_admin_absolute"], weight=0.6,
                                                 bands=[[2, 1], [4, 2], [6, 3], [9, 4], [19, 6], [None, 6]])}
        definition = registry.get_definition("iam", "ad")
        then = definition.score({"domains": [self.DOMAIN]}, {}, {"ad_threshold_map": earlier})
        self.assertEqual(then.extra["rule_version"], settings_version(earlier))
        self.assertEqual(then.extra["settings"], settings_snapshot(earlier))
        # The settings are changed back to the defaults: today's score differs.
        now = definition.score({"domains": [self.DOMAIN]}, {}, {"ad_threshold_map": {}})
        self.assertNotEqual(now.aggregate, then.aggregate)
        self.assertNotEqual(now.extra["rule_version"], then.extra["rule_version"])
        # From the copy kept with the earlier score, the earlier score again.
        restored = threshold_map_from_snapshot(json.loads(json.dumps(then.extra["settings"])))
        again = score_ad_hygiene([self.DOMAIN], restored)
        self.assertEqual(again["aggregate"], then.aggregate)
        self.assertEqual(again["metric_scores"], then.metric_scores)
        self.assertEqual(settings_version(restored), then.extra["rule_version"])


# ---------------------------------------------------------------------------
# CW-01: a weight of 0 does not move a total, and does not stand in for one
# ---------------------------------------------------------------------------


def mean(scores, weights, exponent=1):
    result = weighted_power_mean(
        {key: None if value is None else Decimal(str(value)) for key, value in scores.items()},
        {key: Decimal(str(value)) for key, value in weights.items()},
        exponent,
    )
    return None if result is None else float(result)


class ZeroWeightTests(SimpleTestCase):
    def test_the_reviews_case_has_no_total(self):
        for score in (1, 6, 3.5):
            with self.subTest(score=score):
                self.assertIsNone(mean({"os": None, "configuration": score}, {"os": 1, "configuration": 0}))
                # The weighted option not in the scores at all is the same thing.
                self.assertIsNone(mean({"configuration": score}, {"os": 1, "configuration": 0}))

    def test_a_zero_weight_score_does_not_move_a_weighted_one(self):
        for other in (1, 6):
            self.assertEqual(mean({"os": 4, "configuration": other}, {"os": 1, "configuration": 0}), 4.0)
            self.assertEqual(mean({"os": 4, "configuration": other}, {"os": 1, "configuration": 0}, 3), 4.0)

    def test_weighted_scores_are_renormalised_over_those_assessed(self):
        weights = {"a": 0.5, "b": 0.3, "c": 0.2, "z": 0}
        self.assertEqual(mean({"a": 2, "b": 4, "c": None, "z": 6}, weights), 2.8)   # (0.5*2 + 0.3*4) / 0.8
        self.assertEqual(mean({"a": None, "b": 4, "c": 2, "z": 1}, weights), 3.2)   # (0.3*4 + 0.2*2) / 0.5
        self.assertEqual(mean({"a": 2, "b": 4, "c": 6, "z": None}, weights), 3.4)

    def test_all_weights_zero_is_equal_shares(self):
        self.assertEqual(mean({"a": 2, "b": 4}, {"a": 0, "b": 0}), 3.0)
        self.assertEqual(mean({"a": 2, "b": None}, {"a": 0, "b": 0}), 2.0)
        self.assertEqual(mean({"a": 2, "b": 4}, {}), 3.0)

    def test_nothing_scored_is_nothing(self):
        self.assertIsNone(mean({"a": None}, {"a": 1}))
        self.assertIsNone(mean({}, {"a": 1}))

    def test_a_weight_that_is_not_a_number_counts_for_nothing(self):
        result = weighted_power_mean({"a": Decimal("2"), "b": Decimal("6")}, {"a": "x", "b": float("nan")}, 1)
        self.assertEqual(float(result), 4.0)
        result = weighted_power_mean({"a": Decimal("2"), "b": Decimal("6")}, {"a": 1, "b": float("inf")}, 1)
        self.assertEqual(float(result), 2.0)

    def test_hygiene_metrics_set_to_zero_weight_do_not_decide_a_domain(self):
        thresholds = {}
        for metric, key, _label in AD_HYGIENE_METRICS:
            thresholds[key] = dict(AD_THRESHOLD_DEFAULTS[key], weight=0 if metric == "generic_accounts" else 1)
        only_unweighted = {"domain": "corp.example.test", "enabled_accounts": 1000, "generic_accounts": 900}
        result = score_ad_hygiene_domain(only_unweighted, thresholds)
        self.assertGreater(result["metric_scores"]["generic_accounts"], 1)
        self.assertIsNone(result["aggregate"])
        self.assertTrue(result["unweighted_only"])
        # With a weighted metric scored, the zero-weight one changes nothing.
        with_weighted = dict(only_unweighted, domain_admins=2)
        self.assertEqual(score_ad_hygiene_domain(with_weighted, thresholds)["aggregate"], 1.0)
        # Every weight zero: the documented equal shares.
        zero = {key: dict(entry, weight=0) for key, entry in thresholds.items()}
        self.assertIsNotNone(score_ad_hygiene_domain(with_weighted, zero)["aggregate"])


class ZeroWeightProjectTests(EditorBase):
    """The same through a project: the stored total, the report card and the warning."""

    def test_an_explicit_zero_weight_option_alone_gives_no_area_total(self):
        project = self.stored()
        weights = {area: dict(options) for area, options in project.scoping_weights.items()}
        selected = [option for option, weight in weights["firewall"].items()]
        self.assertGreaterEqual(len(selected), 2)
        zero, other = selected[0], selected[1]
        forced = dict(weights, firewall=dict({option: Decimal("0.5") for option in selected}, **{zero: Decimal("0")}))
        with mock.patch.object(Project, "scoping_weights", new_callable=mock.PropertyMock, return_value=forced):
            for score in (1.0, 6.0):
                with self.subTest(score=score):
                    self.post_json({"scores": {"firewall": {zero: score, other: None}}})
                    self.assertIsNone(self.grades("firewall").get("total"))
                    self.assertFalse(self.stored().workbook_data["report_card"].get("firewall"))
            self.post_json({"scores": {"firewall": {zero: 6.0, other: 2.0}}})
            self.assertEqual(self.grades("firewall")["total"], 2.0)


# ---------------------------------------------------------------------------
# CW-C08: calibration counts what was assessed, by an analyst, in scope
# ---------------------------------------------------------------------------


def row(project_id, computed, typed, source, in_scope=True, option="internal.sql", **extra):
    difference = None if computed is None or typed is None else round(computed - typed, 1)
    # What kind of reference the stored score is: here, one that is what its source says
    # (whose score a stored score is, is tested in test_ca_part_c_round2).
    reference = source if source in ("typed", "override") else ""
    return dict({"option": option, "project_id": project_id, "model": "profile-depth-size", "in_scope": in_scope,
                 "computed": computed, "typed": typed, "typed_source": source, "reference": reference,
                 "difference": difference}, **extra)


class CalibrationEligibilityTests(SimpleTestCase):
    def test_the_reviews_row_alone_meets_nothing(self):
        review = {"option": "external.osint", "project_id": 1, "model": "profile-depth-size", "in_scope": False,
                  "typed_source": "typed", "difference": 0.0}
        summary = calibration.summarise([review])[0]
        self.assertEqual((summary["compared"], summary["within_one"], summary["agreement"]), (0, 0, None))
        self.assertFalse(summary["meets_target"])
        self.assertEqual(summary["excluded"], {calibration.EXCLUDED_OUT_OF_SCOPE: 1})

    def test_out_of_scope_rows_neither_help_nor_hurt(self):
        in_scope = [row(1, 3.0, 3.0, "typed"), row(2, 3.0, 2.0, "override"), row(3, 6.0, 2.0, "typed")]
        base = calibration.summarise(in_scope)[0]
        outside = [row(4, 3.0, 3.0, "typed", in_scope=False), row(5, 1.0, 6.0, "typed", in_scope=False),
                   row(6, 6.0, 1.0, "override", in_scope=False), row(7, 2.0, 2.0, "typed", in_scope=None)]
        mixed = calibration.summarise(in_scope + outside)[0]
        for key in ("compared", "within_one", "agreement", "meets_target", "review"):
            self.assertEqual(mixed[key], base[key], key)
        self.assertEqual((mixed["compared"], mixed["within_one"], mixed["review"]), (3, 2, [3]))
        self.assertEqual(mixed["excluded"], {calibration.EXCLUDED_OUT_OF_SCOPE: 4})
        self.assertEqual(mixed["projects"], 7)

    def test_only_a_score_an_analyst_gave_counts(self):
        rows = [row(1, 3.0, 3.0, "typed"), row(2, 3.0, 3.0, "override"), row(3, 3.0, 3.0, "computed"),
                row(4, 3.0, 3.0, ""), row(5, 3.0, 3.0, "analyst"), row(6, 3.0, None, ""),
                row(7, None, 3.0, "typed"), row(8, 3.0, 3.0, "typed", error=True)]
        summary = calibration.summarise(rows)[0]
        self.assertEqual((summary["compared"], summary["within_one"]), (2, 2))
        self.assertEqual(summary["excluded"], {
            calibration.EXCLUDED_COMPUTED: 1,
            calibration.EXCLUDED_UNKNOWN_SOURCE: 2,
            calibration.EXCLUDED_NO_ANALYST_SCORE: 1,
            calibration.EXCLUDED_NOT_SCORED: 1,
            calibration.EXCLUDED_ERROR: 1,
        })

    def test_no_eligible_rows_never_meet_the_target(self):
        for rows in ([], [row(1, 3.0, 3.0, "computed")], [row(1, None, None, "")]):
            for summary in calibration.summarise(rows):
                self.assertFalse(summary["meets_target"])
                self.assertIsNone(summary["agreement"])

    def test_a_flag_on_the_row_is_not_taken_on_trust(self):
        claimed = row(1, 3.0, 3.0, "typed", in_scope=False, eligible=True, excluded="")
        self.assertEqual(calibration.summarise([claimed])[0]["compared"], 0)

    def test_where_a_stored_score_came_from(self):
        sql = registry.get_definition("internal", "sql")              # rule scored, advisory by default
        paths = registry.get_definition("iam", "ad_attack_paths")     # scored in code since before sources
        for entry, definition, expected in (
            ({"score": 3.0, "score_source": "typed"}, sql, "typed"),
            ({"score": 3.0, "score_source": "override"}, sql, "override"),
            ({"score": 3.0, "score_source": "computed"}, sql, "computed"),
            ({"score": 3.0}, sql, "typed"),
            ({"score": 3.0}, paths, "computed"),
            ({"score": 3.0, "score_source": "analyst"}, sql, "analyst"),
            ({"score": None, "score_source": "typed"}, sql, ""),
            ({OUT_OF_SCOPE_KEY: {"score": 3.0, "score_source": "typed"}, "score": None}, sql, ""),
            (None, sql, ""),
        ):
            with self.subTest(entry=entry, option=definition.option_id):
                self.assertEqual(calibration.stored_score_source(entry, definition), expected)


class CalibrationProjectTests(TestCase):
    SQL = {"listeners": 4, "weak_creds": 0, "open_data_stores": 0, "sql_elevated": 0, "internet_exposed": 0,
           "unsupported": 1, "unencrypted": 0, "sql_login_allowed": 0}

    def tier(self, scoping, grades):
        project = ProjectFactory()
        project.scoping = scoping
        project.workbook_data = {"sql": dict(self.SQL), "external_internal_grades": grades}
        project.save()
        return Project.objects.get(pk=project.pk)

    def rows(self, project, *options):
        rows = calibration.compare_project(project, calibration.scored_definitions(list(options)))
        return {entry["option"]: entry for entry in rows}

    def test_a_tier_project_counts_the_options_its_own_scoping_selected(self):
        grades = {"internal": {"sql": {"score": 4.0, "risk": "Medium"}},
                  "external": {"osint": {"score": 2.0, "risk": "Medium"}}}
        project = self.tier({"internal": {"selected": True, "sql": True}}, grades)
        rows = self.rows(project, "internal.sql", "external.osint")
        sql = rows["internal.sql"]
        self.assertEqual((sql["in_scope"], sql["eligible"], sql["computed"], sql["typed"], sql["typed_source"]),
                         (True, True, 4.0, 4.0, "typed"))
        # A score is stored for an option the project never had in scope: it is not compared.
        osint = rows["external.osint"]
        self.assertEqual((osint["in_scope"], osint["eligible"], osint["excluded"], osint["typed"]),
                         (False, False, calibration.EXCLUDED_OUT_OF_SCOPE, None))

    def test_a_tier_project_with_no_scoping_counts_nothing(self):
        project = self.tier({}, {"internal": {"sql": {"score": 4.0}}})
        self.assertFalse(self.rows(project, "internal.sql")["internal.sql"]["eligible"])

    def test_a_score_the_rebuild_always_computed_is_not_an_analysts(self):
        project = self.tier({"iam": {"selected": True, "ad_attack_paths": True}},
                            {"iam": {"ad_attack_paths": {"score": 1.0}}})
        paths = self.rows(project, "iam.ad_attack_paths")["iam.ad_attack_paths"]
        self.assertEqual(paths["typed_source"], "computed")
        self.assertFalse(paths["eligible"])

    def test_a_ca_project_scores_only_what_is_in_scope(self):
        project = ca_project()
        workbook = dict(project.workbook_data or {})
        workbook["firewall"] = {"rules_total": 100, "rules_no_reason": 30, "rules_any_any": 0}
        workbook["osint"] = {"total_buckets": 3}
        grades = dict(workbook.get("external_internal_grades") or {})
        typed = {"score_source": "typed", "score_typed_by": "analyst", "score_typed_at": "2026-12-01T10:00:00+00:00"}
        grades["firewall"] = dict(grades.get("firewall") or {}, rules=dict(typed, score=4.0))
        grades["external"] = dict(grades.get("external") or {}, osint=dict(typed, score=5.0))
        workbook["external_internal_grades"] = grades
        scoping = json.loads(json.dumps(project.scoping))
        self.assertTrue(scoping["firewall"]["rules"])
        self.assertTrue(scoping["external"]["osint"])
        Project.objects.filter(pk=project.pk).update(workbook_data=workbook)
        project = Project.objects.get(pk=project.pk)
        rows = self.rows(project, "firewall.rules", "external.osint")
        self.assertTrue(rows["firewall.rules"]["eligible"], rows["firewall.rules"])
        self.assertEqual((rows["firewall.rules"]["computed"], rows["firewall.rules"]["difference"]), (4.0, 0.0))
        self.assertTrue(rows["external.osint"]["eligible"], rows["external.osint"])

        # The same project with the rule review taken out of its scope. What
        # is stored for it is untouched (no rebuild has run), and is not read.
        apply_scope(project, {"form": answers_for("Hybrid", "comprehensive"),
                              "adjustments": {"fw-rules": {"state": "removed", "reason": "Client asked"}}})
        project.save()
        project = Project.objects.get(pk=project.pk)
        self.assertFalse(project.scoping["firewall"].get("rules"))
        self.assertEqual(project.workbook_data["external_internal_grades"]["firewall"]["rules"]["score"], 4.0)
        rows = self.rows(project, "firewall.rules", "external.osint")
        rules = rows["firewall.rules"]
        self.assertEqual((rules["in_scope"], rules["eligible"], rules["computed"], rules["typed"]),
                         (False, False, None, None))
        self.assertEqual(rules["excluded"], calibration.EXCLUDED_OUT_OF_SCOPE)
        self.assertTrue(rows["external.osint"]["eligible"])
        summaries = {entry["option"]: entry for entry in calibration.summarise(rows.values())}
        self.assertEqual((summaries["firewall.rules"]["compared"], summaries["firewall.rules"]["meets_target"]),
                         (0, False))
        self.assertEqual(summaries["external.osint"]["compared"], 1)

    def test_the_command_reports_the_sample_and_what_was_left_out_and_changes_nothing(self):
        counted = self.tier({"internal": {"selected": True, "sql": True}},
                            {"internal": {"sql": {"score": 4.0}}})
        self.tier({}, {"internal": {"sql": {"score": 4.0}}})
        self.tier({"internal": {"selected": True, "sql": True}},
                  {"internal": {"sql": {"score": 4.0, "score_source": "computed"}}})
        before = {project.pk: json.dumps(project.workbook_data, sort_keys=True) for project in Project.objects.all()}
        out = io.StringIO()
        call_command("calibrate_scoring", "--all", "--option", "internal.sql", "--option", "external.osint",
                     stdout=out)
        text = out.getvalue()
        self.assertIn("internal.sql: 1 of 1 (100%), meets the target. Left out: 1 out of scope, "
                      "1 stored score was computed.", text)
        self.assertIn("external.osint: nothing to compare, so the target is not met. Left out: 3 out of scope.",
                      text)
        self.assertIn(f"{counted.pk:<8} internal.sql", text)
        self.assertIn("no: stored score was computed", text)
        after = {project.pk: json.dumps(project.workbook_data, sort_keys=True) for project in Project.objects.all()}
        self.assertEqual(after, before)
