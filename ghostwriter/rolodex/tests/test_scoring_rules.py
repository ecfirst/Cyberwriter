"""Part C: the rule table (CA model spec, sections 8.2 and 8.3).

The conditions an administrator types are a small language of their own.
These tests hold what it accepts, what it refuses, and that a value which
is not known never makes a rule fire.
"""

import csv
import io
from unittest import mock

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, SimpleTestCase, TestCase
from django.urls import reverse

from ghostwriter.factories import MgrFactory, UserFactory
from ghostwriter.rolodex.models import OptionScoringMode, ScoringRule, ScoringRuleRevision
from ghostwriter.rolodex.scoring import rules as scoring_rules
from ghostwriter.rolodex.scoring.rules import (
    DEFAULT_RULES_VERSION,
    NO_RULE_MATCHED,
    NOTHING_TO_ASSESS,
    RuleError,
    condition_names,
    evaluate_condition,
    load_scoring_modes,
    load_scoring_rules,
    option_mode,
    option_version,
    parse_condition,
    record_rules_change,
    render_explanation,
    rule_payload,
    score_from_rules,
    validate_rule,
)
from ghostwriter.rolodex.scoring.types import OptionDefinition
from ghostwriter.rolodex.tests.test_scoring_registry import registered, standin

PASSWORD = "SuperNaturalReporting!"
COLUMNS = ("area", "option", "metric", "position", "condition", "score", "explanation", "active")
NAMES = {"high": "High findings", "medium": "Medium findings", "flag": "A yes or no", "reach": "A word"}


def _inputs(area, artifacts, context):
    if area.get("high") is None and area.get("medium") is None and area.get("reach") is None:
        return None
    return {name: area.get(name) for name in ("high", "medium", "flag", "reach")}


RULE_CARD = {
    "sections": [
        {
            "type": "fields",
            "title": "Typed",
            "fields": [
                {"path": "high", "label": "High", "type": "number"},
                {"path": "medium", "label": "Medium", "type": "number"},
            ],
        }
    ]
}


def rule_option(area="external", option="osint", **changes):
    """An option scored from the rule table, standing in for the real ones."""

    values = dict(
        area=area,
        option=option,
        workbook_key="rulestand",
        label="Rule stand-in",
        card=RULE_CARD,
        inputs=_inputs,
        input_names=NAMES,
        default_mode="advisory",
    )
    values.update(changes)
    return OptionDefinition(**values)


def add_rules(area="external", option="osint", user=None, rules=None):
    """Store an option's rules and record the change, as the screens do."""

    rules = rules or (
        ("high > 0", 5, "{high} high finding(s)."),
        ("medium > 0", 3, "{medium} medium finding(s) and nothing higher."),
        ("true", 1, "Nothing of note."),
    )
    for position, (condition, score, explanation) in enumerate(rules, start=1):
        ScoringRule.objects.create(
            area=area, option=option, position=position, condition=condition, score=score, explanation=explanation
        )
    return record_rules_change(area, option, user)


class ConditionTests(SimpleTestCase):
    def holds(self, condition, **values):
        return evaluate_condition(condition, values)

    def test_comparisons(self):
        cases = [
            ("high > 0", {"high": 1}, True),
            ("high > 0", {"high": 0}, False),
            ("high >= 5", {"high": 5}, True),
            ("high < 5", {"high": 5}, False),
            ("high <= 5", {"high": 5}, True),
            ("high == 2", {"high": 2.0}, True),
            ("high != 2", {"high": 2}, False),
            ("1 <= high < 5", {"high": 4}, True),
            ("1 <= high < 5", {"high": 5}, False),
            ("high > -1", {"high": 0}, True),
            ("high > 2.5", {"high": 3}, True),
        ]
        for condition, values, expected in cases:
            with self.subTest(condition=condition, values=values):
                self.assertIs(self.holds(condition, **values), expected)

    def test_and_or_not_and_brackets(self):
        self.assertIs(self.holds("high > 0 and medium > 0", high=1, medium=1), True)
        self.assertIs(self.holds("high > 0 and medium > 0", high=1, medium=0), False)
        self.assertIs(self.holds("high > 0 or medium > 0", high=0, medium=1), True)
        self.assertIs(self.holds("not flag", flag=False), True)
        self.assertIs(self.holds("not (high > 0 or medium > 0)", high=0, medium=0), True)
        self.assertIs(self.holds("(high > 0 or medium > 0) and flag", high=0, medium=2, flag=True), True)

    def test_true_false_and_bare_names(self):
        self.assertIs(self.holds("true"), True)
        self.assertIs(self.holds("TRUE"), True)
        self.assertIs(self.holds("false"), False)
        self.assertIs(self.holds("flag", flag=True), True)
        self.assertIs(self.holds("flag == true", flag=True), True)
        self.assertIs(self.holds("flag == false", flag=True), False)
        self.assertIs(self.holds("high", high=3), True)
        self.assertIs(self.holds("high", high=0), False)

    def test_text_and_lists(self):
        self.assertIs(self.holds('reach == "isolated"', reach="Isolated "), True)
        self.assertIs(self.holds('reach in ("dc", "database")', reach="database"), True)
        self.assertIs(self.holds('reach in ("dc", "database")', reach="other"), False)
        self.assertIs(self.holds('reach not in ("dc", "database")', reach="other"), True)
        self.assertIs(self.holds("high in (1, 2, 3)", high=2), True)
        self.assertIs(self.holds("High > 0", high=1), True)

    def test_a_value_that_is_not_known_never_makes_a_rule_fire(self):
        # 8.3 rule 2: a missing input is not a 0, a pass or a fail.
        for condition in ("high > 0", "high == 0", "high != 0", "high < 5", "not flag", "flag",
                          'reach in ("dc",)', 'reach not in ("dc",)', "high >= 0 and medium >= 0"):
            with self.subTest(condition=condition):
                self.assertIsNone(self.holds(condition, medium=1))
        # What is known still decides where it can.
        self.assertIs(self.holds("high > 0 or medium > 0", medium=1), True)
        self.assertIs(self.holds("high > 0 and medium > 0", medium=0), False)
        self.assertIsNone(self.holds("high > 0 or medium > 0", medium=0))

    def test_values_that_cannot_be_compared_are_not_known(self):
        self.assertIsNone(self.holds("reach > 3", reach="isolated"))
        self.assertIsNone(self.holds('high == "3"', high=3))
        self.assertIsNone(self.holds("flag == 1", flag=True))
        self.assertIsNone(self.holds("reach", reach="isolated"))

    def test_what_a_condition_may_not_hold(self):
        refused = [
            "",
            "   ",
            "__import__('os').system('id')",
            "high.__class__",
            "high[0] > 1",
            "high + 1 > 2",
            "high * 2 > 2",
            "lambda: 1",
            "[x for x in (1, 2)]",
            "high if flag else medium",
            "high > 0;",
            "high >",
            "high = 1",
            "high > 0\nand medium > 0",
            "f'{high}' == '1'",
            "high in medium",
            "high in ()",
            "high is None",
            "-flag > 0",
            "high > (1, 2)",
            "print(high)",
            "high @ 2",
            "x" * 600,
            "{'a': 1} == high",
            "high > 0 and (yield)",
            "high := 1",
            "~high",
            "b'x' == reach",
            "high > 1j",
            "None",
        ]
        for condition in refused:
            with self.subTest(condition=condition):
                with self.assertRaises(RuleError):
                    parse_condition(condition)

    def test_names_of_a_condition(self):
        self.assertEqual(condition_names("high > 0 and not Flag or true"), {"high", "flag"})


class RuleValidationTests(SimpleTestCase):
    def test_a_good_rule_has_no_problems(self):
        self.assertEqual(validate_rule(NAMES, "high > 0 and not flag", "{high} found; flag {flag}."), [])

    def test_a_name_the_option_does_not_provide_is_named(self):
        problems = validate_rule(NAMES, "critical > 0", "")
        self.assertEqual(len(problems), 1)
        self.assertIn('"critical"', problems[0])
        self.assertIn("high", problems[0])

    def test_an_unreadable_condition_is_a_problem(self):
        self.assertEqual(len(validate_rule(NAMES, "high >", "")), 1)

    def test_the_explanation_may_name_only_what_the_option_provides(self):
        problems = validate_rule(NAMES, "true", "{high} and {secret} and {high.__class__}")
        self.assertEqual(len(problems), 1)
        self.assertIn("{secret}", problems[0])
        self.assertIn("{high.__class__}", problems[0])
        self.assertTrue(validate_rule(NAMES, "true", "x" * 600))

    def test_explanations_are_filled_by_plain_substitution(self):
        values = {"high": 3, "pct": 12.5, "flag": True, "missing": None, "word": "isolated"}
        self.assertEqual(
            render_explanation("{high} high, {pct}%, {flag}, {missing}, {word}, {other}, {high.real}", values),
            "3 high, 12.5%, yes, unknown, isolated, {other}, {high.real}",
        )
        self.assertEqual(render_explanation("{pct}", {"pct": 4.0}), "4")


class RuleScoringTests(SimpleTestCase):
    def rules(self, *entries, **kwargs):
        return [
            rule_payload("external", "osint", condition, score, explanation, position=position, **kwargs)
            for position, (condition, score, explanation) in enumerate(entries, start=1)
        ]

    def test_the_first_rule_that_holds_gives_the_score(self):
        rules = self.rules(
            ("high > 0", 5, "{high} high."), ("medium > 0", 3, "{medium} medium."), ("true", 1, "Clean.")
        )
        result = score_from_rules({"high": 2, "medium": 4}, rules, "rules-3")
        self.assertEqual(result.metric_scores, {"score": 5})
        self.assertEqual(result.aggregate, 5.0)
        self.assertEqual(result.explanations, {"score": "2 high."})
        self.assertEqual(result.extra["rule_version"], "rules-3")
        self.assertEqual(result.extra["matched"], {"score": 1})
        self.assertEqual(result.extra["inputs"], {"high": 2, "medium": 4})
        self.assertEqual(score_from_rules({"high": 0, "medium": 4}, rules).aggregate, 3.0)
        self.assertEqual(score_from_rules({"high": 0, "medium": 0}, rules).aggregate, 1.0)

    def test_a_rule_that_is_not_active_is_passed_over(self):
        rules = self.rules(("high > 0", 5, "High."))
        rules[0]["active"] = False
        rules += self.rules(("true", 2, "Fallback."))
        rules[1]["position"] = 2
        self.assertEqual(score_from_rules({"high": 9}, rules).aggregate, 2.0)

    def test_nothing_to_assess_gives_no_score(self):
        # 8.3 rule 1: no data is "not assessed", never a 1.
        rules = self.rules(("true", 1, "Clean."))
        result = score_from_rules(None, rules)
        self.assertEqual(result.metric_scores, {"score": None})
        self.assertIsNone(result.aggregate)
        self.assertEqual(result.not_assessed, ["score"])
        self.assertEqual(result.explanations, {"score": NOTHING_TO_ASSESS})

    def test_no_rule_holding_gives_no_score(self):
        rules = self.rules(("high > 0", 5, "High."), ("high == 0", 1, "Clean."))
        result = score_from_rules({"high": None, "medium": 3}, rules)
        self.assertIsNone(result.aggregate)
        self.assertEqual(result.not_assessed, ["score"])
        # The explanation says which value was not recorded.
        self.assertEqual(result.explanations, {"score": NO_RULE_MATCHED + " Not recorded: high."})
        self.assertEqual(result.extra["incomplete"], {"score": ["high"]})

    def test_a_rule_that_cannot_be_read_is_passed_over_and_named(self):
        rules = self.rules(("high >", 6, "Broken."), ("high > 0", 4, "High."))
        result = score_from_rules({"high": 1}, rules)
        self.assertEqual(result.aggregate, 4.0)
        self.assertEqual(result.extra["unreadable_rules"], [1])

    def test_a_score_outside_one_to_six_never_applies(self):
        rules = self.rules(("true", 9, "Too high."), ("true", 2, "Fine."))
        self.assertEqual(score_from_rules({"high": 1}, rules).aggregate, 2.0)

    def test_each_metric_takes_its_own_first_match(self):
        rules = [
            rule_payload("external", "osint", "high > 0", 5, "High.", metric="findings", position=1),
            rule_payload("external", "osint", "true", 1, "None.", metric="findings", position=2),
            rule_payload("external", "osint", "flag", 6, "Flagged.", metric="exposure", position=1),
        ]
        result = score_from_rules({"high": 1, "flag": None}, rules)
        self.assertEqual(result.metric_scores, {"findings": 5, "exposure": None})
        self.assertEqual(result.not_assessed, ["exposure"])
        self.assertEqual(result.aggregate, 5.0)


class RuleStoreTests(TestCase):
    def test_an_option_with_nothing_in_the_table_takes_the_rules_that_ship_with_the_code(self):
        defaults = scoring_rules.default_rules()
        ruleset = load_scoring_rules()
        self.assertEqual(set(ruleset["rules"]), set(defaults))
        for key, rules in defaults.items():
            self.assertEqual(ruleset["versions"][key], scoring_rules.default_rules_version(*key))
            self.assertTrue(ruleset["versions"][key].startswith(DEFAULT_RULES_VERSION + "."))
            self.assertEqual(ruleset["rules"][key], rules)

    def test_stored_rules_replace_the_shipped_ones_for_their_option_only(self):
        version = add_rules()
        self.assertEqual(version, 1)
        ruleset = load_scoring_rules()
        self.assertEqual([rule["condition"] for rule in ruleset["rules"][("external", "osint")]],
                         ["high > 0", "medium > 0", "true"])
        self.assertEqual(ruleset["versions"][("external", "osint")], "rules-1")
        for key in scoring_rules.default_rules():
            if key != ("external", "osint"):
                self.assertEqual(ruleset["versions"][key], scoring_rules.default_rules_version(*key))

    def test_rules_an_administrator_removed_do_not_come_back(self):
        add_rules()
        ScoringRule.objects.filter(area="external", option="osint").delete()
        self.assertEqual(record_rules_change("external", "osint"), 2)
        ruleset = load_scoring_rules()
        self.assertEqual(ruleset["rules"][("external", "osint")], [])
        self.assertEqual(ruleset["versions"][("external", "osint")], "rules-2")
        with registered(rule_option()):
            result = scoring_rules.run_scorer(rule_option(), {"high": 3}, {}, {}, ruleset)
        self.assertIsNone(result.aggregate)

    def test_each_change_is_a_new_version_with_a_copy_of_the_rules(self):
        user = MgrFactory(password=PASSWORD)
        add_rules(user=user)
        rule = ScoringRule.objects.get(area="external", option="osint", position=1)
        rule.score = 6
        rule.save()
        self.assertEqual(record_rules_change("external", "osint", user), 2)
        revisions = list(ScoringRuleRevision.objects.filter(area="external", option="osint").order_by("version"))
        self.assertEqual([revision.version for revision in revisions], [1, 2])
        self.assertEqual(revisions[0].rules[0]["score"], 5)
        self.assertEqual(revisions[1].rules[0]["score"], 6)
        self.assertEqual(revisions[1].changed_by, user)
        self.assertEqual(set(ScoringRule.objects.values_list("version", flat=True)), {2})

    def test_modes(self):
        rule_scored, coded = rule_option(), standin()
        self.assertEqual(option_mode(rule_scored, load_scoring_modes()), "advisory")
        self.assertEqual(option_mode(coded, load_scoring_modes()), "prefill")
        self.assertIsNone(option_mode(standin(score=None), {}))
        OptionScoringMode.objects.create(area="external", option="osint", mode="prefill")
        OptionScoringMode.objects.create(area="internal", option="shares", mode="advisory")
        modes = load_scoring_modes()
        self.assertEqual(option_mode(rule_scored, modes), "prefill")
        self.assertEqual(option_mode(coded, modes), "advisory")
        self.assertEqual(option_version(coded, load_scoring_rules()), "code-1")


class ScoringRuleScreenTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.manager = MgrFactory(password=PASSWORD)
        cls.user = UserFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.manager.username, password=PASSWORD))
        self.enter = registered(rule_option(), rule_option(option="web", workbook_key="rulestand2"))
        self.enter.__enter__()
        self.addCleanup(self.enter.__exit__, None, None, None)
        # The stand-ins take the place of two real options, whose shipped
        # rules read names the stand-ins do not have. The screens are tried
        # here with no shipped rules; test_section9_rules tries them with.
        shipped = mock.patch("ghostwriter.rolodex.scoring.rule_defaults.DEFAULT_SCORING_RULES", ())
        shipped.start()
        self.addCleanup(shipped.stop)

    def form(self, **changes):
        data = {
            "option_id": "external.osint",
            "metric": "score",
            "position": 1,
            "condition": "high > 0",
            "score": 5,
            "explanation": "{high} high.",
            "active": "on",
        }
        data.update(changes)
        return data

    def upload(self, rows, header=COLUMNS):
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(header)
        writer.writerows(rows)
        upload = SimpleUploadedFile("rules.csv", buffer.getvalue().encode("utf-8"), content_type="text/csv")
        return self.client_auth.post(reverse("rolodex:scoring_rule_import"), {"csv_file": upload}, follow=True)

    def messages(self, response):
        return " ".join(str(message) for message in response.context["messages"])

    def test_only_privileged_users_reach_the_screens(self):
        client = Client()
        self.assertTrue(client.login(username=self.user.username, password=PASSWORD))
        rule = ScoringRule.objects.create(area="external", option="osint", condition="true", score=1)
        for name, args in (
            ("scoring_rules", []),
            ("scoring_rule_add", []),
            ("scoring_rule_edit", [rule.pk]),
            ("scoring_rule_export", []),
        ):
            with self.subTest(view=name):
                self.assertEqual(client.get(reverse(f"rolodex:{name}", args=args)).status_code, 302)
        self.assertEqual(client.post(reverse("rolodex:scoring_rule_add"), self.form()).status_code, 302)
        self.assertEqual(client.post(reverse("rolodex:scoring_rule_delete", args=[rule.pk])).status_code, 302)
        self.assertEqual(ScoringRule.objects.count(), 1)
        self.assertEqual(ScoringRuleRevision.objects.count(), 0)

    def test_list_shows_each_option_with_its_mode_version_and_names(self):
        add_rules()
        response = self.client_auth.get(reverse("rolodex:scoring_rules"))
        self.assertEqual(response.status_code, 200)
        options = {option["option_id"]: option for option in response.context["rule_options"]}
        self.assertEqual(options["external.osint"]["mode"], "advisory")
        self.assertEqual(options["external.osint"]["version"], "rules-1")
        self.assertEqual(options["external.osint"]["rule_count"], 3)
        self.assertFalse(options["external.osint"]["uses_defaults"])
        self.assertIn(("high", "High findings"), options["external.osint"]["inputs"])
        self.assertContains(response, "high &gt; 0")
        filtered = self.client_auth.get(reverse("rolodex:scoring_rules"), {"option": "external.web"})
        self.assertEqual(len(filtered.context["entries"]), 0)

    def test_adding_a_rule_stores_it_and_starts_the_version(self):
        response = self.client_auth.post(reverse("rolodex:scoring_rule_add"), self.form())
        self.assertEqual(response.status_code, 302)
        rule = ScoringRule.objects.get()
        self.assertEqual((rule.area, rule.option, rule.condition, rule.score, rule.version),
                         ("external", "osint", "high > 0", 5, 1))
        revision = ScoringRuleRevision.objects.get()
        self.assertEqual((revision.version, revision.changed_by), (1, self.manager))

    def test_a_rule_that_cannot_be_used_is_refused_with_the_reason(self):
        bad = [
            (dict(condition="critical > 0"), "condition", "critical"),
            (dict(condition="high >"), "condition", "could not be read"),
            (dict(condition="__import__('os')"), "condition", "may hold only"),
            (dict(explanation="{password} found"), "explanation", "{password}"),
            (dict(score=7), "score", None),
            (dict(score=0), "score", None),
            (dict(metric="bad metric"), "metric", None),
            (dict(option_id="internal.shares"), "option_id", None),
        ]
        for changes, field, text in bad:
            with self.subTest(changes=changes):
                response = self.client_auth.post(reverse("rolodex:scoring_rule_add"), self.form(**changes))
                self.assertEqual(response.status_code, 200)
                errors = response.context["form"].errors
                self.assertIn(field, errors)
                if text:
                    self.assertIn(text, " ".join(errors[field]))
        self.assertEqual(ScoringRule.objects.count(), 0)
        self.assertEqual(ScoringRuleRevision.objects.count(), 0)

    def test_a_condition_with_angle_brackets_is_kept_as_typed(self):
        condition = "high < 5 and medium > 3"
        response = self.client_auth.post(reverse("rolodex:scoring_rule_add"), self.form(condition=condition))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(ScoringRule.objects.get().condition, condition)

    def test_two_rules_cannot_share_a_position(self):
        self.client_auth.post(reverse("rolodex:scoring_rule_add"), self.form())
        response = self.client_auth.post(reverse("rolodex:scoring_rule_add"), self.form(condition="true", score=1))
        self.assertEqual(response.status_code, 200)
        self.assertIn("position", response.context["form"].errors)
        self.assertEqual(ScoringRule.objects.count(), 1)

    def test_editing_and_removing_a_rule_each_give_a_new_version(self):
        add_rules()
        rule = ScoringRule.objects.get(area="external", option="osint", position=1)
        response = self.client_auth.post(
            reverse("rolodex:scoring_rule_edit", args=[rule.pk]),
            # The option of a stored rule cannot be changed from the form.
            self.form(option_id="external.web", score=6),
        )
        self.assertEqual(response.status_code, 302)
        rule.refresh_from_db()
        self.assertEqual((rule.area, rule.option, rule.score, rule.version), ("external", "osint", 6, 2))
        response = self.client_auth.post(reverse("rolodex:scoring_rule_delete", args=[rule.pk]))
        self.assertEqual(response.status_code, 302)
        self.assertFalse(ScoringRule.objects.filter(pk=rule.pk).exists())
        revisions = ScoringRuleRevision.objects.filter(area="external", option="osint")
        self.assertEqual(sorted(revisions.values_list("version", flat=True)), [1, 2, 3])
        latest = ScoringRuleRevision.objects.get(area="external", option="osint", version=3)
        self.assertEqual(len(latest.rules), 2)

    def test_an_upload_replaces_the_rules_of_the_options_it_names(self):
        add_rules()
        add_rules(option="web")
        response = self.upload(
            [
                ["external", "osint", "score", 1, "high >= 3", 6, "{high} high.", "true"],
                ["external", "osint", "score", 2, "true", 2, "Otherwise.", "false"],
            ]
        )
        self.assertIn("Successfully imported 2", self.messages(response))
        stored = list(ScoringRule.objects.filter(area="external", option="osint").order_by("position"))
        self.assertEqual([(rule.condition, rule.score, rule.active, rule.version) for rule in stored],
                         [("high >= 3", 6, True, 2), ("true", 2, False, 2)])
        # The option the file did not name is as it was.
        self.assertEqual(ScoringRule.objects.filter(area="external", option="web").count(), 3)
        self.assertEqual(load_scoring_rules()["versions"][("external", "web")], "rules-1")

    def test_an_upload_with_one_bad_row_changes_nothing(self):
        add_rules()
        before = list(ScoringRule.objects.order_by("pk").values())
        bad_files = [
            [["external", "osint", "score", 1, "high > 0", 5, "", "true"],
             ["external", "osint", "score", 2, "os.system('id')", 1, "", "true"]],
            [["external", "osint", "score", 1, "critical > 0", 5, "", "true"]],
            [["external", "osint", "score", 1, "high > 0", 9, "", "true"]],
            [["external", "osint", "score", 0, "high > 0", 5, "", "true"]],
            [["external", "osint", "score", 1, "high > 0", 5, "{secret}", "true"]],
            [["external", "osint", "score", 1, "high > 0", 5, "", "maybe"]],
            [["external", "osint", "score", 1, "high > 0", 5, "", "true"],
             ["external", "osint", "score", 1, "true", 1, "", "true"]],
            [["internal", "shares", "score", 1, "true", 1, "", "true"]],
            [["external", "nowhere", "score", 1, "true", 1, "", "true"]],
        ]
        for rows in bad_files:
            with self.subTest(rows=rows):
                response = self.upload(rows)
                self.assertIn("Nothing was imported", self.messages(response))
                self.assertEqual(list(ScoringRule.objects.order_by("pk").values()), before)
                self.assertEqual(ScoringRuleRevision.objects.count(), 1)
        response = self.upload([["external", "osint", 1]], header=("area", "option", "position"))
        self.assertIn("Missing required columns", self.messages(response))
        self.assertEqual(list(ScoringRule.objects.order_by("pk").values()), before)

    def test_the_download_can_be_uploaded_again(self):
        add_rules(rules=(("high > 0", 5, "=cmd high {high}"), ("true", 1, "Nothing.")))
        response = self.client_auth.get(reverse("rolodex:scoring_rule_export"))
        self.assertEqual(response.status_code, 200)
        rows = list(csv.reader(io.StringIO(response.content.decode("utf-8"))))
        self.assertEqual(tuple(rows[0]), COLUMNS)
        osint = [row for row in rows[1:] if row[:2] == ["external", "osint"]]
        self.assertEqual(len(osint), 2)
        # A cell a spreadsheet would run as a formula is made plain text.
        self.assertEqual(osint[0][6], "'=cmd high {high}")
        upload = SimpleUploadedFile("rules.csv", response.content, content_type="text/csv")
        again = self.client_auth.post(reverse("rolodex:scoring_rule_import"), {"csv_file": upload}, follow=True)
        self.assertIn("Successfully imported", self.messages(again))
        stored = ScoringRule.objects.filter(area="external", option="osint").order_by("position")
        self.assertEqual([rule.explanation for rule in stored], ["=cmd high {high}", "Nothing."])
