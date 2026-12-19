"""Part C review, second round: what was still open in CW-C02, CW-C04, CW-C05 and CW-C08.

Each class names the finding and the part of it that it covers. The
review's own reproductions are here as it wrote them, beside the same
cases run through the real save, import and rebuild. Synthetic data only.
"""

import ast
import copy
import io
import json
import pathlib
from unittest import mock

from django.core.management import call_command
from django.test import SimpleTestCase, TestCase

from ghostwriter.factories import ProjectFactory
from ghostwriter.rolodex import data_parsers, numbers, workbook, workbook_numbers
from ghostwriter.rolodex.forms_matrix import ScoringRuleForm
from ghostwriter.rolodex.models import OptionScoringMode, Project, ScoringRule, ScoringRuleRevision
from ghostwriter.rolodex.option_cards import coerce_field
from ghostwriter.rolodex.scoring import calibration, provenance, registry, rule_inputs
from ghostwriter.rolodex.scoring import rules as scoring_rules
from ghostwriter.rolodex.scoring.apply import OUT_OF_SCOPE_KEY
from ghostwriter.rolodex.scoring.overrides import OVERRIDE_HISTORY_KEY
from ghostwriter.rolodex.scoring.rules import (
    COULD_BE_HIGHER,
    DEFAULT_RULES_VERSION,
    ENGINE_KEY,
    ENGINE_VERSION,
    KIND_NUMBER,
    KIND_TEXT,
    KIND_YES_NO,
    NOT_DECIDED,
    NOT_IN_SCOPE,
    NOTES_KEY,
    default_rules,
    default_rules_version,
    evaluate_condition,
    is_floor,
    kind_problems,
    read_stored_inputs,
    record_rules_change,
    replay_grade,
    rule_payload,
    score_from_rules,
    stored_inputs,
    validate_rule,
)
from ghostwriter.rolodex.tests.ca_helpers import apply_scope, store_unchecked
from ghostwriter.rolodex.tests.test_ca_part_c_review import COMPREHENSIVE, EXPRESS, EditorBase, scored
from ghostwriter.rolodex.tests.test_ca_remediation import answers_for
from ghostwriter.rolodex.tests.test_scoring_registry import ca_project, registered
from ghostwriter.rolodex.tests.test_scoring_rules import NAMES, add_rules, rule_option
from ghostwriter.rolodex.tests.test_section9_rules import CASES, UNKNOWN_CASES
from ghostwriter.rolodex.workbook_entry import _as_int, _as_measure, _normalize_area_payload
from ghostwriter.rolodex.workbook_metrics import derive_web_workbook_section

RULES = default_rules()
KINDS = {"high": KIND_NUMBER, "medium": KIND_NUMBER, "flag": KIND_YES_NO, "reach": KIND_TEXT}
OSINT_ZERO = {"total_buckets": 0, "total_leaks": 0, "total_ips": 0, "total_cloud": 0, "total_hostnames": 0,
              "total_domains": 0}
TYPED_BY = {"score_source": "typed", "score_typed_by": "analyst", "score_typed_at": "2026-12-01T10:00:00+00:00"}


def rebuild_with(project, **extra_artifacts):
    """Rebuild ``project`` as if its uploads had produced ``extra_artifacts`` as well."""

    real = data_parsers.build_project_artifacts

    def built(*args, **kwargs):
        artifacts = real(*args, **kwargs)
        artifacts.update(copy.deepcopy(extra_artifacts))
        return artifacts

    with mock.patch("ghostwriter.rolodex.data_parsers.build_project_artifacts", side_effect=built):
        project.rebuild_data_artifacts()
    return Project.objects.get(pk=project.pk)


def grade_of(project, area, option):
    return project.workbook_data["external_internal_grades"][area][option]


# ---------------------------------------------------------------------------
# CW-C02 A: a web scan summary with a count missing is not a clean scan
# ---------------------------------------------------------------------------


class WebSummaryTests(SimpleTestCase):
    def test_the_reviews_case(self):
        web = derive_web_workbook_section({"summary": {"unique_low": 0}})
        self.assertEqual((web["combined_unique_high"], web["combined_unique_med"], web["combined_unique_low"]),
                         (None, None, 0))
        inputs = rule_inputs.external_web_inputs(web, {}, {})
        result = score_from_rules(inputs, RULES[("external", "web")], "rules-1", rule_inputs.SEVERITY_NAMES)
        self.assertIsNone(result.aggregate)
        self.assertEqual(result.not_assessed, ["score"])
        self.assertIn("Unique High findings", result.explanations["score"])
        self.assertIn("Unique Medium findings", result.explanations["score"])
        self.assertNotIn("No findings", result.explanations["score"])

    def test_the_card_is_not_filled_with_zeros_the_scan_did_not_report(self):
        for bad in (None, "", "many", "1.5", 1.5, -1, True, False, float("inf"), [], {}):
            with self.subTest(bad=bad):
                web = derive_web_workbook_section({"summary": {"unique": 3, "unique_high": bad, "unique_med": 2,
                                                               "unique_low": 1}})
                self.assertIsNone(web["combined_unique_high"])
                self.assertEqual((web["combined_unique"], web["combined_unique_med"], web["combined_unique_low"]),
                                 (3, 2, 1))
        # Whole numbers, as numbers or as text, are taken as they are.
        web = derive_web_workbook_section({"summary": {"unique": "4", "unique_high": 0, "unique_med": 3.0,
                                                       "unique_low": "1"}})
        self.assertEqual([web[key] for key in ("combined_unique", "combined_unique_high", "combined_unique_med",
                                               "combined_unique_low")], [4, 0, 3, 1])
        # No summary: the card is left as it was, as before.
        self.assertEqual(derive_web_workbook_section({}, {"combined_unique_high": 2}), {"combined_unique_high": 2})

    def test_the_scan_summary_is_what_is_read_where_there_is_a_scan(self):
        # The card says none; the scan summary says one High. The scan is the evidence.
        card = {"combined_unique_high": 0, "combined_unique_med": 0, "combined_unique_low": 0}
        artifacts = {"web_metrics": {"summary": {"unique_high": 1, "unique_med": 0, "unique_low": 0}}}
        self.assertEqual(rule_inputs.external_web_inputs(card, artifacts, {}),
                         {"unique_high": 1, "unique_medium": 0, "unique_low": 0})
        # A scan with no summary scores nothing, whatever the card holds from before.
        for metrics in ({}, {"summary": None}, {"summary": []}, {"summary": "none"}):
            with self.subTest(metrics=metrics):
                values = rule_inputs.external_web_inputs(card, {"web_metrics": metrics}, {})
                self.assertTrue(values.pop(NOTES_KEY))
                self.assertEqual(set(values.values()), {None})
                self.assertIsNone(scored("external.web", dict(values)).aggregate)
        # No scan at all: the typed counts, as before.
        self.assertEqual(rule_inputs.external_web_inputs(card, {}, {}),
                         {"unique_high": 0, "unique_medium": 0, "unique_low": 0})
        self.assertIsNone(rule_inputs.external_web_inputs({}, {}, {}))
        self.assertIsNone(rule_inputs.external_web_inputs({"combined_unique_high": "x"}, {}, {}))

    def test_each_count_missing_malformed_or_null(self):
        clean = {"unique_high": 0, "unique_med": 0, "unique_low": 0}
        self.assertEqual(scored("external.web", rule_inputs.external_web_inputs(
            {}, {"web_metrics": {"summary": clean}}, {})).aggregate, 1.0)
        for key in clean:
            for bad in ("absent", None, "n/a", 0.5, -2, False):
                with self.subTest(key=key, bad=bad):
                    summary = dict(clean)
                    if bad == "absent":
                        summary.pop(key)
                    else:
                        summary[key] = bad
                    values = rule_inputs.external_web_inputs({}, {"web_metrics": {"summary": summary}}, {})
                    result = scored("external.web", values)
                    self.assertIsNone(result.aggregate)
                    self.assertIn("no usable count", result.explanations["score"])
        # A proven finding still scores, with what is missing said.
        partial = rule_inputs.external_web_inputs({}, {"web_metrics": {"summary": {"unique_med": 2}}}, {})
        result = scored("external.web", partial)
        self.assertEqual(result.aggregate, 3.0)
        self.assertIn(COULD_BE_HIGHER, result.explanations["score"])
        high = rule_inputs.external_web_inputs({}, {"web_metrics": {"summary": {"unique_high": 1}}}, {})
        self.assertEqual(scored("external.web", high).aggregate, 5.0)


class WebSummaryRebuildTests(TestCase):
    """The same through a real rebuild: derivation, scoring, the area total and the report card."""

    def rebuilt(self, summary, mode=None):
        if mode:
            OptionScoringMode.objects.update_or_create(area="external", option="web", defaults={"mode": mode})
        return rebuild_with(ca_project(), web_metrics={"summary": summary})

    def test_a_partial_summary_is_not_assessed_in_either_mode(self):
        for mode in ("advisory", "prefill"):
            for summary in ({"unique_low": 0}, {"unique_high": 0, "unique_med": None, "unique_low": 0},
                            {"unique_high": 0, "unique_med": 0, "unique_low": "?"}):
                with self.subTest(mode=mode, summary=summary):
                    project = self.rebuilt(summary, mode)
                    grade = grade_of(project, "external", "web")
                    self.assertEqual((grade["score"], grade["computed_score"], grade["not_assessed"]),
                                     (None, None, ["score"]))
                    self.assertIn("no usable count", grade["explanations"]["score"])
                    self.assertTrue(is_floor(grade["details"]))
                    grades = project.workbook_data["external_internal_grades"]["external"]
                    self.assertIsNone(grades.get("total"))
                    self.assertFalse(project.workbook_data["report_card"].get("external"))
                    self.assertNotIn("external", project.risks)

    def test_a_complete_summary_is_scored(self):
        clean = self.rebuilt({"unique": 0, "unique_high": 0, "unique_med": 0, "unique_low": 0}, "prefill")
        grade = grade_of(clean, "external", "web")
        self.assertEqual((grade["score"], grade["score_source"], grade["explanations"]["score"]),
                         (1.0, "computed", "No findings."))
        self.assertEqual(clean.workbook_data["web"]["combined_unique_high"], 0)
        found = self.rebuilt({"unique": 4, "unique_high": 1, "unique_med": 2, "unique_low": 1}, "prefill")
        self.assertEqual(grade_of(found, "external", "web")["score"], 5.0)
        self.assertEqual(found.workbook_data["external_internal_grades"]["external"]["total"], 5.0)

    def test_calibration_does_not_take_a_floor_for_a_score(self):
        project = self.rebuilt({"unique_med": 2})
        grade = grade_of(project, "external", "web")
        self.assertEqual(grade["computed_score"], 3.0)
        workbook_data = copy.deepcopy(project.workbook_data)
        workbook_data["external_internal_grades"]["external"]["web"].update(dict(TYPED_BY, score=3.0))
        project = store_unchecked(project, workbook_data=workbook_data)
        # Calibration reads what the project holds: the scan summary as the rebuild stored it.
        artifacts = dict(project.data_artifacts, web_metrics={"summary": {"unique_med": 2}})
        project = store_unchecked(project, data_artifacts=artifacts)
        row = calibration.compare_project(project, calibration.scored_definitions(["external.web"]))[0]
        self.assertEqual((row["computed"], row["typed"], row["partial"]), (3.0, 3.0, True))
        self.assertEqual((row["eligible"], row["excluded"]), (False, calibration.EXCLUDED_FLOOR))


# ---------------------------------------------------------------------------
# CW-C02 B: counts that contradict each other
# ---------------------------------------------------------------------------

WIRELESS_CLEAN = {"open_count": 1, "psk_count": 0, "hidden_count": 0, "rogue_count": 0}


class WirelessContradictionTests(SimpleTestCase):
    def inputs(self, context=EXPRESS, **area):
        return rule_inputs.wireless_walkthru_inputs(dict(WIRELESS_CLEAN, **area), {}, context)

    def test_the_reviews_case(self):
        area = {"open_count": 1, "open_captive_guest_count": 2, "psk_count": 0, "hidden_count": 0, "rogue_count": 0}
        context = {"is_ca_model": True, "depth": "express", "is_express": True, "option_flags": {}}
        inputs = rule_inputs.wireless_walkthru_inputs(area, {}, context)
        self.assertIsNone(inputs["open_not_guest"])
        result = scored("wireless.walkthru", inputs)
        self.assertIsNone(result.aggregate)
        self.assertIn("More captive guest networks (2) are recorded than open networks (1)",
                      result.explanations["score"])
        self.assertNotIn("No findings", result.explanations["score"])

    def test_guest_networks_against_open_networks(self):
        equal = self.inputs(open_count=2, open_captive_guest_count=2)
        self.assertEqual((equal["open_not_guest"], scored("wireless.walkthru", equal).aggregate), (0, 1.0))
        fewer = self.inputs(open_count=3, open_captive_guest_count=1)
        self.assertEqual((fewer["open_not_guest"], scored("wireless.walkthru", fewer).aggregate), (2, 5.0))
        # A blank is none, as the card says.
        for blank in (None, "", "  "):
            self.assertEqual(self.inputs(open_count=2, open_captive_guest_count=blank)["open_not_guest"], 2)
        self.assertNotIn(NOTES_KEY, self.inputs(open_count=2))
        # No open network and no guest network: none, and a real none.
        for none in (0, None, ""):
            clean = self.inputs(open_count=0, open_captive_guest_count=none)
            self.assertEqual((clean["open_not_guest"], scored("wireless.walkthru", clean).aggregate), (0, 1.0))
        # Guest networks recorded where no open network is: the two disagree, as they do for any
        # other total (review round 3; the full table is in test_ca_part_c_round3).
        none_open = self.inputs(open_count=0, open_captive_guest_count=3)
        self.assertIsNone(none_open["open_not_guest"])
        self.assertIn("More captive guest networks (3) are recorded than open networks (0)",
                      none_open[NOTES_KEY][0])
        self.assertIsNone(scored("wireless.walkthru", none_open).aggregate)

    def test_a_guest_count_that_is_not_a_count_is_not_read_as_none(self):
        for bad in ("two", 1.5, "1.5", -1, True, False, float("inf"), [1], {"n": 1}):
            with self.subTest(bad=bad):
                values = self.inputs(open_count=2, open_captive_guest_count=bad)
                self.assertIsNone(values["open_not_guest"])
                self.assertIn("is not a count", values[NOTES_KEY][0])
                self.assertIsNone(scored("wireless.walkthru", values).aggregate)

    def test_confirmed_rogues_against_apparent_rogues(self):
        ok = self.inputs(COMPREHENSIVE, rogue_count=3, rogue_confirmed=1, undeclared_count=0, psk_recovered_count=0,
                         weak_psks="no", open_count=0)
        self.assertEqual((ok["rogue_confirmed"], ok["rogue_unconfirmed"]), (1, 2))
        every = self.inputs(COMPREHENSIVE, rogue_count=2, rogue_confirmed=2, undeclared_count=0, open_count=0)
        self.assertEqual(every["rogue_unconfirmed"], 0)
        # More confirmed than found: the confirmed ones stand (a 6); what is left over is not known.
        over = self.inputs(COMPREHENSIVE, rogue_count=1, rogue_confirmed=3, undeclared_count=0,
                           psk_recovered_count=0, weak_psks="no", open_count=0)
        self.assertEqual((over["rogue_confirmed"], over["rogue_unconfirmed"]), (3, None))
        self.assertIn("More rogue access points are recorded as confirmed (3) than were found (1)",
                      over[NOTES_KEY][0])
        self.assertEqual(scored("wireless.walkthru", over).aggregate, 6.0)
        # None found and some confirmed: still a confirmed rogue, never "no findings".
        odd = self.inputs(COMPREHENSIVE, rogue_count=0, rogue_confirmed=1, undeclared_count=0,
                          psk_recovered_count=0, weak_psks="no", open_count=0)
        self.assertEqual(scored("wireless.walkthru", odd).aggregate, 6.0)
        # Not validated: every apparent rogue is unconfirmed, whatever is left from before.
        express = self.inputs(EXPRESS, rogue_count=2, rogue_confirmed=5)
        self.assertEqual((express["rogue_confirmed"], express["rogue_unconfirmed"]), (NOT_IN_SCOPE, 2))
        # A count of confirmed rogues that is not a count is not a zero.
        bad = self.inputs(COMPREHENSIVE, rogue_count=2, rogue_confirmed="some", undeclared_count=0)
        self.assertEqual((bad["rogue_confirmed"], bad["rogue_unconfirmed"]), (None, 2))

    def test_recovered_keys_against_networks(self):
        values = self.inputs(COMPREHENSIVE, psk_count=1, psk_recovered_count=4, rogue_confirmed=0,
                             undeclared_count=0, weak_psks="no")
        self.assertIn("More pre-shared keys are recorded as recovered (4)", " ".join(values[NOTES_KEY]))
        self.assertEqual(scored("wireless.walkthru", values).aggregate, 6.0)


class PartOfTests(EditorBase):
    """A part larger than its whole is refused when it is typed and when it is imported."""

    def test_the_pairs_checked(self):
        problems = workbook_numbers.part_whole_problems({
            "wireless": {"open_count": 1, "open_captive_guest_count": 2},
            "firewall": {"rules_total": 10, "rules_no_reason": 11, "rules_any_any": 10},
        })
        self.assertEqual([place for place, _problem in problems],
                         ["wireless.open_captive_guest_count", "firewall.rules_no_reason"])
        self.assertIn("captive guest networks (2) cannot be more than open networks (1)", problems[0][1])
        for fine in ({"wireless": {"open_count": 2, "open_captive_guest_count": 2}},
                     {"wireless": {"open_count": None, "open_captive_guest_count": 2}},
                     {"wireless": {"open_count": 2}}, {"wireless": {"open_captive_guest_count": "x", "open_count": 1}},
                     {"wireless": None}, {}, None):
            self.assertEqual(workbook_numbers.part_whole_problems(fine), [])

    def test_typing_more_guest_networks_than_open_networks_is_refused(self):
        self.post_json({"areas": {"wireless": {"open_count": 1, "psk_count": 0, "hidden_count": 0,
                                               "rogue_count": 0}}})
        response = self.post_json({"areas": {"wireless": {"open_captive_guest_count": 2}}}, status=400)
        self.assertIn("cannot be more than open networks (1)", response.json()["error"])
        self.assertEqual(response.json()["field"], "areas.wireless.open_captive_guest_count")
        self.assertIsNone(self.stored().workbook_data["wireless"].get("open_captive_guest_count"))
        # One that fits is saved, and the option is then scored.
        self.post_json({"areas": {"wireless": {"open_captive_guest_count": 1, "weak_psks": "no"}}})
        self.assertEqual(self.stored().workbook_data["wireless"]["open_captive_guest_count"], 1)

    def test_numbers_that_already_disagree_do_not_block_other_saves_and_are_not_scored_clean(self):
        project = self.stored()
        workbook_data = copy.deepcopy(project.workbook_data)
        workbook_data["wireless"] = dict(workbook_data.get("wireless") or {}, open_count=1, psk_count=0,
                                         hidden_count=0, rogue_count=0, open_captive_guest_count=2,
                                         weak_psks="No")
        store_unchecked(project, workbook_data=workbook_data)
        # A save of something else goes through, and the rebuild it runs does not call the survey clean.
        self.post_json({"areas": {"osint": {"total_buckets": 0}}})
        grade = self.grade("wireless", "walkthru")
        self.assertEqual((grade["computed_score"], grade["not_assessed"]), (None, ["score"]))
        self.assertIn("More captive guest networks (2)", grade["explanations"]["score"])
        self.assertIsNone(self.grades("wireless").get("total"))

    def test_an_import_that_holds_one_is_refused_whole(self):
        self.post_json({"areas": {"osint": {"total_buckets": 4}}})
        before = json.dumps(self.stored().workbook_data, sort_keys=True)
        response = self.import_workbook({"wireless": {"open_count": 1, "open_captive_guest_count": 2},
                                         "osint": {"total_buckets": 0}})
        text = self.messages(response)
        self.assertIn("wireless.open_captive_guest_count", text)
        self.assertIn("cannot be more than open networks", text)
        self.assertEqual(json.dumps(self.stored().workbook_data, sort_keys=True), before)


# ---------------------------------------------------------------------------
# CW-C02 C: a rule above the one that applies that cannot be decided
# ---------------------------------------------------------------------------


class UndecidedRuleTests(SimpleTestCase):
    def rules(self, *rows):
        return [rule_payload("external", "osint", condition, score, text, position=position)
                for position, (condition, score, text) in enumerate(rows, start=1)]

    def test_the_reviews_case(self):
        rules = [
            rule_payload("external", "osint", 'high not in ("yes", "no")', 6, "High", position=1),
            rule_payload("external", "osint", "true", 1, "Clean", position=2),
        ]
        self.assertIsNone(evaluate_condition(rules[0]["condition"], {"high": 3}))
        result = score_from_rules({"high": 3}, rules)
        self.assertIsNone(result.aggregate)
        self.assertEqual(result.not_assessed, ["score"])
        self.assertEqual(result.extra["undecided"], {"score": {"cannot_compare": [1], "unreadable": []}})
        self.assertTrue(is_floor(result.extra))
        self.assertIn(NOT_DECIDED, result.explanations["score"])
        self.assertIn("The rule at position 1 compares values that cannot be compared",
                      result.explanations["score"])
        self.assertNotIn("Clean", result.explanations["score"])

    def test_each_way_a_rule_above_can_be_open(self):
        clean = ("true", 1, "Clean")
        cases = {
            "missing value": (("high > 0", 6, "High"), {"high": None}),
            "another kind": (('high == "many"', 6, "High"), {"high": 3}),
            "ordering text": (("reach > 2", 6, "High"), {"reach": "dc"}),
            "yes or no as a number": (("flag > 0", 6, "High"), {"flag": True}),
            "unknown membership": (('high in ("a", 4)', 6, "High"), {"high": 3}),
            "text standing alone": (("reach", 6, "High"), {"reach": "dc"}),
            "cannot be read": (("high >", 6, "High"), {"high": 3}),
            "not a condition at all": (("__import__('os')", 6, "High"), {"high": 3}),
        }
        for name, (rule, values) in cases.items():
            with self.subTest(name=name):
                result = score_from_rules(values, self.rules(rule, clean))
                self.assertIsNone(result.aggregate, result.explanations)
                self.assertTrue(is_floor(result.extra))
                self.assertNotIn("Clean", result.explanations["score"])

    def test_a_floor_above_one_is_kept_and_says_why_it_could_be_higher(self):
        rules = self.rules(('high == "many"', 6, "High"), ("medium > 0", 3, "{medium} medium."), ("true", 1, "Clean"))
        result = score_from_rules({"high": 3, "medium": 2}, rules)
        self.assertEqual(result.aggregate, 3.0)
        self.assertEqual(result.extra["matched"], {"score": 2})
        text = result.explanations["score"]
        self.assertTrue(text.startswith("2 medium."))
        self.assertIn("The rule at position 1 compares values that cannot be compared", text)
        self.assertIn(COULD_BE_HIGHER, text)
        # Two of them, and one that cannot be read.
        rules = self.rules(('high == "many"', 6, "a"), ("reach < 1", 5, "b"), ("medium >>", 4, "c"),
                           ("medium > 0", 3, "d"))
        result = score_from_rules({"high": 3, "medium": 2, "reach": "dc"}, rules)
        self.assertEqual(result.aggregate, 3.0)
        self.assertIn("The rules at positions 1 and 2 compare values", result.explanations["score"])
        self.assertIn("The rule at position 3 cannot be read", result.explanations["score"])
        self.assertEqual(result.extra["undecided"], {"score": {"cannot_compare": [1, 2], "unreadable": [3]}})

    def test_rules_that_are_decided_are_not_touched(self):
        rules = self.rules(("high > 0", 6, "High"), ("medium > 0", 3, "Medium"), ("true", 1, "Clean"))
        clean = score_from_rules({"high": 0, "medium": 0}, rules)
        self.assertEqual((clean.aggregate, clean.explanations["score"]), (1.0, "Clean"))
        self.assertFalse(is_floor(clean.extra))
        self.assertNotIn("undecided", clean.extra)
        # A rule below the one that applies does not matter, whatever is wrong with it.
        rules = self.rules(("high > 0", 6, "High"), ('medium == "x"', 3, "Medium"), ("true", 1, "Clean"))
        first = score_from_rules({"high": 2, "medium": 0}, rules)
        self.assertEqual((first.aggregate, is_floor(first.extra)), (6.0, False))
        # A check that is not in scope is decided: there is nothing to find.
        rules = self.rules(("high > 0 or medium > 0", 6, "High"), ("high == 0", 1, "Clean"))
        out = score_from_rules({"high": NOT_IN_SCOPE, "medium": 0}, rules)
        self.assertEqual((out.aggregate, is_floor(out.extra)), (1.0, False))

    def test_every_shipped_case_still_scores_as_it_did(self):
        for key, (clean, cases) in CASES.items():
            for changes, expected, position in cases:
                with self.subTest(option=key, changes=changes):
                    result = score_from_rules(dict(clean, **changes), RULES[key], "rules-1")
                    self.assertEqual((result.aggregate, result.extra["matched"]["score"]),
                                     (float(expected), position))
                    self.assertNotIn("undecided", result.extra)
        for key, cases in UNKNOWN_CASES.items():
            for changes in cases:
                with self.subTest(option=key, changes=changes):
                    result = score_from_rules(dict(CASES[key][0], **changes), RULES[key], "rules-1")
                    self.assertIsNone(result.aggregate)
                    self.assertNotIn("undecided", result.extra)

    def test_a_number_no_value_could_be_compared_with_is_refused_and_never_crashes(self):
        huge = "9" * 400
        for condition in (f"high > {huge}", f"high in ({huge}, 1)", "high > 1e999", f"high == -{huge}"):
            with self.subTest(condition=condition[:20]):
                self.assertTrue(validate_rule(NAMES, condition, "x"))
                result = score_from_rules({"high": 3}, self.rules((condition, 6, "High"), ("true", 1, "Clean")))
                self.assertIsNone(result.aggregate)
        # A value that large is not known; it is never compared.
        for value in (10**400, float("inf"), float("nan"), -(10**400)):
            with self.subTest(value=str(value)[:8]):
                result = score_from_rules({"high": value}, self.rules(("high > 0", 6, "High"), ("true", 1, "Clean")))
                self.assertIsNone(result.aggregate)
                self.assertIsNone(result.extra["inputs"]["high"])
                json.dumps(result.extra, allow_nan=False)


class RuleKindTests(TestCase):
    """A rule that sets one kind of value beside another is refused where rules are written."""

    def test_the_reviews_rule_is_refused(self):
        problems = validate_rule(NAMES, 'high not in ("yes", "no")', "x", KINDS)
        self.assertEqual(len(problems), 2)
        self.assertIn('high is a number and "yes" is text', problems[0])
        # Without the kinds it is only checked for the names, as before.
        self.assertEqual(validate_rule(NAMES, 'high not in ("yes", "no")', "x"), [])

    def test_what_is_refused_and_what_is_not(self):
        refused = [
            'high == "many"', "high == true", "flag == 1", 'flag == "yes"', "reach == 2", "reach == true",
            "reach > 1", "flag >= 1", 'high < "5"', 'high in (1, "two")', "reach in (1, 2)", "reach",
            "not reach", "high > 0 and reach", "flag in (1, 0)", "1 <= reach < 5", '(high > 0) == "yes"',
            "high > medium and reach < medium", '"a" < "b"', "true > 0",
        ]
        for condition in refused:
            with self.subTest(refused=condition):
                self.assertTrue(kind_problems(condition, KINDS), condition)
                self.assertTrue(validate_rule(NAMES, condition, "x", KINDS))
        accepted = [
            "high > 0", "high >= medium", "1 <= high < 5", "high == 2", "high != medium", "high in (1, 2, 3)",
            "flag == true", "flag != false", "flag", "not flag", "flag and high > 0", 'reach == "dc"',
            'reach in ("dc", "database")', 'reach not in ("dc",)', "true", "false", "high",
            "(high > 0) == flag", "(high > 0) == true", "not (high > 0 or flag)", "high > -1",
        ]
        for condition in accepted:
            with self.subTest(accepted=condition):
                self.assertEqual(kind_problems(condition, KINDS), [], condition)
                self.assertEqual(validate_rule(NAMES, condition, "x", KINDS), [])
        # A name whose kind is not declared is not judged; a condition that cannot be read is another error.
        self.assertEqual(kind_problems('other == "x"', KINDS), [])
        self.assertEqual(kind_problems("high >", KINDS), [])

    def test_every_shipped_rule_can_be_decided(self):
        for (area, option), rules in RULES.items():
            definition = registry.get_definition(area, option)
            self.assertEqual(set(definition.input_kinds), set(definition.input_names))
            for rule in rules:
                with self.subTest(option=definition.option_id, position=rule["position"]):
                    self.assertEqual(
                        validate_rule(definition.input_names, rule["condition"], rule["explanation"],
                                      definition.input_kinds), [])

    def test_each_name_holds_the_kind_it_is_declared_as(self):
        seen = set()
        for key, (clean, cases) in CASES.items():
            definition = registry.get_definition(*key)
            for values in [clean] + [changes for changes, _score, _position in cases]:
                for name, value in values.items():
                    if value is None or value is NOT_IN_SCOPE or name == NOTES_KEY:
                        continue
                    kind = (KIND_YES_NO if isinstance(value, bool)
                            else KIND_NUMBER if isinstance(value, (int, float)) else KIND_TEXT)
                    with self.subTest(option=definition.option_id, name=name):
                        self.assertEqual(definition.input_kinds[name], kind)
                    seen.add((key, name))
        self.assertGreater(len(seen), 80)
        for definition in registry.all_definitions():
            for name, label in definition.input_names.items():
                if definition.rule_scored and definition.input_kinds:
                    self.assertEqual(label.startswith("Whether"), definition.input_kinds[name] == KIND_YES_NO,
                                     f"{definition.option_id}.{name}")

    def test_the_rule_form_refuses_it(self):
        data = {"option_id": "external.web", "metric": "score", "position": 1, "score": 5, "explanation": "x",
                "active": "on"}
        form = ScoringRuleForm(dict(data, condition='unique_high not in ("yes", "no")'))
        self.assertFalse(form.is_valid())
        self.assertIn("unique_high is a number", " ".join(form.errors["condition"]))
        self.assertTrue(ScoringRuleForm(dict(data, condition="unique_high in (1, 2)")).is_valid())


# ---------------------------------------------------------------------------
# CW-C04: a stored score can be worked out again from what was stored with it
# ---------------------------------------------------------------------------


class StoredInputTests(SimpleTestCase):
    def round_trip(self, extra):
        return read_stored_inputs(json.loads(json.dumps(extra["inputs"], allow_nan=False)))

    def test_the_reviews_two_cases(self):
        rules = [rule_payload("external", "osint", "check == 0", 1, "clean", position=1)]
        original = score_from_rules({"check": NOT_IN_SCOPE}, rules)
        again = score_from_rules(self.round_trip(original.extra), rules)
        self.assertEqual((original.aggregate, again.aggregate), (1.0, 1.0))
        self.assertNotEqual(json.loads(json.dumps(original.extra["inputs"])), {"check": "not in scope"})

        rules = [
            rule_payload("external", "osint", "percent > 5", 5, "high", position=1),
            rule_payload("external", "osint", "percent <= 5", 1, "low", position=2),
        ]
        original = score_from_rules({"percent": 5.004}, rules)
        stored = json.loads(json.dumps(original.extra["inputs"]))
        self.assertEqual(stored, {"percent": 5.004})
        again = score_from_rules(read_stored_inputs(stored), rules)
        self.assertEqual((original.aggregate, again.aggregate), (5.0, 5.0))

    def test_every_kind_of_value_comes_back_as_it_was(self):
        values = {
            "scope": NOT_IN_SCOPE, "words": "not in scope", "marker": "__scoring__", "none": None, "yes": True,
            "no": False, "zero": 0, "whole": 12, "fraction": 0.1 + 0.2, "small": 1e-07, "third": 1 / 3,
            "edge": 5.000000000000001, "text": " Mixed Case ", "empty": "",
        }
        stored = stored_inputs(values)
        back = read_stored_inputs(json.loads(json.dumps(stored, allow_nan=False)))
        self.assertEqual(set(back), set(values))
        for name, value in values.items():
            with self.subTest(name=name):
                self.assertIs(back[name], value) if value is NOT_IN_SCOPE or value is None else self.assertEqual(
                    (type(back[name]), back[name]), (type(value), value))
        # Text that reads "not in scope" stays text: it is not the check that was not made.
        self.assertEqual(back["words"], "not in scope")
        self.assertIsNot(back["words"], NOT_IN_SCOPE)
        self.assertIsNone(evaluate_condition("words == 0", back))
        self.assertIs(evaluate_condition("scope == 0", back), True)

    def test_what_is_stored_is_what_was_scored(self):
        from decimal import Decimal

        rules = [rule_payload("external", "osint", "percent > 5", 5, "high", position=1),
                 rule_payload("external", "osint", "percent <= 5", 1, "low", position=2)]
        for value in (Decimal("5.004"), Decimal("5"), 5, 5.0, 4.999999999, "5", [5], {"a": 1}, object()):
            with self.subTest(value=repr(value)[:20]):
                result = score_from_rules({"percent": value}, rules)
                again = score_from_rules(self.round_trip(result.extra), rules)
                self.assertEqual(again.aggregate, result.aggregate)
                self.assertEqual(again.explanations, result.explanations)
        self.assertEqual(score_from_rules({"percent": 5}, rules).aggregate, 1.0)
        self.assertEqual(score_from_rules({"percent": 5.0000001}, rules).aggregate, 5.0)

    def test_values_that_are_not_in_the_stored_form_are_not_read(self):
        for bad in (None, [], "x", {"a": {"other": 1}}, {"a": [1]}, {"a": {"__scoring__": "something_else"}}):
            with self.subTest(bad=bad):
                self.assertIsNone(read_stored_inputs(bad))

    def test_the_engine_version_is_stored_with_every_result(self):
        self.assertEqual(score_from_rules(None, []).extra[ENGINE_KEY], ENGINE_VERSION)
        self.assertEqual(score_from_rules({"high": 1}, []).extra[ENGINE_KEY], ENGINE_VERSION)


class ReplayTests(EditorBase):
    """A grade as the database holds it, worked out again from its own details."""

    def setUp(self):
        super().setUp()
        add_rules(rules=(("high > 5", 5, "{high} high finding(s)."), ("medium > 0", 3, "{medium} medium."),
                         ("high <= 5", 1, "Nothing of note.")))
        self.enter = registered(rule_option())
        self.enter.__enter__()
        self.addCleanup(self.enter.__exit__, None, None, None)

    def stored_grade(self):
        # Read back from PostgreSQL, so through its JSON.
        return json.loads(json.dumps(self.grade("external", "osint")))

    def test_a_stored_grade_replays_to_itself(self):
        for values, expected in (({"high": 6, "medium": 0}, 5.0), ({"high": 5, "medium": 0}, 1.0),
                                 ({"high": 0, "medium": 4}, 3.0), ({"high": None, "medium": 2}, 3.0),
                                 ({"high": None, "medium": 0}, None)):
            with self.subTest(values=values):
                self.post_json({"areas": {"rulestand": values}})
                grade = self.stored_grade()
                self.assertEqual(grade["computed_score"], expected)
                self.assertEqual((grade["rule_version"], grade["details"][ENGINE_KEY]), ("rules-1", ENGINE_VERSION))
                replay = replay_grade("external", "osint", grade)
                self.assertEqual(replay.reason, "")
                self.assertIs(replay.matches, True)
                self.assertEqual(replay.result.aggregate, expected)
                self.assertEqual(replay.result.explanations, grade["explanations"])
                self.assertEqual(replay.result.metric_scores, grade["metric_scores"])
                self.assertEqual(replay.result.extra.get("matched"), grade["details"].get("matched"))
                self.assertEqual(is_floor(replay.result.extra), is_floor(grade["details"]))

    def test_rules_changed_afterwards_do_not_change_what_a_stored_grade_replays_to(self):
        self.post_json({"areas": {"rulestand": {"high": 6, "medium": 0}}})
        grade = self.stored_grade()
        ScoringRule.objects.filter(area="external", option="osint").delete()
        ScoringRule.objects.create(area="external", option="osint", position=1, condition="true", score=2,
                                   explanation="Changed.")
        self.assertEqual(record_rules_change("external", "osint"), 2)
        replay = replay_grade("external", "osint", grade)
        self.assertEqual((replay.result.aggregate, replay.matches), (5.0, True))
        self.assertEqual(replay.result.extra["rule_version"], "rules-1")
        # A rebuild scores by the rules as they are now, and that grade replays to itself too.
        self.post_json({"areas": {"rulestand": {"high": 6, "medium": 1}}})
        now = self.stored_grade()
        self.assertEqual((now["computed_score"], now["rule_version"]), (2.0, "rules-2"))
        self.assertIs(replay_grade("external", "osint", now).matches, True)
        # A stored grade that was tampered with does not match what its details give.
        forged = dict(grade, computed_score=1.0)
        self.assertIs(replay_grade("external", "osint", forged).matches, False)

    def test_a_grade_stored_by_an_earlier_engine_is_not_guessed_at(self):
        self.post_json({"areas": {"rulestand": {"high": 6, "medium": 0}}})
        grade = self.stored_grade()
        for engine in (None, 1, 2, "3", ENGINE_VERSION + 1):
            with self.subTest(engine=engine):
                older = copy.deepcopy(grade)
                if engine is None:
                    older["details"].pop(ENGINE_KEY)
                else:
                    older["details"][ENGINE_KEY] = engine
                # As the earlier engine stored them: rounded, and "not in scope" as text.
                older["details"]["inputs"] = {"high": 6.0, "medium": "not in scope"}
                replay = replay_grade("external", "osint", older)
                self.assertIsNone(replay.result)
                self.assertIsNone(replay.matches)
                self.assertIn("earlier version of the scoring engine", replay.reason)

    def test_rules_that_are_not_kept_are_said_not_to_be(self):
        self.post_json({"areas": {"rulestand": {"high": 6, "medium": 0}}})
        grade = self.stored_grade()
        for version, phrase in (("rules-7", "are not kept"), ("rules-0", "no recorded version"),
                                (DEFAULT_RULES_VERSION, "which release is not recorded"),
                                (DEFAULT_RULES_VERSION + ".0123456789ab", "another release"),
                                ("nonsense", "are not kept"), ("", "are not kept"), (None, "are not kept")):
            with self.subTest(version=version):
                replay = replay_grade("external", "osint", dict(grade, rule_version=version,
                                                                details=dict(grade["details"], rule_version=version)))
                self.assertIsNone(replay.result)
                self.assertIn(phrase, replay.reason)
        unreadable = dict(grade, details=dict(grade["details"], inputs={"high": [6]}))
        self.assertIn("not in a form that can be read back", replay_grade("external", "osint", unreadable).reason)
        self.assertIn("No score is stored", replay_grade("external", "osint", None).reason)

    def test_notes_about_the_evidence_come_back_in_the_explanation(self):
        rules = ScoringRuleRevision.objects.get(area="external", option="osint", version=1).rules
        result = score_from_rules({"high": 6, "medium": 0, NOTES_KEY: ["The scan is a week old."]},
                                  scoring_rules._snapshot_rules(rules), "rules-1", NAMES)
        entry = json.loads(json.dumps({
            "computed_score": result.aggregate, "metric_scores": result.metric_scores,
            "explanations": result.explanations, "details": result.extra, "rule_version": "rules-1",
        }))
        replay = replay_grade("external", "osint", entry)
        self.assertIs(replay.matches, True)
        self.assertIn("The scan is a week old.", replay.result.explanations["score"])


class ReplayShippedRulesTests(EditorBase):
    """The real options, scored by the shipped rules: out of scope checks, fractions and text."""

    def test_a_check_that_is_not_in_scope(self):
        project = ca_project("Hybrid", "express")
        workbook_data = copy.deepcopy(project.workbook_data)
        workbook_data["osint"] = dict(workbook_data.get("osint") or {}, **OSINT_ZERO)
        project = store_unchecked(project, workbook_data=workbook_data)
        project.rebuild_data_artifacts()
        grade = json.loads(json.dumps(grade_of(Project.objects.get(pk=project.pk), "external", "osint")))
        self.assertEqual(grade["computed_score"], 1.0, grade)
        self.assertEqual(grade["details"]["inputs"]["breach_with_password"], {"__scoring__": "not_in_scope"})
        self.assertEqual(grade["rule_version"], default_rules_version("external", "osint"))
        replay = replay_grade("external", "osint", grade)
        self.assertEqual((replay.result.aggregate, replay.matches), (1.0, True))
        # Had it been read back as the text it was once stored as, the clean rule could not be decided.
        as_text = copy.deepcopy(grade)
        as_text["details"]["inputs"]["breach_with_password"] = "not in scope"
        self.assertIsNot(replay_grade("external", "osint", as_text).matches, True)

    def test_a_fraction_and_a_boundary(self):
        self.post_json({"areas": {"system_config": {"average_pass": 85.005, "average_fail": 14.995}}})
        grade = json.loads(json.dumps(self.grade("internal", "system_configuration")))
        self.assertIsNotNone(grade["computed_score"])
        inputs = grade["details"]["inputs"]
        self.assertEqual(inputs["passed"] + inputs["failed"], inputs["checked"])
        replay = replay_grade("internal", "system_configuration", grade)
        self.assertEqual(replay.reason, "")
        self.assertIs(replay.matches, True)

    def test_an_option_scored_in_code_is_not_replayed_from_rules(self):
        replay = replay_grade("iam", "ad", {"computed_score": 3.0, "rule_version": "code-2.abc", "details": {}})
        self.assertIsNone(replay.result)
        self.assertIn("scored in code", replay.reason)


# ---------------------------------------------------------------------------
# CW-C05: one way of reading a number, at every way in
# ---------------------------------------------------------------------------


class BooleanCountTests(EditorBase):
    def test_the_reviews_case(self):
        normalized = _normalize_area_payload("osint", dict(OSINT_ZERO, total_buckets=False))
        self.assertIsNone(normalized["total_buckets"])
        inputs = rule_inputs.external_osint_inputs(normalized, {}, EXPRESS)
        result = score_from_rules(inputs, RULES[("external", "osint")])
        self.assertIsNone(result.aggregate)
        self.assertNotIn("Nothing found", result.explanations["score"])

    def test_a_yes_or_no_is_never_a_count(self):
        for value in (True, False):
            self.assertIsNone(_as_int(value))
            self.assertIsNone(_as_measure(value))
            self.assertIsNone(numbers.whole_number(value))
            self.assertIsNone(numbers.whole_number_between(value))
            self.assertIsNone(coerce_field({"type": "number"}, value))
            self.assertIsNone(coerce_field({"type": "decimal"}, value))
            self.assertIsNone(rule_inputs.count(value))
        for area, field in (("osint", "total_leaks"), ("snmp", "total_systems"), ("sql", "weak_creds"),
                            ("wireless", "open_count"), ("system_config", "average_pass")):
            with self.subTest(area=area):
                self.assertIsNone(_normalize_area_payload(area, {field: False}).get(field))
                self.assertIsNone(_normalize_area_payload(area, {field: True}).get(field))
        # A checkbox is still a checkbox.
        self.assertIs(coerce_field({"type": "checkbox"}, False), False)
        self.assertIs(coerce_field({"type": "checkbox"}, True), True)

    def test_through_the_real_save_a_false_is_not_a_clean_count(self):
        OptionScoringMode.objects.create(area="external", option="osint", mode="prefill")
        self.post_json({"areas": {"osint": dict(OSINT_ZERO, total_buckets=False, breach_with_password=0)}})
        self.assertIsNone(self.stored().workbook_data["osint"]["total_buckets"])
        grade = self.grade("external", "osint")
        self.assertEqual((grade["score"], grade["computed_score"], grade["not_assessed"]), (None, None, ["score"]))
        self.assertIn("Storage buckets found", grade["explanations"]["score"])
        self.assertIsNone(self.grades("external").get("total"))
        # The real zero is clean.
        self.post_json({"areas": {"osint": {"total_buckets": 0}}})
        self.assertEqual(self.grade("external", "osint")["score"], 1.0)


class ExactNumberTests(SimpleTestCase):
    def test_the_reviews_case(self):
        self.assertIsNone(coerce_field({"type": "number"}, "999999999999.00001"))

    def test_a_card_number_is_read_exactly(self):
        number = {"type": "number"}
        accepted = {"0": 0, "12": 12, " 12 ": 12, "12.0": 12, "12.000": 12, "+7": 7, "1,234": 1234, 12: 12,
                    12.0: 12, "999999999999": 999999999999, "1000000000000": 10**12, 10**12: 10**12}
        for value, expected in accepted.items():
            with self.subTest(accepted=value):
                self.assertEqual(coerce_field(number, value), expected)
                self.assertIsInstance(coerce_field(number, value), int)
        refused = ["999999999999.00001", "0.5", 0.5, "1.0000000000000000001", "12.50", "-1", -1, "-0.5",
                   "1000000000001", 10**12 + 1, "1e3", "1e999", "Infinity", "NaN", float("inf"), float("nan"),
                   "twelve", "12 34", "0x10", "1_000", [], {}, True, False]
        for value in refused:
            with self.subTest(refused=value):
                self.assertIsNone(coerce_field(number, value))
        self.assertIsNone(coerce_field(number, ""))
        self.assertIsNone(coerce_field(number, None))

    def test_limits_apply_after_the_number_is_read(self):
        limited = {"type": "number", "min": 1, "max": 10}
        self.assertEqual([coerce_field(limited, value) for value in ("1", "10", "0", "11", "10.0", "10.5")],
                         [1, 10, None, None, 10, None])
        below = {"type": "number", "min": -5}
        self.assertEqual([coerce_field(below, value) for value in ("-5", -5, "-5.0", "-6", "-4.5", "3")],
                         [-5, -5, -5, None, None, 3])
        self.assertEqual(numbers.whole_number_between("-0"), 0)
        self.assertIsNone(numbers.whole_number_between("--5", minimum=None))

    def test_a_decimal_field_keeps_its_fraction_and_is_finite(self):
        decimal = {"type": "decimal"}
        self.assertEqual(coerce_field(decimal, "12.5"), 12.5)
        self.assertEqual(coerce_field(decimal, 0.25), 0.25)
        self.assertEqual(coerce_field(decimal, "3"), 3.0)
        for value in ("-1", "1e999", "Infinity", "NaN", float("inf"), "x", True, "1e3"):
            with self.subTest(value=value):
                self.assertIsNone(coerce_field(decimal, value))
        self.assertEqual(coerce_field({"type": "decimal", "min": -1, "max": 1}, "-0.5"), -0.5)
        self.assertIsNone(coerce_field({"type": "decimal", "min": -1, "max": 1}, "1.5"))

    def test_the_older_reader_of_required_uploads_never_fails(self):
        for value in ("Infinity", "-Infinity", "NaN", "1e999", float("inf"), float("nan"), 10**400, None, "", "x",
                      [], {}):
            with self.subTest(value=str(value)[:8]):
                self.assertEqual(workbook._as_int(value), 0)
        self.assertEqual([workbook._as_int(value) for value in (3, "4", 5.9, "6.2")], [3, 4, 5, 6])


class WorkbookCheckCoverageTests(EditorBase):
    def test_the_reviews_case(self):
        problems = dict(workbook_numbers.invalid_workbook_numbers({
            "wireless": {"rogue_confirmed": "Infinity", "undeclared_count": 0.9, "psk_recovered_count": False},
        }))
        self.assertEqual(set(problems), {"wireless.rogue_confirmed", "wireless.undeclared_count",
                                         "wireless.psk_recovered_count"})
        self.assertEqual(problems["wireless.psk_recovered_count"], "a yes or no is not a number")
        self.assertEqual(problems["wireless.undeclared_count"], "a count must be a whole number")

    def test_a_yes_or_no_where_a_measure_belongs_is_refused(self):
        for value in (True, False):
            problems = workbook_numbers.invalid_workbook_numbers({"system_config": {"average_pass": value}})
            self.assertEqual(problems, [("system_config.average_pass", "a yes or no is not a number")])
        self.assertEqual(workbook_numbers.invalid_workbook_numbers(
            {"system_config": {"average_pass": 91.25, "average_fail": "8.75"}}), [])
        self.assertEqual(numbers.invalid_numbers({"total": False, "name": True}, {"total"}),
                         [("total", "a yes or no is not a number")])

    def test_nested_places_added_this_round(self):
        bad = {
            "endpoint": {"endpoint_totals": {"audited_computers": "many"}, "cloud": {"missing": 1.5, "protected": 3}},
            "db_benchmark": {"pass_total": -1, "fail_total": 2},
            "internal_nexpose": {"total_high": True},
        }
        places = {place for place, _problem in workbook_numbers.invalid_workbook_numbers(bad)}
        self.assertEqual(places, {"endpoint.endpoint_totals.audited_computers", "endpoint.cloud.missing",
                                  "db_benchmark.pass_total", "internal_nexpose.total_high"})

    def test_every_count_a_scorer_reads_from_the_workbook_is_checked_on_import(self):
        """Read the scorers' source: a count read from the workbook must be one the import checks.

        This is what would have caught the three wireless counts. A new
        ``count(area.get("..."))`` with no entry in ``COUNT_FIELDS`` fails here.
        """

        checked = set()
        for _path, keys in workbook_numbers.COUNT_FIELDS + workbook_numbers.MEASURE_FIELDS:
            checked |= set(keys)
        # Read from an upload's own summary or rows (data_artifacts), not from the workbook.
        from_artifacts = {"unique_high", "unique_med", "unique_low", "high", "med"}
        readers = {"count", "whole_number", "typed_count", "_count", "finite_number", "typed_average"}
        folder = pathlib.Path(rule_inputs.__file__).parent
        sources = [folder / name for name in ("rule_inputs.py", "benchmarks.py", "typed_fields.py",
                                              "endpoint_cloud.py", "database.py", "internal_scan.py",
                                              "wireless_extra.py")]
        read = {}
        for source in sources:
            tree = ast.parse(source.read_text())
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call) or not node.args:
                    continue
                name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
                inner = node.args[0]
                if name not in readers or not isinstance(inner, ast.Call):
                    continue
                if getattr(inner.func, "attr", None) != "get" or not inner.args:
                    continue
                key = inner.args[0]
                if isinstance(key, ast.Constant) and isinstance(key.value, str):
                    read.setdefault(key.value, source.name)
        self.assertGreater(len(read), 40)
        missing = {key: where for key, where in read.items() if key not in checked | from_artifacts}
        self.assertEqual(missing, {})

    def test_an_import_holding_them_is_refused_and_the_project_keeps_what_it_had(self):
        self.post_json({"areas": {"osint": {"total_buckets": 4}}})
        before = self.stored()
        kept = (json.dumps(before.workbook_data, sort_keys=True),
                before.workbook_file.name if before.workbook_file else "")
        for workbook_data in ({"wireless": {"rogue_confirmed": "Infinity"}},
                              {"wireless": {"undeclared_count": 0.9}},
                              {"wireless": {"psk_recovered_count": False}},
                              {"system_config": {"average_pass": True}},
                              {"endpoint": {"cloud": {"missing": "1.5"}}}):
            with self.subTest(workbook=workbook_data):
                response = self.import_workbook(dict(workbook_data, osint={"total_buckets": 0}))
                self.assertIn("Nothing was changed", self.messages(response))
                after = self.stored()
                self.assertEqual((json.dumps(after.workbook_data, sort_keys=True),
                                  after.workbook_file.name if after.workbook_file else ""), kept)
        # One with nothing wrong is taken.
        response = self.import_workbook({"osint": {"total_buckets": 0},
                                         "wireless": {"open_count": 2, "open_captive_guest_count": 1}})
        self.assertNotIn("Nothing was changed", self.messages(response))
        self.assertEqual(self.stored().workbook_data["osint"]["total_buckets"], 0)


# ---------------------------------------------------------------------------
# CW-C08: calibration counts only scores an analyst is on record as having decided
# ---------------------------------------------------------------------------


def reference(entry, option_id="internal.sql", ca=True):
    return provenance.score_reference(entry, registry.definition_by_id(option_id), ca)


class ScoreReferenceTests(SimpleTestCase):
    def test_what_each_stored_score_is(self):
        typed = dict(TYPED_BY, score=3.0)
        override = {"score": 3.0, "score_source": "override", "score_override_note": "Compensating control.",
                    "score_override_by": "analyst", "score_override_at": "2026-12-01T10:00:00+00:00"}
        cases = [
            (typed, provenance.REFERENCE_TYPED),
            (dict(typed, score_typed_via="confirmed"), provenance.REFERENCE_CONFIRMED),
            (dict(typed, score_typed_via="import"), provenance.REFERENCE_IMPORTED),
            ({"score": 3.0, "score_source": "typed"}, provenance.REFERENCE_UNATTRIBUTED),
            ({"score": 3.0}, provenance.REFERENCE_UNATTRIBUTED),
            ({"score": 3.0, "score_source": "typed", "score_typed_by": "analyst"},
             provenance.REFERENCE_UNATTRIBUTED),
            ({"score": 3.0, "score_source": "typed", "score_typed_by": "  ", "score_typed_at": "x"},
             provenance.REFERENCE_UNATTRIBUTED),
            (override, provenance.REFERENCE_OVERRIDE),
            (dict(override, score_override_note=""), provenance.REFERENCE_NO_REASON),
            (dict(override, score_override_note="   "), provenance.REFERENCE_NO_REASON),
            (dict(override, score_override_by=None), provenance.REFERENCE_NO_REASON),
            ({"score": 3.0, "score_source": "override"}, provenance.REFERENCE_NO_REASON),
            (dict(typed, score=0.0), provenance.REFERENCE_OUT_OF_RANGE),
            (dict(typed, score=7), provenance.REFERENCE_OUT_OF_RANGE),
            (dict(override, score=6.5), provenance.REFERENCE_OUT_OF_RANGE),
            ({"score": 3.0, "score_source": "computed"}, provenance.REFERENCE_COMPUTED),
            ({"score": 3.0, "score_source": "analyst"}, provenance.REFERENCE_UNKNOWN),
            ({"score": None, "score_source": "typed"}, provenance.REFERENCE_NONE),
            ({"score": "x"}, provenance.REFERENCE_NONE),
            ({}, provenance.REFERENCE_NONE),
            (None, provenance.REFERENCE_NONE),
        ]
        for entry, expected in cases:
            with self.subTest(entry=entry):
                self.assertEqual(reference(entry), expected)
                summary = provenance.reference_summary(entry, registry.definition_by_id("internal.sql"), True)
                self.assertEqual(summary[1], expected in provenance.TRUSTED_REFERENCES)

    def test_a_tier_project_never_kept_sources_and_its_typed_scores_are_its_analysts(self):
        self.assertEqual(reference({"score": 3.0}, ca=False), provenance.REFERENCE_TIER)
        self.assertEqual(reference({"score": 3.0, "score_source": "typed"}, ca=False), provenance.REFERENCE_TIER)
        self.assertEqual(reference({"score": 9.0}, ca=False), provenance.REFERENCE_OUT_OF_RANGE)
        # Scored in code on every project, so a score with no source there was computed.
        self.assertEqual(reference({"score": 1.0}, "iam.ad_attack_paths", ca=False), provenance.REFERENCE_COMPUTED)
        self.assertEqual(reference({"score": 3.0, "score_source": "override"}, ca=False),
                         provenance.REFERENCE_NO_REASON)


def calibration_row(typed, source, reference_kind=None, computed=3.0, **extra):
    row = {"option": "internal.sql", "project_id": 1, "in_scope": True, "typed": typed, "computed": computed,
           "typed_source": source,
           "difference": None if typed is None or computed is None else round(computed - typed, 1)}
    if reference_kind is not None:
        row["reference"] = reference_kind
    row.update(extra)
    return row


class CalibrationReferenceTests(SimpleTestCase):
    def test_the_reviews_case(self):
        definition = registry.definition_by_id("internal.sql")
        for entry, reason in (({"score": 3.0, "score_source": "typed"}, calibration.EXCLUDED_UNATTRIBUTED),
                              ({"score": 3.0, "score_source": "override"}, calibration.EXCLUDED_NO_REASON)):
            with self.subTest(entry=entry):
                source = calibration.stored_score_source(entry, definition)
                # As the review built the row: a source, and nothing that says whose score it is.
                bare = {"option": "internal.sql", "project_id": 1, "in_scope": True, "typed": 3.0,
                        "computed": 3.0, "typed_source": source, "difference": 0.0}
                summary = calibration.summarise([bare])[0]
                self.assertEqual((summary["compared"], summary["within_one"], summary["agreement"]), (0, 0, None))
                self.assertFalse(summary["meets_target"])
                # And as compare_project builds it, with what the entry shows.
                row = dict(bare, reference=provenance.score_reference(entry, definition, True))
                summary = calibration.summarise([row])[0]
                self.assertEqual((summary["compared"], summary["meets_target"]), (0, False))
                self.assertEqual(summary["excluded"], {reason: 1})

    def test_only_a_trusted_reference_counts(self):
        trusted = [calibration_row(3.0, "typed", provenance.REFERENCE_TYPED),
                   calibration_row(3.0, "typed", provenance.REFERENCE_CONFIRMED),
                   calibration_row(3.0, "override", provenance.REFERENCE_OVERRIDE),
                   calibration_row(3.0, "typed", provenance.REFERENCE_TIER)]
        for row in trusted:
            self.assertEqual(calibration.row_eligibility(row), (True, ""))
        left_out = [
            (calibration_row(3.0, "typed", provenance.REFERENCE_UNATTRIBUTED), calibration.EXCLUDED_UNATTRIBUTED),
            (calibration_row(3.0, "typed", provenance.REFERENCE_IMPORTED), calibration.EXCLUDED_IMPORTED),
            (calibration_row(3.0, "override", provenance.REFERENCE_NO_REASON), calibration.EXCLUDED_NO_REASON),
            (calibration_row(3.0, "typed", provenance.REFERENCE_UNKNOWN), calibration.EXCLUDED_UNKNOWN_SOURCE),
            (calibration_row(3.0, "typed"), calibration.EXCLUDED_UNKNOWN_SOURCE),
            (calibration_row(3.0, "typed", ""), calibration.EXCLUDED_UNKNOWN_SOURCE),
            (calibration_row(3.0, "typed", "trusted"), calibration.EXCLUDED_UNKNOWN_SOURCE),
            (calibration_row(3.0, "computed", provenance.REFERENCE_TYPED), calibration.EXCLUDED_COMPUTED),
            (calibration_row(3.0, "analyst", provenance.REFERENCE_TYPED), calibration.EXCLUDED_UNKNOWN_SOURCE),
            (calibration_row(7.0, "typed", provenance.REFERENCE_TYPED), calibration.EXCLUDED_OUT_OF_RANGE),
            (calibration_row(0.5, "typed", provenance.REFERENCE_TYPED), calibration.EXCLUDED_OUT_OF_RANGE),
            (calibration_row(None, "typed", provenance.REFERENCE_TYPED), calibration.EXCLUDED_NO_ANALYST_SCORE),
            (calibration_row(3.0, "typed", provenance.REFERENCE_TYPED, computed=None),
             calibration.EXCLUDED_NOT_SCORED),
            (calibration_row(3.0, "typed", provenance.REFERENCE_TYPED, computed=9.0),
             calibration.EXCLUDED_NOT_SCORED),
            (calibration_row(3.0, "typed", provenance.REFERENCE_TYPED, partial=True), calibration.EXCLUDED_FLOOR),
            (calibration_row(3.0, "typed", provenance.REFERENCE_TYPED, error="derive"),
             calibration.EXCLUDED_DERIVE_ERROR),
            (calibration_row(3.0, "typed", provenance.REFERENCE_TYPED, error=True), calibration.EXCLUDED_ERROR),
            (calibration_row(3.0, "typed", provenance.REFERENCE_TYPED, in_scope=False),
             calibration.EXCLUDED_OUT_OF_SCOPE),
        ]
        for row, reason in left_out:
            with self.subTest(reason=reason, row=row):
                self.assertEqual(calibration.row_eligibility(row), (False, reason))
        # Any number of scores that are not an analyst's meet nothing; the target is worked out from the rest.
        summary = calibration.summarise([row for row, _reason in left_out])[0]
        self.assertEqual((summary["compared"], summary["agreement"], summary["meets_target"]), (0, None, False))
        summary = calibration.summarise(trusted + [row for row, _reason in left_out])[0]
        self.assertEqual((summary["compared"], summary["within_one"], summary["meets_target"]), (4, 4, True))
        self.assertEqual(sum(summary["excluded"].values()), len(left_out))


class CalibrationProvenanceProjectTests(EditorBase):
    """Real projects: what calibration counts, the review list, and confirming a score."""

    def typed_values(self):
        self.post_json({"areas": {"firewall": {"rules_total": 100, "rules_no_reason": 30, "rules_any_any": 0}}})

    def row(self, option_id="firewall.rules", project=None):
        rows = calibration.compare_project(project or self.stored(), calibration.scored_definitions([option_id]))
        return rows[0]

    def set_entry(self, **entry):
        project = self.stored()
        workbook_data = copy.deepcopy(project.workbook_data)
        current = workbook_data["external_internal_grades"]["firewall"].get("rules") or {}
        kept = {key: value for key, value in current.items()
                if key in ("computed_score", "details", "explanations", "metric_scores", "rule_version",
                           "score_mode", "not_assessed", "not_scored")}
        workbook_data["external_internal_grades"]["firewall"]["rules"] = dict(kept, **entry)
        return store_unchecked(project, workbook_data=workbook_data)

    def test_a_score_typed_on_the_page_counts(self):
        self.typed_values()
        self.post_json({"scores": {"firewall": {"rules": 4.0}}})
        row = self.row()
        self.assertEqual((row["computed"], row["typed"], row["reference"], row["eligible"]),
                         (4.0, 4.0, provenance.REFERENCE_TYPED, True))
        self.assertEqual(provenance.unattributed_scores(self.stored()), [])

    def test_a_score_with_no_typist_does_not_count_until_it_is_confirmed(self):
        self.typed_values()
        # As the earlier import or the earlier change of mode left one: equal to the computed score.
        self.set_entry(score=4.0, risk="Medium", score_source="typed")
        row = self.row()
        self.assertEqual((row["typed"], row["typed_source"], row["reference"]),
                         (4.0, "typed", provenance.REFERENCE_UNATTRIBUTED))
        self.assertEqual((row["eligible"], row["excluded"]), (False, calibration.EXCLUDED_UNATTRIBUTED))
        summary = calibration.summarise([row])[0]
        self.assertEqual((summary["compared"], summary["meets_target"]), (0, False))
        listed = provenance.unattributed_scores(self.stored())
        self.assertEqual([(entry["option"], entry["reference"], entry["held"]) for entry in listed],
                         [("firewall.rules", provenance.REFERENCE_UNATTRIBUTED, False)])
        self.assertIn("equal to the computed score", listed[0]["reason"])

        # Posting the page back as it is confirms nothing.
        self.post_json({"scores": {"firewall": {"rules": 4.0}}})
        self.assertNotIn("score_typed_by", self.grade("firewall", "rules"))
        self.assertFalse(self.row()["eligible"])

        # Confirming it does, as the person who confirmed it, and says that is what happened.
        self.post_json({"scores": {"firewall": {"rules": 4.0}}, "score_confirmations": {"firewall": {"rules": 4.0}}})
        grade = self.grade("firewall", "rules")
        self.assertEqual((grade["score"], grade["score_source"], grade["score_typed_via"]),
                         (4.0, "typed", "confirmed"))
        self.assertEqual(grade["score_typed_by"], self.editor.username)
        self.assertTrue(grade["score_typed_at"])
        last = grade[OVERRIDE_HISTORY_KEY][-1]
        self.assertEqual((last["action"], last["from"], last["to"], last["by"]),
                         ("confirmed", 4.0, 4.0, self.editor.username))
        row = self.row()
        self.assertEqual((row["reference"], row["eligible"]), (provenance.REFERENCE_CONFIRMED, True))
        self.assertEqual(provenance.unattributed_scores(self.stored()), [])
        # The same confirmation sent again changes nothing: it is already recorded.
        at = grade["score_typed_at"]
        self.post_json({"scores": {"firewall": {"rules": 4.0}}, "score_confirmations": {"firewall": {"rules": 4.0}}})
        again = self.grade("firewall", "rules")
        self.assertEqual((again["score_typed_at"], len(again[OVERRIDE_HISTORY_KEY])), (at, 1))

    def test_a_score_typed_in_place_of_one_that_needed_confirming_is_typed_not_confirmed(self):
        self.typed_values()
        self.set_entry(score=4.0, risk="Medium", score_source="typed")
        self.post_json({"scores": {"firewall": {"rules": 2.0}}})
        grade = self.grade("firewall", "rules")
        self.assertEqual((grade["score"], grade["score_typed_by"]), (2.0, self.editor.username))
        self.assertNotIn("score_typed_via", grade)
        self.assertEqual(self.row()["reference"], provenance.REFERENCE_TYPED)

    def test_a_confirmation_cannot_be_sent_for_what_is_not_there_to_confirm(self):
        # Each of these was passed over in silence before review round 3. A confirmation is now
        # recorded or the save is refused (test_ca_part_c_round3 has every case).
        self.typed_values()
        # No score: nothing to confirm.
        self.post_json({"scores": {"firewall": {"rules": None}}, "score_confirmations": {"firewall": {"rules": 4.0}}},
                       status=409)
        self.assertNotIn("score_typed_by", self.grade("firewall", "rules"))
        # A score typed by someone: it stays theirs.
        self.set_entry(score=4.0, risk="Medium", **TYPED_BY)
        self.post_json({"scores": {"firewall": {"rules": 4.0}}, "score_confirmations": {"firewall": {"rules": 4.0}}},
                       status=409)
        grade = self.grade("firewall", "rules")
        self.assertEqual((grade["score_typed_by"], grade.get("score_typed_via")), ("analyst", None))
        # Not in the form that names the score, or for an option that has none to confirm.
        for confirmations in ("rules", {"firewall": "rules"}, {"firewall": ["rules"]}, {"external": {"rules": 4.0}},
                              {"firewall": [None, 3]}, 7):
            with self.subTest(confirmations=confirmations):
                self.post_json({"scores": {"firewall": {"rules": 4.0}}, "score_confirmations": confirmations},
                               status=400)
        self.assertEqual(self.grade("firewall", "rules")["score_typed_by"], "analyst")

    def test_an_imported_score_names_its_importer_and_waits_to_be_confirmed(self):
        self.typed_values()
        project = self.stored()
        exported = copy.deepcopy(project.workbook_data)
        # A score nobody typed, laundered through an export: the file says "typed".
        exported["external_internal_grades"]["firewall"]["rules"] = {"score": 4.0, "score_source": "typed"}
        self.import_workbook(exported)
        grade = self.grade("firewall", "rules")
        self.assertEqual((grade["score"], grade["score_typed_via"], grade["score_typed_by"]),
                         (4.0, "import", self.editor.username))
        row = self.row()
        self.assertEqual((row["reference"], row["eligible"], row["excluded"]),
                         (provenance.REFERENCE_IMPORTED, False, calibration.EXCLUDED_IMPORTED))
        self.assertEqual([entry["reference"] for entry in provenance.unattributed_scores(self.stored())],
                         [provenance.REFERENCE_IMPORTED])
        self.post_json({"scores": {"firewall": {"rules": 4.0}}, "score_confirmations": {"firewall": {"rules": 4.0}}})
        self.assertEqual(self.grade("firewall", "rules")["score_typed_via"], "confirmed")
        self.assertTrue(self.row()["eligible"])

    def test_an_override_needs_its_reason(self):
        self.typed_values()
        OptionScoringMode.objects.create(area="firewall", option="rules", mode="prefill")
        self.post_json({"scores": {"firewall": {"rules": 4.0}}})
        self.assertEqual(self.row()["excluded"], calibration.EXCLUDED_COMPUTED)
        self.post_json({"scores": {"firewall": {"rules": 3.0}}, "score_overrides": {"firewall": ["rules"]},
                        "score_override_notes": {"firewall": {"rules": "Rules reviewed with the client."}}})
        row = self.row()
        self.assertEqual((row["typed"], row["reference"], row["eligible"]),
                         (3.0, provenance.REFERENCE_OVERRIDE, True))
        # The same override as it would stand with its reason lost.
        grade = self.grade("firewall", "rules")
        self.set_entry(**{key: value for key, value in grade.items()
                          if key in ("score", "risk", "score_source", "score_override_by", "score_override_at")})
        row = self.row()
        self.assertEqual((row["reference"], row["eligible"], row["excluded"]),
                         (provenance.REFERENCE_NO_REASON, False, calibration.EXCLUDED_NO_REASON))
        self.assertEqual([entry["reference"] for entry in provenance.unattributed_scores(self.stored())],
                         [provenance.REFERENCE_NO_REASON])

    def test_a_typed_score_in_prefill_can_be_confirmed_too(self):
        self.typed_values()
        self.set_entry(score=2.0, risk="Low", score_source="typed")
        OptionScoringMode.objects.create(area="firewall", option="rules", mode="prefill")
        self.post_json({"scores": {"firewall": {"rules": 2.0}}})
        grade = self.grade("firewall", "rules")
        self.assertEqual((grade["score"], grade["score_source"], grade["computed_score"]), (2.0, "typed", 4.0))
        self.assertFalse(self.row()["eligible"])
        self.post_json({"scores": {"firewall": {"rules": 2.0}}, "score_confirmations": {"firewall": {"rules": 2.0}}})
        grade = self.grade("firewall", "rules")
        self.assertEqual((grade["score"], grade["score_source"], grade["score_typed_via"],
                          grade["score_typed_by"]), (2.0, "typed", "confirmed", self.editor.username))
        row = self.row()
        self.assertEqual((row["eligible"], row["difference"]), (True, 2.0))

    def test_a_score_set_aside_is_listed_and_comes_back_as_it_was(self):
        self.typed_values()
        self.set_entry(score=4.0, risk="Medium", score_source="typed")
        project = self.stored()
        apply_scope(project, {"form": answers_for("Hybrid", "comprehensive"),
                              "adjustments": {"fw-rules": {"state": "removed", "reason": "Client asked"}}})
        project.save()
        project.rebuild_data_artifacts()
        project = self.stored()
        held = grade_of(project, "firewall", "rules")
        self.assertEqual((held["score"], held[OUT_OF_SCOPE_KEY]["score"]), (None, 4.0))
        row = self.row(project=project)
        self.assertEqual((row["in_scope"], row["eligible"], row["typed"]), (False, False, None))
        listed = provenance.unattributed_scores(project)
        self.assertEqual([(entry["option"], entry["held"]) for entry in listed], [("firewall.rules", True)])
        self.assertIn("set aside", listed[0]["reason"])
        out = io.StringIO()
        call_command("review_score_provenance", "--project-id", str(project.pk), stdout=out)
        self.assertIn("set aside while the option is out of scope", out.getvalue())
        # Back in scope it is the score again, and still nobody's until someone confirms it.
        apply_scope(project, {"form": answers_for("Hybrid", "comprehensive"), "adjustments": {}})
        project.save()
        project.rebuild_data_artifacts()
        row = self.row()
        self.assertEqual((row["typed"], row["reference"], row["eligible"]),
                         (4.0, provenance.REFERENCE_UNATTRIBUTED, False))

    def test_values_that_could_not_be_worked_out_are_not_compared(self):
        self.typed_values()
        self.post_json({"scores": {"firewall": {"rules": 4.0}}})
        definition = registry.definition_by_id("firewall.rules")
        self.assertTrue(self.row()["eligible"])

        def broken(area, artifacts, context):
            raise ValueError("unreadable upload")

        with registered(*[
            (scoring_rules_replace(candidate, derive=broken) if candidate.option_id == "firewall.rules" else candidate)
            for candidate in registry.all_definitions()
        ]):
            row = self.row()
        self.assertEqual(definition.option_id, row["option"])
        self.assertIsNone(row["computed"])
        self.assertEqual((row["eligible"], row["excluded"]), (False, calibration.EXCLUDED_DERIVE_ERROR))

    def test_a_tier_projects_score_counts_and_the_command_changes_nothing(self):
        tier = ProjectFactory()
        tier.scoping = {"internal": {"selected": True, "sql": True}}
        tier.workbook_data = {
            "sql": {"total_open": 2, "weak_creds": 0, "unsupported_dbs": {"confirm": "Yes", "count": 1}},
            "external_internal_grades": {"internal": {"sql": {"score": 4.0}}},
        }
        tier.save()
        tier = Project.objects.get(pk=tier.pk)
        row = calibration.compare_project(tier, calibration.scored_definitions(["internal.sql"]))[0]
        self.assertEqual((row["reference"], row["eligible"]), (provenance.REFERENCE_TIER, True))
        self.typed_values()
        self.set_entry(score=4.0, risk="Medium", score_source="typed")
        before = {project.pk: json.dumps(project.workbook_data, sort_keys=True) for project in Project.objects.all()}
        out = io.StringIO()
        call_command("calibrate_scoring", "--all", stdout=out)
        text = out.getvalue()
        self.assertIn(calibration.EXCLUDED_UNATTRIBUTED, text)
        self.assertIn("reference", text)
        line = next(line for line in text.splitlines() if line.strip().startswith("firewall.rules:"))
        self.assertIn("nothing to compare, so the target is not met", line)
        self.assertEqual({project.pk: json.dumps(project.workbook_data, sort_keys=True)
                          for project in Project.objects.all()}, before)


def scoring_rules_replace(definition, **changes):
    from dataclasses import replace

    return replace(definition, **changes)
