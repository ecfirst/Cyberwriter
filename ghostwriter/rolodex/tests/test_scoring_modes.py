"""Part C: advisory and pre-fill scores, and Attack Paths behind the registry.

An advisory score is shown beside the score the analyst types and changes
nothing the report reads. A pre-fill score is the option's score. Moving an
option from one to the other never invents an override and never discards
what an analyst typed.
"""

import json

from django.test import Client, SimpleTestCase, TestCase
from django.urls import reverse

from ghostwriter.factories import MgrFactory, ProjectFactory
from ghostwriter.rolodex.models import OptionScoringMode, Project, ScoringRule
from ghostwriter.rolodex.option_cards import build_option_cards, build_option_scoring
from ghostwriter.rolodex.scoring import registry
from ghostwriter.rolodex.scoring.apply import (
    _grade_entry,
    _retired_advisory_entry,
    drop_imported_overrides,
)
from ghostwriter.rolodex.scoring.rules import record_rules_change
from ghostwriter.rolodex.scoring.types import OptionScore
from ghostwriter.rolodex.tests.test_scoring_registry import ca_project, csv_file, registered, standin
from ghostwriter.rolodex.tests.test_scoring_rules import add_rules, rule_option
from ghostwriter.rolodex.workbook_entry import _normalize_score_map

PASSWORD = "SuperNaturalReporting!"
RISK_MAP = _normalize_score_map({"Low": ("1.0", "1.9"), "Medium": ("2.0", "4.9"), "High": ("5.0", "6.0")})
KERBEROASTABLE = "Account,SPN,PasswordLastSet,LastLogonDate,DaysSincePwdSet,Privileged\n"


def computed(score, version="rules-1"):
    scores = {"score": score}
    return OptionScore(
        metric_scores=scores,
        not_assessed=[key for key, value in scores.items() if value is None],
        aggregate=None if score is None else float(score),
        explanations={"score": "Because."},
        extra={"rule_version": version},
    )


class GradeEntryTests(SimpleTestCase):
    """What the rebuild writes for one option, by mode and by what was stored before."""

    def entry(self, existing, score, mode, default_mode=None):
        return _grade_entry(
            existing, computed(score), RISK_MAP, mode=mode, default_mode=default_mode or mode, version="rules-1"
        )

    def test_advisory_keeps_the_typed_score_and_puts_the_computed_one_beside_it(self):
        entry = self.entry({"score": 2.0, "risk": "Medium"}, 5, "advisory")
        self.assertEqual((entry["score"], entry["risk"], entry["score_source"]), (2.0, "Medium", "typed"))
        self.assertEqual((entry["computed_score"], entry["score_mode"], entry["rule_version"]),
                         (5.0, "advisory", "rules-1"))
        self.assertEqual(entry["explanations"], {"score": "Because."})

    def test_advisory_with_nothing_typed_has_no_score(self):
        entry = self.entry(None, 5, "advisory")
        self.assertIsNone(entry["score"])
        self.assertIsNone(entry["risk"])
        self.assertEqual(entry["computed_score"], 5.0)

    def test_prefill_with_nothing_typed_takes_the_computed_score(self):
        for existing in (None, {}, {"score": None, "score_source": "typed"}):
            with self.subTest(existing=existing):
                entry = self.entry(existing, 5, "prefill", default_mode="advisory")
                self.assertEqual((entry["score"], entry["risk"], entry["score_source"]), (5.0, "High", "computed"))

    def test_a_score_typed_before_the_move_to_prefill_stays_as_typed(self):
        # Marked typed by an advisory rebuild, or typed before the option had a scorer at all.
        for existing in ({"score": 2.0, "score_source": "typed"}, {"score": 2.0, "risk": "Medium"}):
            with self.subTest(existing=existing):
                entry = self.entry(existing, 5, "prefill", default_mode="advisory")
                self.assertEqual((entry["score"], entry["score_source"]), (2.0, "typed"))
                self.assertEqual(entry["computed_score"], 5.0)
                self.assertNotIn("score_override_note", entry)
                self.assertNotIn("score_override_by", entry)

    def test_an_option_that_was_always_prefill_follows_the_computed_score(self):
        # No source recorded and prefill by default: the stored score was computed, not typed.
        entry = self.entry({"score": 2.0, "risk": "Medium"}, 5, "prefill", default_mode="prefill")
        self.assertEqual((entry["score"], entry["score_source"]), (5.0, "computed"))

    def test_an_override_survives_in_prefill_and_becomes_typed_in_advisory(self):
        override = {"score": 3.0, "score_source": "override", "score_override_note": "Reason",
                    "score_override_by": "amy"}
        kept = self.entry(override, 5, "prefill")
        self.assertEqual((kept["score"], kept["score_source"], kept["score_override_note"]),
                         (3.0, "override", "Reason"))
        advisory = self.entry(override, 5, "advisory")
        self.assertEqual((advisory["score"], advisory["score_source"]), (3.0, "typed"))

    def test_an_advisory_option_out_of_scope_keeps_the_typed_score_only(self):
        entry = _retired_advisory_entry(self.entry({"score": 2.0}, 5, "advisory"))
        self.assertEqual(entry["score"], 2.0)
        self.assertIsNone(entry["computed_score"])
        self.assertEqual((entry["metric_scores"], entry["explanations"], entry["details"]), ({}, {}, {}))
        self.assertIsNone(_retired_advisory_entry(None))


class ModeViewBase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = MgrFactory(password=PASSWORD)

    def setUp(self):
        self.client_auth = Client()
        self.assertTrue(self.client_auth.login(username=self.user.username, password=PASSWORD))
        self.project = ca_project()
        self.url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})

    def post_json(self, payload):
        return self.client_auth.post(self.url, json.dumps(payload), content_type="application/json")

    def grades(self, area):
        return Project.objects.get(pk=self.project.pk).workbook_data["external_internal_grades"][area]

    def grade(self, area="external", option="osint"):
        return self.grades(area)[option]


class AdvisoryAndPrefillTests(ModeViewBase):
    def setUp(self):
        super().setUp()
        add_rules()
        self.enter = registered(rule_option())
        self.enter.__enter__()
        self.addCleanup(self.enter.__exit__, None, None, None)

    def type_values(self, **values):
        response = self.post_json({"areas": {"rulestand": values}})
        self.assertEqual(response.status_code, 200, response.content)
        return response

    def prefill(self):
        OptionScoringMode.objects.create(area="external", option="osint", mode="prefill")

    def test_an_advisory_score_changes_nothing_the_report_reads(self):
        self.type_values(high=2)
        grade = self.grade()
        self.assertEqual((grade["computed_score"], grade["score"], grade["risk"]), (5.0, None, None))
        self.assertEqual((grade["score_source"], grade["score_mode"], grade["rule_version"]),
                         ("typed", "advisory", "rules-1"))
        self.assertEqual(grade["explanations"], {"score": "2 high finding(s)."})
        self.assertEqual(grade["details"]["inputs"]["high"], 2)
        self.assertIsNone(self.grades("external")["total"])
        project = Project.objects.get(pk=self.project.pk)
        self.assertFalse(project.workbook_data["report_card"].get("external"))
        self.assertNotIn("score_risk_string", project.data_responses.get("rulestand", {}))

    def test_the_typed_score_is_the_score_and_needs_no_reason(self):
        self.type_values(high=2)
        response = self.post_json({"scores": {"external": {"osint": 2.0}}})
        self.assertEqual(response.status_code, 200, response.content)
        grade = self.grade()
        self.assertEqual((grade["score"], grade["score_source"], grade["computed_score"]), (2.0, "typed", 5.0))
        self.assertEqual(self.grades("external")["total"], 2.0)
        # A later rebuild leaves it alone, whatever is computed.
        self.type_values(high=0, medium=0)
        grade = self.grade()
        self.assertEqual((grade["score"], grade["computed_score"]), (2.0, 1.0))
        self.assertEqual(self.grades("external")["total"], 2.0)
        self.assertNotIn("score_override_note", grade)

    def test_nothing_entered_is_not_assessed(self):
        self.post_json({"scores": {"external": {"nexpose": 3.0}}})
        grade = self.grade()
        self.assertIsNone(grade["computed_score"])
        self.assertEqual(grade["not_assessed"], ["score"])

    def test_prefill_uses_the_computed_score(self):
        self.prefill()
        self.type_values(high=2)
        grade = self.grade()
        self.assertEqual((grade["score"], grade["risk"], grade["score_source"]), (5.0, "High", "computed"))
        self.assertEqual((grade["score_mode"], grade["rule_version"]), ("prefill", "rules-1"))
        self.assertEqual(self.grades("external")["total"], 5.0)
        # The page posts every box; a value it did not mark as edited is not an override.
        self.post_json({"scores": {"external": {"osint": 1.0}}})
        self.assertEqual(self.grade()["score"], 5.0)

    def test_moving_to_prefill_keeps_a_typed_score_until_the_analyst_decides(self):
        self.type_values(high=2)
        self.post_json({"scores": {"external": {"osint": 2.0}}})
        self.prefill()
        self.type_values(high=3)
        grade = self.grade()
        self.assertEqual((grade["score"], grade["score_source"], grade["computed_score"]), (2.0, "typed", 5.0))
        self.assertNotIn("score_override_note", grade)
        self.assertNotIn("score_override_history", grade)

        # Posted back unchanged, marked edited or not: still only typed.
        for payload in (
            {"scores": {"external": {"osint": 2.0}}},
            {"scores": {"external": {"osint": 2.0}}, "score_overrides": {"external": ["osint"]}},
        ):
            response = self.post_json(payload)
            self.assertEqual(response.status_code, 200, response.content)
            self.assertEqual((self.grade()["score"], self.grade()["score_source"]), (2.0, "typed"))

        # A change is an override, and an override needs a reason.
        change = {"scores": {"external": {"osint": 3.0}}, "score_overrides": {"external": ["osint"]}}
        refused = self.post_json(change)
        self.assertEqual(refused.status_code, 400)
        self.assertEqual((self.grade()["score"], self.grade()["score_source"]), (2.0, "typed"))
        change["score_override_notes"] = {"external": {"osint": "Findings are on a lab network"}}
        self.assertEqual(self.post_json(change).status_code, 200)
        grade = self.grade()
        self.assertEqual((grade["score"], grade["score_source"]), (3.0, "override"))
        self.assertEqual(grade["score_override_by"], self.user.username)

    def test_use_computed_hands_a_typed_score_to_the_computed_one(self):
        self.type_values(high=2)
        self.post_json({"scores": {"external": {"osint": 2.0}}})
        self.prefill()
        self.type_values(high=3)
        response = self.post_json(
            {"scores": {"external": {"osint": 2.0}}, "score_resets": {"external": ["osint"]}}
        )
        self.assertEqual(response.status_code, 200, response.content)
        grade = self.grade()
        self.assertEqual((grade["score"], grade["score_source"]), (5.0, "computed"))

    def test_a_change_of_rules_is_stored_with_the_next_score(self):
        self.type_values(high=2)
        self.assertEqual(self.grade()["rule_version"], "rules-1")
        ScoringRule.objects.filter(area="external", option="osint", position=1).update(score=6)
        record_rules_change("external", "osint", self.user)
        self.type_values(high=2)
        grade = self.grade()
        self.assertEqual((grade["computed_score"], grade["rule_version"]), (6.0, "rules-2"))

    def test_the_page_is_told_how_each_option_is_scored(self):
        response = self.client_auth.get(reverse("rolodex:project_detail", kwargs={"pk": self.project.pk}))
        self.assertEqual(response.status_code, 200)
        scoring = response.context["option_scoring_json"]
        self.assertEqual(scoring["external.osint"], {"mode": "advisory", "rules": True, "label": "Rule stand-in"})
        self.assertContains(response, 'id="project-option-scoring"')
        self.assertFalse(response.context["option_cards_json"]["external.osint"]["scored"])
        self.assertEqual(response.context["option_cards_json"]["external.osint"]["score_mode"], "advisory")
        self.prefill()
        self.assertEqual(build_option_scoring(self.project)["external.osint"]["mode"], "prefill")
        self.assertTrue(build_option_cards(self.project)["external.osint"]["scored"])

    def test_a_tier_project_has_no_computed_scores(self):
        project = ProjectFactory()
        self.assertEqual(build_option_scoring(project), {})

    def test_an_imported_workbook_keeps_an_advisory_typed_score_and_drops_claimed_overrides(self):
        workbook = {
            "external_internal_grades": {
                "external": {
                    "osint": {
                        "score": 2.0,
                        "score_source": "override",
                        "score_override_note": "claimed",
                        "score_override_by": "someone",
                        "score_override_history": [{"action": "set"}],
                    }
                }
            }
        }
        entry = drop_imported_overrides(json.loads(json.dumps(workbook)))["external_internal_grades"]["external"]
        self.assertEqual(entry["osint"], {"score": 2.0, "score_source": "typed"})
        self.prefill()
        entry = drop_imported_overrides(json.loads(json.dumps(workbook)))["external_internal_grades"]["external"]
        self.assertEqual(entry["osint"], {"score": None, "risk": None, "score_source": "computed"})


class CodeScorerInAdvisoryTests(ModeViewBase):
    """An administrator can also move an option scored in code to advisory."""

    def test_its_score_becomes_typed_and_its_risk_words_leave_the_report(self):
        with registered(standin()):
            data = {"option_upload": csv_file("Host,Share,Note\nfs1,Data,open\n"), "option": "internal.shares",
                    "upload_key": "inventory"}
            self.assertEqual(self.client_auth.post(self.url, data).status_code, 200)
            grade = self.grade("internal", "shares")
            self.assertEqual((grade["score"], grade["score_source"], grade["rule_version"]),
                             (5.0, "computed", "code-1"))
            project = Project.objects.get(pk=self.project.pk)
            self.assertEqual(project.data_responses["standin"]["open_shares_risk_string"], "High")

            OptionScoringMode.objects.create(area="internal", option="shares", mode="advisory")
            self.post_json({"scores": {"internal": {"shares": 3.0}}})
            grade = self.grade("internal", "shares")
            self.assertEqual((grade["score"], grade["score_source"], grade["computed_score"]), (3.0, "typed", 5.0))
            project = Project.objects.get(pk=self.project.pk)
            self.assertNotIn("open_shares_risk_string", project.data_responses.get("standin", {}))


class AttackPathsRegistryTests(ModeViewBase):
    """Attack Paths is scored through the registry on a project scoped by profile, depth and size."""

    DOMAIN = "corp.example.test"

    def attack_upload(self, text, metric="kerberoastable", project=None):
        url = self.url if project is None else reverse(
            "rolodex:project_workbook_data_update", kwargs={"pk": project.pk}
        )
        data = {"attack_paths_csv": csv_file(text), "domain": self.DOMAIN, "attack_paths_metric": metric}
        return self.client_auth.post(url, data)

    def rows(self, count):
        return KERBEROASTABLE + "".join(
            f"svc{index},http/app{index}.example.test,2020-01-01,2026-01-01,900,No\n" for index in range(count)
        )

    def test_it_is_registered_as_scored_in_code_and_pre_filled(self):
        definition = registry.get_definition("iam", "ad_attack_paths")
        self.assertIsNotNone(definition)
        self.assertEqual((definition.default_mode, definition.version, definition.risk_words),
                         ("prefill", "code-1", False))
        self.assertTrue(self.project.scoping["iam"]["ad_attack_paths"])
        self.assertEqual(build_option_scoring(self.project)["iam.ad_attack_paths"]["mode"], "prefill")
        self.assertNotIn("iam.ad_attack_paths", build_option_cards(self.project))

    def test_with_no_file_nothing_is_assessed_and_the_area_rests_on_the_other_options(self):
        response = self.post_json({"scores": {"iam": {"ad": 2.0, "password": 2.0}}})
        self.assertEqual(response.status_code, 200, response.content)
        iam = self.grades("iam")
        grade = iam["ad_attack_paths"]
        self.assertIsNone(grade["score"])
        self.assertIsNone(grade["risk"])
        self.assertIsNone(grade["computed_score"])
        self.assertEqual(len(grade["not_assessed"]), 20)
        self.assertEqual(set(grade["metric_scores"].values()), {None})
        self.assertEqual((grade["score_source"], grade["score_mode"], grade["rule_version"]),
                         ("computed", "prefill", "code-1"))
        # Never a 1: the area's total is what the two typed scores give.
        self.assertEqual(iam["total"], 2.0)

    def test_an_uploaded_file_is_scored_and_the_files_not_uploaded_are_not_assessed(self):
        self.post_json({"scores": {"iam": {"ad": 2.0, "password": 2.0}}})
        self.assertEqual(self.attack_upload(self.rows(4)).status_code, 200)
        grade = self.grade("iam", "ad_attack_paths")
        self.assertEqual(grade["metric_scores"]["kerberoastable"], 3)
        self.assertEqual((grade["score"], grade["computed_score"], grade["score_source"]), (3.0, 3.0, "computed"))
        self.assertNotIn("kerberoastable", grade["not_assessed"])
        self.assertEqual(len(grade["not_assessed"]), 19)
        self.assertIn("4 found, score 3", grade["explanations"]["kerberoastable"])
        self.assertIn(self.DOMAIN, grade["explanations"]["kerberoastable"])
        self.assertIn("no file", grade["explanations"]["asrep_roastable"])
        self.assertEqual(grade["details"]["domains"][self.DOMAIN]["metric_scores"]["kerberoastable"], 3)
        self.assertGreater(self.grades("iam")["total"], 2.0)
        project = Project.objects.get(pk=self.project.pk)
        self.assertEqual(project.data_responses["ad_attack_paths"]["kerberoastable_risk_string"], "Medium")

    def test_a_file_with_no_rows_was_checked_and_scores_one(self):
        self.assertEqual(self.attack_upload(KERBEROASTABLE).status_code, 200)
        grade = self.grade("iam", "ad_attack_paths")
        self.assertEqual(grade["metric_scores"]["kerberoastable"], 1)
        self.assertEqual(grade["score"], 1.0)
        self.assertEqual(len(grade["not_assessed"]), 19)

    def test_the_total_can_be_overridden_with_a_reason_and_handed_back(self):
        self.attack_upload(self.rows(4))
        change = {"scores": {"iam": {"ad_attack_paths": 5.0}}, "score_overrides": {"iam": ["ad_attack_paths"]}}
        self.assertEqual(self.post_json(change).status_code, 400)
        self.assertEqual(self.grade("iam", "ad_attack_paths")["score"], 3.0)
        change["score_override_notes"] = {"iam": {"ad_attack_paths": "Service accounts hold domain admin rights"}}
        self.assertEqual(self.post_json(change).status_code, 200)
        grade = self.grade("iam", "ad_attack_paths")
        self.assertEqual((grade["score"], grade["score_source"], grade["computed_score"]), (5.0, "override", 3.0))
        # It outlives a rebuild, and is handed back on request.
        self.attack_upload(self.rows(2))
        grade = self.grade("iam", "ad_attack_paths")
        self.assertEqual((grade["score"], grade["computed_score"]), (5.0, 2.0))
        self.post_json({"scores": {"iam": {"ad_attack_paths": 5.0}}, "score_resets": {"iam": ["ad_attack_paths"]}})
        grade = self.grade("iam", "ad_attack_paths")
        self.assertEqual((grade["score"], grade["score_source"]), (2.0, "computed"))

    def test_a_tier_project_is_scored_as_it_always_was(self):
        project = ProjectFactory()
        project.scoping = {"iam": {"selected": True, "ad": True, "ad_attack_paths": True, "password": True}}
        project.save()
        self.assertFalse(project.is_ca_model)
        url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": project.pk})
        response = self.client_auth.post(
            url, json.dumps({"scores": {"iam": {"ad": 2.0, "password": 2.0}}}), content_type="application/json"
        )
        self.assertEqual(response.status_code, 200, response.content)
        iam = Project.objects.get(pk=project.pk).workbook_data["external_internal_grades"]["iam"]
        # No file scores 1, and the entry holds only what it always held.
        self.assertEqual(iam["ad_attack_paths"]["score"], 1.0)
        self.assertEqual(set(iam["ad_attack_paths"]), {"score", "risk", "metric_scores"})
        self.assertEqual(set(iam["ad_attack_paths"]["metric_scores"].values()) - {None}, {1})
        self.assertLess(iam["total"], 2.0)

        self.assertEqual(self.attack_upload(self.rows(4), project=project).status_code, 200)
        iam = Project.objects.get(pk=project.pk).workbook_data["external_internal_grades"]["iam"]
        self.assertEqual(iam["ad_attack_paths"]["metric_scores"]["kerberoastable"], 3)
        self.assertEqual(iam["ad_attack_paths"]["metric_scores"]["asrep_roastable"], 1)
        self.assertNotIn("score_mode", iam["ad_attack_paths"])
