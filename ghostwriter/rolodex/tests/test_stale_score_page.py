"""A page older than the stored scores does not type over them.

The Scoring card posts every score back on a save, changed or not. Before
this, a typed score that differed from the stored one was taken as a
change, so a page opened before someone else changed a score put the old
one back and recorded it as typed by whoever saved. The page now says what
each box showed (``scores_shown``), and the server takes a typed score as
changed only where its box was changed (``workbook_entry._typed_score_to_take``).

Found while closing Part C review round 3 (CW-C08). Synthetic data only.
"""

import copy
import json
from decimal import Decimal

from django.test import SimpleTestCase
from django.urls import reverse

from ghostwriter.factories import ProjectAssignmentFactory, ProjectFactory
from ghostwriter.rolodex.models import OptionScoringMode, Project
from ghostwriter.rolodex.scoring import calibration, provenance
from ghostwriter.rolodex.scoring.apply import OUT_OF_SCOPE_KEY
from ghostwriter.rolodex.scoring.overrides import OVERRIDE_HISTORY_KEY, OverrideError, StaleScoreError
from ghostwriter.rolodex.tests.ca_helpers import apply_scope, store_unchecked
from ghostwriter.rolodex.tests.test_ca_part_c_review import EditorBase
from ghostwriter.rolodex.tests.test_ca_remediation import answers_for
from ghostwriter.rolodex.workbook_entry import _scores_shown, _typed_score_to_take

D = Decimal
OTHER = {"score_source": "typed", "score_typed_by": "colleague", "score_typed_at": "2026-12-10T09:00:00+00:00"}


class TypedScoreToTakeTests(SimpleTestCase):
    def take(self, stored, posted, shown):
        return _typed_score_to_take(stored, posted, shown, category="firewall", option_key="rules")

    def test_what_is_taken(self):
        cases = [
            # stored, posted, shown -> taken
            (D("4.0"), D("4.0"), D("4.0"), D("4.0")),   # nothing changed anywhere
            (D("4.0"), D("2.0"), D("2.0"), D("4.0")),   # the page is older; its box was not touched
            (None, D("2.0"), D("2.0"), None),            # likewise, and the score has since been cleared
            (D("4.0"), None, None, D("4.0")),            # an empty box on an older page
            (D("4.0"), D("3.0"), D("4.0"), D("3.0")),   # a change, made from the stored score
            (D("4.0"), None, D("4.0"), None),            # cleared, from the stored score
            (None, D("3.0"), None, D("3.0")),            # typed into an empty box that was empty
            (D("4.0"), D("4.0"), D("2.0"), D("4.0")),   # changed to what is stored now anyway
            (None, None, D("2.0"), None),                # cleared, and it is already clear
        ]
        for stored, posted, shown, taken in cases:
            with self.subTest(stored=stored, posted=posted, shown=shown):
                self.assertEqual(self.take(stored, posted, shown), taken)

    def test_a_change_made_from_a_score_that_is_no_longer_stored_is_refused(self):
        for stored, posted, shown in ((D("4.0"), D("3.0"), D("2.0")), (D("4.0"), D("3.0"), None),
                                      (None, D("3.0"), D("2.0")), (D("4.0"), None, D("2.0"))):
            with self.subTest(stored=stored, posted=posted, shown=shown):
                with self.assertRaises(StaleScoreError) as caught:
                    self.take(stored, posted, shown)
                self.assertEqual((caught.exception.status, caught.exception.field), (409, "scores.firewall.rules"))
                self.assertIn("was changed after this page was opened", str(caught.exception))
                self.assertIn("Nothing was saved", str(caught.exception))
                self.assertIsInstance(caught.exception, OverrideError)
        with self.assertRaises(StaleScoreError) as caught:
            self.take(None, D("3.0"), D("2.0"))
        self.assertIn("the page showed 2.0 and no score is stored now", str(caught.exception))

    def test_reading_what_the_page_showed(self):
        self.assertEqual(_scores_shown(None), {})
        self.assertEqual(_scores_shown({}), {})
        self.assertEqual(_scores_shown({"firewall": None, "iam": {}}), {})
        shown = _scores_shown({"firewall": {"rules": 4, "os": None, "configuration": "", "x": "3.5", "y": 2.0}})
        self.assertEqual(shown, {("firewall", "rules"): D("4.0"), ("firewall", "os"): None,
                                 ("firewall", "configuration"): None, ("firewall", "x"): D("3.5"),
                                 ("firewall", "y"): D("2.0")})
        # Read as a posted score is read, so a box that was not touched equals itself.
        self.assertEqual(_scores_shown({"a": {"b": 9, "c": 3.25, "d": -1}}),
                         {("a", "b"): D("6.0"), ("a", "c"): D("3.2"), ("a", "d"): D("0.0")})
        for bad in ("shown", 7, ["rules"], True, {"firewall": "rules"}, {"firewall": ["rules"]},
                    {"firewall": {"rules": "four"}}, {"firewall": {"rules": True}}, {"firewall": {"rules": [4]}},
                    {"firewall": {"rules": {"score": 4}}}, {"firewall": {"rules": float("nan")}}):
            with self.subTest(bad=bad):
                with self.assertRaises(StaleScoreError) as caught:
                    _scores_shown(bad)
                self.assertEqual(caught.exception.status, 400)
                self.assertTrue(caught.exception.field.startswith("scores_shown"))


class StalePageTests(EditorBase):
    """Through the signed-in save, for a score that is typed (its computed score is advisory)."""

    def setUp(self):
        super().setUp()
        self.post_json({"areas": {"firewall": {"rules_total": 100, "rules_no_reason": 30, "rules_any_any": 0}}})

    def set_entry(self, option="rules", **entry):
        project = self.stored()
        workbook_data = copy.deepcopy(project.workbook_data)
        current = workbook_data["external_internal_grades"]["firewall"].get(option) or {}
        kept = {key: value for key, value in current.items()
                if key in ("computed_score", "details", "explanations", "metric_scores", "rule_version",
                           "score_mode", "not_assessed", "not_scored")}
        workbook_data["external_internal_grades"]["firewall"][option] = dict(kept, **entry)
        return store_unchecked(project, workbook_data=workbook_data)

    def colleague_types(self, score, option="rules"):
        return self.set_entry(option, score=score, risk="Medium", **OTHER)

    def save(self, posted, shown="absent", status=200, option="rules", **more):
        payload = {"scores": {"firewall": {option: posted}}}
        if shown != "absent":
            payload["scores_shown"] = {"firewall": {option: shown}}
        payload.update(more)
        return self.post_json(payload, status=status)

    def snapshot(self):
        return json.dumps(self.stored().workbook_data, sort_keys=True)

    def test_a_page_older_than_the_score_does_not_put_the_old_score_back(self):
        # The page was drawn showing 2. A colleague has typed 4 since. The page is saved untouched.
        self.colleague_types(4.0)
        self.save(2.0, shown=2.0)
        grade = self.grade("firewall", "rules")
        self.assertEqual((grade["score"], grade["score_typed_by"], grade["score_typed_at"]),
                         (4.0, "colleague", OTHER["score_typed_at"]))
        self.assertNotIn(OVERRIDE_HISTORY_KEY, grade)
        self.assertEqual(self.grades("firewall")["total"], 4.0)
        row = calibration.compare_project(self.stored(), calibration.scored_definitions(["firewall.rules"]))[0]
        self.assertEqual((row["typed"], row["reference"]), (4.0, provenance.REFERENCE_TYPED))
        # The same with an empty box on the older page, and with a box showing a score since cleared.
        self.save(None, shown=None)
        self.assertEqual(self.grade("firewall", "rules")["score"], 4.0)
        self.set_entry(score=None, risk=None, score_source="typed")
        self.save(2.0, shown=2.0)
        self.assertIsNone(self.grade("firewall", "rules")["score"])
        self.assertNotIn("score_typed_by", self.grade("firewall", "rules"))

    def test_before_the_page_said_what_it_showed_the_old_score_went_back(self):
        # A save that does not say what the boxes showed is taken as it always was.
        self.colleague_types(4.0)
        self.save(2.0)
        grade = self.grade("firewall", "rules")
        self.assertEqual((grade["score"], grade["score_typed_by"]), (2.0, self.editor.username))

    def test_a_change_made_on_the_page_is_taken(self):
        self.colleague_types(4.0)
        self.save(3.0, shown=4.0)
        grade = self.grade("firewall", "rules")
        self.assertEqual((grade["score"], grade["score_source"], grade["score_typed_by"]),
                         (3.0, "typed", self.editor.username))
        self.assertNotIn("score_typed_via", grade)
        # Cleared.
        self.save(None, shown=3.0)
        self.assertIsNone(self.grade("firewall", "rules")["score"])
        # Typed into a box that was empty.
        self.save(5.0, shown=None)
        self.assertEqual((self.grade("firewall", "rules")["score"], self.grade("firewall", "rules")["score_typed_by"]),
                         (5.0, self.editor.username))

    def test_a_change_made_on_an_older_page_is_refused_whole(self):
        self.post_json({"areas": {"osint": {"total_buckets": 0}}})
        self.colleague_types(4.0)
        before = self.snapshot()
        for posted, shown in ((3.0, 2.0), (None, 2.0), (3.0, None)):
            with self.subTest(posted=posted, shown=shown):
                response = self.save(posted, shown=shown, status=409, areas={"osint": {"total_buckets": 9}})
                body = response.json()
                self.assertEqual(body["field"], "scores.firewall.rules")
                self.assertIn("The rules score was changed after this page was opened", body["error"])
                self.assertIn("4.0 is stored now", body["error"])
                self.assertEqual(self.snapshot(), before)
        # Changed to what the colleague typed: nothing to do, and it stays the colleague's.
        self.save(4.0, shown=2.0)
        self.assertEqual(self.grade("firewall", "rules")["score_typed_by"], "colleague")

    def test_each_score_in_a_save_is_judged_alone(self):
        self.post_json({"areas": {"firewall": {"unique_high": 0, "unique_med": 0, "unique_low": 0}}})
        self.colleague_types(4.0, "rules")
        self.colleague_types(2.0, "configuration")
        # The page showed rules at 3 (older) and configuration at 2; only configuration was changed.
        self.post_json({"scores": {"firewall": {"rules": 3.0, "configuration": 5.0}},
                        "scores_shown": {"firewall": {"rules": 3.0, "configuration": 2.0}}})
        rules, configuration = self.grade("firewall", "rules"), self.grade("firewall", "configuration")
        self.assertEqual((rules["score"], rules["score_typed_by"]), (4.0, "colleague"))
        self.assertEqual((configuration["score"], configuration["score_typed_by"]), (5.0, self.editor.username))
        # A score the page does not say anything about is taken as it always was.
        self.post_json({"scores": {"firewall": {"rules": 3.0, "configuration": 5.0}},
                        "scores_shown": {"firewall": {"configuration": 5.0}}})
        self.assertEqual(self.grade("firewall", "rules")["score_typed_by"], self.editor.username)

    def test_what_the_page_showed_must_be_readable(self):
        self.colleague_types(4.0)
        before = self.snapshot()
        for bad in ("shown", ["rules"], {"firewall": "rules"}, {"firewall": {"rules": "four"}},
                    {"firewall": {"rules": True}}, {"firewall": {"rules": [4.0]}}):
            with self.subTest(bad=bad):
                response = self.post_json({"scores": {"firewall": {"rules": 2.0}}, "scores_shown": bad}, status=400)
                self.assertTrue(response.json()["field"].startswith("scores_shown"))
                self.assertEqual(self.snapshot(), before)

    def test_with_a_confirmation(self):
        # An older page that showed 2 confirms it, its box untouched: the confirmation is what is refused.
        self.set_entry(score=4.0, risk="Medium", score_source="typed")
        response = self.save(2.0, shown=2.0, status=409, score_confirmations={"firewall": {"rules": 2.0}})
        self.assertEqual(response.json()["field"], "score_confirmations.firewall.rules")
        self.assertNotIn("score_typed_by", self.grade("firewall", "rules"))
        # On a page that shows the stored score it is confirmed, and a box that was changed is not.
        self.save(3.0, shown=4.0, status=400, score_confirmations={"firewall": {"rules": 4.0}})
        self.save(4.0, shown=4.0, score_confirmations={"firewall": {"rules": 4.0}})
        grade = self.grade("firewall", "rules")
        self.assertEqual((grade["score"], grade["score_typed_via"], grade["score_typed_by"]),
                         (4.0, "confirmed", self.editor.username))

    def test_an_option_that_left_the_scope_since_the_page_was_drawn(self):
        self.colleague_types(4.0)
        project = self.stored()
        apply_scope(project, {"form": answers_for("Hybrid", "comprehensive"),
                              "adjustments": {"fw-rules": {"state": "removed", "reason": "Client asked"}}})
        project.save()
        project.rebuild_data_artifacts()
        self.assertEqual(self.grade("firewall", "rules")[OUT_OF_SCOPE_KEY]["score"], 4.0)
        before = self.snapshot()
        self.save(4.0, shown=4.0)
        self.assertEqual(self.grade("firewall", "rules")[OUT_OF_SCOPE_KEY], json.loads(before)[
            "external_internal_grades"]["firewall"]["rules"][OUT_OF_SCOPE_KEY])
        self.save(3.0, shown=4.0, status=409)
        self.assertEqual(self.grade("firewall", "rules")[OUT_OF_SCOPE_KEY]["score"], 4.0)

    def test_a_computed_score_is_as_it_was(self):
        # In pre-fill a score changes only where the page names an override or a reset. What the
        # page showed plays no part there.
        OptionScoringMode.objects.create(area="firewall", option="rules", mode="prefill")
        self.save(4.0)
        self.assertEqual((self.grade("firewall", "rules")["score"], self.grade("firewall", "rules")["score_source"]),
                         (4.0, "computed"))
        self.save(2.0, shown=1.0)
        self.assertEqual(self.grade("firewall", "rules")["score"], 4.0)
        response = self.save(2.0, shown=1.0, status=400, score_overrides={"firewall": ["rules"]})
        self.assertEqual(response.json()["field"], "score_override_notes.firewall.rules")
        self.save(2.0, shown=1.0, score_overrides={"firewall": ["rules"]},
                  score_override_notes={"firewall": {"rules": "Rules reviewed with the client."}})
        grade = self.grade("firewall", "rules")
        self.assertEqual((grade["score"], grade["score_source"]), (2.0, "override"))


class StalePageTierTests(EditorBase):
    """A project scoped by tier, where every score is typed and nothing records who typed it."""

    def setUp(self):
        super().setUp()
        tier = ProjectFactory()
        tier.scoping = {"internal": {"selected": True, "sql": True, "snmp": True}}
        tier.workbook_data = {
            "external_internal_grades": {"internal": {"sql": {"score": 4.0}, "snmp": {"score": 2.0}}},
        }
        tier.save()
        ProjectAssignmentFactory(project=tier, operator=self.editor)
        self.project = Project.objects.get(pk=tier.pk)
        self.assertFalse(self.project.is_ca_model)
        self.url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})

    def scores(self):
        internal = self.grades("internal")
        return internal["sql"]["score"], internal["snmp"]["score"]

    def test_the_same_rule(self):
        # Older page: showed sql at 3, untouched. snmp changed from the 2 it showed.
        self.post_json({"scores": {"internal": {"sql": 3.0, "snmp": 5.0}},
                        "scores_shown": {"internal": {"sql": 3.0, "snmp": 2.0}}})
        self.assertEqual(self.scores(), (4.0, 5.0))
        self.assertIsNotNone(self.grades("internal").get("total"))
        # A change made from a score no longer stored is refused, and nothing is saved.
        response = self.post_json({"scores": {"internal": {"sql": 1.0, "snmp": 6.0}},
                                   "scores_shown": {"internal": {"sql": 3.0, "snmp": 5.0}}}, status=409)
        self.assertEqual(response.json()["field"], "scores.internal.sql")
        self.assertEqual(self.scores(), (4.0, 5.0))

    def test_a_save_that_does_not_say_is_taken_as_it_always_was(self):
        self.post_json({"scores": {"internal": {"sql": 3.0, "snmp": 5.0}}})
        self.assertEqual(self.scores(), (3.0, 5.0))
