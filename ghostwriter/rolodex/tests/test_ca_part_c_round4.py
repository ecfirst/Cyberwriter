"""Part C review, fourth round: what was still open in CW-C08.

A confirmation was judged without the option's definition. A score saved
before sources were kept is typed or computed according to that
definition (``scoring/provenance.py``): typed where the option had no
scorer then, computed where it has always been scored in code. Judged
with no definition it was always read as typed, so a computed score of
AD Attack Paths with no source stored could be confirmed into an
analyst's, counted in calibration, and held against later evidence.

The rule tested here: the server confirms a score only when the review
list and calibration, reading it with the option's own definition, say it
is a typed score waiting to be confirmed.

The review's own reproductions are here as it wrote them, beside the same
cases through the signed-in save, the rebuild and calibration. Synthetic
data only.
"""

import copy
import json
from decimal import Decimal
from types import SimpleNamespace

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import SimpleTestCase

from ghostwriter.factories import ProjectAssignmentFactory, ProjectFactory
from ghostwriter.rolodex.models import OptionScoringMode
from ghostwriter.rolodex.scoring import attack_paths, calibration, provenance, registry
from ghostwriter.rolodex.scoring.apply import _grade_entry
from ghostwriter.rolodex.scoring.overrides import OVERRIDE_HISTORY_KEY, ConfirmationError, OverrideError
from ghostwriter.rolodex.scoring.types import OptionScore
from ghostwriter.rolodex.tests.ca_helpers import store_unchecked
from ghostwriter.rolodex.tests.test_ca_part_b_round2 import legacy_protocol_rows
from ghostwriter.rolodex.tests.test_ca_part_c_review import EditorBase
from ghostwriter.rolodex.workbook_entry import (
    _NO_CONFIRMATION,
    _apply_computed_option_score,
    _apply_typed_option_score,
    _check_confirmation,
    _confirm_typed_score,
    build_workbook_entry_payload,
)

ACTOR = SimpleNamespace(username="analyst")
ATTACK_PATHS = registry.definition_by_id("iam.ad_attack_paths")
SHARES = registry.definition_by_id("internal.shares")
FIREWALL_RULES = registry.definition_by_id("firewall.rules")
SCORED = [definition for definition in registry.all_definitions() if definition.has_scorer]
DEFAULT_PREFILL = [definition for definition in SCORED if definition.default_mode == "prefill"]
DEFAULT_ADVISORY = [definition for definition in SCORED if definition.default_mode == "advisory"]
# A score saved before sources were kept: no source, a null one, an empty one.
NO_SOURCE = {"absent": {}, "null": {"score_source": None}, "blank": {"score_source": ""}}
ATTRIBUTED = {"score_typed_by": "analyst", "score_typed_at": "2026-12-01T10:00:00+00:00"}
OVERRIDE = {"score_source": "override", "score_override_note": "Reviewed.", "score_override_by": "analyst",
            "score_override_at": "2026-12-01T10:00:00+00:00"}
# Every way a stored score of 4 can describe itself.
STORED_AS = dict(
    {f"no source ({name})": fields for name, fields in NO_SOURCE.items()},
    **{
        "typed, nobody on record": {"score_source": "typed"},
        "typed, imported": dict(ATTRIBUTED, score_source="typed", score_typed_via="import"),
        "typed by someone": dict(ATTRIBUTED, score_source="typed"),
        "confirmed by someone else": dict(ATTRIBUTED, score_source="typed", score_typed_via="confirmed",
                                          score_typed_by="second"),
        "computed": {"score_source": "computed"},
        "an override with its reason": dict(OVERRIDE),
        "an override with no reason": {"score_source": "override"},
        "of no known source": {"score_source": "analyst"},
        "a source of spaces": {"score_source": "  "},
    },
)


def stored_entry(fields, score=4.0):
    return dict({"score": score, "risk": "Medium", "computed_score": 4.0}, **fields)


def prefill(definition, grades, posted=Decimal("4"), confirmation=4, **kwargs):
    options = dict(overridden=False, reset=False, risk_score_map={}, user=ACTOR, category=definition.area)
    options.update(kwargs)
    return _apply_computed_option_score(grades, definition.option, posted, confirmation=confirmation, **options)


def advisory(definition, grades, posted=Decimal("4"), confirmation=4, user=ACTOR):
    return _apply_typed_option_score(grades, definition.option, posted, risk_score_map={}, user=user,
                                     confirmation=confirmation, category=definition.area)


class DefinitionAwareConfirmationTests(SimpleTestCase):
    def assert_refused(self, call, grades, status=409):
        before = copy.deepcopy(grades)
        with self.assertRaises(ConfirmationError) as caught:
            call()
        self.assertEqual(grades, before)
        self.assertEqual(caught.exception.status, status)
        self.assertIn("Nothing was saved", str(caught.exception))
        return str(caught.exception)

    def test_the_definitions_the_review_named_are_scored_in_code_by_default(self):
        self.assertEqual((ATTACK_PATHS.option_id, ATTACK_PATHS.default_mode), ("iam.ad_attack_paths", "prefill"))
        self.assertIs(attack_paths.DEFINITIONS[0], ATTACK_PATHS)
        self.assertEqual(SHARES.default_mode, "prefill")
        self.assertEqual(FIREWALL_RULES.default_mode, "advisory")
        self.assertTrue(DEFAULT_PREFILL and DEFAULT_ADVISORY)

    def test_the_reviews_case(self):
        # As the review ran it, with the registered Attack Paths definition.
        definition = attack_paths.DEFINITIONS[0]
        grades = {"ad_attack_paths": {"score": 4.0, "computed_score": 4.0}}
        entry = grades["ad_attack_paths"]
        self.assertEqual(provenance.score_reference(entry, definition, True), "computed")
        self.assertIs(provenance.needs_confirming(entry, definition), False)
        before = copy.deepcopy(grades)
        with self.assertRaises(ConfirmationError) as caught:
            _apply_computed_option_score(
                grades, "ad_attack_paths", Decimal("4"),
                overridden=False, reset=False, risk_score_map={},
                user=SimpleNamespace(username="analyst"),
                category="iam", confirmation=4,
            )
        self.assertEqual((caught.exception.stale, caught.exception.status), (True, 409))
        self.assertEqual(grades, before)
        self.assertEqual(provenance.score_reference(grades["ad_attack_paths"], definition, True), "computed")
        # It stays out of calibration.
        row = {"in_scope": True, "typed": 4.0, "computed": 4.0,
               "reference": provenance.score_reference(grades["ad_attack_paths"], definition, True)}
        self.assertFalse(calibration.row_eligibility(row)[0])

    def test_a_score_with_no_source_on_an_option_scored_in_code_is_never_confirmed(self):
        for definition in DEFAULT_PREFILL:
            for name, fields in NO_SOURCE.items():
                for mode in (prefill, advisory):
                    with self.subTest(option=definition.option_id, source=name, path=mode.__name__):
                        grades = {definition.option: stored_entry(fields)}
                        self.assertEqual(
                            provenance.score_reference(grades[definition.option], definition, True),
                            provenance.REFERENCE_COMPUTED,
                        )
                        message = self.assert_refused(lambda: mode(definition, grades), grades)
                        self.assertIn("not a typed score waiting to be confirmed", message)
                with self.subTest(option=definition.option_id, source=name, path="the check alone"):
                    entry = stored_entry(fields)
                    with self.assertRaises(ConfirmationError):
                        _check_confirmation(entry, 4, ACTOR, category=definition.area, option_key=definition.option)
                    self.assertFalse(_confirm_typed_score(entry, Decimal("4"), ACTOR, definition))
                    self.assertEqual(entry, stored_entry(fields))

    def test_the_server_confirms_exactly_what_the_shared_rule_says_is_waiting(self):
        # Every scored option, every way a stored score describes itself, both ways a score is posted.
        confirmed = refused = 0
        for definition in SCORED:
            for name, fields in STORED_AS.items():
                for mode in (prefill, advisory):
                    with self.subTest(option=definition.option_id, stored=name, path=mode.__name__):
                        grades = {definition.option: stored_entry(fields)}
                        before = copy.deepcopy(grades)
                        waiting = provenance.needs_confirming(grades[definition.option], definition)
                        self.assertEqual(
                            waiting,
                            provenance.score_reference(grades[definition.option], definition, True)
                            in (provenance.REFERENCE_UNATTRIBUTED, provenance.REFERENCE_IMPORTED),
                        )
                        if not waiting:
                            self.assert_refused(lambda: mode(definition, grades), grades)
                            refused += 1
                            continue
                        mode(definition, grades)
                        entry = grades[definition.option]
                        self.assertEqual(
                            (entry["score"], entry["score_source"], entry["score_typed_via"],
                             entry["score_typed_by"]),
                            (4.0, "typed", "confirmed", "analyst"),
                        )
                        self.assertEqual(entry[OVERRIDE_HISTORY_KEY][-1]["action"], "confirmed")
                        self.assertEqual(
                            provenance.score_reference(entry, definition, True), provenance.REFERENCE_CONFIRMED
                        )
                        self.assertEqual(len(entry[OVERRIDE_HISTORY_KEY]),
                                         len(before[definition.option].get(OVERRIDE_HISTORY_KEY, [])) + 1)
                        confirmed += 1
        self.assertTrue(confirmed and refused)

    def test_a_typed_score_can_be_confirmed_whatever_the_options_default(self):
        # Typed while the option's computed score was advisory, or brought in by an import: the
        # source is stored, so the definition's default does not come into it.
        for definition in (ATTACK_PATHS, SHARES, FIREWALL_RULES):
            for name in ("typed, nobody on record", "typed, imported"):
                for mode in (prefill, advisory):
                    with self.subTest(option=definition.option_id, stored=name, path=mode.__name__):
                        grades = {definition.option: stored_entry(STORED_AS[name])}
                        mode(definition, grades)
                        self.assertEqual(grades[definition.option]["score_typed_via"], "confirmed")

    def test_a_score_with_no_source_on_an_option_with_no_scorer_then_is_a_typed_one(self):
        # The shared rule reads it as typed with nobody on record, and so does the save: it is
        # not computed merely because the option's score is now taken from its scorer.
        for definition in DEFAULT_ADVISORY:
            for name, fields in NO_SOURCE.items():
                with self.subTest(option=definition.option_id, source=name):
                    entry = stored_entry(fields)
                    self.assertEqual(
                        provenance.score_reference(entry, definition, True), provenance.REFERENCE_UNATTRIBUTED
                    )
                    for mode in (prefill, advisory):
                        grades = {definition.option: stored_entry(fields)}
                        mode(definition, grades)
                        self.assertEqual(grades[definition.option]["score_typed_via"], "confirmed")
                    # Posted back unchanged from an edited box it is still only that typed score:
                    # no reason is asked for, and it can be confirmed in the same save.
                    grades = {definition.option: stored_entry(fields)}
                    prefill(definition, grades, confirmation=_NO_CONFIRMATION, overridden=True, raw=4)
                    self.assertNotIn("score_override_note", grades[definition.option])
                    self.assertNotEqual(grades[definition.option].get("score_source"), "override")
                    prefill(definition, grades, overridden=True, raw=4)
                    self.assertEqual(grades[definition.option]["score_typed_via"], "confirmed")
        # Where the option has always been scored in code the same post is an override, and needs its reason.
        for name, fields in NO_SOURCE.items():
            grades = {"ad_attack_paths": stored_entry(fields)}
            with self.assertRaises(OverrideError):
                prefill(ATTACK_PATHS, grades, confirmation=_NO_CONFIRMATION, overridden=True, raw=4)

    def test_nothing_is_confirmed_without_the_options_definition(self):
        waiting = stored_entry({"score_source": "typed"})
        self.assertTrue(provenance.needs_confirming(waiting, FIREWALL_RULES))
        self.assertFalse(provenance.needs_confirming(waiting, None))
        with self.assertRaises(TypeError):
            provenance.needs_confirming(waiting)  # pylint: disable=no-value-for-parameter
        entry = copy.deepcopy(waiting)
        self.assertFalse(_confirm_typed_score(entry, Decimal("4"), ACTOR, None))
        self.assertEqual(entry, waiting)
        with self.assertRaises(TypeError):
            _confirm_typed_score(entry, Decimal("4"), ACTOR)  # pylint: disable=no-value-for-parameter
        # An option the registry does not know, or one with no scorer, has no record to confirm.
        for category, option in (("firewall", "nonesuch"), ("nowhere", "rules"), ("", "rules")):
            with self.subTest(category=category, option=option):
                grades = {option: copy.deepcopy(waiting)}
                for call in (
                    lambda: _apply_computed_option_score(
                        grades, option, Decimal("4"), overridden=False, reset=False, risk_score_map={},
                        user=ACTOR, category=category, confirmation=4),
                    lambda: _apply_typed_option_score(
                        grades, option, Decimal("4"), risk_score_map={}, user=ACTOR, confirmation=4,
                        category=category),
                    lambda: _check_confirmation(grades[option], 4, ACTOR, category=category, option_key=option),
                ):
                    message = self.assert_refused(call, grades, status=400)
                    self.assertIn("is not recorded for this option", message)

    def test_the_same_confirmation_twice_is_still_recorded_once(self):
        for definition in (ATTACK_PATHS, FIREWALL_RULES):
            for mode in (prefill, advisory):
                with self.subTest(option=definition.option_id, path=mode.__name__):
                    grades = {definition.option: stored_entry({"score_source": "typed"})}
                    mode(definition, grades)
                    once = copy.deepcopy(grades)
                    mode(definition, grades)
                    self.assertEqual(grades, once)

    def test_a_rebuild_puts_the_computed_score_where_no_analyst_gave_one(self):
        # The review's fixture: 4 stored with no source, and the evidence now gives 6.
        result = OptionScore(metric_scores={"dc_legacy_protocols": 6}, aggregate=6.0)
        for name, fields in NO_SOURCE.items():
            with self.subTest(source=name):
                rebuilt = _grade_entry(stored_entry(fields), result, {}, mode="prefill", default_mode="prefill")
                self.assertEqual((rebuilt["score"], rebuilt["computed_score"], rebuilt["score_source"]),
                                 (6.0, 6.0, "computed"))
                for key in ("score_typed_by", "score_typed_at", "score_typed_via"):
                    self.assertNotIn(key, rebuilt)


class DefinitionAwareEndpointTests(EditorBase):
    """The same through the signed-in save, which works under the project's data lock."""

    KEPT = ("computed_score", "details", "explanations", "metric_scores", "rule_version", "score_mode",
            "not_assessed", "not_scored")

    def set_entry(self, definition, **entry):
        project = self.stored()
        workbook_data = copy.deepcopy(project.workbook_data)
        area = workbook_data.setdefault("external_internal_grades", {}).setdefault(definition.area, {})
        current = area.get(definition.option) or {}
        kept = {key: value for key, value in current.items() if key in self.KEPT}
        area[definition.option] = dict(kept, **entry)
        return store_unchecked(project, workbook_data=workbook_data)

    def mode(self, definition, mode):
        OptionScoringMode.objects.update_or_create(
            area=definition.area, option=definition.option, defaults={"mode": mode}
        )

    def row(self, definition):
        return calibration.compare_project(self.stored(), calibration.scored_definitions([definition.option_id]))[0]

    def snapshot(self):
        return json.dumps(self.stored().workbook_data, sort_keys=True)

    def requests(self, definition, score=4.0):
        confirmation = {"score_confirmations": {definition.area: {definition.option: score}}}
        return {
            "with the score posted": dict(confirmation, scores={definition.area: {definition.option: score}}),
            "the confirmation alone": confirmation,
        }

    def refused(self, payload, status=409):
        before = self.snapshot()
        response = self.post_json(payload, status=status)
        self.assertEqual(self.snapshot(), before)
        body = response.json()
        self.assertTrue(body["field"].startswith("score_confirmations"), body)
        self.assertIn("Nothing was saved", body["error"])
        return body["error"]

    def assert_confirmed(self, definition, score=4.0):
        grade = self.grade(definition.area, definition.option)
        self.assertEqual(
            (grade["score"], grade["score_source"], grade["score_typed_via"], grade["score_typed_by"]),
            (score, "typed", "confirmed", self.editor.username),
        )
        self.assertEqual(grade[OVERRIDE_HISTORY_KEY][-1]["action"], "confirmed")
        self.assertEqual(self.row(definition)["reference"], provenance.REFERENCE_CONFIRMED)

    def test_a_score_with_no_source_on_an_option_scored_in_code_is_refused(self):
        for definition in (ATTACK_PATHS, SHARES):
            # As the option is by default, and switched to advisory for a while: the reading of an
            # old score goes by what the option is by default, as calibration's does.
            for mode in ("prefill", "advisory"):
                self.mode(definition, mode)
                for name, fields in NO_SOURCE.items():
                    self.set_entry(definition, score=4.0, risk="Medium", **fields)
                    for path, payload in self.requests(definition).items():
                        with self.subTest(option=definition.option_id, mode=mode, source=name, path=path):
                            error = self.refused(payload)
                            self.assertIn("not a typed score waiting to be confirmed", error)
                            grade = self.grade(definition.area, definition.option)
                            self.assertEqual(grade["score"], 4.0)
                            self.assertEqual(grade.get("score_source"), fields.get("score_source"))
                            for key in ("score_typed_by", "score_typed_at", "score_typed_via",
                                        OVERRIDE_HISTORY_KEY):
                                self.assertNotIn(key, grade)
                            row = self.row(definition)
                            self.assertEqual((row["reference"], row["eligible"]),
                                             (provenance.REFERENCE_COMPUTED, False))
                            self.assertEqual(calibration.summarise([row])[0]["compared"], 0)
                            # Not a score a person can settle by confirming, so the review list leaves it out.
                            self.assertEqual(
                                [item for item in provenance.unattributed_scores(self.stored())
                                 if item["option"] == definition.option_id],
                                [],
                            )

    def test_the_reviews_request_through_the_workbook_builder(self):
        # The review's project state and request body, on a stored project.
        project = self.stored()
        workbook_data = copy.deepcopy(project.workbook_data)
        grades = workbook_data.setdefault("external_internal_grades", {})
        grades.setdefault("iam", {})["ad_attack_paths"] = {"score": 4.0, "risk": "Medium"}
        workbook_data.setdefault("report_card_manual", [])
        project = store_unchecked(project, workbook_data=workbook_data)
        self.assertTrue(project.is_ca_model)
        for body in (
            {"score_confirmations": {"iam": {"ad_attack_paths": 4}}},
            {"score_confirmations": {"iam": {"ad_attack_paths": 4}}, "scores": {"iam": {"ad_attack_paths": 4}}},
        ):
            with self.subTest(body=body):
                with self.assertRaises(ConfirmationError) as caught:
                    build_workbook_entry_payload(project=project, user=self.editor, **body)
                self.assertEqual((caught.exception.stale, caught.exception.status), (True, 409))
                self.assertEqual(project.workbook_data, workbook_data)
                self.refused(body)
        self.assertEqual(self.grade("iam", "ad_attack_paths"), {"score": 4.0, "risk": "Medium"})

    def test_a_refused_confirmation_saves_nothing_else_in_the_request(self):
        self.set_entry(ATTACK_PATHS, score=4.0, risk="Medium")
        payload = dict(
            self.requests(ATTACK_PATHS)["the confirmation alone"],
            areas={"firewall": {"rules_total": 100, "rules_no_reason": 30, "rules_any_any": 0}},
            scores={"firewall": {"rules": 2.0}},
        )
        self.refused(payload)
        self.assertNotEqual(self.stored().workbook_data.get("firewall", {}).get("rules_total"), 100)

    def test_a_rebuild_after_a_refused_confirmation_follows_the_evidence(self):
        upload = SimpleUploadedFile("rows.csv", legacy_protocol_rows(3).encode("utf-8"), content_type="text/csv")
        response = self.client_auth.post(
            self.url,
            {"attack_paths_csv": upload, "domain": "corp.example.test", "attack_paths_metric": "dc_legacy_protocols"},
        )
        self.assertEqual(response.status_code, 200, response.content)
        computed = self.grade("iam", "ad_attack_paths")
        self.assertEqual(computed["score_source"], "computed")
        evidence = computed["score"]
        self.assertIsNotNone(evidence)
        held = 4.0 if evidence != 4.0 else 2.0
        # As an earlier version stored it: the score alone, with no source.
        self.set_entry(ATTACK_PATHS, score=held, risk="Medium")
        for payload in self.requests(ATTACK_PATHS, held).values():
            self.refused(payload)
        project = self.stored()
        project.rebuild_data_artifacts()
        grade = self.grade("iam", "ad_attack_paths")
        self.assertEqual((grade["score"], grade["computed_score"], grade["score_source"]),
                         (evidence, evidence, "computed"))
        for key in ("score_typed_by", "score_typed_at", "score_typed_via"):
            self.assertNotIn(key, grade)
        self.assertEqual(self.row(ATTACK_PATHS)["reference"], provenance.REFERENCE_COMPUTED)

    def test_typed_scores_on_an_option_scored_in_code_are_still_confirmed(self):
        stored_as = {
            "nobody on record": {"score_source": "typed"},
            "imported": dict(ATTRIBUTED, score_source="typed", score_typed_via="import", score_typed_by="importer"),
        }
        for definition in (ATTACK_PATHS, SHARES):
            for mode in ("prefill", "advisory"):
                self.mode(definition, mode)
                for name, fields in stored_as.items():
                    for path in ("with the score posted", "the confirmation alone"):
                        with self.subTest(option=definition.option_id, mode=mode, stored=name, path=path):
                            self.set_entry(definition, score=4.0, risk="Medium", **fields)
                            self.assertFalse(self.row(definition)["eligible"])
                            # A confirmation of another score is still refused.
                            self.refused(self.requests(definition, 3.0)[path])
                            self.post_json(self.requests(definition)[path])
                            self.assert_confirmed(definition)
                            # Sent again it changes nothing about the score.
                            before = self.grade(definition.area, definition.option)
                            self.post_json(self.requests(definition)[path])
                            self.assertEqual(self.grade(definition.area, definition.option), before)

    def test_a_score_with_no_source_on_an_option_with_no_scorer_then_is_confirmed_as_typed(self):
        # Whatever the option's mode is now: it had no scorer when the score was saved.
        self.post_json({"areas": {"firewall": {"rules_total": 100, "rules_no_reason": 30, "rules_any_any": 0}}})
        for mode in ("advisory", "prefill"):
            self.mode(FIREWALL_RULES, mode)
            for name, fields in NO_SOURCE.items():
                for path in ("with the score posted", "the confirmation alone"):
                    with self.subTest(mode=mode, source=name, path=path):
                        self.set_entry(FIREWALL_RULES, score=4.0, risk="Medium", **fields)
                        row = self.row(FIREWALL_RULES)
                        self.assertEqual((row["reference"], row["eligible"]),
                                         (provenance.REFERENCE_UNATTRIBUTED, False))
                        self.post_json(self.requests(FIREWALL_RULES)[path])
                        self.assert_confirmed(FIREWALL_RULES)
                        self.assertTrue(self.row(FIREWALL_RULES)["eligible"])

    def test_what_the_shared_rule_does_not_list_as_waiting_is_refused(self):
        for definition in (ATTACK_PATHS, FIREWALL_RULES):
            for name, fields in STORED_AS.items():
                self.set_entry(definition, score=4.0, risk="Medium", **fields)
                entry = self.grade(definition.area, definition.option)
                if provenance.needs_confirming(entry, definition):
                    continue
                for path, payload in self.requests(definition).items():
                    with self.subTest(option=definition.option_id, stored=name, path=path):
                        self.refused(payload)
                        self.assertEqual(self.grade(definition.area, definition.option), entry)

    def test_a_project_scoped_by_tier_keeps_no_record_to_confirm(self):
        tier = ProjectFactory()
        tier.scoping = {"iam": {"selected": True, "ad_attack_paths": True}}
        tier.workbook_data = {"external_internal_grades": {"iam": {"ad_attack_paths": {"score": 4.0}}}}
        tier.save()
        self.assertFalse(tier.is_ca_model)
        ProjectAssignmentFactory(project=tier, operator=self.editor)
        url = self.url.replace(f"/{self.project.pk}/", f"/{tier.pk}/")
        before = json.dumps(type(tier).objects.get(pk=tier.pk).workbook_data, sort_keys=True)
        for payload in self.requests(ATTACK_PATHS).values():
            response = self.client_auth.post(url, json.dumps(payload), content_type="application/json")
            self.assertEqual(response.status_code, 400, response.content)
            self.assertEqual(json.dumps(type(tier).objects.get(pk=tier.pk).workbook_data, sort_keys=True), before)
