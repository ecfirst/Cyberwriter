"""Part C review, third round: what was still open in CW-C02 and CW-C08.

CW-C02: captive guest networks recorded where no open network is were
scored as "none", because a total of zero was answered before the two
counts were compared.

CW-C08: a confirmation named its option and not its score, so a score
other than the one an analyst looked at could be recorded as confirmed.

The review's own reproductions are here as it wrote them, beside the same
cases through the real save, rebuild and calibration. Synthetic data only.
"""

import copy
import io
import json
from decimal import Decimal
from types import SimpleNamespace

from django.core.management import call_command
from django.test import SimpleTestCase
from django.urls import reverse

from ghostwriter.factories import ProjectAssignmentFactory, ProjectFactory
from ghostwriter.rolodex import workbook_numbers
from ghostwriter.rolodex.models import OptionScoringMode
from ghostwriter.rolodex.scoring import calibration, provenance, registry, rule_inputs
from ghostwriter.rolodex.scoring.apply import OUT_OF_SCOPE_KEY
from ghostwriter.rolodex.scoring.overrides import OVERRIDE_HISTORY_KEY, ConfirmationError, OverrideError
from ghostwriter.rolodex.scoring.rules import NOTES_KEY, default_rules, is_floor, score_from_rules
from ghostwriter.rolodex.tests.ca_helpers import apply_scope, store_unchecked
from ghostwriter.rolodex.tests.test_ca_part_c_review import COMPREHENSIVE, EXPRESS, EditorBase, scored
from ghostwriter.rolodex.tests.test_ca_remediation import answers_for
from ghostwriter.rolodex.tests.test_scoring_registry import ca_project
from ghostwriter.rolodex.workbook_entry import (
    _apply_computed_option_score,
    _apply_typed_option_score,
    _as_decimal,
    _check_confirmation,
    _exact_score,
    _score_confirmations,
    build_workbook_entry_payload,
)

RULES = default_rules()
ZERO = {"open_count": 0, "psk_count": 0, "hidden_count": 0, "rogue_count": 0}
TYPED_BY = {"score_source": "typed", "score_typed_by": "analyst", "score_typed_at": "2026-12-01T10:00:00+00:00"}
# What is not a count, and is not a blank either.
NOT_COUNTS = (False, True, "abc", "three", 1.5, "1.5", -1, float("inf"), [1], {"n": 1})


def walkthru(context=EXPRESS, **area):
    return rule_inputs.wireless_walkthru_inputs(dict(ZERO, **area), {}, context)


# ---------------------------------------------------------------------------
# CW-C02: a total of zero does not answer for a part that disagrees with it
# ---------------------------------------------------------------------------


class ZeroTotalWirelessTests(SimpleTestCase):
    def test_the_reviews_case(self):
        area = {
            "open_count": 0,
            "open_captive_guest_count": 3,
            "psk_count": 0,
            "hidden_count": 0,
            "rogue_count": 0,
        }
        context = {
            "is_ca_model": True,
            "depth": "express",
            "is_express": True,
            "option_flags": {},
        }
        inputs = rule_inputs.wireless_walkthru_inputs(area, {}, context)
        result = score_from_rules(inputs, default_rules()[("wireless", "walkthru")])
        self.assertIsNone(inputs["open_not_guest"])
        self.assertIsNone(result.aggregate)
        self.assertEqual(result.not_assessed, ["score"])
        self.assertTrue(is_floor(result.extra))
        self.assertNotIn("matched", {key for key, value in result.extra.items() if value == {"score": 5}})
        self.assertIn("More captive guest networks (3) are recorded than open networks (0)",
                      result.explanations["score"])
        self.assertNotIn("No findings", result.explanations["score"])
        # The scorer and the check on what is typed or imported say the same of it.
        self.assertEqual(workbook_numbers.part_whole_problems({"wireless": area}),
                         [("wireless.open_captive_guest_count",
                           "captive guest networks (3) cannot be more than open networks (0)")])

    def test_the_reviews_table(self):
        not_assessed = object()
        rows = [
            (0, 0, 1.0, None),
            (0, None, 1.0, None),
            (0, "", 1.0, None),
            (0, 1, not_assessed, "More captive guest networks (1) are recorded than open networks (0)"),
            (0, 3, not_assessed, "More captive guest networks (3) are recorded than open networks (0)"),
            (0, False, not_assessed, "is not a count"),
            (0, "several", not_assessed, "is not a count"),
            (0, 0.5, not_assessed, "is not a count"),
            (1, 2, not_assessed, "More captive guest networks (2) are recorded than open networks (1)"),
            (2, 2, 1.0, None),
            (3, 1, 5.0, None),
        ]
        for open_count, guest, expected, diagnostic in rows:
            with self.subTest(open=open_count, guest=guest):
                inputs = walkthru(open_count=open_count, open_captive_guest_count=guest)
                result = scored("wireless.walkthru", inputs)
                if expected is not_assessed:
                    self.assertIsNone(inputs["open_not_guest"])
                    self.assertIsNone(result.aggregate)
                    self.assertEqual(result.not_assessed, ["score"])
                    self.assertTrue(is_floor(result.extra))
                    self.assertIn(diagnostic, result.explanations["score"])
                    self.assertNotIn("No findings", result.explanations["score"])
                else:
                    self.assertEqual(result.aggregate, expected)
                    self.assertFalse(is_floor(result.extra))
                    self.assertNotIn(NOTES_KEY, inputs)

    def test_a_finding_that_stands_alone_is_still_scored_and_the_conflict_is_still_said(self):
        # A confirmed rogue, in Comprehensive scope, beside guest networks that no open network accounts for.
        inputs = walkthru(COMPREHENSIVE, open_count=0, open_captive_guest_count=3, rogue_count=1,
                          rogue_confirmed=1, undeclared_count=0, psk_recovered_count=0, weak_psks="no")
        self.assertIsNone(inputs["open_not_guest"])
        result = scored("wireless.walkthru", inputs)
        self.assertEqual(result.aggregate, 6.0)
        self.assertIn("More captive guest networks (3) are recorded than open networks (0)",
                      result.explanations["score"])
        # A recovered key, likewise.
        inputs = walkthru(COMPREHENSIVE, open_count=0, open_captive_guest_count=1, psk_count=2,
                          psk_recovered_count=1, rogue_confirmed=0, undeclared_count=0, weak_psks="no")
        self.assertEqual(scored("wireless.walkthru", inputs).aggregate, 6.0)
        # A lesser finding is a floor: the open networks could make it higher.
        inputs = walkthru(EXPRESS, open_count=0, open_captive_guest_count=2, hidden_count=1)
        result = scored("wireless.walkthru", inputs)
        self.assertIsNotNone(result.aggregate)
        self.assertGreater(result.aggregate, 1.0)
        self.assertLess(result.aggregate, 5.0)
        self.assertTrue(is_floor(result.extra))

    def test_a_guest_count_that_is_not_a_count_is_never_none_whatever_the_total(self):
        for open_count in (0, 1, 4):
            for bad in NOT_COUNTS:
                with self.subTest(open=open_count, bad=bad):
                    inputs = walkthru(open_count=open_count, open_captive_guest_count=bad)
                    self.assertIsNone(inputs["open_not_guest"])
                    self.assertIn("is not a count", inputs[NOTES_KEY][0])
                    self.assertIsNone(scored("wireless.walkthru", inputs).aggregate)

    def test_the_scorer_and_the_workbook_check_agree_for_every_pair(self):
        for open_count in range(0, 5):
            for guest in range(0, 6):
                with self.subTest(open=open_count, guest=guest):
                    area = dict(ZERO, open_count=open_count, open_captive_guest_count=guest)
                    refused = bool(workbook_numbers.part_whole_problems({"wireless": area}))
                    inputs = rule_inputs.wireless_walkthru_inputs(area, {}, EXPRESS)
                    self.assertEqual(refused, guest > open_count)
                    self.assertEqual(inputs["open_not_guest"], None if refused else open_count - guest)
                    if refused:
                        # Whatever else is clean, the survey is not called clean.
                        self.assertIsNone(scored("wireless.walkthru", inputs).aggregate)

    def test_the_other_counts_a_zero_total_used_to_answer_for(self):
        clean = dict(rogue_confirmed=0, undeclared_count=0, psk_recovered_count=0, weak_psks="no")
        self.assertEqual(scored("wireless.walkthru", walkthru(COMPREHENSIVE, **clean)).aggregate, 1.0)
        # Blank where there is none to count: none, as before.
        for blank in (None, "", " "):
            inputs = walkthru(COMPREHENSIVE, **dict(clean, rogue_confirmed=blank, psk_recovered_count=blank))
            self.assertEqual((inputs["rogue_confirmed"], inputs["psk_recovered"]), (0, 0))
            self.assertEqual(scored("wireless.walkthru", inputs).aggregate, 1.0)
        # There, and not a count: not known, with no apparent rogue and no key network to explain it away.
        for field, name in (("rogue_confirmed", "rogue_confirmed"), ("psk_recovered_count", "psk_recovered")):
            for bad in NOT_COUNTS:
                with self.subTest(field=field, bad=bad):
                    inputs = walkthru(COMPREHENSIVE, **dict(clean, **{field: bad}))
                    self.assertIsNone(inputs[name])
                    self.assertIn("is not a count", " ".join(inputs[NOTES_KEY]))
                    self.assertIsNone(scored("wireless.walkthru", inputs).aggregate)

    def test_the_same_in_the_database_and_internal_scan_inputs(self):
        sql = {"listeners": 0, "open_data_stores": 0}
        clean = rule_inputs.internal_sql_inputs(sql, {}, COMPREHENSIVE)
        self.assertEqual(clean["weak_creds"], 0)
        self.assertEqual(scored("internal.sql", clean).aggregate, 1.0)
        for bad in NOT_COUNTS:
            with self.subTest(bad=bad):
                inputs = rule_inputs.internal_sql_inputs(dict(sql, weak_creds=bad), {}, COMPREHENSIVE)
                self.assertIsNone(inputs["weak_creds"])
                self.assertIsNone(scored("internal.sql", inputs).aggregate)
        # A count that is there stands, none of it or some.
        some = rule_inputs.internal_sql_inputs(dict(sql, weak_creds=2), {}, COMPREHENSIVE)
        self.assertEqual(some["weak_creds"], 2)
        self.assertGreater(scored("internal.sql", some).aggregate, 1.0)


class ZeroTotalRebuildTests(EditorBase):
    """Numbers stored before the check existed, through the real rebuild, in both modes.

    On an Express project, where the survey's other checks (rogue
    validation, key recovery) are not in scope: with none of anything
    recorded the survey scores 1 there, so a score that is not given here
    is not given because of the two counts and for no other reason.
    """

    def setUp(self):
        super().setUp()
        self.project = ca_project("Hybrid", "express")
        ProjectAssignmentFactory(project=self.project, operator=self.editor)
        self.url = reverse("rolodex:project_workbook_data_update", kwargs={"pk": self.project.pk})
        self.import_url = reverse("rolodex:project_workbook", kwargs={"pk": self.project.pk})

    def store_wireless(self, **wireless):
        project = self.stored()
        workbook_data = copy.deepcopy(project.workbook_data)
        workbook_data["wireless"] = dict(workbook_data.get("wireless") or {}, **dict(ZERO, weak_psks="No", **wireless))
        return store_unchecked(project, workbook_data=workbook_data)

    def test_old_numbers_that_disagree_are_not_scored_clean_in_either_mode(self):
        for mode in ("advisory", "prefill"):
            for guest, diagnostic in ((3, "More captive guest networks (3) are recorded than open networks (0)"),
                                      (1, "More captive guest networks (1) are recorded than open networks (0)"),
                                      ("abc", "is not a count")):
                with self.subTest(mode=mode, guest=guest):
                    OptionScoringMode.objects.update_or_create(
                        area="wireless", option="walkthru", defaults={"mode": mode})
                    self.store_wireless(open_captive_guest_count=guest)
                    # A save of something else is not blocked by what was already there.
                    self.post_json({"areas": {"osint": {"total_buckets": 0}}})
                    grade = self.grade("wireless", "walkthru")
                    self.assertEqual((grade["score"], grade["computed_score"], grade["not_assessed"]),
                                     (None, None, ["score"]))
                    self.assertIn(diagnostic, grade["explanations"]["score"])
                    self.assertTrue(is_floor(grade["details"]))
                    project = self.stored()
                    self.assertIsNone(self.grades("wireless").get("total"))
                    self.assertFalse(project.workbook_data["report_card"].get("wireless"))
                    self.assertNotIn("wireless", project.risks)

    def test_a_real_none_is_still_clean(self):
        for mode in ("advisory", "prefill"):
            OptionScoringMode.objects.update_or_create(area="wireless", option="walkthru", defaults={"mode": mode})
            for guest in (0, None, ""):
                with self.subTest(mode=mode, guest=guest):
                    self.store_wireless(open_captive_guest_count=guest)
                    self.post_json({"areas": {"osint": {"total_buckets": 0}}})
                    grade = self.grade("wireless", "walkthru")
                    self.assertEqual(grade["computed_score"], 1.0, grade["explanations"])
                    self.assertFalse(is_floor(grade["details"]))
                    if mode == "prefill":
                        self.assertEqual((grade["score"], grade["score_source"]), (1.0, "computed"))
            # Two open networks, both of them guest networks: clean. One of three: not.
            self.store_wireless(open_count=2, open_captive_guest_count=2)
            self.post_json({"areas": {"osint": {"total_buckets": 0}}})
            self.assertEqual(self.grade("wireless", "walkthru")["computed_score"], 1.0)
            self.store_wireless(open_count=3, open_captive_guest_count=1)
            self.post_json({"areas": {"osint": {"total_buckets": 0}}})
            self.assertEqual(self.grade("wireless", "walkthru")["computed_score"], 5.0)

    def test_calibration_has_nothing_to_compare_an_analysts_score_with(self):
        self.store_wireless(open_captive_guest_count=3)
        self.post_json({"areas": {"osint": {"total_buckets": 0}}})
        # An analyst's own score of 1, which the scorer would have matched before.
        self.post_json({"scores": {"wireless": {"walkthru": 1.0}}})
        grade = self.grade("wireless", "walkthru")
        self.assertEqual((grade["score"], grade["score_typed_by"], grade["computed_score"]),
                         (1.0, self.editor.username, None))
        row = calibration.compare_project(self.stored(), calibration.scored_definitions(["wireless.walkthru"]))[0]
        self.assertEqual((row["typed"], row["computed"], row["reference"]),
                         (1.0, None, provenance.REFERENCE_TYPED))
        self.assertEqual((row["eligible"], row["excluded"]), (False, calibration.EXCLUDED_NOT_SCORED))
        summary = calibration.summarise([row])[0]
        self.assertEqual((summary["compared"], summary["meets_target"]), (0, False))

    def test_typing_guest_networks_where_no_open_network_is_recorded_is_refused(self):
        self.post_json({"areas": {"wireless": dict(ZERO)}})
        for guest in (1, 3):
            response = self.post_json({"areas": {"wireless": {"open_captive_guest_count": guest}}}, status=400)
            self.assertIn(f"aptive guest networks ({guest}) cannot be more than open networks (0)",
                          response.json()["error"])
            self.assertEqual(response.json()["field"], "areas.wireless.open_captive_guest_count")
            self.assertIsNone(self.stored().workbook_data["wireless"].get("open_captive_guest_count"))
        # Both in one save.
        self.post_json({"areas": {"wireless": {"open_count": 0, "open_captive_guest_count": 2}}}, status=400)
        # None of either is fine.
        self.post_json({"areas": {"wireless": {"open_captive_guest_count": 0}}})
        self.assertEqual(self.stored().workbook_data["wireless"]["open_captive_guest_count"], 0)

    def test_taking_the_total_to_zero_under_a_stored_part_is_refused(self):
        self.post_json({"areas": {"wireless": dict(ZERO, open_count=2, open_captive_guest_count=2)}})
        for total in (0, 1):
            response = self.post_json({"areas": {"wireless": {"open_count": total}}}, status=400)
            self.assertIn(f"cannot be more than open networks ({total})", response.json()["error"])
            self.assertEqual(self.stored().workbook_data["wireless"]["open_count"], 2)
        self.post_json({"areas": {"wireless": {"open_count": 0, "open_captive_guest_count": 0}}})
        self.assertEqual(self.stored().workbook_data["wireless"]["open_count"], 0)

    def test_an_import_holding_them_is_refused_whole(self):
        self.post_json({"areas": {"osint": {"total_buckets": 4}}})
        before = json.dumps(self.stored().workbook_data, sort_keys=True)
        for wireless in ({"open_count": 0, "open_captive_guest_count": 3},
                         {"open_count": 1, "open_captive_guest_count": 2}):
            with self.subTest(wireless=wireless):
                response = self.import_workbook({"wireless": wireless, "osint": {"total_buckets": 0}})
                text = self.messages(response)
                self.assertIn("wireless.open_captive_guest_count", text)
                self.assertIn("Nothing was changed", text)
                self.assertEqual(json.dumps(self.stored().workbook_data, sort_keys=True), before)


# ---------------------------------------------------------------------------
# CW-C08: a confirmation is for one score, and only that score is confirmed
# ---------------------------------------------------------------------------

ACTOR = SimpleNamespace(username="analyst")
FIREWALL_RULES = registry.definition_by_id("firewall.rules")
# What cannot say which score is being confirmed.
NOT_SCORES = (None, "", " ", "four", True, False, 0, 0.5, 6.1, 7, -4, 4.04, "4.04", "4.00001", float("nan"),
              float("inf"), [4], {"score": 4}, "4,0")


def unattributed(score=4.0, **more):
    return {"rules": dict({"score": score, "computed_score": 4.0, "score_source": "typed"}, **more)}


def prefill(grades, posted, confirmation, **kwargs):
    options = dict(overridden=False, reset=False, risk_score_map={}, user=ACTOR, category="firewall")
    options.update(kwargs)
    return _apply_computed_option_score(grades, "rules", posted, confirmation=confirmation, **options)


def advisory(grades, posted, confirmation, user=ACTOR):
    return _apply_typed_option_score(grades, "rules", posted, risk_score_map={}, user=user,
                                     confirmation=confirmation, category="firewall")


class ConfirmationHelperTests(SimpleTestCase):
    def assert_refused(self, call, grades, stale=None):
        before = copy.deepcopy(grades)
        with self.assertRaises(ConfirmationError) as caught:
            call()
        self.assertEqual(grades, before)
        self.assertEqual(caught.exception.field, "score_confirmations.firewall.rules")
        self.assertIn("Nothing was saved", str(caught.exception))
        if stale is not None:
            self.assertEqual((caught.exception.stale, caught.exception.status), (stale, 409 if stale else 400))
        self.assertEqual(provenance.score_reference(grades["rules"], FIREWALL_RULES, True),
                         provenance.score_reference(before["rules"], FIREWALL_RULES, True))
        return str(caught.exception)

    def test_the_reviews_case(self):
        # As the review ran it, a bare "confirmed" could mark the stored 4 while 2 was submitted.
        grades = unattributed()
        with self.assertRaises(TypeError):
            _apply_computed_option_score(  # pylint: disable=unexpected-keyword-arg
                grades, "rules", Decimal("2"),
                overridden=False, reset=False, risk_score_map={},
                user=ACTOR, confirmed=True,
            )
        self.assertEqual(grades, unattributed())
        # A confirmation now says which score it is for. For 2, with 4 stored: refused, nothing marked.
        message = self.assert_refused(lambda: prefill(grades, Decimal("2"), 2), grades, stale=True)
        self.assertIn("was for 2.0, and the score stored now is 4.0", message)
        self.assertNotIn("score_typed_via", grades["rules"])
        self.assertNotIn(OVERRIDE_HISTORY_KEY, grades["rules"])
        row = {"option": "firewall.rules", "project_id": 1, "in_scope": True, "typed": 4.0, "computed": 4.0,
               "typed_source": "typed", "difference": 0.0,
               "reference": provenance.score_reference(grades["rules"], FIREWALL_RULES, True)}
        summary = calibration.summarise([row])[0]
        self.assertEqual((summary["compared"], summary["within_one"], summary["meets_target"]), (0, 0, False))
        # With nothing posted for the score, and with the same score posted: the same refusal.
        for posted in (None, Decimal("4")):
            self.assert_refused(lambda: prefill(grades, posted, 2), grades, stale=True)

    def test_what_is_not_a_score_confirms_nothing(self):
        for mode in (prefill, advisory):
            for bad in NOT_SCORES:
                with self.subTest(mode=mode.__name__, bad=bad):
                    grades = unattributed()
                    self.assert_refused(lambda: mode(grades, Decimal("4"), bad), grades, stale=False)
        self.assertEqual([_exact_score(value) for value in (4, 4.0, "4", "4.0", " 4.5 ", Decimal("1"), 6, 1)],
                         [Decimal("4.0"), Decimal("4.0"), Decimal("4.0"), Decimal("4.0"), Decimal("4.5"),
                          Decimal("1.0"), Decimal("6.0"), Decimal("1.0")])
        for bad in NOT_SCORES:
            self.assertIsNone(_exact_score(bad))

    def test_a_score_bent_into_range_is_not_a_match(self):
        # 9 is brought down to 6 where a score is posted. It does not confirm a stored 6.
        grades = unattributed(6.0)
        self.assertEqual(_as_decimal(9), Decimal("6.0"))
        self.assert_refused(lambda: advisory(grades, _as_decimal(9), 9), grades, stale=False)
        self.assert_refused(lambda: prefill(grades, _as_decimal(9), 9), grades, stale=False)
        # Nor does 6.04 confirm 6, or 0 a stored 0.
        self.assert_refused(lambda: advisory(grades, _as_decimal(6.04), 6.04), grades, stale=False)
        zero = unattributed(0.0)
        self.assert_refused(lambda: advisory(zero, Decimal("0"), 0), zero, stale=False)
        seven = unattributed(7)
        self.assert_refused(lambda: prefill(seven, None, 6), seven, stale=True)

    def test_the_score_looked_at_is_confirmed(self):
        for mode in (prefill, advisory):
            for confirmation in (4, 4.0, "4.0", Decimal("4")):
                with self.subTest(mode=mode.__name__, confirmation=confirmation):
                    grades = unattributed()
                    self.assertEqual(mode(grades, Decimal("4"), confirmation), Decimal("4.0"))
                    entry = grades["rules"]
                    self.assertEqual((entry["score"], entry["score_source"], entry["score_typed_via"],
                                      entry["score_typed_by"]), (4.0, "typed", "confirmed", "analyst"))
                    self.assertTrue(entry["score_typed_at"])
                    history = entry[OVERRIDE_HISTORY_KEY]
                    self.assertEqual([(item["action"], item["from"], item["to"], item["by"], item["note"])
                                      for item in history], [("confirmed", 4.0, 4.0, "analyst", None)])
                    self.assertEqual(provenance.score_reference(entry, FIREWALL_RULES, True),
                                     provenance.REFERENCE_CONFIRMED)
        # A score that came in with an import, likewise: the importer's name is replaced by the confirmer's.
        grades = unattributed(score_typed_via="import", score_typed_by="importer",
                              score_typed_at="2026-12-01T10:00:00+00:00")
        prefill(grades, None, 4.0)
        self.assertEqual((grades["rules"]["score_typed_via"], grades["rules"]["score_typed_by"]),
                         ("confirmed", "analyst"))
        # Where the score is kept whatever the page posts, the confirmation is what counts, not the posted value.
        grades = unattributed()
        prefill(grades, Decimal("2"), 4)
        self.assertEqual((grades["rules"]["score"], grades["rules"]["score_typed_via"]), (4.0, "confirmed"))

    def test_the_same_confirmation_twice_records_once(self):
        for mode in (prefill, advisory):
            with self.subTest(mode=mode.__name__):
                grades = unattributed()
                mode(grades, Decimal("4"), 4)
                once = copy.deepcopy(grades)
                mode(grades, Decimal("4"), 4)
                self.assertEqual(grades, once)
                # Another person's confirmation of it afterwards is not a repeat: it is already someone's.
                other = SimpleNamespace(username="second")
                self.assert_refused(lambda: mode(grades, Decimal("4"), 4, user=other), grades, stale=True)
                # And a confirmation of another score is refused, by the confirmer too.
                self.assert_refused(lambda: mode(grades, Decimal("4"), 3), grades, stale=True)

    def test_what_is_not_waiting_to_be_confirmed_cannot_be(self):
        override = {"score_source": "override", "score_override_note": "Reviewed.", "score_override_by": "analyst",
                    "score_override_at": "2026-12-01T10:00:00+00:00"}
        entries = {
            "typed by someone": dict(TYPED_BY),
            "computed": {"score_source": "computed"},
            "an override with its reason": dict(override),
            "an override with no reason": {"score_source": "override"},
            "of no known source": {"score_source": "analyst"},
        }
        for name, fields in entries.items():
            for mode in (prefill, advisory):
                with self.subTest(entry=name, mode=mode.__name__):
                    grades = {"rules": dict({"score": 4.0, "computed_score": 4.0}, **fields)}
                    message = self.assert_refused(lambda: mode(grades, Decimal("4"), 4), grades, stale=True)
                    self.assertIn("not a typed score waiting to be confirmed", message)
        for mode in (prefill, advisory):
            for missing in ({"rules": {"score": None, "score_source": "typed"}}, {"rules": {}}, {}):
                with self.subTest(mode=mode.__name__, missing=missing):
                    with self.assertRaises(ConfirmationError) as caught:
                        mode(missing, None, 4)
                    self.assertTrue(caught.exception.stale)
        # Nobody signed in: nobody to record.
        grades = unattributed()
        self.assert_refused(lambda: prefill(grades, None, 4, user=None), grades, stale=False)

    def test_a_score_is_confirmed_or_changed_never_both(self):
        # Where the score is typed: a confirmation of 4 with 2 posted for it.
        grades = unattributed()
        message = self.assert_refused(lambda: advisory(grades, Decimal("2"), 4), grades, stale=False)
        self.assertIn("cannot both confirm", message)
        self.assert_refused(lambda: advisory(grades, None, 4), grades, stale=False)
        # A deliberate edit, with no confirmation, is typed by whoever made it.
        advisory(grades, Decimal("2"), confirmation=_no_confirmation())
        self.assertEqual((grades["rules"]["score"], grades["rules"]["score_typed_by"]), (2.0, "analyst"))
        self.assertNotIn("score_typed_via", grades["rules"])
        self.assertEqual(provenance.score_reference(grades["rules"], FIREWALL_RULES, True),
                         provenance.REFERENCE_TYPED)
        # Where the score is computed: a confirmation is not an override and not a reset.
        grades = unattributed()
        self.assert_refused(lambda: prefill(grades, Decimal("4"), 4, reset=True), grades, stale=False)
        self.assert_refused(
            lambda: prefill(grades, Decimal("2"), 4, overridden=True, raw=2, note="Reviewed with the client."),
            grades, stale=False)
        # The same value flagged as edited is still only the typed score, and can be confirmed with no reason.
        prefill(grades, Decimal("4"), 4, overridden=True, raw=4)
        self.assertEqual((grades["rules"]["score_source"], grades["rules"]["score_typed_via"]),
                         ("typed", "confirmed"))
        self.assertNotIn("score_override_note", grades["rules"])
        # An override still needs its reason, and a reset still hands the score back, with no confirmation.
        grades = unattributed()
        with self.assertRaises(OverrideError):
            prefill(grades, Decimal("2"), _no_confirmation(), overridden=True, raw=2)
        prefill(grades, None, _no_confirmation(), reset=True)
        self.assertEqual((grades["rules"]["score"], grades["rules"]["score_source"]), (4.0, "computed"))

    def test_the_payload_names_a_score_for_each_confirmation(self):
        self.assertEqual(_score_confirmations({"firewall": {"rules": 4.0}, "iam": {"ad": "3"}}),
                         {("firewall", "rules"): 4.0, ("iam", "ad"): "3"})
        for nothing in (None, {}, [], {"firewall": {}}, {"firewall": None}, {"firewall": []}):
            self.assertEqual(_score_confirmations(nothing), {})
        # As the page of review round 2 posted them, and other things that name no score.
        for bad in ({"firewall": ["rules"]}, {"firewall": "rules"}, ["rules"], "rules", 7, True,
                    {"firewall": [None, 3]}, {"firewall": 4.0}):
            with self.subTest(bad=bad):
                with self.assertRaises(ConfirmationError) as caught:
                    _score_confirmations(bad)
                self.assertEqual(caught.exception.status, 400)
                self.assertIn("do not say which score each is for", str(caught.exception))
        self.assertTrue(_check_confirmation(unattributed()["rules"], 4, ACTOR, category="firewall",
                                            option_key="rules"))


def _no_confirmation():
    from ghostwriter.rolodex.workbook_entry import _NO_CONFIRMATION

    return _NO_CONFIRMATION


class ConfirmationEndpointTests(EditorBase):
    """The same through the signed-in save, which works under the project's data lock."""

    def setUp(self):
        super().setUp()
        self.post_json({"areas": {"firewall": {"rules_total": 100, "rules_no_reason": 30, "rules_any_any": 0}}})
        self.assertEqual(self.grade("firewall", "rules")["computed_score"], 4.0)

    def prefill_mode(self):
        OptionScoringMode.objects.update_or_create(area="firewall", option="rules", defaults={"mode": "prefill"})

    def set_entry(self, **entry):
        project = self.stored()
        workbook_data = copy.deepcopy(project.workbook_data)
        current = workbook_data["external_internal_grades"]["firewall"].get("rules") or {}
        kept = {key: value for key, value in current.items()
                if key in ("computed_score", "details", "explanations", "metric_scores", "rule_version",
                           "score_mode", "not_assessed", "not_scored")}
        workbook_data["external_internal_grades"]["firewall"]["rules"] = dict(kept, **entry)
        return store_unchecked(project, workbook_data=workbook_data)

    def unattributed(self, score=4.0):
        return self.set_entry(score=score, risk="Medium", score_source="typed")

    def imported(self, score=4.0):
        return self.set_entry(score=score, risk="Medium", score_source="typed", score_typed_via="import",
                              score_typed_by="importer", score_typed_at="2026-12-01T10:00:00+00:00")

    def row(self):
        return calibration.compare_project(self.stored(), calibration.scored_definitions(["firewall.rules"]))[0]

    def snapshot(self):
        return json.dumps(self.stored().workbook_data, sort_keys=True)

    def refused(self, payload, status):
        """Post ``payload``, expect it refused, and check nothing at all was stored. Return the error."""

        before = self.snapshot()
        response = self.post_json(payload, status=status)
        self.assertEqual(self.snapshot(), before)
        body = response.json()
        self.assertTrue(body["field"].startswith("score_confirmations"), body)
        self.assertIn("Nothing was saved", body["error"])
        return body["error"]

    def confirm(self, score, posted="same", **more):
        payload = {"score_confirmations": {"firewall": {"rules": score}}}
        if posted != "none":
            payload["scores"] = {"firewall": {"rules": score if posted == "same" else posted}}
        payload.update(more)
        return payload

    def assert_confirmed(self, score):
        grade = self.grade("firewall", "rules")
        self.assertEqual((grade["score"], grade["score_source"], grade["score_typed_via"], grade["score_typed_by"]),
                         (score, "typed", "confirmed", self.editor.username))
        self.assertTrue(grade["score_typed_at"])
        last = grade[OVERRIDE_HISTORY_KEY][-1]
        self.assertEqual((last["action"], last["from"], last["to"], last["by"]),
                         ("confirmed", score, score, self.editor.username))
        return grade

    def test_the_score_shown_is_confirmed_and_then_counts(self):
        for mode in ("advisory", "prefill"):
            for stored in (self.unattributed, self.imported):
                with self.subTest(mode=mode, stored=stored.__name__):
                    OptionScoringMode.objects.update_or_create(
                        area="firewall", option="rules", defaults={"mode": mode})
                    stored()
                    self.assertFalse(self.row()["eligible"])
                    self.post_json(self.confirm(4.0))
                    self.assert_confirmed(4.0)
                    row = self.row()
                    self.assertEqual((row["typed"], row["computed"], row["reference"], row["eligible"]),
                                     (4.0, 4.0, provenance.REFERENCE_CONFIRMED, True))
                    self.assertEqual(provenance.unattributed_scores(self.stored()), [])

    def test_the_reviews_request(self):
        self.prefill_mode()
        self.unattributed(4.0)
        # As the review wrote it: the page of round 2, confirming by name with 2 submitted.
        error = self.refused({"scores": {"firewall": {"rules": 2.0}},
                              "score_confirmations": {"firewall": ["rules"]}}, 400)
        self.assertIn("do not say which score each is for", error)
        # And as the page posts it now, for the 2 it showed.
        error = self.refused({"scores": {"firewall": {"rules": 2.0}},
                              "score_confirmations": {"firewall": {"rules": 2.0}}}, 409)
        self.assertIn("was for 2.0, and the score stored now is 4.0", error)
        grade = self.grade("firewall", "rules")
        self.assertEqual((grade["score"], grade["score_source"]), (4.0, "typed"))
        for key in ("score_typed_via", "score_typed_by", "score_typed_at", OVERRIDE_HISTORY_KEY):
            self.assertNotIn(key, grade)
        row = self.row()
        self.assertEqual((row["reference"], row["eligible"], row["excluded"]),
                         (provenance.REFERENCE_UNATTRIBUTED, False, calibration.EXCLUDED_UNATTRIBUTED))
        summary = calibration.summarise([row])[0]
        self.assertEqual((summary["compared"], summary["meets_target"]), (0, False))

    def test_a_confirmation_for_anything_but_the_stored_score_is_refused(self):
        for mode in ("advisory", "prefill"):
            OptionScoringMode.objects.update_or_create(area="firewall", option="rules", defaults={"mode": mode})
            for stored in (self.unattributed, self.imported):
                stored(4.0)
                for score, status in ((2.0, 409), (4.1, 409), (6, 409), (None, 400), ("", 400), ("four", 400),
                                      (7, 400), (0, 400), (0.5, 400), (4.04, 400), (True, 400), ([4.0], 400),
                                      ({"score": 4.0}, 400)):
                    with self.subTest(mode=mode, stored=stored.__name__, score=score):
                        # With the stored score posted back, as the page posts every score.
                        self.refused({"scores": {"firewall": {"rules": 4.0}},
                                      "score_confirmations": {"firewall": {"rules": score}}}, status)
                        # And with no score posted for the option at all.
                        self.refused({"score_confirmations": {"firewall": {"rules": score}}}, status)
                        self.assertFalse(self.row()["eligible"])
                self.assertEqual(self.grade("firewall", "rules")["score"], 4.0)
                self.assertEqual(len(provenance.unattributed_scores(self.stored())), 1)

    def test_a_page_opened_before_the_score_changed(self):
        for mode in ("advisory", "prefill"):
            with self.subTest(mode=mode):
                OptionScoringMode.objects.update_or_create(area="firewall", option="rules", defaults={"mode": mode})
                # The page is opened showing 2, with nobody on record for it.
                self.unattributed(2.0)
                page = self.client_auth.get(self.url) if hasattr(self, "client_auth") else None
                self.assertTrue(page is None or page.status_code == 200)
                # Someone else's import then makes it 4.
                self.imported(4.0)
                # The first page now sends what it showed: the 2, confirmed.
                error = self.refused(self.confirm(2.0), 409)
                self.assertIn("was for 2.0, and the score stored now is 4.0", error)
                grade = self.grade("firewall", "rules")
                self.assertEqual((grade["score"], grade["score_typed_via"], grade["score_typed_by"]),
                                 (4.0, "import", "importer"))
                self.assertEqual(self.row()["excluded"], calibration.EXCLUDED_IMPORTED)
                # Loaded again it shows 4, and that can be confirmed.
                self.post_json(self.confirm(4.0))
                self.assert_confirmed(4.0)

    def test_the_same_confirmation_sent_twice(self):
        for mode in ("advisory", "prefill"):
            with self.subTest(mode=mode):
                OptionScoringMode.objects.update_or_create(area="firewall", option="rules", defaults={"mode": mode})
                self.unattributed(4.0)
                self.post_json(self.confirm(4.0))
                first = self.assert_confirmed(4.0)
                self.post_json(self.confirm(4.0))
                self.post_json(self.confirm(4.0, posted="none"))
                again = self.grade("firewall", "rules")
                self.assertEqual((again["score_typed_at"], again[OVERRIDE_HISTORY_KEY]),
                                 (first["score_typed_at"], first[OVERRIDE_HISTORY_KEY]))
                # Once confirmed, a confirmation of another score is refused.
                self.refused(self.confirm(3.0, posted=4.0), 409)

    def test_a_confirmation_alone_with_no_scores_posted(self):
        self.unattributed(4.0)
        self.post_json(self.confirm(4.0, posted="none"))
        self.assert_confirmed(4.0)
        self.assertEqual(self.row()["reference"], provenance.REFERENCE_CONFIRMED)
        # Nothing else about the option was touched: the same again with every score posted gives the same.
        before = self.grade("firewall", "rules")
        self.post_json(self.confirm(4.0))
        self.assertEqual(self.grade("firewall", "rules"), before)

    def test_what_has_nothing_to_confirm(self):
        for mode in ("advisory", "prefill"):
            OptionScoringMode.objects.update_or_create(area="firewall", option="rules", defaults={"mode": mode})
            with self.subTest(mode=mode, case="already typed by someone"):
                self.set_entry(score=4.0, risk="Medium", **TYPED_BY)
                self.refused(self.confirm(4.0), 409)
                self.assertEqual(self.grade("firewall", "rules")["score_typed_by"], "analyst")
            with self.subTest(mode=mode, case="no score"):
                self.set_entry(score=None, risk=None, score_source="typed")
                self.refused(self.confirm(4.0, posted=None), 409)
            with self.subTest(mode=mode, case="an override with its reason"):
                self.set_entry(score=4.0, risk="Medium", score_source="override", score_override_note="Reviewed.",
                               score_override_by="analyst", score_override_at="2026-12-01T10:00:00+00:00")
                self.refused(self.confirm(4.0, posted="none"), 409)
        with self.subTest(case="the computed score"):
            self.prefill_mode()
            self.set_entry(score=4.0, risk="Medium", score_source="computed")
            self.refused(self.confirm(4.0), 409)
            self.assertEqual(self.grade("firewall", "rules")["score_source"], "computed")
        with self.subTest(case="an option with no scorer, and one that is not there"):
            self.refused({"score_confirmations": {"firewall": {"nonesuch": 4.0}}}, 400)
            self.refused({"score_confirmations": {"nowhere": {"rules": 4.0}}}, 400)

    def test_a_score_set_aside_out_of_scope_cannot_be_confirmed(self):
        self.unattributed(4.0)
        project = self.stored()
        apply_scope(project, {"form": answers_for("Hybrid", "comprehensive"),
                              "adjustments": {"fw-rules": {"state": "removed", "reason": "Client asked"}}})
        project.save()
        project.rebuild_data_artifacts()
        held = self.grade("firewall", "rules")
        self.assertEqual((held["score"], held[OUT_OF_SCOPE_KEY]["score"]), (None, 4.0))
        for payload in (self.confirm(4.0), self.confirm(4.0, posted="none")):
            error = self.refused(payload, 409)
            self.assertIn("outside the project's scope", error)
        held = self.grade("firewall", "rules")
        self.assertNotIn("score_typed_by", held)
        self.assertNotIn("score_typed_by", held[OUT_OF_SCOPE_KEY])
        out = io.StringIO()
        call_command("review_score_provenance", "--project-id", str(project.pk), stdout=out)
        self.assertIn("firewall.rules", out.getvalue())

    def test_typed_scores_keep_their_meaning(self):
        # Advisory: a deliberate edit is typed by its editor, and trusted as that.
        self.unattributed(4.0)
        self.post_json({"scores": {"firewall": {"rules": 3.0}}})
        grade = self.grade("firewall", "rules")
        self.assertEqual((grade["score"], grade["score_typed_by"], grade.get("score_typed_via")),
                         (3.0, self.editor.username, None))
        self.assertEqual(self.row()["reference"], provenance.REFERENCE_TYPED)
        # A confirmation with another score posted for the option is neither: refused.
        self.unattributed(4.0)
        error = self.refused(self.confirm(4.0, posted=2.0), 400)
        self.assertIn("cannot both confirm", error)
        self.refused(self.confirm(4.0, posted=None), 400)
        # A confirmation left over from a page that showed another score does not become a typed score.
        self.refused(self.confirm(2.0), 409)
        self.assertEqual(self.grade("firewall", "rules")["score"], 4.0)
        self.assertNotIn("score_typed_by", self.grade("firewall", "rules"))

    def test_overrides_and_resets_keep_their_meaning(self):
        self.prefill_mode()
        self.unattributed(2.0)
        overriding = {"score_overrides": {"firewall": ["rules"]},
                      "score_override_notes": {"firewall": {"rules": "Rules reviewed with the client."}}}
        # A confirmation is not an override, and gives none its reason.
        self.refused(self.confirm(2.0, posted=3.0, **overriding), 400)
        self.refused(self.confirm(2.0, score_resets={"firewall": ["rules"]}), 400)
        # An override still needs a reason of its own.
        response = self.post_json({"scores": {"firewall": {"rules": 3.0}},
                                   "score_overrides": {"firewall": ["rules"]}}, status=400)
        self.assertEqual(response.json()["field"], "score_override_notes.firewall.rules")
        self.assertEqual(self.grade("firewall", "rules")["score"], 2.0)
        self.post_json(dict({"scores": {"firewall": {"rules": 3.0}}}, **overriding))
        grade = self.grade("firewall", "rules")
        self.assertEqual((grade["score"], grade["score_source"], grade["score_override_by"]),
                         (3.0, "override", self.editor.username))
        self.assertEqual(self.row()["reference"], provenance.REFERENCE_OVERRIDE)
        # An override cannot be confirmed; it is reset, which gives the computed score.
        self.refused(self.confirm(3.0), 409)
        self.post_json({"scores": {"firewall": {"rules": 3.0}}, "score_resets": {"firewall": ["rules"]}})
        grade = self.grade("firewall", "rules")
        self.assertEqual((grade["score"], grade["score_source"]), (4.0, "computed"))
        self.assertNotIn("score_typed_via", grade)

    def test_a_project_that_keeps_no_typists_has_nothing_to_confirm(self):
        tier = ProjectFactory()
        tier.scoping = {"firewall": {"selected": True, "rules": True}}
        tier.workbook_data = {"external_internal_grades": {"firewall": {"rules": {"score": 4.0}}}}
        tier.save()
        self.assertFalse(tier.is_ca_model)
        with self.assertRaises(ConfirmationError) as caught:
            build_workbook_entry_payload(project=tier, scores={"firewall": {"rules": 4.0}},
                                         score_confirmations={"firewall": {"rules": 4.0}}, user=ACTOR)
        self.assertIn("is not recorded for this option", str(caught.exception))
        with self.assertRaises(ConfirmationError):
            build_workbook_entry_payload(project=tier, score_confirmations={"firewall": {"rules": 4.0}}, user=ACTOR)
        # With no confirmation the same save is taken as it always was.
        saved = build_workbook_entry_payload(project=tier, scores={"firewall": {"rules": 3.0}}, user=ACTOR)
        self.assertEqual(saved["external_internal_grades"]["firewall"]["rules"]["score"], 3.0)

    def test_a_refused_confirmation_keeps_nothing_else_of_the_save(self):
        self.unattributed(4.0)
        self.post_json({"areas": {"osint": {"total_buckets": 0}}})
        self.refused({"areas": {"osint": {"total_buckets": 9}}, "scores": {"firewall": {"rules": 4.0}},
                      "score_confirmations": {"firewall": {"rules": 2.0}}}, 409)
        self.assertEqual(self.stored().workbook_data["osint"]["total_buckets"], 0)
        # Two confirmations, one of them stale: neither is recorded.
        self.post_json({"areas": {"sql": {"listeners": 0, "open_data_stores": 0}}})
        project = self.stored()
        workbook_data = copy.deepcopy(project.workbook_data)
        workbook_data["external_internal_grades"]["internal"]["sql"].update(score=1.0, score_source="typed")
        store_unchecked(project, workbook_data=workbook_data)
        self.refused({"score_confirmations": {"internal": {"sql": 1.0}, "firewall": {"rules": 2.0}}}, 409)
        self.assertNotIn("score_typed_by", self.grade("internal", "sql"))
        self.post_json({"score_confirmations": {"internal": {"sql": 1.0}, "firewall": {"rules": 4.0}}})
        self.assertEqual(self.grade("internal", "sql")["score_typed_via"], "confirmed")
        self.assert_confirmed(4.0)
