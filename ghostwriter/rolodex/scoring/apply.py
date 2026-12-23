"""Run the registered option definitions as part of a data rebuild.

``Project.rebuild_data_artifacts`` calls :func:`derive_option_data` once the
workbook values are loaded, and :func:`apply_option_scorers` once the other
scores of the rebuild are in place.
"""

from __future__ import annotations

from copy import deepcopy
from decimal import Decimal
from typing import Any, Dict, List, Mapping, MutableMapping, Optional, Set

from ghostwriter.rolodex.numbers import finite_number
from ghostwriter.rolodex.scoring import registry
from ghostwriter.rolodex import report_card_grades
from ghostwriter.rolodex.scoring.context import build_scoring_context, refresh_cross_option_facts
from ghostwriter.rolodex.scoring.rules import (
    MODE_ADVISORY,
    MODE_PREFILL,
    load_scoring_modes,
    load_scoring_rules,
    option_mode,
    option_version,
    run_scorer,
)
from ghostwriter.rolodex.scoring.types import OptionDefinition, OptionScore

SCORE_SOURCE_COMPUTED = "computed"
SCORE_SOURCE_OVERRIDE = "override"
SCORE_SOURCE_TYPED = "typed"
# Where an option's override is kept while the option is outside the scope.
OUT_OF_SCOPE_KEY = "out_of_scope"
# The report card grades the analyst set by hand (workbook_data key).
REPORT_CARD_MANUAL_KEY = report_card_grades.REPORT_CARD_MANUAL_KEY
# A grade set by hand for an area that has left the project's scope, kept
# here (by area) so that it comes back if the area does.
REPORT_CARD_OUT_OF_SCOPE_KEY = "report_card_out_of_scope"
# Who typed an advisory score, and when. Written by the save path only.
TYPED_BY_KEY = "score_typed_by"
TYPED_AT_KEY = "score_typed_at"
# "import" when the typed score came in with a workbook file (the person and
# time are then the import's); absent when it was typed on the page.
TYPED_VIA_KEY = "score_typed_via"
_OVERRIDE_MARK_KEYS = ("score_override_note", "score_override_by", "score_override_at")
_TYPED_MARK_KEYS = (TYPED_BY_KEY, TYPED_AT_KEY, TYPED_VIA_KEY)
# What is set aside with an analyst's score while its option is out of scope.
_HELD_KEYS = ("score", "score_source") + _OVERRIDE_MARK_KEYS + _TYPED_MARK_KEYS


def definitions_in_scope(project: Any, scoping: Optional[Mapping[str, Any]] = None) -> List[OptionDefinition]:
    """Return the definitions whose option is selected on ``project``.

    A project scoped by tier has none: the cards and scores these definitions
    add belong to the Profile, Depth and Size model.
    """

    from ghostwriter.rolodex.models import normalize_project_scoping
    from ghostwriter.rolodex.workbook import scoping_option_selected

    if not getattr(project, "is_ca_model", False):
        return []
    if scoping is None:
        scoping = normalize_project_scoping(getattr(project, "scoping", {}))
    return [
        definition
        for definition in registry.all_definitions()
        if scoping_option_selected(scoping, definition.area, definition.option)
    ]


def derive_option_data(project: Any, workbook: MutableMapping[str, Any], artifacts: Mapping[str, Any]) -> Dict[str, Any]:
    """Work every in-scope option's uploaded rows into its workbook values.

    The keys a ``derive`` function returns replace the same keys of the
    option's workbook values. Returns the scoring context.
    """

    context = build_scoring_context(project, workbook, artifacts)
    definitions = definitions_in_scope(project, context.get("scoping"))
    context["definitions"] = [definition.option_id for definition in definitions]
    for definition in definitions:
        if definition.derive is None:
            continue
        existing = workbook.get(definition.workbook_key)
        area = deepcopy(dict(existing)) if isinstance(existing, Mapping) else {}
        updates = definition.derive(area, artifacts, context)
        if isinstance(updates, Mapping) and updates:
            merged = dict(existing) if isinstance(existing, Mapping) else {}
            merged.update(updates)
            workbook[definition.workbook_key] = merged
            refresh_cross_option_facts(context, workbook, artifacts)
    return context


def _cap_entry(issue: str, general_cap_map: Any, defaults: Mapping[str, Any]) -> Dict[str, Any]:
    entry = general_cap_map.get(issue) if isinstance(general_cap_map, Mapping) else None
    if not isinstance(entry, Mapping):
        entry = defaults.get(issue)
    if not isinstance(entry, Mapping):
        return {}
    payload: Dict[str, Any] = {}
    if entry.get("recommendation") is not None:
        payload["recommendation"] = entry.get("recommendation")
    if entry.get("score") is not None:
        payload["score"] = entry.get("score")
    return payload


def _has_score(entry: Mapping[str, Any]) -> bool:
    from ghostwriter.rolodex.workbook_entry import _as_decimal

    return _as_decimal(entry.get("score")) is not None


def _analyst_source(entry: Mapping[str, Any], default_mode: str) -> Optional[str]:
    """Return ``typed`` or ``override`` when the entry's score is one an analyst gave, else ``None``.

    Read from what the server stored, never from a file (an import is
    cleaned first, by ``drop_imported_overrides``). A score with no source
    at all was saved before sources were kept: on an option that had no
    scorer then (its default is advisory) an analyst typed it; on an
    option that has always been scored in code nobody did.
    """

    if not _has_score(entry):
        return None
    source = entry.get("score_source")
    if source in (SCORE_SOURCE_TYPED, SCORE_SOURCE_OVERRIDE):
        return source
    if source in (None, "") and default_mode == MODE_ADVISORY:
        return SCORE_SOURCE_TYPED
    return None


def _grade_entry(
    existing: Any,
    result: OptionScore,
    risk_score_map: Mapping[str, Any],
    *,
    mode: str = MODE_PREFILL,
    default_mode: str = MODE_PREFILL,
    version: Optional[str] = None,
) -> Dict[str, Any]:
    """Return an option's grade entry with what was just computed for it.

    Where a score comes from is kept in ``score_source`` and is only ever
    written here and by the two save paths (``workbook_entry``):

    * ``computed``: worked out from the evidence by a rebuild.
    * ``typed``: an analyst typed it while the option was advisory (or
      before the option had a scorer).
    * ``override``: an analyst set it over a computed score, with a reason.

    In **pre-fill** mode the computed score is the option's score, unless
    an analyst's score stands in its place: an override, or a score typed
    while the option was advisory. That typed score stays, marked
    ``typed``, until the analyst takes the computed one or changes it
    (which is then an override, with a reason).

    In **advisory** mode the score is what an analyst gave and nothing
    else. A score the rebuild computed while the option was pre-fill is
    not an analyst's score: it is taken out, and the option has no score
    until one is typed (the computed one is still shown beside it). An
    override keeps its reason, who made it and when, and is still an
    override if the option goes back to pre-fill.

    A change of mode therefore never turns a computed score into a typed
    one and never loses what an analyst decided.
    """

    from ghostwriter.rolodex.workbook_entry import _as_decimal, _score_to_risk

    entry: Dict[str, Any] = dict(existing) if isinstance(existing, Mapping) else {}
    # A score an analyst gave before the option left the scope comes back
    # with it, as what it was.
    held = entry.pop(OUT_OF_SCOPE_KEY, None)
    if isinstance(held, Mapping) and _as_decimal(held.get("score")) is not None:
        held_source = held.get("score_source")
        # Only overrides were put aside before sources were kept with them.
        entry["score_source"] = held_source if held_source == SCORE_SOURCE_TYPED else SCORE_SOURCE_OVERRIDE
        for key in _HELD_KEYS:
            if key == "score_source":
                continue
            if held.get(key) is not None:
                entry[key] = held.get(key)
            else:
                entry.pop(key, None)
    computed = _as_decimal(result.aggregate)
    entry["computed_score"] = None if computed is None else float(computed)
    entry["metric_scores"] = dict(result.metric_scores)
    entry["not_assessed"] = list(result.not_assessed)
    entry["not_scored"] = list(result.not_scored)
    entry["explanations"] = dict(result.explanations)
    entry["details"] = dict(result.extra)
    entry["score_mode"] = mode
    # A scorer that names its own version knows more than its definition
    # does: the account hygiene score's carries a digest of its thresholds.
    entry["rule_version"] = result.extra.get("rule_version") or version

    analyst = _analyst_source(entry, default_mode)
    if analyst is not None:
        score = _as_decimal(entry.get("score"))
        entry["score_source"] = analyst
    elif mode == MODE_ADVISORY:
        # Nothing an analyst gave. What was computed is shown beside the
        # empty score, not put in its place.
        score = None
        entry["score_source"] = SCORE_SOURCE_TYPED
    else:
        score = computed
        entry["score_source"] = SCORE_SOURCE_COMPUTED
    if entry["score_source"] != SCORE_SOURCE_OVERRIDE:
        for key in _OVERRIDE_MARK_KEYS:
            entry.pop(key, None)
    if entry["score_source"] != SCORE_SOURCE_TYPED or score is None:
        for key in _TYPED_MARK_KEYS:
            entry.pop(key, None)
    entry["score"] = None if score is None else float(score)
    entry["risk"] = _score_to_risk(score, risk_score_map)
    return entry


def _retired_grade_entry(existing: Any, default_mode: str = MODE_PREFILL) -> Optional[Dict[str, Any]]:
    """Return the grade entry of a scored option that is no longer in the project's scope.

    It has no score, no risk and no metric scores, so nothing that reads the
    grades (the area total, the risk summary, the report, the AI review,
    the calibration) takes it for a current result. A score an analyst gave
    (typed, or an override with its reason) is set aside with where it came
    from and comes back as that if the option returns to scope; the history
    of overrides stays. This is the same in either mode.
    """

    if not isinstance(existing, Mapping):
        return None
    entry: Dict[str, Any] = dict(existing)
    analyst = _analyst_source(entry, default_mode)
    if analyst is not None:
        held = {key: entry.get(key) for key in _HELD_KEYS if entry.get(key) is not None}
        held["score_source"] = analyst
        entry[OUT_OF_SCOPE_KEY] = held
    entry["score"] = None
    entry["risk"] = None
    entry["computed_score"] = None
    entry["metric_scores"] = {}
    entry["not_assessed"] = []
    entry["not_scored"] = []
    entry["explanations"] = {}
    entry["details"] = {}
    entry["score_source"] = SCORE_SOURCE_COMPUTED
    for key in _OVERRIDE_MARK_KEYS + _TYPED_MARK_KEYS:
        entry.pop(key, None)
    return entry


def imported_grade(entry: Any, mode: Optional[str], user: Any = None, at: Optional[str] = None) -> Dict[str, Any]:
    """Return what an imported workbook may say about the score of an option that has a scorer.

    Nothing in a file is taken as the server's word. Whatever the file
    holds for the option, the result has at most a score and the one
    source a file can honestly carry:

    * **Pre-fill.** Nothing is kept. The score is worked out from the
      project's evidence by the rebuild that follows, whatever the file
      claims (typed, computed, an override, or nothing).
    * **Advisory.** A typed score is the file's to carry, as it is for an
      option with no scorer: it is kept, as ``typed``. That covers a file
      that says ``typed`` and a file from before sources were kept, which
      says nothing. A score the file itself marks as computed, or as an
      override, or with a source that is not one of ours, is not a typed
      score and is left out. So is a score outside 1 to 6.

    Everything else (what was computed, the mode, the version, an
    override's reason, who and when, the history, a score held aside) is
    the server's to write and is dropped. A score that is kept is recorded
    as brought in by this import: by ``user``, at ``at``.
    """

    from ghostwriter.rolodex.scoring.overrides import user_label
    from ghostwriter.rolodex.workbook_entry import _as_decimal

    if not isinstance(entry, Mapping) or mode != MODE_ADVISORY:
        return {}
    # Read as it is written: a figure outside the scale is not brought to its nearest end.
    if finite_number(entry.get("score"), minimum=1, maximum=6) is None:
        return {}
    score = _as_decimal(entry.get("score"))
    if score is None:
        return {}
    if entry.get("score_source") not in (None, "", SCORE_SOURCE_TYPED):
        return {}
    kept: Dict[str, Any] = {"score": float(score), "score_source": SCORE_SOURCE_TYPED, TYPED_VIA_KEY: "import"}
    label = user_label(user)
    if label:
        kept[TYPED_BY_KEY] = label
    if at:
        kept[TYPED_AT_KEY] = at
    return kept


def drop_imported_overrides(workbook: Any, user: Any = None) -> Any:
    """Return an imported workbook with only what a file may carry about scored options.

    A workbook file replaces a project's typed values. For every option
    that has a scorer:

    * its metric overrides, their reasons and the history of them are left
      out (recorded by the server when an override is made);
    * its grade entry is cut down to what :func:`imported_grade` allows: a
      typed score for an advisory option, and nothing for a pre-fill one.

    The computed scores are worked out again by the rebuild that follows
    the import. An import therefore resets a pre-fill option to its
    computed score, an override made earlier in the project included: the
    file replaces the workbook, and an override is made in the project,
    with a reason, not carried in by a file.
    """

    from ghostwriter.rolodex.scoring.overrides import (
        OVERRIDE_AT_SUFFIX,
        OVERRIDE_BY_SUFFIX,
        OVERRIDE_HISTORY_KEY,
        OVERRIDE_NOTE_SUFFIX,
        OVERRIDE_SUFFIX,
    )

    if not isinstance(workbook, dict):
        return workbook
    from django.utils import timezone

    grades = workbook.get("external_internal_grades")
    modes = load_scoring_modes()
    now = timezone.now().isoformat(timespec="seconds")
    for definition in registry.all_definitions():
        area = workbook.get(definition.workbook_key)
        if isinstance(area, dict):
            for metric_key in definition.metric_keys:
                for suffix in (OVERRIDE_SUFFIX, OVERRIDE_NOTE_SUFFIX, OVERRIDE_BY_SUFFIX, OVERRIDE_AT_SUFFIX):
                    area.pop(f"{metric_key}{suffix}", None)
            area.pop(OVERRIDE_HISTORY_KEY, None)
        if not definition.has_scorer or not isinstance(grades, dict):
            continue
        area_grades = grades.get(definition.area)
        if isinstance(area_grades, dict) and definition.option in area_grades:
            area_grades[definition.option] = imported_grade(
                area_grades.get(definition.option), option_mode(definition, modes), user, now
            )
    # The account hygiene overrides are kept per domain, with the domain's
    # counts. They are the server's to record in the same way.
    ad_area = workbook.get("ad")
    ad_domains = ad_area.get("domains") if isinstance(ad_area, dict) else None
    if isinstance(ad_domains, list) and registry.get_definition("iam", "ad") is not None:
        from ghostwriter.rolodex.ad_hygiene_scoring import AD_HYGIENE_METRIC_KEYS

        for domain_entry in ad_domains:
            if not isinstance(domain_entry, dict):
                continue
            for metric_key in AD_HYGIENE_METRIC_KEYS:
                for suffix in (OVERRIDE_SUFFIX, OVERRIDE_NOTE_SUFFIX, OVERRIDE_BY_SUFFIX, OVERRIDE_AT_SUFFIX):
                    domain_entry.pop(f"{metric_key}{suffix}", None)
            domain_entry.pop(OVERRIDE_HISTORY_KEY, None)
    # Which report card grades were set by hand is likewise decided here,
    # not taken from the file: each grade the file holds is compared with
    # what the file's own scores give (see ``manual_report_card_grades``).
    workbook.pop(REPORT_CARD_MANUAL_KEY, None)
    workbook.pop(REPORT_CARD_OUT_OF_SCOPE_KEY, None)
    return workbook


def ensure_report_card_provenance(project: Any, scoping: Optional[Mapping[str, Any]] = None) -> bool:
    """Record which of a project's report card grades were set by hand, if that is not recorded yet.

    For a workbook saved before ``report_card_manual`` existed. Called
    before a project's scope is changed, with the project as it is stored,
    so that the overall grade is compared with what the scores gave under
    the scope it was worked out for, and before a rebuild changes totals the
    grades are then to follow (``follow_stored_area_grades``). Returns
    ``True`` when the workbook was changed (in memory; the caller saves it).

    A grade the workbook holds only under an older name is written into
    the report card before the grades are judged, and every older name is
    then set to what the report card says (``report_card_grades``). A
    workbook that already has its list only gets the second step.
    """

    from ghostwriter.reporting.models import RiskScoreRangeMapping
    from ghostwriter.rolodex.models import normalize_project_scoping
    from ghostwriter.rolodex.workbook_entry import _normalize_score_map, manual_report_card_grades

    workbook = getattr(project, "workbook_data", None)
    if not isinstance(workbook, dict):
        return False
    if isinstance(workbook.get(REPORT_CARD_MANUAL_KEY), list):
        return report_card_grades.sync_grade_aliases(workbook)
    report_card_grades.adopt_legacy_grades(workbook)
    if not isinstance(workbook.get("report_card"), Mapping):
        return False
    if scoping is None:
        scoping = normalize_project_scoping(getattr(project, "scoping", {}))
    risk_score_map = _normalize_score_map(RiskScoreRangeMapping.get_risk_score_map())
    manual, _recorded = manual_report_card_grades(workbook, risk_score_map, [scoping])
    workbook[REPORT_CARD_MANUAL_KEY] = sorted(manual)
    report_card_grades.sync_grade_aliases(workbook)
    return True


def recompute_area_totals(
    project: Any,
    workbook: MutableMapping[str, Any],
    areas: Set[str],
    risk_score_map: Mapping[str, Any],
    scoping: Mapping[str, Any],
) -> None:
    """Recompute the total and grade of ``areas``, and the report card grades that follow them.

    Only the options in the project's scope count; one that was not assessed
    is left out, never counted as low, and an area with nothing assessed in
    scope has no grade.

    The workbook's ``report_card_manual`` list names the report card grades
    the analyst set by hand. It decides everything: a grade named there is
    left as it is, and every other grade, the overall one included, is set
    to what the scores give now, whatever it was before. A workbook saved
    before the list existed gets one here first, worked out from its own
    stored scores (see ``manual_report_card_grades``).

    A grade set by hand for an area that is no longer in scope is not a
    current result: it is put aside and comes back if the area does.

    The report card's own entries are the grades. A grade an older workbook
    holds only under another name is written into the report card before
    its list is worked out, and when this returns every such name says
    what the report card says, an empty entry included
    (``report_card_grades``).
    """

    from ghostwriter.rolodex.workbook import scoping_option_selected
    from ghostwriter.rolodex.workbook_entry import (
        _as_decimal,
        _compute_overall_grade,
        compute_category_score_summary,
        manual_report_card_grades,
    )

    if not areas:
        return
    grades = workbook.get("external_internal_grades")
    if not isinstance(grades, dict):
        return
    configuration = project.get_scoping_configuration()
    weights_by_area = getattr(project, "scoping_weights", None) or {}
    report_card_grades.adopt_legacy_grades(workbook)
    report_card = workbook.get("report_card")
    report_card = dict(report_card) if isinstance(report_card, Mapping) else {}
    # Read before any total below changes: for a workbook with no list yet,
    # this compares its grades with the scores they were saved with.
    manual, _recorded = manual_report_card_grades(workbook, risk_score_map, [scoping])
    put_aside = workbook.get(REPORT_CARD_OUT_OF_SCOPE_KEY)
    put_aside = dict(put_aside) if isinstance(put_aside, Mapping) else {}

    def _totals() -> Dict[str, Optional[Decimal]]:
        return {
            area_key: _as_decimal(area_grades.get("total"))
            for area_key, area_grades in grades.items()
            if isinstance(area_grades, Mapping)
        }

    def _follow_scope(area_key: str, computed: Optional[str]) -> None:
        """Set the report card grade of one area from its computed grade and the scope."""

        area_scope = scoping.get(area_key) if isinstance(scoping, Mapping) else None
        in_scope = bool(area_scope.get("selected")) if isinstance(area_scope, Mapping) else False
        held = report_card.get(area_key)
        if area_key not in manual:
            put_aside.pop(area_key, None)
            report_card[area_key] = computed
        elif not in_scope:
            if held not in (None, ""):
                put_aside[area_key] = held
            report_card[area_key] = None
        elif held in (None, ""):
            restored = put_aside.pop(area_key, None)
            if restored in (None, ""):
                # Named as set by hand, with nothing set: it follows the scores.
                manual.discard(area_key)
                restored = computed
            report_card[area_key] = restored
        else:
            put_aside.pop(area_key, None)

    for area_key in areas:
        area_grades = grades.get(area_key)
        if not isinstance(area_grades, dict):
            if area_key in report_card or area_key in manual:
                _follow_scope(area_key, None)
            continue
        option_scores: Dict[str, Optional[Decimal]] = {}
        for option_key in configuration.get(area_key, {}).get("options", {}):
            if not scoping_option_selected(scoping, area_key, option_key):
                continue
            option_entry = area_grades.get(option_key)
            if isinstance(option_entry, Mapping):
                option_scores[option_key] = _as_decimal(option_entry.get("score"))
        summary = compute_category_score_summary(
            scores=option_scores,
            weights=weights_by_area.get(area_key, {}) or {},
            risk_score_map=risk_score_map,
        )
        total = summary["total"]
        area_grades["total"] = None if total is None else float(total)
        area_grades["grade"] = summary["grade"]
        _follow_scope(area_key, summary["grade"])

    overall = _compute_overall_grade(category_scores=_totals(), risk_score_map=risk_score_map, scoping=scoping)
    if "overall" in manual and report_card.get("overall") in (None, ""):
        manual.discard("overall")
    if "overall" not in manual:
        report_card["overall"] = overall
    workbook["report_card"] = report_card
    workbook[REPORT_CARD_MANUAL_KEY] = sorted(manual)
    if put_aside:
        workbook[REPORT_CARD_OUT_OF_SCOPE_KEY] = put_aside
    else:
        workbook.pop(REPORT_CARD_OUT_OF_SCOPE_KEY, None)
    report_card_grades.sync_grade_aliases(workbook)



def follow_stored_area_grades(
    workbook: MutableMapping[str, Any],
    areas: Set[str],
    risk_score_map: Mapping[str, Any],
    scoping: Mapping[str, Any],
) -> None:
    """Set the report card grades of ``areas``, and the overall grade, to what the stored totals give.

    For a project scoped by tier, whose area totals are worked out in a way
    of its own: they are taken as they stand, and only the report card
    follows them, as it does when the Scoring card is saved.

    A grade the workbook's ``report_card_manual`` list names as set by hand
    is left as it is (one named there with nothing set follows the scores).
    The grade of an area that is not in the scope is left as it is too, and
    nothing is put aside here; with none of ``areas`` in the scope nothing
    changes at all, the overall grade included, which they are then no part
    of. The caller records the list before any total changes
    (``ensure_report_card_provenance``), so that a workbook saved before the
    list existed is judged against the totals its grades were worked out
    from.
    """

    from ghostwriter.rolodex.workbook_entry import _as_decimal, _compute_overall_grade, manual_report_card_grades

    def _in_scope(area_key: str) -> bool:
        area_scope = scoping.get(area_key) if isinstance(scoping, Mapping) else None
        return isinstance(area_scope, Mapping) and bool(area_scope.get("selected"))

    grades = workbook.get("external_internal_grades")
    areas = {area_key for area_key in areas if _in_scope(area_key)}
    if not isinstance(grades, Mapping) or not areas:
        return
    report_card_grades.adopt_legacy_grades(workbook)
    report_card = workbook.get("report_card")
    report_card = dict(report_card) if isinstance(report_card, Mapping) else {}
    manual, _recorded = manual_report_card_grades(workbook, risk_score_map, [scoping])

    def _set_by_hand(key: str) -> bool:
        if key not in manual:
            return False
        if report_card.get(key) in (None, ""):
            manual.discard(key)
            return False
        return True

    for area_key in areas:
        if _set_by_hand(area_key):
            continue
        entry = grades.get(area_key)
        report_card[area_key] = entry.get("grade") if isinstance(entry, Mapping) else None
    if not _set_by_hand("overall"):
        totals = {
            str(key): _as_decimal(value.get("total")) for key, value in grades.items() if isinstance(value, Mapping)
        }
        report_card["overall"] = _compute_overall_grade(
            category_scores=totals, risk_score_map=risk_score_map, scoping=scoping
        )
    workbook["report_card"] = report_card
    workbook[REPORT_CARD_MANUAL_KEY] = sorted(manual)
    report_card_grades.sync_grade_aliases(workbook)


def apply_option_scorers(
    project: Any,
    workbook: MutableMapping[str, Any],
    artifacts: Mapping[str, Any],
    responses: MutableMapping[str, Any],
    cap: MutableMapping[str, Any],
    risk_score_map: Mapping[str, Any],
    context: Mapping[str, Any],
    general_cap_map: Any,
) -> None:
    """Score every in-scope registered option, raise its CAP entries and refresh the totals.

    A ``cap_section`` belongs to one definition: the section's CAP map is
    replaced by what that definition raises, and dropped when the option is
    out of scope.

    On a project scoped by profile, depth and size, an option scored in code
    that is not in the scope has its score, risk words and CAP entries taken
    out of the current results, and the total of every area is worked out
    again from the options that are in scope. A change of scope therefore
    cannot leave an area or the overall grade resting on an option that is
    no longer assessed. A project scoped by tier is left as it is: its
    scores are typed, and its totals are worked out when they are saved.
    """

    from ghostwriter.rolodex.workbook_entry import _as_decimal, _score_to_risk

    scoping = context.get("scoping") or {}
    in_scope = {definition.option_id: definition for definition in definitions_in_scope(project, scoping)}
    ruleset = context.get("scoring_rules")
    modes = context.get("scoring_modes")
    if any(definition.has_scorer for definition in registry.all_definitions()):
        # Read once for the whole rebuild.
        ruleset = load_scoring_rules() if ruleset is None else ruleset
        modes = load_scoring_modes() if modes is None else modes
    is_ca_model = bool(getattr(project, "is_ca_model", False))
    grades = workbook.get("external_internal_grades")
    if not isinstance(grades, dict):
        grades = {}
        workbook["external_internal_grades"] = grades
    touched: Set[str] = set()

    for definition in registry.all_definitions():
        selected = definition.option_id in in_scope
        result: Optional[OptionScore] = None
        if selected and definition.late_derive is not None:
            existing = workbook.get(definition.workbook_key)
            area = deepcopy(dict(existing)) if isinstance(existing, Mapping) else {}
            updates = definition.late_derive(area, artifacts, context)
            if isinstance(updates, Mapping) and updates:
                merged = dict(existing) if isinstance(existing, Mapping) else {}
                merged.update(updates)
                workbook[definition.workbook_key] = merged
        area_values = workbook.get(definition.workbook_key)
        area_values = area_values if isinstance(area_values, Mapping) else {}

        mode = option_mode(definition, modes)
        # The risk word of each metric is the report's, so it is written
        # only while the computed score is the option's score.
        writes_risk_words = definition.score is not None and definition.risk_words
        if selected and definition.has_scorer:
            result = run_scorer(definition, area_values, artifacts, context, ruleset)
            area_grades = grades.get(definition.area)
            if not isinstance(area_grades, dict):
                area_grades = {}
                grades[definition.area] = area_grades
            area_grades[definition.option] = _grade_entry(
                area_grades.get(definition.option),
                result,
                risk_score_map,
                mode=mode,
                default_mode=definition.default_mode,
                version=option_version(definition, ruleset),
            )
            touched.add(definition.area)

            if writes_risk_words:
                response_key = definition.response_key or definition.workbook_key
                section = responses.get(response_key)
                section = dict(section) if isinstance(section, Mapping) else {}
                for metric_key in definition.metric_keys:
                    if mode == MODE_PREFILL:
                        section[f"{metric_key}_risk_string"] = _score_to_risk(
                            _as_decimal(result.metric_scores.get(metric_key)), risk_score_map
                        )
                    else:
                        section.pop(f"{metric_key}_risk_string", None)
                if section:
                    responses[response_key] = section
                else:
                    responses.pop(response_key, None)
        elif is_ca_model and definition.has_scorer:
            # Out of scope: nothing computed for it stays current.
            area_grades = grades.get(definition.area)
            if isinstance(area_grades, dict):
                retired = _retired_grade_entry(area_grades.get(definition.option), definition.default_mode)
                if retired is not None:
                    area_grades[definition.option] = retired
            response_key = definition.response_key or definition.workbook_key
            section = responses.get(response_key)
            if writes_risk_words and isinstance(section, Mapping):
                section = dict(section)
                for metric_key in definition.metric_keys:
                    section.pop(f"{metric_key}_risk_string", None)
                if section:
                    responses[response_key] = section
                else:
                    responses.pop(response_key, None)

        if definition.cap_section:
            cap_map: Dict[str, Dict[str, Any]] = {}
            if selected and definition.cap is not None:
                for issue in definition.cap(area_values, result, artifacts, context) or []:
                    entry = _cap_entry(issue, general_cap_map, definition.cap_defaults)
                    if entry:
                        cap_map[issue] = entry
            section_key = f"{definition.cap_section}_cap_map"
            cap_section = cap.get(definition.cap_section)
            cap_section = dict(cap_section) if isinstance(cap_section, Mapping) else {}
            if cap_map:
                cap_section[section_key] = cap_map
            else:
                cap_section.pop(section_key, None)
            if cap_section:
                cap[definition.cap_section] = cap_section
            else:
                cap.pop(definition.cap_section, None)

    if is_ca_model:
        # Every area, not only the ones scored just now: an option may have
        # left the scope since the totals were last worked out.
        touched.update(str(area_key) for area_key in project.get_scoping_configuration())
        touched.update(str(area_key) for area_key, value in grades.items() if isinstance(value, Mapping))
    recompute_area_totals(project, workbook, touched, risk_score_map, scoping)
