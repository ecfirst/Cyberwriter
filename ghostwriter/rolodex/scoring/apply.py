"""Run the registered option definitions as part of a data rebuild.

``Project.rebuild_data_artifacts`` calls :func:`derive_option_data` once the
workbook values are loaded, and :func:`apply_option_scorers` once the other
scores of the rebuild are in place.
"""

from __future__ import annotations

from copy import deepcopy
from decimal import Decimal
from typing import Any, Dict, List, Mapping, MutableMapping, Optional, Set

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
_OVERRIDE_KEYS = ("score", "score_override_note", "score_override_by", "score_override_at")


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

    In **pre-fill** mode the computed score is the option's score, unless
    the assessor overrode it. In **advisory** mode the score stays whatever
    the analyst typed (nothing, if nothing was typed) and the computed
    score, its reasons and its version are kept beside it.

    Moving an option to pre-fill never invents an override and never
    discards what an analyst typed: a score typed while the option was
    advisory stays, marked ``typed``, until the analyst takes the computed
    one or changes it (which is then an override, with a reason). An
    option with nothing typed takes the computed score.
    """

    from ghostwriter.rolodex.workbook_entry import _as_decimal, _score_to_risk

    entry: Dict[str, Any] = dict(existing) if isinstance(existing, Mapping) else {}
    stored_source = entry.get("score_source")
    # An override made before the option left the scope comes back with it.
    held = entry.pop(OUT_OF_SCOPE_KEY, None)
    if isinstance(held, Mapping) and _as_decimal(held.get("score")) is not None:
        entry["score_source"] = SCORE_SOURCE_OVERRIDE
        for key in _OVERRIDE_KEYS:
            if held.get(key) is not None:
                entry[key] = held.get(key)
    computed = _as_decimal(result.aggregate)
    entry["computed_score"] = None if computed is None else float(computed)
    entry["metric_scores"] = dict(result.metric_scores)
    entry["not_assessed"] = list(result.not_assessed)
    entry["not_scored"] = list(result.not_scored)
    entry["explanations"] = dict(result.explanations)
    entry["details"] = dict(result.extra)
    entry["score_mode"] = mode
    entry["rule_version"] = version or result.extra.get("rule_version")

    if mode == MODE_ADVISORY:
        score = _as_decimal(entry.get("score"))
        entry["score_source"] = SCORE_SOURCE_TYPED
        entry["score"] = None if score is None else float(score)
        entry["risk"] = _score_to_risk(score, risk_score_map)
        return entry

    overridden = entry.get("score_source") == SCORE_SOURCE_OVERRIDE and _as_decimal(entry.get("score")) is not None
    # Typed while the option was advisory, or before the option had a scorer at all.
    typed_before = _as_decimal(entry.get("score")) is not None and (
        stored_source == SCORE_SOURCE_TYPED or (stored_source is None and default_mode == MODE_ADVISORY)
    )
    if overridden:
        score = _as_decimal(entry.get("score"))
    elif typed_before:
        score = _as_decimal(entry.get("score"))
        entry["score_source"] = SCORE_SOURCE_TYPED
    else:
        score = computed
        entry["score_source"] = SCORE_SOURCE_COMPUTED
        entry.pop("score_override_by", None)
        entry.pop("score_override_at", None)
        entry.pop("score_override_note", None)
    entry["score"] = None if score is None else float(score)
    entry["risk"] = _score_to_risk(score, risk_score_map)
    return entry


def _retired_grade_entry(existing: Any) -> Optional[Dict[str, Any]]:
    """Return the grade entry of a scored option that is no longer in the project's scope.

    It has no score, no risk and no metric scores, so nothing that reads the
    grades (the area total, the risk summary, the report, the AI review)
    takes it for a current result. An override the assessor made is set
    aside with its reason and comes back if the option returns to scope; the
    history of overrides stays.
    """

    from ghostwriter.rolodex.workbook_entry import _as_decimal

    if not isinstance(existing, Mapping):
        return None
    entry: Dict[str, Any] = dict(existing)
    if entry.get("score_source") == SCORE_SOURCE_OVERRIDE and _as_decimal(entry.get("score")) is not None:
        entry[OUT_OF_SCOPE_KEY] = {key: entry.get(key) for key in _OVERRIDE_KEYS}
    entry["score"] = None
    entry["risk"] = None
    entry["computed_score"] = None
    entry["metric_scores"] = {}
    entry["not_assessed"] = []
    entry["not_scored"] = []
    entry["explanations"] = {}
    entry["details"] = {}
    entry["score_source"] = SCORE_SOURCE_COMPUTED
    for key in ("score_override_note", "score_override_by", "score_override_at"):
        entry.pop(key, None)
    return entry


def _retired_advisory_entry(existing: Any) -> Optional[Dict[str, Any]]:
    """Return the grade entry of an advisory option that is no longer in the project's scope.

    The score the analyst typed is theirs and stays (an option outside the
    scope does not count toward anything). What was computed for it is not
    a current result and is taken out.
    """

    if not isinstance(existing, Mapping):
        return None
    entry: Dict[str, Any] = dict(existing)
    entry["computed_score"] = None
    entry["metric_scores"] = {}
    entry["not_assessed"] = []
    entry["not_scored"] = []
    entry["explanations"] = {}
    entry["details"] = {}
    return entry


def drop_imported_overrides(workbook: Any) -> Any:
    """Return an imported workbook without the score overrides it claims for options scored in code.

    A workbook file replaces a project's typed values. An override of a
    computed score, its reason, who made it and when are recorded by the
    server when the override is made; a file that carries them is carrying
    claims nobody here made. They are left out for every option scored in
    code: its metric overrides, its option override and the history of
    both. The computed scores themselves are worked out again by the
    rebuild that follows the import.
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
    grades = workbook.get("external_internal_grades")
    modes = load_scoring_modes()
    for definition in registry.all_definitions():
        area = workbook.get(definition.workbook_key)
        if isinstance(area, dict):
            for metric_key in definition.metric_keys:
                for suffix in (OVERRIDE_SUFFIX, OVERRIDE_NOTE_SUFFIX, OVERRIDE_BY_SUFFIX, OVERRIDE_AT_SUFFIX):
                    area.pop(f"{metric_key}{suffix}", None)
            area.pop(OVERRIDE_HISTORY_KEY, None)
        if not definition.has_scorer or not isinstance(grades, dict):
            continue
        entry = grades.get(definition.area)
        entry = entry.get(definition.option) if isinstance(entry, dict) else None
        if isinstance(entry, dict) and option_mode(definition, modes) == MODE_ADVISORY:
            # The typed score is the file's to carry. What was computed is
            # worked out again, and the override history is the server's.
            if entry.get("score_source") == SCORE_SOURCE_OVERRIDE:
                entry["score_source"] = SCORE_SOURCE_TYPED
            for key in ("score_override_note", "score_override_by", "score_override_at"):
                entry.pop(key, None)
            entry.pop(OVERRIDE_HISTORY_KEY, None)
            entry.pop(OUT_OF_SCOPE_KEY, None)
        elif isinstance(entry, dict):
            if entry.get("score_source") == SCORE_SOURCE_OVERRIDE:
                entry["score_source"] = SCORE_SOURCE_COMPUTED
                entry["score"] = None
                entry["risk"] = None
            for key in ("score_override_note", "score_override_by", "score_override_at"):
                entry.pop(key, None)
            entry.pop(OVERRIDE_HISTORY_KEY, None)
            entry.pop(OUT_OF_SCOPE_KEY, None)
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
    the scope it was worked out for. Returns ``True`` when the workbook was
    changed (in memory; the caller saves it).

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
                if mode == MODE_PREFILL:
                    retired = _retired_grade_entry(area_grades.get(definition.option))
                else:
                    retired = _retired_advisory_entry(area_grades.get(definition.option))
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
