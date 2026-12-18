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
from ghostwriter.rolodex.scoring.context import build_scoring_context, refresh_cross_option_facts
from ghostwriter.rolodex.scoring.types import OptionDefinition, OptionScore

SCORE_SOURCE_COMPUTED = "computed"
SCORE_SOURCE_OVERRIDE = "override"
SCORE_SOURCE_TYPED = "typed"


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
) -> Dict[str, Any]:
    from ghostwriter.rolodex.workbook_entry import _as_decimal, _score_to_risk

    entry: Dict[str, Any] = dict(existing) if isinstance(existing, Mapping) else {}
    computed = _as_decimal(result.aggregate)
    entry["computed_score"] = None if computed is None else float(computed)
    entry["metric_scores"] = dict(result.metric_scores)
    entry["not_assessed"] = list(result.not_assessed)
    entry["not_scored"] = list(result.not_scored)
    entry["explanations"] = dict(result.explanations)
    entry["details"] = dict(result.extra)

    overridden = entry.get("score_source") == SCORE_SOURCE_OVERRIDE and _as_decimal(entry.get("score")) is not None
    if overridden:
        score = _as_decimal(entry.get("score"))
    else:
        score = computed
        entry["score_source"] = SCORE_SOURCE_COMPUTED
        entry.pop("score_override_by", None)
        entry.pop("score_override_at", None)
    entry["score"] = None if score is None else float(score)
    entry["risk"] = _score_to_risk(score, risk_score_map)
    return entry


def recompute_area_totals(
    project: Any,
    workbook: MutableMapping[str, Any],
    areas: Set[str],
    risk_score_map: Mapping[str, Any],
    scoping: Mapping[str, Any],
) -> None:
    """Recompute the total and grade of ``areas``, and the report card grades that follow them.

    A report card grade the analyst set by hand (one that differs from what
    the scores gave before this rebuild) is left as it is.
    """

    from ghostwriter.rolodex.workbook import scoping_option_selected
    from ghostwriter.rolodex.workbook_entry import (
        _as_decimal,
        _compute_overall_grade,
        compute_category_score_summary,
    )

    if not areas:
        return
    grades = workbook.get("external_internal_grades")
    if not isinstance(grades, dict):
        return
    configuration = project.get_scoping_configuration()
    weights_by_area = getattr(project, "scoping_weights", None) or {}
    report_card = workbook.get("report_card")
    report_card = dict(report_card) if isinstance(report_card, Mapping) else {}

    def _totals() -> Dict[str, Optional[Decimal]]:
        return {
            area_key: _as_decimal(area_grades.get("total"))
            for area_key, area_grades in grades.items()
            if isinstance(area_grades, Mapping)
        }

    previous_overall = _compute_overall_grade(
        category_scores=_totals(), risk_score_map=risk_score_map, scoping=scoping
    )

    for area_key in areas:
        area_grades = grades.get(area_key)
        if not isinstance(area_grades, dict):
            continue
        previous_grade = area_grades.get("grade")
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
        if report_card.get(area_key) in (None, "", previous_grade):
            report_card[area_key] = summary["grade"]

    overall = _compute_overall_grade(category_scores=_totals(), risk_score_map=risk_score_map, scoping=scoping)
    if report_card.get("overall") in (None, "", previous_overall):
        report_card["overall"] = overall
    workbook["report_card"] = report_card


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
    """

    from ghostwriter.rolodex.workbook_entry import _as_decimal, _score_to_risk

    scoping = context.get("scoping") or {}
    in_scope = {definition.option_id: definition for definition in definitions_in_scope(project, scoping)}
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

        if selected and definition.score is not None:
            result = definition.score(area_values, artifacts, context)
            area_grades = grades.get(definition.area)
            if not isinstance(area_grades, dict):
                area_grades = {}
                grades[definition.area] = area_grades
            area_grades[definition.option] = _grade_entry(
                area_grades.get(definition.option), result, risk_score_map
            )
            touched.add(definition.area)

            response_key = definition.response_key or definition.workbook_key
            section = responses.get(response_key)
            section = dict(section) if isinstance(section, Mapping) else {}
            for metric_key in definition.metric_keys:
                section[f"{metric_key}_risk_string"] = _score_to_risk(
                    _as_decimal(result.metric_scores.get(metric_key)), risk_score_map
                )
            responses[response_key] = section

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

    recompute_area_totals(project, workbook, touched, risk_score_map, scoping)
