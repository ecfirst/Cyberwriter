"""Compare each option's computed score with the score the analyst typed (CA model spec, section 8.4).

Nothing here writes to a project. Each scorer is run directly, on a copy of
what the project holds, so a project scoped by tier (where the rebuild
scores nothing through the registry) can be compared too.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence

from ghostwriter.rolodex.scoring import registry
from ghostwriter.rolodex.scoring.context import build_scoring_context, refresh_cross_option_facts
from ghostwriter.rolodex.scoring.rules import load_scoring_modes, load_scoring_rules, option_mode, run_scorer
from ghostwriter.rolodex.scoring.types import OptionDefinition

# Agreement is "within one point"; a difference of two or more is reviewed
# project by project.
AGREEMENT_POINTS = 1.0
REVIEW_POINTS = 2.0
# An option is ready to pre-fill when this share of its projects agree.
AGREEMENT_TARGET = 0.9

COLUMNS = (
    "project_id",
    "codename",
    "model",
    "option",
    "mode",
    "in_scope",
    "computed",
    "typed",
    "typed_source",
    "difference",
    "rule_version",
    "explanation",
)


def scored_definitions(option_ids: Optional[Sequence[str]] = None) -> List[OptionDefinition]:
    """Return the definitions with a scorer; only those named when ``option_ids`` is given."""

    definitions = [definition for definition in registry.all_definitions() if definition.has_scorer]
    if option_ids:
        wanted = {str(option_id).strip() for option_id in option_ids}
        definitions = [definition for definition in definitions if definition.option_id in wanted]
    return definitions


def _number(value: Any) -> Optional[float]:
    if isinstance(value, bool) or value in (None, ""):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _explanation(definition: OptionDefinition, result: Any) -> str:
    explanations = getattr(result, "explanations", None) or {}
    if "score" in explanations and len(explanations) == 1:
        return str(explanations["score"])
    scores = getattr(result, "metric_scores", None) or {}
    labels = definition.metric_labels or {}
    # For an option with several metrics, the ones that set the score.
    worst = sorted(
        (metric for metric, score in scores.items() if score is not None),
        key=lambda metric: -scores[metric],
    )[:3]
    return " | ".join(
        f"{labels.get(metric) or metric}: {explanations.get(metric) or scores[metric]}" for metric in worst
    )


def compare_project(project: Any, definitions: Iterable[OptionDefinition]) -> List[Dict[str, Any]]:
    """Return one row per option: what the scorer gives for ``project`` beside what is stored.

    ``typed`` is the option's stored score. ``typed_source`` says where it
    came from: a stored score that the rebuild computed is not an
    analyst's opinion, and such a row is left out of the agreement figures.
    """

    from ghostwriter.rolodex.workbook import scoping_option_selected

    workbook = deepcopy(project.workbook_data) if isinstance(project.workbook_data, Mapping) else {}
    artifacts = deepcopy(project.data_artifacts) if isinstance(project.data_artifacts, Mapping) else {}
    context = build_scoring_context(project, workbook, artifacts)
    definitions = list(definitions)
    # What a rebuild would derive from the uploads, on the copy only. A
    # project scoped by tier has no such uploads and its rebuild derives
    # nothing: its stored values are compared as they stand.
    derived_definitions = registry.all_definitions() if getattr(project, "is_ca_model", False) else []
    for definition in derived_definitions:
        for function in (definition.derive, definition.late_derive):
            if function is None:
                continue
            existing = workbook.get(definition.workbook_key)
            area = deepcopy(dict(existing)) if isinstance(existing, Mapping) else {}
            try:
                updates = function(area, artifacts, context)
            except Exception:  # pylint: disable=broad-except
                # One option's data that cannot be read must not stop the comparison of the others.
                continue
            if isinstance(updates, Mapping) and updates:
                merged = dict(existing) if isinstance(existing, Mapping) else {}
                merged.update(updates)
                workbook[definition.workbook_key] = merged
                refresh_cross_option_facts(context, workbook, artifacts)

    ruleset = load_scoring_rules()
    modes = load_scoring_modes()
    grades = workbook.get("external_internal_grades")
    grades = grades if isinstance(grades, Mapping) else {}
    scoping = context.get("scoping") or {}
    rows: List[Dict[str, Any]] = []
    for definition in definitions:
        area = workbook.get(definition.workbook_key)
        mode = option_mode(definition, modes)
        row: Dict[str, Any] = {
            "project_id": project.pk,
            "codename": getattr(project, "codename", "") or "",
            "model": "profile-depth-size" if getattr(project, "is_ca_model", False) else "tier",
            "option": definition.option_id,
            "mode": mode,
            "in_scope": bool(scoping_option_selected(scoping, definition.area, definition.option)),
            "computed": None,
            "typed": None,
            "typed_source": "",
            "difference": None,
            "rule_version": "",
            "explanation": "",
        }
        try:
            result = run_scorer(definition, area if isinstance(area, Mapping) else {}, artifacts, context, ruleset)
        except Exception as exc:  # pylint: disable=broad-except
            row["explanation"] = f"Could not be scored: {type(exc).__name__}"
            rows.append(row)
            continue
        if result is not None:
            row["computed"] = _number(result.aggregate)
            row["rule_version"] = str((result.extra or {}).get("rule_version") or "")
            row["explanation"] = _explanation(definition, result)
        entry = grades.get(definition.area)
        entry = entry.get(definition.option) if isinstance(entry, Mapping) else None
        if isinstance(entry, Mapping):
            row["typed"] = _number(entry.get("score"))
            if row["typed"] is not None:
                # A score with no source recorded was typed, unless the option is one
                # the rebuild has always scored itself (Attack Paths on a tier project).
                unrecorded = "computed" if definition.score is not None and mode == "prefill" else "typed"
                row["typed_source"] = str(entry.get("score_source") or unrecorded)
        if row["computed"] is not None and row["typed"] is not None:
            row["difference"] = round(row["computed"] - row["typed"], 1)
        rows.append(row)
    return rows


def summarise(rows: Iterable[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Return, per option, how often the computed score agrees with a score an analyst gave.

    Only rows with both scores count, and only where the stored score was
    typed or is an override: a score the rebuild computed agrees with itself.
    """

    by_option: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        summary = by_option.setdefault(
            str(row.get("option")),
            {"option": row.get("option"), "projects": 0, "compared": 0, "within_one": 0, "review": []},
        )
        summary["projects"] += 1
        if row.get("difference") is None or row.get("typed_source") == "computed":
            continue
        summary["compared"] += 1
        if abs(row["difference"]) <= AGREEMENT_POINTS:
            summary["within_one"] += 1
        if abs(row["difference"]) >= REVIEW_POINTS:
            summary["review"].append(row.get("project_id"))
    for summary in by_option.values():
        compared = summary["compared"]
        summary["agreement"] = round(summary["within_one"] / compared, 3) if compared else None
        summary["meets_target"] = bool(compared) and summary["agreement"] >= AGREEMENT_TARGET
    return [by_option[key] for key in sorted(by_option)]
