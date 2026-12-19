"""Compare each option's computed score with the score the analyst typed (CA model spec, section 8.4).

Nothing here writes to a project. Each scorer is run directly, on a copy of
what the project holds, so a project scoped by tier (where the rebuild
scores nothing through the registry) can be compared too.

**What counts.** A row is one option of one project. It counts towards an
option's agreement figure only when all of these hold (``row_eligibility``):

* the option is in the project's own scope: selected in the scope the
  project was assessed under, whether that scope came from the CA model or
  from a tier. An option outside it was not assessed, whatever is stored;
* the scorer gave a score from the project's evidence;
* the project holds a score an analyst gave: one typed, or an override made
  with a reason. A score the rebuild computed agrees with itself and is
  not an analyst's opinion; a score with no source recorded counts as
  typed only for an option that had no scorer when it was saved.

Every other row is still listed, with the reason it was left out, and the
summary says how many rows were left out for each reason. An option with
nothing eligible has no agreement figure and does not meet the target.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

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

ANALYST_SOURCES = ("typed", "override")

# Why a row is left out of the agreement figures.
EXCLUDED_OUT_OF_SCOPE = "out of scope"
EXCLUDED_NOT_SCORED = "no computed score"
EXCLUDED_NO_ANALYST_SCORE = "no analyst score"
EXCLUDED_COMPUTED = "stored score was computed"
EXCLUDED_UNKNOWN_SOURCE = "stored score has no trusted source"
EXCLUDED_ERROR = "could not be scored"

COLUMNS = (
    "project_id",
    "codename",
    "model",
    "option",
    "mode",
    "in_scope",
    "eligible",
    "excluded",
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
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if number == number and abs(number) != float("inf") else None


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


def stored_score_source(entry: Any, definition: OptionDefinition) -> str:
    """Return where an option's stored score came from: ``typed``, ``override``, ``computed`` or ``""``.

    ``""`` when no score is stored. A score with no source recorded was
    saved before sources were kept: an analyst typed it if the option had
    no scorer then (its default is advisory), and the rebuild computed it
    if the option has always been scored in code (Attack Paths on a tier
    project). Anything else that is stored as a source is not one of ours
    and is reported as it is, so the row is left out.
    """

    from ghostwriter.rolodex.scoring.rules import MODE_ADVISORY

    if not isinstance(entry, Mapping) or _number(entry.get("score")) is None:
        return ""
    source = entry.get("score_source")
    if source in (None, ""):
        return "typed" if definition.default_mode == MODE_ADVISORY else "computed"
    return str(source)


def row_eligibility(row: Mapping[str, Any]) -> Tuple[bool, str]:
    """Return whether a row counts towards agreement, and why not when it does not."""

    if row.get("in_scope") is not True:
        return False, EXCLUDED_OUT_OF_SCOPE
    if row.get("error"):
        return False, EXCLUDED_ERROR
    if _number(row.get("typed")) is None:
        return False, EXCLUDED_NO_ANALYST_SCORE
    source = row.get("typed_source")
    if source == "computed":
        return False, EXCLUDED_COMPUTED
    if source not in ANALYST_SOURCES:
        return False, EXCLUDED_UNKNOWN_SOURCE
    if _number(row.get("computed")) is None or _number(row.get("difference")) is None:
        return False, EXCLUDED_NOT_SCORED
    return True, ""


def compare_project(project: Any, definitions: Iterable[OptionDefinition]) -> List[Dict[str, Any]]:
    """Return one row per option: what the scorer gives for ``project`` beside what is stored.

    Only the options in the project's own scope are derived and scored,
    with the scope a rebuild resolves. An option outside it gets a row
    that says so and nothing else: no computed score, and no stored score
    read (a score set aside when the option left the scope is not a
    current result).

    ``typed`` is the option's stored score and ``typed_source`` where it
    came from (:func:`stored_score_source`). ``eligible`` and ``excluded``
    say whether the row counts towards agreement (:func:`row_eligibility`).
    """

    from ghostwriter.rolodex.workbook import scoping_option_selected

    workbook = deepcopy(project.workbook_data) if isinstance(project.workbook_data, Mapping) else {}
    artifacts = deepcopy(project.data_artifacts) if isinstance(project.data_artifacts, Mapping) else {}
    context = build_scoring_context(project, workbook, artifacts)
    definitions = list(definitions)
    scoping = context.get("scoping") or {}

    def in_scope(definition: OptionDefinition) -> bool:
        return bool(scoping_option_selected(scoping, definition.area, definition.option))

    # What a rebuild would derive from the uploads, on the copy only, and
    # only for the options in scope, as a rebuild does. A project scoped by
    # tier has no such uploads and its rebuild derives nothing: its stored
    # values are compared as they stand.
    derived_definitions = (
        [definition for definition in registry.all_definitions() if in_scope(definition)]
        if getattr(project, "is_ca_model", False)
        else []
    )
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
            "in_scope": in_scope(definition),
            "eligible": False,
            "excluded": "",
            "computed": None,
            "typed": None,
            "typed_source": "",
            "difference": None,
            "rule_version": "",
            "explanation": "",
        }
        if not row["in_scope"]:
            row["eligible"], row["excluded"] = row_eligibility(row)
            rows.append(row)
            continue
        try:
            result = run_scorer(definition, area if isinstance(area, Mapping) else {}, artifacts, context, ruleset)
        except Exception as exc:  # pylint: disable=broad-except
            row["explanation"] = f"Could not be scored: {type(exc).__name__}"
            row["error"] = True
            row["eligible"], row["excluded"] = row_eligibility(row)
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
            row["typed_source"] = stored_score_source(entry, definition)
        if row["computed"] is not None and row["typed"] is not None:
            row["difference"] = round(row["computed"] - row["typed"], 1)
        row["eligible"], row["excluded"] = row_eligibility(row)
        rows.append(row)
    return rows


def summarise(rows: Iterable[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Return, per option, how often the computed score agrees with a score an analyst gave.

    Only eligible rows count (:func:`row_eligibility`, worked out here from
    each row's own facts, not taken from a flag on it). Per option:

    * ``projects``: rows seen; ``compared``: rows that count (the sample
      size); ``excluded``: how many were left out, by reason;
    * ``within_one``, ``agreement`` (``None`` with nothing to compare) and
      ``meets_target`` (never true with nothing to compare);
    * ``review``: the projects whose two scores differ by two or more.
    """

    by_option: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        summary = by_option.setdefault(
            str(row.get("option")),
            {
                "option": row.get("option"),
                "projects": 0,
                "compared": 0,
                "within_one": 0,
                "review": [],
                "excluded": {},
            },
        )
        summary["projects"] += 1
        eligible, reason = row_eligibility(row)
        if not eligible:
            summary["excluded"][reason] = summary["excluded"].get(reason, 0) + 1
            continue
        difference = abs(float(row["difference"]))
        summary["compared"] += 1
        if difference <= AGREEMENT_POINTS:
            summary["within_one"] += 1
        if difference >= REVIEW_POINTS:
            summary["review"].append(row.get("project_id"))
    for summary in by_option.values():
        compared = summary["compared"]
        summary["agreement"] = round(summary["within_one"] / compared, 3) if compared else None
        summary["meets_target"] = bool(compared) and summary["agreement"] >= AGREEMENT_TARGET
    return [by_option[key] for key in sorted(by_option)]
