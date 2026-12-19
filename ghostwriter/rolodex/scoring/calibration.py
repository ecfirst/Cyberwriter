"""Compare each option's computed score with the score the analyst typed (CA model spec, section 8.4).

Nothing here writes to a project. Each scorer is run directly, on a copy of
what the project holds, so a project scoped by tier (where the rebuild
scores nothing through the registry) can be compared too.

**What counts.** A row is one option of one project. It counts towards an
option's agreement figure only when all of these hold (``row_eligibility``):

* the option is in the project's own scope: selected in the scope the
  project was assessed under, whether that scope came from the CA model or
  from a tier. An option outside it was not assessed, whatever is stored;
* everything the scorer reads could be worked out from the project's
  evidence, and the scorer gave a whole score from it. A score that is
  only a floor (a rule above the one that applied could not be decided)
  says "at least this", which is not what the analyst's score is being
  compared with: it is listed and left out;
* the project holds a score an analyst is on record as having decided
  (:mod:`ghostwriter.rolodex.scoring.provenance`): typed on the page with
  who and when, an older or imported score a person has confirmed, an
  override with its reason, or the score of a project scoped by tier. The
  word ``typed`` or ``override`` stored beside a score is not enough: a
  typed score with no typist, a typed score that came in with a file and
  has not been confirmed, an override with no reason and a score outside 1
  to 6 are each left out, with that as the reason. A score the rebuild
  computed agrees with itself and is not an analyst's opinion.

Every other row is still listed, with the reason it was left out, and the
summary says how many rows were left out for each reason. An option with
nothing eligible has no agreement figure and does not meet the target.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from ghostwriter.rolodex.scoring import provenance, registry
from ghostwriter.rolodex.scoring.context import build_scoring_context, refresh_cross_option_facts
from ghostwriter.rolodex.scoring.rules import (
    is_floor,
    load_scoring_modes,
    load_scoring_rules,
    option_mode,
    run_scorer,
)
from ghostwriter.rolodex.scoring.types import OptionDefinition

# Agreement is "within one point"; a difference of two or more is reviewed
# project by project.
AGREEMENT_POINTS = 1.0
REVIEW_POINTS = 2.0
# An option is ready to pre-fill when this share of its projects agree.
AGREEMENT_TARGET = 0.9

ANALYST_SOURCES = ("typed", "override")

# Why a row is left out of the agreement figures. The reasons that are
# about whose score the stored score is come from ``provenance.REASONS``.
EXCLUDED_OUT_OF_SCOPE = "out of scope"
EXCLUDED_NOT_SCORED = "no computed score"
EXCLUDED_NO_ANALYST_SCORE = provenance.REASONS[provenance.REFERENCE_NONE]
EXCLUDED_COMPUTED = provenance.REASONS[provenance.REFERENCE_COMPUTED]
EXCLUDED_UNKNOWN_SOURCE = provenance.REASONS[provenance.REFERENCE_UNKNOWN]
EXCLUDED_UNATTRIBUTED = provenance.REASONS[provenance.REFERENCE_UNATTRIBUTED]
EXCLUDED_IMPORTED = provenance.REASONS[provenance.REFERENCE_IMPORTED]
EXCLUDED_NO_REASON = provenance.REASONS[provenance.REFERENCE_NO_REASON]
EXCLUDED_OUT_OF_RANGE = provenance.REASONS[provenance.REFERENCE_OUT_OF_RANGE]
EXCLUDED_ERROR = "could not be scored"
EXCLUDED_DERIVE_ERROR = "its evidence could not be worked out"
EXCLUDED_FLOOR = "computed score is a floor (evidence incomplete)"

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
    "reference",
    "partial",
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
    """Return where an option's stored score says it came from (``provenance.stored_source``).

    What is stored as the source is a label. Whether the score counts is
    decided by :func:`ghostwriter.rolodex.scoring.provenance.score_reference`,
    from who and when and why as well.
    """

    return provenance.stored_source(entry, definition)


def row_eligibility(row: Mapping[str, Any]) -> Tuple[bool, str]:
    """Return whether a row counts towards agreement, and why not when it does not.

    A row counts only on what it positively says: it is in scope, its
    analyst score is from 1 to 6 and is a trusted reference
    (``row["reference"]``, from ``provenance.score_reference``), and its
    computed score is a whole score. A row that does not say what kind of
    reference its score is does not count, whatever source it names.
    """

    if row.get("in_scope") is not True:
        return False, EXCLUDED_OUT_OF_SCOPE
    if row.get("error"):
        return False, EXCLUDED_DERIVE_ERROR if row.get("error") == "derive" else EXCLUDED_ERROR
    typed = _number(row.get("typed"))
    if typed is None:
        return False, EXCLUDED_NO_ANALYST_SCORE
    if not 1 <= typed <= 6:
        return False, EXCLUDED_OUT_OF_RANGE
    source = row.get("typed_source")
    if source == "computed":
        return False, EXCLUDED_COMPUTED
    if source not in ANALYST_SOURCES:
        return False, EXCLUDED_UNKNOWN_SOURCE
    reference = row.get("reference")
    if reference not in provenance.TRUSTED_REFERENCES:
        # Named typed or an override, and not shown to be an analyst's.
        return False, provenance.REASONS.get(reference or "?", EXCLUDED_UNKNOWN_SOURCE)
    computed = _number(row.get("computed"))
    if computed is None or _number(row.get("difference")) is None:
        return False, EXCLUDED_NOT_SCORED
    if not 1 <= computed <= 6:
        return False, EXCLUDED_NOT_SCORED
    if row.get("partial"):
        return False, EXCLUDED_FLOOR
    return True, ""


def compare_project(project: Any, definitions: Iterable[OptionDefinition]) -> List[Dict[str, Any]]:
    """Return one row per option: what the scorer gives for ``project`` beside what is stored.

    Only the options in the project's own scope are derived and scored,
    with the scope a rebuild resolves. An option outside it gets a row
    that says so and nothing else: no computed score, and no stored score
    read (a score set aside when the option left the scope is not a
    current result).

    ``typed`` is the option's stored score, ``typed_source`` where it says
    it came from and ``reference`` what kind of reference it is
    (``provenance.score_reference``). ``partial`` is true when the computed
    score is a floor. ``eligible`` and ``excluded`` say whether the row
    counts towards agreement (:func:`row_eligibility`).

    An option whose uploads could not be worked into its values is not
    scored from the values it held before: its row says the evidence could
    not be worked out.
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
    # The workbook sections whose values could not be worked out. Every
    # option that reads one is left out: what the section holds is older
    # than the uploads, and a score from it is not a score of this project.
    failed_sections: set = set()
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
                failed_sections.add(definition.workbook_key)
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
            "reference": "",
            "partial": False,
            "difference": None,
            "rule_version": "",
            "explanation": "",
        }
        if not row["in_scope"]:
            row["eligible"], row["excluded"] = row_eligibility(row)
            rows.append(row)
            continue
        if definition.workbook_key in failed_sections:
            row["explanation"] = "The option's uploads could not be worked into its values."
            row["error"] = "derive"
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
            row["partial"] = row["computed"] is not None and is_floor(result.extra)
        entry = grades.get(definition.area)
        entry = entry.get(definition.option) if isinstance(entry, Mapping) else None
        if isinstance(entry, Mapping):
            row["typed"] = _number(entry.get("score"))
            row["typed_source"] = stored_score_source(entry, definition)
            row["reference"] = provenance.score_reference(
                entry, definition, bool(getattr(project, "is_ca_model", False))
            )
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
