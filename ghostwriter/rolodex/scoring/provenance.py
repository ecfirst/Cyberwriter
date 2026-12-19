"""Whose score a stored score is, and whether that can be shown.

A score's source is written by the server: ``computed`` by a rebuild,
``typed`` when an analyst types one for an option whose computed score is
advisory (with who and when), ``override`` when one is set over a computed
score (with a reason, who and when).

Calibration compares what a scorer computes with what an analyst decided.
That only means something when the stored score really is an analyst's, so
one rule decides it, here, for calibration and for the review list alike
(:func:`score_reference`). A stored score is a trusted reference when it is:

* **typed**: typed on the page, with who and when recorded;
* **confirmed**: an older or imported score that a person has since
  confirmed on the Scoring card (who and when are theirs; the history says
  it was confirmed, not typed);
* **override**: set over a computed score, with its reason and who set it;
* **tier**: the score of a project scoped by tier. Those projects have
  never been scored through the registry, kept no sources, and nothing but
  an analyst wrote their scores.

It is not one, and is left out and listed, when it is:

* typed with no record of who typed it. Before review finding CW-C01 was
  fixed, an imported workbook, or a change of an option's mode from
  pre-fill to advisory, could leave a score marked ``typed`` that no
  analyst typed. What is stored does not tell those from a real one;
* typed by way of an imported workbook and not confirmed since. The person
  who imported the file is on record, but a file can carry a score nobody
  decided (an export of one of the scores above, say);
* an override with no reason, or nobody, recorded;
* not a score from 1 to 6;
* computed, or of a source that is not one of ours.

Nothing here writes anything, and no history is made up: a score becomes a
trusted reference only when a person confirms it or types it.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Tuple

from ghostwriter.rolodex.scoring import registry
from ghostwriter.rolodex.scoring.rules import MODE_ADVISORY, load_scoring_modes, option_mode
from ghostwriter.rolodex.scoring.types import OptionDefinition

REFERENCE_TYPED = "typed"
REFERENCE_CONFIRMED = "confirmed"
REFERENCE_OVERRIDE = "override"
REFERENCE_TIER = "tier"
TRUSTED_REFERENCES = (REFERENCE_TYPED, REFERENCE_CONFIRMED, REFERENCE_OVERRIDE, REFERENCE_TIER)

REFERENCE_NONE = ""
REFERENCE_COMPUTED = "computed"
REFERENCE_UNATTRIBUTED = "unattributed"
REFERENCE_IMPORTED = "imported"
REFERENCE_NO_REASON = "override_no_reason"
REFERENCE_OUT_OF_RANGE = "out_of_range"
REFERENCE_UNKNOWN = "unknown_source"

# Why a score is not a trusted reference, in words.
REASONS: Dict[str, str] = {
    REFERENCE_NONE: "no analyst score",
    REFERENCE_COMPUTED: "stored score was computed",
    REFERENCE_UNATTRIBUTED: "typed, with no record of who typed it",
    REFERENCE_IMPORTED: "typed score came in with an imported workbook and has not been confirmed",
    REFERENCE_NO_REASON: "override with no reason or nobody recorded",
    REFERENCE_OUT_OF_RANGE: "stored score is not from 1 to 6",
    REFERENCE_UNKNOWN: "stored score has no trusted source",
}
# The ones a person can settle on the Scoring card.
TO_REVIEW = (REFERENCE_UNATTRIBUTED, REFERENCE_IMPORTED, REFERENCE_NO_REASON, REFERENCE_OUT_OF_RANGE)

TYPED_VIA_IMPORT = "import"
TYPED_VIA_CONFIRMED = "confirmed"


def _score(value: Any) -> Optional[float]:
    if isinstance(value, bool) or value in (None, ""):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if number == number and abs(number) != float("inf") else None


def _said(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def stored_source(entry: Any, definition: Optional[OptionDefinition]) -> str:
    """Return where a stored score says it came from: ``typed``, ``override``, ``computed`` or ``""``.

    ``""`` when no score is stored. A score with no source recorded was
    saved before sources were kept: an analyst typed it if the option had
    no scorer then (its default is advisory), and the rebuild computed it
    if the option has always been scored in code (Attack Paths on a tier
    project). Anything else that is stored as a source is not one of ours
    and is returned as it is.
    """

    if not isinstance(entry, Mapping) or _score(entry.get("score")) is None:
        return ""
    source = entry.get("score_source")
    if source in (None, ""):
        default_mode = definition.default_mode if definition is not None else MODE_ADVISORY
        return "typed" if default_mode == MODE_ADVISORY else "computed"
    return str(source)


def score_reference(entry: Any, definition: Optional[OptionDefinition], is_ca_model: bool) -> str:
    """Return what kind of reference a stored score is: one of the ``REFERENCE_`` values.

    The ones in :data:`TRUSTED_REFERENCES` are scores an analyst is on
    record as having decided. See the module's text for each.
    """

    source = stored_source(entry, definition)
    if not source:
        return REFERENCE_NONE
    if source == "computed":
        return REFERENCE_COMPUTED
    if source not in ("typed", "override"):
        return REFERENCE_UNKNOWN
    score = _score(entry.get("score"))
    if score is None or not 1 <= score <= 6:
        return REFERENCE_OUT_OF_RANGE
    if source == "override":
        if _said(entry.get("score_override_note")) and _said(entry.get("score_override_by")):
            return REFERENCE_OVERRIDE
        return REFERENCE_NO_REASON
    if not is_ca_model:
        return REFERENCE_TIER
    if not _said(entry.get("score_typed_by")) or not _said(entry.get("score_typed_at")):
        return REFERENCE_UNATTRIBUTED
    via = entry.get("score_typed_via")
    if via == TYPED_VIA_IMPORT:
        return REFERENCE_IMPORTED
    return REFERENCE_CONFIRMED if via == TYPED_VIA_CONFIRMED else REFERENCE_TYPED


def needs_confirming(entry: Any, definition: Optional[OptionDefinition]) -> bool:
    """Whether a typed score on a CA-model project is one a person should confirm (or type again).

    ``definition`` is the option's own registered definition, and it is
    not optional: a score saved before sources were kept is typed or
    computed according to it (:func:`stored_source`), and a confirmation
    turns the score into a trusted reference. With no definition there is
    nothing to judge that by, so the answer is no.
    """

    if definition is None:
        return False
    return score_reference(entry, definition, True) in (REFERENCE_UNATTRIBUTED, REFERENCE_IMPORTED)


def unattributed_scores(project: Any) -> List[Dict[str, Any]]:
    """Return one row per stored score of ``project`` that is not a trusted reference and can be settled.

    Options with a scorer, on projects scoped by the CA model (only those
    keep sources). An option in scope is listed for its current score. An
    option outside the scope is listed for the score set aside for it,
    which becomes its score again if the option returns (``held`` is then
    true). A score that differs from what the scorer computed is said to,
    since that is where a wrong score would matter most.
    """

    from ghostwriter.rolodex.scoring.apply import OUT_OF_SCOPE_KEY, definitions_in_scope

    if not getattr(project, "is_ca_model", False):
        return []
    workbook = project.workbook_data if isinstance(project.workbook_data, Mapping) else {}
    grades = workbook.get("external_internal_grades")
    if not isinstance(grades, Mapping):
        return []
    modes = load_scoring_modes()
    in_scope = {definition.option_id for definition in definitions_in_scope(project)}
    rows: List[Dict[str, Any]] = []
    for definition in registry.all_definitions():
        if not definition.has_scorer:
            continue
        area = grades.get(definition.area)
        entry = area.get(definition.option) if isinstance(area, Mapping) else None
        if not isinstance(entry, Mapping):
            continue
        held = definition.option_id not in in_scope
        judged: Any = entry.get(OUT_OF_SCOPE_KEY) if held else entry
        if not isinstance(judged, Mapping):
            continue
        reference = score_reference(judged, definition, True)
        if reference not in TO_REVIEW:
            continue
        score = _score(judged.get("score"))
        computed = None if held else _score(entry.get("computed_score"))
        reason = REASONS[reference]
        if held:
            reason += "; set aside while the option is out of scope"
        elif computed is not None:
            reason += "; equal to the computed score" if computed == score else "; differs from the computed score"
        rows.append(
            {
                "project_id": project.pk,
                "option": definition.option_id,
                "score": score,
                "computed": "" if computed is None else computed,
                "mode": option_mode(definition, modes) or "",
                "reference": reference,
                "held": held,
                "reason": reason,
            }
        )
    return rows


def reference_summary(entry: Any, definition: Optional[OptionDefinition], is_ca_model: bool) -> Tuple[str, bool, str]:
    """Return ``(reference, trusted, why not)`` for a stored score."""

    reference = score_reference(entry, definition, is_ca_model)
    trusted = reference in TRUSTED_REFERENCES
    return reference, trusted, "" if trusted else REASONS.get(reference, REASONS[REFERENCE_UNKNOWN])
