"""Finding stored scores whose origin cannot be shown.

A score's source is written by the server: ``computed`` by a rebuild,
``typed`` when an analyst types one for an option whose computed score is
advisory (with who and when), ``override`` when one is set over a computed
score (with a reason, who and when).

Before review finding CW-C01 was fixed, two things could leave a score
marked ``typed`` that no analyst typed: an imported workbook that said so,
and a change of an option's mode from pre-fill to advisory. What is stored
does not tell those apart from a score an analyst really typed, and no
history is made up for them here. :func:`unattributed_scores` lists every
candidate so that a person can look at each: a typed score, on an option
that has a scorer, with no record of who typed it.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping

from ghostwriter.rolodex.scoring import registry
from ghostwriter.rolodex.scoring.rules import load_scoring_modes, option_mode


def unattributed_scores(project: Any) -> List[Dict[str, Any]]:
    """Return one row per in-scope option of ``project`` whose typed score has no typist recorded.

    Only projects scoped by the CA model keep sources. A score that
    differs from what the option's scorer computed is said to, since that
    is where a wrong score would matter most.
    """

    from ghostwriter.rolodex.scoring.apply import TYPED_BY_KEY, definitions_in_scope
    from ghostwriter.rolodex.workbook_entry import _as_decimal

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
        if not definition.has_scorer or definition.option_id not in in_scope:
            continue
        area = grades.get(definition.area)
        entry = area.get(definition.option) if isinstance(area, Mapping) else None
        if not isinstance(entry, Mapping):
            continue
        score = _as_decimal(entry.get("score"))
        if score is None or entry.get("score_source") != "typed" or entry.get(TYPED_BY_KEY):
            continue
        computed = _as_decimal(entry.get("computed_score"))
        if computed is None:
            reason = "typed, with no record of who typed it"
        elif computed == score:
            reason = "typed, with no record of who typed it; equal to the computed score"
        else:
            reason = "typed, with no record of who typed it; differs from the computed score"
        rows.append(
            {
                "project_id": project.pk,
                "option": definition.option_id,
                "score": float(score),
                "computed": "" if computed is None else float(computed),
                "mode": option_mode(definition, modes) or "",
                "reason": reason,
            }
        )
    return rows
