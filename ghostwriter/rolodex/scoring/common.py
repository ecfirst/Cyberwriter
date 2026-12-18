"""Helpers shared by the option scorers."""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Mapping, Optional

from ghostwriter.rolodex.ad_attack_paths_scoring import compute_aggregate
from ghostwriter.rolodex.scoring.overrides import apply_overrides
from ghostwriter.rolodex.scoring.types import OptionScore


def as_int(value: Any, default: int = 0) -> int:
    """Return ``value`` as a whole number; blanks, booleans and text that is not a number give ``default``."""

    if isinstance(value, bool) or value in (None, ""):
        return default
    if isinstance(value, (int, float)):
        return int(value)
    try:
        return int(float(str(value).strip()))
    except (TypeError, ValueError):
        return default


def norm(value: Any) -> str:
    """Lower-case ``value`` with the spaces taken out, for comparing a tool's words."""

    return "".join(str(value or "").split()).lower()


def is_true(value: Any) -> bool:
    return norm(value) in {"true", "yes", "y", "1"}


def finalize(
    metric_scores: Mapping[str, Optional[int]],
    area: Any,
    explanations: Optional[Mapping[str, str]] = None,
    *,
    not_scored: Optional[Iterable[str]] = None,
    extra: Optional[Mapping[str, Any]] = None,
) -> OptionScore:
    """Build an :class:`OptionScore`: the assessor's overrides win, then the aggregate.

    A metric whose score is ``None`` was not assessed and is left out of the
    aggregate. With no metric scored the option has no score.
    """

    scores: Dict[str, Optional[int]] = dict(metric_scores)
    notes: Dict[str, str] = dict(explanations or {})
    applied = apply_overrides(scores, area)
    for metric_key, value in applied.items():
        notes[metric_key] = f"Set to {value} by the assessor."
    unscored: List[str] = list(not_scored or [])
    not_assessed = [key for key, value in scores.items() if value is None and key not in unscored]
    return OptionScore(
        metric_scores=scores,
        not_assessed=not_assessed,
        not_scored=unscored,
        aggregate=compute_aggregate(scores),
        explanations=notes,
        extra=dict(extra or {}),
    )
