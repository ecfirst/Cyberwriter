"""Helpers shared by the option scorers."""

from __future__ import annotations

import re
import uuid
from copy import deepcopy
from typing import Any, Dict, Iterable, List, Mapping, Optional

from ghostwriter.rolodex.ad_attack_paths_scoring import compute_aggregate
from ghostwriter.rolodex.numbers import safe_int
from ghostwriter.rolodex.scoring.overrides import apply_overrides, score_override
from ghostwriter.rolodex.scoring.types import OptionScore


# A list row's identity (review CW-CC-04-R1): issued by the server, carried by the page.
ROW_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def row_id(value: Any) -> Optional[str]:
    """A list row's identity as stored or posted back, or ``None`` when it is not one the server could have issued."""

    return value if isinstance(value, str) and ROW_ID_RE.match(value) else None


def new_row_id() -> str:
    return uuid.uuid4().hex


def as_int(value: Any, default: int = 0) -> int:
    """Return ``value`` as a whole number; blanks, booleans and text that is not a number give ``default``."""

    # Never raises: infinity and a figure too large to be a count give ``default``.
    return safe_int(value, default)


def norm(value: Any) -> str:
    """Lower-case ``value`` with the spaces taken out, for comparing a tool's words."""

    return "".join(str(value or "").split()).lower()


def is_true(value: Any) -> bool:
    return norm(value) in {"true", "yes", "y", "1"}


SOURCE_TYPED = "typed"
SOURCE_FILE = "file"
TYPED_SUFFIX = "_typed"


def prefer_file(
    area: Any,
    keys: Iterable[str],
    file_values: Optional[Mapping[str, Any]],
    source_key: str,
    *,
    file_word: str = SOURCE_FILE,
) -> Dict[str, Any]:
    """Return ``keys`` with what a file gives winning over what was typed, and the typing kept.

    A value that can be typed on a card and can also come from an uploaded
    file is read from the file while there is one. What was typed is not
    lost: it is kept under ``<key>_typed`` and comes back when the file goes
    (CA collection additions spec, section 2, rule 2).

    ``file_values`` holds each key's value from the file, or is ``None``
    when there is no file. ``source_key`` records where the values came
    from: ``file_word`` or ``"typed"``. The card goes on writing ``<key>``:
    while the source is typed, ``<key>`` is what was typed and is copied to
    ``<key>_typed``; once it is the file, ``<key>_typed`` is left as it was
    when the file came, and anything typed meanwhile is not kept.
    """

    area = area if isinstance(area, Mapping) else {}
    from_file = area.get(source_key) == file_word
    values: Dict[str, Any] = {}
    for key in keys:
        typed = area.get(f"{key}{TYPED_SUFFIX}") if from_file else area.get(key)
        values[f"{key}{TYPED_SUFFIX}"] = deepcopy(typed)
        values[key] = deepcopy(file_values.get(key) if file_values is not None else typed)
    values[source_key] = file_word if file_values is not None else SOURCE_TYPED
    return values


def finalize(
    metric_scores: Mapping[str, Optional[int]],
    area: Any,
    explanations: Optional[Mapping[str, str]] = None,
    *,
    not_scored: Optional[Iterable[str]] = None,
    extra: Optional[Mapping[str, Any]] = None,
    gated: Optional[Mapping[str, str]] = None,
) -> OptionScore:
    """Build an :class:`OptionScore`: the assessor's overrides win, then the aggregate.

    A metric whose score is ``None`` was not assessed and is left out of the
    aggregate. With no metric scored the option has no score.

    ``gated`` maps a metric to the reason it cannot be scored yet (a review
    that has not been signed off, say). A gated metric has no score and an
    override does not give it one: the gate is not something an override can
    open. The overrides held back are listed in ``extra["overrides_held"]``.
    """

    scores: Dict[str, Optional[int]] = dict(metric_scores)
    notes: Dict[str, str] = dict(explanations or {})
    gates: Dict[str, str] = {key: str(reason) for key, reason in (gated or {}).items() if key in scores}
    for metric_key in gates:
        scores[metric_key] = None
    open_scores: Dict[str, Optional[int]] = {key: value for key, value in scores.items() if key not in gates}
    applied = apply_overrides(open_scores, area)
    scores.update(open_scores)
    for metric_key, value in applied.items():
        notes[metric_key] = f"Set to {value} by the assessor."
    details: Dict[str, Any] = dict(extra or {})
    held = [metric_key for metric_key in gates if score_override(area, metric_key) is not None]
    for metric_key, reason in gates.items():
        notes[metric_key] = reason
    if held:
        details["overrides_held"] = held
    unscored: List[str] = list(not_scored or [])
    not_assessed = [key for key, value in scores.items() if value is None and key not in unscored]
    return OptionScore(
        metric_scores=scores,
        not_assessed=not_assessed,
        not_scored=unscored,
        aggregate=compute_aggregate(scores),
        explanations=notes,
        extra=details,
    )
