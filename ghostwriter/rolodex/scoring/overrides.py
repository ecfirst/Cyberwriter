"""Assessor overrides of a computed metric score.

An override is kept beside the metric in the option's workbook values as
``{metric}_score_override`` (1..6), with ``{metric}_score_override_note``,
``{metric}_score_override_by`` and ``{metric}_score_override_at``.
"""

from __future__ import annotations

from typing import Any, Dict, Mapping, MutableMapping, Optional

from django.utils import timezone

OVERRIDE_SUFFIX = "_score_override"
OVERRIDE_NOTE_SUFFIX = "_score_override_note"
OVERRIDE_BY_SUFFIX = "_score_override_by"
OVERRIDE_AT_SUFFIX = "_score_override_at"
OVERRIDE_NOTE_MAX = 2000


def coerce_override(value: Any) -> Optional[int]:
    """Return ``value`` as a whole score from 1 to 6, or ``None``."""

    if isinstance(value, bool) or value in (None, ""):
        return None
    if isinstance(value, str):
        try:
            value = float(value.strip())
        except ValueError:
            return None
    if isinstance(value, (int, float)) and 1 <= value <= 6 and float(value).is_integer():
        return int(value)
    return None


def score_override(area: Any, metric_key: str) -> Optional[int]:
    """Return the assessor's override for ``metric_key``, or ``None`` when not set."""

    if not isinstance(area, Mapping):
        return None
    return coerce_override(area.get(f"{metric_key}{OVERRIDE_SUFFIX}"))


def apply_overrides(metric_scores: MutableMapping[str, Optional[int]], area: Any) -> Dict[str, int]:
    """Replace computed scores with the assessor's overrides. Returns the ones applied."""

    applied: Dict[str, int] = {}
    for metric_key in list(metric_scores.keys()):
        override = score_override(area, metric_key)
        if override is not None:
            metric_scores[metric_key] = override
            applied[metric_key] = override
    return applied


def user_label(user: Any) -> str:
    if user is None:
        return ""
    for attribute in ("get_username", "get_display_name"):
        getter = getattr(user, attribute, None)
        if callable(getter):
            try:
                value = getter()
            except Exception:  # pragma: no cover - defensive
                value = ""
            if value:
                return str(value)
    return str(getattr(user, "username", "") or "")


def read_override_payload(
    metric_keys,
    payload: Mapping[str, Any],
    existing: Optional[Mapping[str, Any]],
    user: Any = None,
) -> Dict[str, Any]:
    """Return the override fields in ``payload``, stamped with who changed them and when.

    A metric whose override and note are unchanged keeps its stamp. Clearing
    an override clears its note and its stamp.
    """

    existing = existing if isinstance(existing, Mapping) else {}
    result: Dict[str, Any] = {}
    for metric_key in metric_keys:
        value_key = f"{metric_key}{OVERRIDE_SUFFIX}"
        note_key = f"{metric_key}{OVERRIDE_NOTE_SUFFIX}"
        if value_key not in payload and note_key not in payload:
            continue
        value = (
            coerce_override(payload.get(value_key))
            if value_key in payload
            else coerce_override(existing.get(value_key))
        )
        note_source = payload.get(note_key) if note_key in payload else existing.get(note_key)
        note = str(note_source or "").strip()[:OVERRIDE_NOTE_MAX]
        by_key = f"{metric_key}{OVERRIDE_BY_SUFFIX}"
        at_key = f"{metric_key}{OVERRIDE_AT_SUFFIX}"
        if value is None:
            result[value_key] = None
            result[note_key] = None
            result[by_key] = None
            result[at_key] = None
            continue
        result[value_key] = value
        result[note_key] = note or None
        unchanged = (
            coerce_override(existing.get(value_key)) == value
            and str(existing.get(note_key) or "").strip() == note
        )
        if unchanged:
            result[by_key] = existing.get(by_key)
            result[at_key] = existing.get(at_key)
        else:
            result[by_key] = user_label(user) or None
            result[at_key] = timezone.now().isoformat(timespec="seconds")
    return result
