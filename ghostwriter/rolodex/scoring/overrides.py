"""Assessor overrides of a computed score.

A metric's override is kept beside the metric in the option's workbook values
as ``{metric}_score_override`` (1..6), with ``{metric}_score_override_note``
(why), ``{metric}_score_override_by`` (who) and ``{metric}_score_override_at``
(when). An option's own score can be overridden too; that override lives in
the option's grade entry (see ``workbook_entry``) with the same three facts.

A new or changed override needs a reason: one without is refused and nothing
is changed. Who and when are stamped here, from the signed-in user and the
server's clock; values the page sends for them are never read. Every set,
change and reset is added to a history list beside the values.

An override stored before a reason was required keeps working and reads as
having no reason recorded. Nothing is made up for it: the card shows it as
needing one, and the next change to it must give one.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, MutableMapping, Optional

from django.utils import timezone

OVERRIDE_SUFFIX = "_score_override"
OVERRIDE_NOTE_SUFFIX = "_score_override_note"
OVERRIDE_BY_SUFFIX = "_score_override_by"
OVERRIDE_AT_SUFFIX = "_score_override_at"
OVERRIDE_NOTE_MAX = 2000
OVERRIDE_HISTORY_KEY = "score_override_history"
OVERRIDE_HISTORY_MAX = 100


class OverrideError(ValueError):
    """An override cannot be accepted as posted. ``field`` names the input at fault."""

    #: The HTTP status the save is refused with.
    status = 400

    def __init__(self, message: str, field: str = ""):
        super().__init__(message)
        self.field = field


class StaleScoreError(OverrideError):
    """A typed score was changed on a page that no longer showed the score stored. Nothing of the save is kept.

    The page says what each score showed when it was opened. A change
    made from there to a score that someone else has changed since is
    refused as a conflict (409), so one person's score is not typed over
    by another who never saw it. ``malformed`` is for a request that does
    not say what the scores showed in a form that can be read (400).
    """

    def __init__(self, message: str, field: str = "", malformed: bool = False):
        super().__init__(message, field)
        self.status = 400 if malformed else 409


class ConfirmationError(OverrideError):
    """A confirmation of a score cannot be accepted as posted. Nothing of the save is kept.

    ``stale`` says the confirmation was for a score, or a state of it,
    that is no longer the one stored: the save is refused as a conflict
    (409) and the page is to be loaded again. Otherwise the request itself
    is at fault (400).
    """

    def __init__(self, message: str, field: str = "", stale: bool = False):
        super().__init__(message, field)
        self.stale = stale
        self.status = 409 if stale else 400


def clean_reason(value: Any, field: str, label: str) -> str:
    """Return the reason given for an override, or raise :class:`OverrideError`.

    The reason must be text, must say something and must fit the limit: one
    that does not is refused, not trimmed into something the assessor did
    not write.
    """

    if value is None:
        value = ""
    if not isinstance(value, str):
        raise OverrideError(f"The reason for overriding {label} must be text.", field)
    text = value.replace("\x00", "").strip()
    if not text:
        raise OverrideError(f"Give a reason for overriding {label}. The score was not changed.", field)
    if len(text) > OVERRIDE_NOTE_MAX:
        raise OverrideError(
            f"The reason for overriding {label} is longer than {OVERRIDE_NOTE_MAX} characters.", field
        )
    return text


def history_entry(
    subject: str, action: str, previous: Any, value: Any, note: Optional[str], user: Any, at: str
) -> Dict[str, Any]:
    return {
        "subject": subject,
        "action": action,
        "from": previous,
        "to": value,
        "note": note,
        "by": user_label(user) or None,
        "at": at,
    }


def extend_history(existing: Any, entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Return the stored history with ``entries`` added, keeping the most recent ones."""

    history = [dict(entry) for entry in existing if isinstance(entry, Mapping)] if isinstance(existing, list) else []
    history.extend(entries)
    return history[-OVERRIDE_HISTORY_MAX:]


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
    labels: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """Return the override fields in ``payload``, stamped with who changed them and when.

    A new override, or one whose score or reason changed, must come with a
    reason: :class:`OverrideError` is raised otherwise and the caller changes
    nothing. A posted score that is not blank and not a whole number from 1
    to 6 is refused too, not read as a reset. A metric whose override and
    reason are unchanged keeps its stamp. Clearing an override clears its
    reason and its stamp. Each change is added to the history.
    """

    existing = existing if isinstance(existing, Mapping) else {}
    labels = labels if isinstance(labels, Mapping) else {}
    result: Dict[str, Any] = {}
    changes: List[Dict[str, Any]] = []
    now = timezone.now().isoformat(timespec="seconds")
    for metric_key in metric_keys:
        value_key = f"{metric_key}{OVERRIDE_SUFFIX}"
        note_key = f"{metric_key}{OVERRIDE_NOTE_SUFFIX}"
        if value_key not in payload and note_key not in payload:
            continue
        label = str(labels.get(metric_key) or metric_key)
        previous = coerce_override(existing.get(value_key))
        previous_note = str(existing.get(note_key) or "").strip()
        if value_key in payload:
            posted = payload.get(value_key)
            value = coerce_override(posted)
            if value is None and posted not in (None, ""):
                raise OverrideError(f"The override for {label} must be a whole number from 1 to 6.", value_key)
        else:
            value = previous
        by_key = f"{metric_key}{OVERRIDE_BY_SUFFIX}"
        at_key = f"{metric_key}{OVERRIDE_AT_SUFFIX}"
        if value is None:
            result[value_key] = None
            result[note_key] = None
            result[by_key] = None
            result[at_key] = None
            if previous is not None:
                changes.append(history_entry(metric_key, "reset", previous, None, None, user, now))
            continue
        posted_note = payload.get(note_key) if note_key in payload else previous_note
        if posted_note is None:
            # An empty reason box is posted as nothing at all.
            posted_note = ""
        unchanged = previous == value and (
            isinstance(posted_note, str) and posted_note.replace("\x00", "").strip() == previous_note
        )
        if unchanged:
            # Nothing new was decided: what is stored stands, with its stamp,
            # even when it was stored before a reason was required.
            result[value_key] = value
            result[note_key] = previous_note or None
            result[by_key] = existing.get(by_key)
            result[at_key] = existing.get(at_key)
            continue
        note = clean_reason(posted_note, note_key, label)
        result[value_key] = value
        result[note_key] = note
        result[by_key] = user_label(user) or None
        result[at_key] = now
        action = "set" if previous is None else "changed"
        changes.append(history_entry(metric_key, action, previous, value, note, user, now))
    if changes:
        result[OVERRIDE_HISTORY_KEY] = extend_history(existing.get(OVERRIDE_HISTORY_KEY), changes)
    return result


def overrides_without_reason(metric_keys, area: Any) -> List[str]:
    """Return the metrics whose stored override has no reason recorded."""

    if not isinstance(area, Mapping):
        return []
    return [
        metric_key
        for metric_key in metric_keys
        if coerce_override(area.get(f"{metric_key}{OVERRIDE_SUFFIX}")) is not None
        and not str(area.get(f"{metric_key}{OVERRIDE_NOTE_SUFFIX}") or "").strip()
    ]
