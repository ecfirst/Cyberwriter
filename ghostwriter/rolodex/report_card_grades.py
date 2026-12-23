"""Where a workbook's current grades are read from, and the older names they were kept under.

A workbook's grades live in ``report_card``: one entry per area, by the
area's own name, and ``overall``. Workbooks written by older tools could
carry the same grades under other names, and the risk summary read those
too:

* ``<name>_grade`` beside the grade itself (``overall_grade``,
  ``external_grade`` and so on), in the report card or in an area's own
  entry under ``external_internal_grades``;
* a ``grades`` dictionary at the top of the workbook or inside the report
  card, holding either spelling;
* for Wireless and Firewall, the ``grade`` stored with the area's total.

The rule, for every reader and writer in the application:

1. Once a workbook records which grades were set by hand
   (``report_card_manual``, written by every save of grades or scores,
   every rebuild and every scope change), the report card entry is the
   grade. An empty entry means there is no grade: no older name is read in
   its place.
2. Until then, the report card entry is still the grade wherever it holds
   one. An older name is read only where the entry is empty, in the order
   the risk summary always used (:func:`legacy_grade`). When the list is
   first recorded that grade is written into the report card
   (:func:`adopt_legacy_grades`), so it is then judged like any other
   grade the workbook held: kept if the scores never gave it, following
   the scores if they did.
3. Whenever the list is written, every older name the workbook still
   carries is set to the report card's value (:func:`sync_grade_aliases`).
   The names stay, for anything outside the application that reads them,
   but they can no longer say something the report card does not.

A project scoped by tier whose workbook has no list yet is read exactly as
it always was (rule 2 is applied to it when the list is first recorded,
not before).

Nothing here imports Django: the risk summary, the save path and the
rebuild all use it.
"""

from __future__ import annotations

from typing import Any, Dict, Iterator, List, Mapping, MutableMapping, Optional, Tuple

# The report card grades the analyst set by hand, by key ("overall" or an
# area). Every other grade follows the scores.
REPORT_CARD_MANUAL_KEY = "report_card_manual"
OVERALL_KEY = "overall"
# The areas a report card has an entry for whether or not the workbook
# names them, and the two whose stored ``grade`` the risk summary read.
_STANDARD_AREAS = ("external", "internal", "iam", "wireless", "firewall", "cloud")
_AREAS_READ_FROM_THEIR_TOTAL = ("wireless", "firewall")
_GRADES_KEY = "grades"


def alias_of(key: str) -> str:
    """Return the older name ``key``'s grade could be kept under."""

    return f"{key}_grade"


def has_provenance(workbook: Any) -> bool:
    """True when ``workbook`` records which of its grades were set by hand."""

    return isinstance(workbook, Mapping) and isinstance(workbook.get(REPORT_CARD_MANUAL_KEY), list)


def _area_entries(workbook: Mapping[str, Any]) -> Dict[str, Any]:
    areas = workbook.get("external_internal_grades")
    return {str(key): value for key, value in areas.items()} if isinstance(areas, Mapping) else {}


def grade_keys(workbook: Mapping[str, Any]) -> List[str]:
    """Return every key a grade is kept under in ``workbook``'s report card: ``overall`` and each area."""

    keys = [OVERALL_KEY]
    known = list(_STANDARD_AREAS)
    known.extend(key for key, value in _area_entries(workbook).items() if isinstance(value, Mapping))
    report_card = workbook.get("report_card")
    if isinstance(report_card, Mapping):
        # An area the report card names that nothing else does. An older
        # name is not an area, and neither is the nested dictionary.
        for key, value in report_card.items():
            key = str(key)
            if key == _GRADES_KEY or key.endswith("_grade") or isinstance(value, (Mapping, list)):
                continue
            known.append(key)
    for key in known:
        if key not in keys:
            keys.append(key)
    return keys


def is_grade_key(workbook: Mapping[str, Any], key: Any) -> bool:
    """True when ``key`` is a report card entry that holds a grade (not an older name for one)."""

    return str(key) in grade_keys(workbook)


def _grade_text(value: Any) -> Optional[str]:
    """Return ``value`` when it is a grade: text with something in it."""

    if isinstance(value, str) and value.strip():
        return value
    return None


def _alias_holders(workbook: Mapping[str, Any]) -> Iterator[Tuple[Any, bool]]:
    """Yield each dictionary that can hold a grade under an older name.

    With it, whether the dictionary holds grades under the area's own name
    too (the ``grades`` dictionaries do; the report card's own entry is the
    grade itself, and an area's entry keeps its options under their names).
    In the order the risk summary read them.
    """

    report_card = workbook.get("report_card")
    if isinstance(report_card, Mapping):
        yield report_card, False
        nested = report_card.get(_GRADES_KEY)
        if isinstance(nested, Mapping):
            yield nested, True
    root = workbook.get(_GRADES_KEY)
    if isinstance(root, Mapping):
        yield root, True
        nested = root.get(_GRADES_KEY)
        if isinstance(nested, Mapping):
            yield nested, True
    for entry in _area_entries(workbook).values():
        if isinstance(entry, Mapping):
            yield entry, False


def legacy_grade(workbook: Mapping[str, Any], key: str) -> Optional[str]:
    """Return the grade ``workbook`` holds for ``key`` under an older name, or ``None``.

    The first one found, in the order the risk summary read them. The
    report card's own entry is not looked at: this is what stands in for
    it where it is empty.
    """

    alias = alias_of(key)
    for holder, holds_own_name in _alias_holders(workbook):
        names = (alias, key) if holds_own_name else (alias,)
        for name in names:
            grade = _grade_text(holder.get(name))
            if grade is not None:
                return grade
    if key in _AREAS_READ_FROM_THEIR_TOTAL:
        entry = _area_entries(workbook).get(key)
        if isinstance(entry, Mapping):
            return _grade_text(entry.get("grade"))
    return None


def current_grade(workbook: Mapping[str, Any], key: str) -> Optional[str]:
    """Return the grade ``workbook`` holds for ``key`` now (rules 1 and 2 above)."""

    report_card = workbook.get("report_card")
    value = report_card.get(key) if isinstance(report_card, Mapping) else None
    grade = _grade_text(value)
    if grade is not None or has_provenance(workbook):
        return grade
    return legacy_grade(workbook, key)


def withhold_grade(workbook: MutableMapping[str, Any], key: str) -> None:
    """Empty ``key``'s grade in ``workbook``: its report card entry and every older name it is kept under.

    For a copy made to be read, never stored, when what the grade follows
    could not be worked out (``ad_attack_paths_scoring``'s withheld
    projection). The other grades and their names are left as they are.
    Nested dictionaries are changed in place: give a deep copy.
    """

    report_card = workbook.get("report_card")
    if isinstance(report_card, MutableMapping):
        report_card[key] = None
    else:
        workbook["report_card"] = {key: None}
    alias = alias_of(key)
    for holder, holds_own_name in _alias_holders(workbook):
        if not isinstance(holder, MutableMapping):
            continue
        names = (alias, key) if holds_own_name else (alias,)
        for name in names:
            if name in holder and not isinstance(holder[name], (Mapping, list)):
                holder[name] = None


def adopt_legacy_grades(workbook: MutableMapping[str, Any]) -> bool:
    """Write into the report card each grade a workbook with no list holds only under an older name.

    Called before the list of grades set by hand is first worked out, so
    that such a grade is judged with the rest. An entry that holds a grade
    is never replaced. Returns ``True`` when the report card changed.
    """

    if has_provenance(workbook):
        return False
    adopted: Dict[str, str] = {}
    report_card = workbook.get("report_card")
    held = report_card if isinstance(report_card, Mapping) else {}
    for key in grade_keys(workbook):
        if _grade_text(held.get(key)) is not None:
            continue
        grade = legacy_grade(workbook, key)
        if grade is not None:
            adopted[key] = grade
    if not adopted:
        return False
    updated = dict(held)
    updated.update(adopted)
    workbook["report_card"] = updated
    return True


def _same_grade(value: Any, current: Any) -> bool:
    """Whether an older name's value says what the report card's entry says. Nothing and "" both say no grade."""

    return value == current or (value in (None, "") and current in (None, ""))


def _report_card_or_none(workbook: Mapping[str, Any]) -> Mapping[str, Any]:
    """Return ``workbook``'s report card, or an empty one where it has none: it then holds no grade."""

    report_card = workbook.get("report_card")
    return report_card if isinstance(report_card, Mapping) else {}


def _named_alias_holders(workbook: Mapping[str, Any]) -> Iterator[Tuple[str, Any, bool]]:
    """Yield what :func:`sync_grade_aliases` writes to, each with where it is in the workbook."""

    report_card = workbook.get("report_card")
    if isinstance(report_card, Mapping):
        yield "report_card", report_card, False
        nested = report_card.get(_GRADES_KEY)
        if isinstance(nested, Mapping):
            yield f"report_card.{_GRADES_KEY}", nested, True
    root = workbook.get(_GRADES_KEY)
    if isinstance(root, Mapping):
        yield _GRADES_KEY, root, True
        nested = root.get(_GRADES_KEY)
        if isinstance(nested, Mapping):
            yield f"{_GRADES_KEY}.{_GRADES_KEY}", nested, True
    for area_key, entry in _area_entries(workbook).items():
        if isinstance(entry, Mapping):
            yield f"external_internal_grades.{area_key}", entry, False


def alias_differences(workbook: Any) -> List[Dict[str, Any]]:
    """List each older name in ``workbook`` that holds something other than the report card's grade.

    Nothing is changed here. One entry for each: ``where`` (the name, with
    its place in the workbook), ``grade`` (the report card entry it is an
    older name for), ``stored`` (what the older name holds) and
    ``report_card`` (what the entry holds). What a difference means depends
    on the workbook (rules 1 to 3 above): once it records which grades were
    set by hand the older name is simply out of date, and the list is
    exactly what :func:`sync_grade_aliases` would change; until then the
    older name may be the only place a grade was ever kept.

    A workbook with no report card (none, an empty value, or something
    that is not one) holds no grade in it, so every older name that holds
    one is listed against no grade.
    """

    if not isinstance(workbook, Mapping):
        return []
    report_card = _report_card_or_none(workbook)
    keys = grade_keys(workbook)
    found: List[Dict[str, Any]] = []
    for where, holder, holds_own_name in _named_alias_holders(workbook):
        for key in keys:
            current = report_card.get(key)
            names = (alias_of(key), key) if holds_own_name else (alias_of(key),)
            for name in names:
                if name not in holder:
                    continue
                value = holder[name]
                if isinstance(value, (Mapping, list)) or _same_grade(value, current):
                    continue
                found.append({"where": f"{where}.{name}", "grade": key, "stored": value, "report_card": current})
    return found


def sync_grade_aliases(workbook: MutableMapping[str, Any]) -> bool:
    """Set every older name ``workbook`` carries for a grade to the report card's value.

    Only names that are there are written, and only where they hold a
    plain value: nothing is added, and a dictionary kept under an area's
    name is something else and is left alone. Returns ``True`` when
    anything changed.

    A workbook with no report card holds no grade in it. Where it records
    which grades were set by hand (rule 1) every older name is therefore
    emptied, and no report card, grade or score is made up for it. Where
    it records nothing yet, an older name may be the only place a grade
    was ever kept, and nothing is changed.
    """

    held = workbook.get("report_card")
    if not isinstance(held, Mapping) and not has_provenance(workbook):
        return False
    report_card = _report_card_or_none(workbook)
    changed = False
    keys = grade_keys(workbook)

    def _synced(holder: Mapping[str, Any], holds_own_name: bool) -> Optional[Dict[str, Any]]:
        updates: Dict[str, Any] = {}
        for key in keys:
            current = report_card.get(key)
            names = (alias_of(key), key) if holds_own_name else (alias_of(key),)
            for name in names:
                if name not in holder:
                    continue
                value = holder[name]
                if isinstance(value, (Mapping, list)) or _same_grade(value, current):
                    continue
                updates[name] = current
        if not updates:
            return None
        result = dict(holder)
        result.update(updates)
        return result

    if isinstance(held, Mapping):
        new_card = dict(report_card)
        synced = _synced(new_card, False)
        if synced is not None:
            new_card = synced
            changed = True
        nested = new_card.get(_GRADES_KEY)
        if isinstance(nested, Mapping):
            synced = _synced(nested, True)
            if synced is not None:
                new_card[_GRADES_KEY] = synced
                changed = True
        if changed:
            workbook["report_card"] = new_card

    root = workbook.get(_GRADES_KEY)
    if isinstance(root, Mapping):
        new_root = dict(root)
        root_changed = False
        synced = _synced(new_root, True)
        if synced is not None:
            new_root = synced
            root_changed = True
        nested = new_root.get(_GRADES_KEY)
        if isinstance(nested, Mapping):
            synced = _synced(nested, True)
            if synced is not None:
                new_root[_GRADES_KEY] = synced
                root_changed = True
        if root_changed:
            workbook[_GRADES_KEY] = new_root
            changed = True

    areas = workbook.get("external_internal_grades")
    if isinstance(areas, Mapping):
        new_areas = None
        for area_key, entry in areas.items():
            if not isinstance(entry, Mapping):
                continue
            synced = _synced(entry, False)
            if synced is not None:
                new_areas = dict(areas) if new_areas is None else new_areas
                new_areas[area_key] = synced
        if new_areas is not None:
            workbook["external_internal_grades"] = new_areas
            changed = True
    return changed
