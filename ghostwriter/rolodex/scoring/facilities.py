"""Wireless facilities as the key of the surveys and their follow-on files (CA collection additions spec, D.1).

A facility is a row of the Wireless card's facility list
(``workbook_data["wireless"]["facilities"]``), named by the assessor or
pre-filled from the engagement package. Each facility has its own survey
workbook and its own rogue validation, cracking and capture files.

A facility is identified by its name, trimmed and without regard to case.
The files of a facility are stored under its name as ``clean_scope`` leaves
it (the storage key every scoped upload uses), so two names are the same
facility when they give the same key: ``facility_key``.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Tuple

from ghostwriter.rolodex.option_uploads import OPTION_UPLOAD_FILES_KEY, clean_scope

FACILITIES_KEY = "facilities"
# Where a file stored before files were kept per facility goes when the
# project lists more than one facility (spec D.3): "(not stated)", as a
# storage key keeps it. No facility may take this name (``RESERVED_NAMES``):
# its files would be read as that facility's (review CW-CC-05).
NOT_STATED = "not stated"
RESERVED_NAMES = (NOT_STATED,)


def facility_key(name: Any) -> str:
    """The key two names of one facility share: the storage key, without regard to case."""

    return clean_scope(name).casefold()


def facility_rows(area: Any) -> List[Dict[str, Any]]:
    """The facility list as typed, each row a copy."""

    rows = area.get(FACILITIES_KEY) if isinstance(area, Mapping) else None
    return [dict(row) for row in rows if isinstance(row, Mapping)] if isinstance(rows, list) else []


def facility_index(area: Any) -> Dict[str, str]:
    """Each listed facility's key, mapped to its name as stored (cleaned), in the list's order."""

    index: Dict[str, str] = {}
    for row in facility_rows(area):
        name = clean_scope(row.get("name"))
        key = name.casefold()
        if key and key not in index:
            index[key] = name
    return index


def resolve_facility(area: Any, value: Any) -> Optional[str]:
    """The listed facility ``value`` names, as stored (cleaned), or ``None`` when none is."""

    return facility_index(area).get(facility_key(value))


def legacy_scope(area: Any) -> str:
    """The storage key of a file stored before files were kept per facility: the only facility's, or "not stated"."""

    index = facility_index(area)
    if len(index) == 1:
        return next(iter(index.values()))
    return NOT_STATED


def _container_value(artifacts: Mapping[str, Any], artifact_key: str, artifact_subkey: Optional[str]) -> Any:
    value = artifacts.get(artifact_key)
    if artifact_subkey is not None:
        value = value.get(artifact_subkey) if isinstance(value, Mapping) else None
    return value


def files_by_facility(
    artifacts: Any, spec: Any, area: Any
) -> Tuple[List[Tuple[str, List[Dict[str, Any]]]], List[str]]:
    """The stored rows of a facility-scoped upload, per facility, and the facilities no row of the list names.

    Returns ``(units, unknown)``. ``units`` holds ``(facility, rows)`` for
    each facility with a file, listed facilities first in the list's
    order; a facility is named as the list names it, or by its storage key
    when the list no longer holds it (renamed or removed), and those names
    are ``unknown``. A file stored before files were kept per facility
    belongs to the only facility, or else to "not stated", which is
    always unknown.
    """

    artifacts = artifacts if isinstance(artifacts, Mapping) else {}
    index = facility_index(area)
    stored = _container_value(artifacts, spec.artifact_key, spec.artifact_subkey)
    held: Dict[str, Tuple[str, List[Dict[str, Any]]]] = {}
    if isinstance(stored, list):
        name = legacy_scope(area)
        held[name.casefold()] = (name, stored)
    elif isinstance(stored, Mapping):
        for scope, rows in stored.items():
            if isinstance(rows, list):
                held.setdefault(str(scope).casefold(), (str(scope), rows))
    units: List[Tuple[str, List[Dict[str, Any]]]] = []
    for key, name in index.items():
        if key in held:
            units.append((name, [dict(row) for row in held.pop(key)[1] if isinstance(row, Mapping)]))
    unknown: List[str] = []
    for name, rows in held.values():
        units.append((name, [dict(row) for row in rows if isinstance(row, Mapping)]))
        unknown.append(name)
    return units, unknown


def adopt_unscoped(artifacts: Any, option_id: str, spec: Any, scope: str) -> bool:
    """Move a file stored before ``spec`` was kept per facility under ``scope``, with its record.

    Rows stored as a list where a map of facilities is now expected, and
    the record of the file kept flat where a map is now expected, are put
    under ``scope``. Returns ``True`` when anything moved. Nothing else is
    changed, so a call on a project that holds no such file is harmless.
    """

    if not isinstance(artifacts, dict) or not getattr(spec, "scope", None) or not scope:
        return False
    moved = False
    if spec.artifact_subkey is None:
        parent: Any = artifacts
        key = spec.artifact_key
    else:
        section = artifacts.get(spec.artifact_key)
        parent = dict(section) if isinstance(section, dict) else None
        key = spec.artifact_subkey
    if isinstance(parent, dict) and key in parent and not isinstance(parent.get(key), dict):
        parent[key] = {scope: parent[key]}
        if spec.artifact_subkey is not None:
            artifacts[spec.artifact_key] = parent
        moved = True
    files = artifacts.get(OPTION_UPLOAD_FILES_KEY)
    entry = files.get(option_id) if isinstance(files, dict) else None
    meta = entry.get(spec.key) if isinstance(entry, dict) else None
    if isinstance(meta, dict) and isinstance(meta.get("file_name"), str):
        files = dict(files)
        entry = dict(entry)
        entry[spec.key] = {scope: meta}
        files[option_id] = entry
        artifacts[OPTION_UPLOAD_FILES_KEY] = files
        moved = True
    return moved


def move_scoped_file(artifacts: Any, option_id: str, spec: Any, from_key: str, to_key: str) -> bool:
    """Move the file a facility-scoped upload holds under ``from_key`` to ``to_key``: its rows and its record.

    Nothing is copied: once moved, the file is counted for ``to_key`` only
    (review CW-CC-05). The record keeps its ``upload_id``, as the file is the
    same. Returns ``False``, changing nothing, when no file is held under
    ``from_key`` or one is already held under ``to_key``.
    """

    if not isinstance(artifacts, dict) or not getattr(spec, "scope", None) or from_key == to_key:
        return False
    if spec.artifact_subkey is None:
        parent: Any = artifacts
        key = spec.artifact_key
    else:
        section = artifacts.get(spec.artifact_key)
        parent = dict(section) if isinstance(section, dict) else {}
        key = spec.artifact_subkey
    held = parent.get(key)
    if not isinstance(held, Mapping) or from_key not in held or to_key in held:
        return False
    moved = dict(held)
    moved[to_key] = moved.pop(from_key)
    parent[key] = moved
    if spec.artifact_subkey is not None:
        artifacts[spec.artifact_key] = parent
    files = artifacts.get(OPTION_UPLOAD_FILES_KEY)
    entry = files.get(option_id) if isinstance(files, dict) else None
    meta = entry.get(spec.key) if isinstance(entry, dict) else None
    if isinstance(meta, dict) and from_key in meta:
        meta = dict(meta)
        meta[to_key] = meta.pop(from_key)
        entry = dict(entry)
        entry[spec.key] = meta
        files = dict(files)
        files[option_id] = entry
        artifacts[OPTION_UPLOAD_FILES_KEY] = files
    return True
