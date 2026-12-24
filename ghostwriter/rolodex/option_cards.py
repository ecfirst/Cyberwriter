"""Card layouts for the scoping options defined in :mod:`ghostwriter.rolodex.scoring`.

A card is described once, in Python, as a list of sections. The project page
draws it from that description (``static/js/ca_option_cards.js``) and the
values the page posts back are checked against the same description here, so
a field exists in one place only.

Section types
-------------
``uploads``   the files the card accepts (every upload of the option, or ``keys``)
``metrics``   read-only values: ``items`` of ``{"path", "label"}``
``fields``    typed inputs: ``fields`` of ``{"path", "label", "type", ...}``
``grid``      the same inputs repeated per row: ``rows`` of ``{"key", "label"}`` and
              ``columns`` of ``{"suffix", "label", "type", ...}``; a cell's path is
              ``path_prefix + row key + suffix``
``list``      a list the analyst adds rows to: ``path`` and ``fields``. With
              ``"stamp": True`` each row records who added or changed it and
              when, as ``by`` and ``at``. With ``"unique": <field>`` every row
              must give that field, and no two rows the same value, compared
              as a storage key (``option_uploads.clean_scope``) without regard
              to case; a save that breaks this is refused (:class:`CardValueError`).
              With ``"identity": <field>`` each row holds an identity the server
              issues; the page posts it back on every row (null on a row added
              there), and a save is matched to the stored rows by it alone. A
              save whose rows lack the key, while rows are stored, is from a
              page drawn before, and is refused (:class:`CardConflictError`)
``table``     read-only rows held in the workbook values: ``path`` and ``columns``
``scores``    each metric's computed score, explanation, override and note
``warnings``  a list of sentences held in the workbook values at ``path``
``notice``    fixed ``text``
``download``  a button that asks for a document made on request: ``label``,
              ``text`` and ``action``, one of :data:`CARD_ACTIONS`

Field types: ``number``, ``decimal``, ``text``, ``textarea``, ``select``
(``choices``), ``checkbox``, ``yesno``, ``date`` and ``token``.

A ``token`` field is not shown. The page posts back, at ``path``, the value
that was at ``value_path`` when the card was drawn, so the server can tell a
save made from a page that is out of date (letters and digits, 128 at most).

A field with ``"stamp": True`` records who turned it on and when, from the
signed-in user and the server's clock, at ``<path>_stamp_by`` and
``<path>_stamp_at``. The stamp is kept while the field stays on and cleared
when it is turned off. No card field may sit at those two paths, so the
page cannot write them.

A section, field, row or column may carry ``comprehensive_only``,
``express_only`` or ``flag`` (an option flag that must be set); it is then
left out of the card, and its values are not accepted, when the project's
scope does not include it. ``show_if`` (``{"path", "equals"}``,
``{"path", "not_equals"}`` or ``{"path", "in"}``) only hides it on the page.

Paths are dotted and relative to the option's workbook values.
"""

from __future__ import annotations

import re
from datetime import date

from django.utils import timezone
from typing import Any, Dict, Iterable, List, Mapping, MutableMapping, Optional, Tuple

from ghostwriter.rolodex.benchmark_catalog import SUMMARY_KEY as BENCHMARK_SUMMARY_KEY
from ghostwriter.rolodex.numbers import MAX_COUNT, finite_number, whole_number_between
from ghostwriter.rolodex.scoring import registry
from ghostwriter.rolodex.scoring.apply import definitions_in_scope
from ghostwriter.rolodex.scoring.common import new_row_id, row_id
from ghostwriter.rolodex.scoring.context import build_scoring_context, option_flag
from ghostwriter.rolodex.scoring.overrides import (
    OVERRIDE_AT_SUFFIX,
    OVERRIDE_BY_SUFFIX,
    OVERRIDE_NOTE_SUFFIX,
    OVERRIDE_SUFFIX,
    OverrideError,
    read_override_payload,
    user_label,
)
from ghostwriter.rolodex.scoring.rules import MODE_PREFILL, load_scoring_modes, option_mode
from ghostwriter.rolodex.scoring.types import OptionDefinition, UploadSpec

# Documents a card can ask for, by action name: the URL name of the view that
# makes it. The view does its own access check.
CARD_ACTIONS = {
    "share_findings_export": "rolodex:project_share_findings_export",
}

# What a card's benchmark results section calls, for its platform
# (rolodex/views_benchmarks.py). Each view does its own access check.
BENCHMARK_ACTIONS = {
    "benchmark_files": "rolodex:project_benchmark_files",
    "benchmark_files_remove": "rolodex:project_benchmark_files_remove",
    "benchmark_file_records": "rolodex:project_benchmark_file_records",
    "benchmark_file_rows": "rolodex:project_benchmark_file_rows",
    "benchmark_checks": "rolodex:project_benchmark_checks",
    "benchmark_reviews": "rolodex:project_benchmark_reviews",
    "benchmark_records": "rolodex:project_benchmark_records",
    "benchmark_preview": "rolodex:project_benchmark_preview",
    "benchmark_workbook": "rolodex:project_benchmark_workbook",
}

TEXT_MAX = 500
TEXTAREA_MAX = 4000
STAMP_BY_SUFFIX = "_stamp_by"
STAMP_AT_SUFFIX = "_stamp_at"
_TOKEN_RE = re.compile(r"[A-Za-z0-9]{1,128}")
LIST_MAX = 200
_MISSING = object()


class CardValueError(OverrideError):
    """A card value that cannot be saved as posted (two facilities of one name, say). Nothing of the save is kept.

    Refused as an :class:`OverrideError` is: 400, with ``field`` naming the input at fault.
    """


class CardConflictError(CardValueError):
    """A save from a page that cannot say which stored row each of its rows is (review CW-CC-04-R2).

    Refused with 409, and nothing of the save is kept: the page is to be loaded again.
    """

    status = 409


STALE_LIST_MESSAGE = (
    "The {title} list on this page was drawn before its rows carried an identity, so the save cannot tell which "
    "stored row each row is, nor whether an empty box was emptied or never shown. Nothing was saved. "
    "Reload the page and make the change again."
)


def _visible(item: Mapping[str, Any], definition: OptionDefinition, context: Mapping[str, Any]) -> bool:
    if not context.get("is_ca_model"):
        return True
    is_express = bool(context.get("is_express"))
    if item.get("comprehensive_only") and is_express:
        return False
    if item.get("express_only") and not is_express:
        return False
    flag = item.get("flag")
    if flag:
        option_id, name = (flag.rsplit(".", 1) if "." in flag else (definition.option_id, flag))
        if not option_flag(context, option_id, name):
            return False
    return True


def upload_allowed(spec: UploadSpec, definition: OptionDefinition, context: Mapping[str, Any]) -> bool:
    """Return ``True`` when the project's scope includes the file ``spec`` describes."""

    return _visible(
        {"comprehensive_only": spec.comprehensive_only, "flag": spec.flag}, definition, context
    )


def _filter_items(items: Any, definition: OptionDefinition, context: Mapping[str, Any]) -> List[Dict[str, Any]]:
    return [dict(item) for item in items or [] if isinstance(item, Mapping) and _visible(item, definition, context)]


def filtered_sections(definition: OptionDefinition, context: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """Return the card's sections with everything outside the project's scope removed."""

    sections: List[Dict[str, Any]] = []
    for raw in (definition.card or {}).get("sections", []):
        if not isinstance(raw, Mapping) or not _visible(raw, definition, context):
            continue
        section = dict(raw)
        for key in ("fields", "items", "rows", "columns"):
            if key in section:
                section[key] = _filter_items(section[key], definition, context)
        sections.append(section)
    return sections


def _upload_payload(spec: UploadSpec) -> Dict[str, Any]:
    return {
        "key": spec.key,
        "label": spec.label,
        "file_hint": spec.file_hint,
        "help_text": spec.help_text,
        "scope": spec.scope,
        "required": spec.required,
        "fmt": spec.fmt,
    }


def _read_from(project: Any, workbook: Any, artifacts: Any) -> Tuple[Mapping[str, Any], Mapping[str, Any]]:
    """The workbook data and artifacts to read: the ones given, or the project's own."""

    workbook = getattr(project, "workbook_data", None) if workbook is None else workbook
    artifacts = getattr(project, "data_artifacts", None) if artifacts is None else artifacts
    return (
        workbook if isinstance(workbook, Mapping) else {},
        artifacts if isinstance(artifacts, Mapping) else {},
    )


def build_option_cards(project: Any, *, workbook: Any = None, artifacts: Any = None) -> Dict[str, Any]:
    """Return the cards the project page draws, keyed by ``"area.option"``.

    Empty for a project scoped by tier. ``workbook`` and ``artifacts`` stand
    in for the project's own where the caller may not read those as stored
    (``benchmark_results.withheld_projection``).
    """

    if not getattr(project, "is_ca_model", False):
        return {}
    # Of the artifacts, a card's layout reads only whether a cloud platform's
    # benchmark results were uploaded as files.
    workbook, held = _read_from(project, workbook, artifacts)
    artifacts = {BENCHMARK_SUMMARY_KEY: held.get(BENCHMARK_SUMMARY_KEY)}
    context = build_scoring_context(project, workbook, artifacts)
    cards: Dict[str, Any] = {}
    modes = load_scoring_modes()
    for definition in definitions_in_scope(project, context.get("scoping")):
        if not definition.card and not definition.uploads:
            # Scored only: its values are typed on a card the page already has.
            continue
        cards[definition.option_id] = {
            "area": definition.area,
            "option": definition.option,
            "workbook_key": definition.workbook_key,
            "label": definition.label,
            "scored": option_mode(definition, modes) == MODE_PREFILL,
            "score_mode": option_mode(definition, modes),
            "metric_keys": list(definition.metric_keys),
            "metric_labels": dict(definition.metric_labels),
            "intro": (definition.card or {}).get("intro", ""),
            "uploads": [
                _upload_payload(spec)
                for spec in definition.uploads
                if upload_allowed(spec, definition, context)
            ],
            "sections": filtered_sections(definition, context),
            "actions": _card_actions(project, definition),
        }
    return cards


def build_option_scoring(project: Any) -> Dict[str, Any]:
    """Return how each in-scope option with a scorer is scored, keyed by ``"area.option"``.

    ``mode`` is ``"prefill"`` (the computed score is the option's score) or
    ``"advisory"`` (it is shown beside the score the analyst types). Empty
    for a project scoped by tier.
    """

    if not getattr(project, "is_ca_model", False):
        return {}
    modes = load_scoring_modes()
    scoring: Dict[str, Any] = {}
    for definition in definitions_in_scope(project):
        mode = option_mode(definition, modes)
        if mode is None:
            continue
        scoring[definition.option_id] = {
            "mode": mode,
            "rules": definition.rule_scored,
            "label": definition.label,
        }
    return scoring


def missing_required_uploads(project: Any, *, workbook: Any = None, artifacts: Any = None) -> List[str]:
    """Name each required file of an in-scope option that has not been uploaded.

    ``workbook`` and ``artifacts`` stand in for the project's own, as for :func:`build_option_cards`.
    """

    from ghostwriter.rolodex.option_uploads import upload_present

    if not getattr(project, "is_ca_model", False):
        return []
    workbook, artifacts = _read_from(project, workbook, artifacts)
    context = build_scoring_context(project, workbook, artifacts)
    missing: List[str] = []
    for definition in definitions_in_scope(project, context.get("scoping")):
        for spec in definition.uploads:
            if not spec.required or not upload_allowed(spec, definition, context):
                continue
            if not upload_present(artifacts, spec):
                missing.append(f"{spec.label} ({definition.label})")
    return missing


VIRT_BACKUP_EVIDENCE_LINE = "Virtualization & Backup evidence"
ENTRA_BASELINE_LINE = "Entra identity baseline (a domain is synchronized to Entra ID)"


DB_BENCHMARK_EVIDENCE_LINE = (
    "Database benchmark detailed results (not produced by Cyberwriter: deliver the workbook by hand)"
)


def missing_option_evidence(project: Any, *, workbook: Any = None, artifacts: Any = None) -> List[str]:
    """Name the evidence an option needs that no single required file stands for.

    Two cases. Virtualization & Backup is in scope and none of its blocks
    holds data: every file of it is optional, so no missing file says so.
    And a domain is synchronized to Entra ID (the Entra Connect file has
    rows) while the Entra identity baseline is neither uploaded nor an
    option of the project, whose own required file would be listed.

    ``workbook`` and ``artifacts`` stand in for the project's own, as for
    :func:`build_option_cards`.
    """

    from ghostwriter.rolodex.option_uploads import upload_present
    from ghostwriter.rolodex.scoring import entra_identity, virt_backup

    if not getattr(project, "is_ca_model", False):
        return []
    workbook, artifacts = _read_from(project, workbook, artifacts)
    context = build_scoring_context(project, workbook, artifacts)
    in_scope = {definition.option_id for definition in definitions_in_scope(project, context.get("scoping"))}
    missing: List[str] = []
    if virt_backup.OPTION_ID in in_scope:
        area = workbook.get(virt_backup.WORKBOOK_KEY)
        blocks = area.get("blocks_with_data") if isinstance(area, Mapping) else None
        if not blocks:
            missing.append(VIRT_BACKUP_EVIDENCE_LINE)
    facts = context.get("facts") if isinstance(context.get("facts"), Mapping) else {}
    if (
        facts.get("entra_connect_found")
        and entra_identity.OPTION_ID not in in_scope
        and not upload_present(artifacts, entra_identity.BASELINE)
    ):
        missing.append(ENTRA_BASELINE_LINE)
    missing.extend(missing_benchmark_evidence(artifacts, in_scope))
    return missing


BENCHMARK_UNAVAILABLE_LINE = (
    "result files are held, and what is still open in them could not be worked out just now. Load the page again."
)


def missing_benchmark_evidence(artifacts: Mapping[str, Any], in_scope: Any) -> List[str]:
    """Name what each benchmark in scope still lacks for its detailed workbook.

    A cloud platform with no result file has no workbook to deliver, however
    its counts were typed. One with files is named while checks are still
    Unknown or Manual, or a long-details file is not uploaded. The database
    benchmark is run through the scanner and has no result file the app can
    read, so its workbook is not produced: the line says so every time.

    A platform whose files are held and could not be counted for this
    request (``benchmark_results.withheld_projection``) gets one line saying
    that, and none that names a count or says its files are missing.
    """

    from ghostwriter.rolodex import benchmark_catalog

    missing: List[str] = []
    for key, platform in benchmark_catalog.PLATFORMS.items():
        if f"cloud.{key}" not in in_scope:
            continue
        results = benchmark_catalog.platform_summary(artifacts, key)
        if results is None:
            missing.append(f"{platform.label} benchmark result files")
            continue
        if benchmark_catalog.summary_unavailable(results):
            missing.append(f"{platform.label} benchmark: {BENCHMARK_UNAVAILABLE_LINE}")
            continue
        unresolved = int(results.get("unresolved") or 0)
        if unresolved:
            missing.append(f"{platform.label} benchmark: {unresolved} check(s) still Unknown or Manual")
        external = int(results.get("external_missing") or 0)
        if external:
            missing.append(f"{platform.label} benchmark: {external} long-details file(s) not uploaded")
        unverified = int(results.get("external_unverified") or 0)
        if unverified:
            missing.append(
                f"{platform.label} benchmark: {unverified} long-details file(s) to attach to their check again"
            )
        areas = int(results.get("missing_areas") or 0)
        if areas:
            missing.append(f"{platform.label} benchmark: {areas} area(s) with no result file")
        benchmarks = int(results.get("missing_benchmarks") or 0)
        if benchmarks:
            missing.append(
                f"{platform.label} benchmark: {benchmarks} benchmark(s) with no result file and no record of "
                "whether they were assessed"
            )
        unchecked = int(results.get("unchecked_files") or 0)
        if unchecked:
            missing.append(
                f"{platform.label} benchmark: {unchecked} result file(s) to upload again, read before rows "
                "were checked against the benchmark's list of checks"
            )
        unreconciled = int(results.get("unreconciled_files") or 0) - unchecked
        if unreconciled > 0:
            missing.append(
                f"{platform.label} benchmark: {unreconciled} result file(s) not compared with the script's "
                "file, so the counts are provisional"
            )
        doubtful = int(results.get("doubtful_checks") or 0)
        if doubtful:
            missing.append(
                f"{platform.label} benchmark: {doubtful} check(s) not read with certainty from the result file"
            )
    if "internal.db_benchmark" in in_scope:
        missing.append(DB_BENCHMARK_EVIDENCE_LINE)
    return missing


def _card_actions(project: Any, definition: OptionDefinition) -> Dict[str, str]:
    """Return the URL of each document the card's ``download`` sections ask for."""

    from django.urls import reverse

    actions: Dict[str, str] = {}
    for section in (definition.card or {}).get("sections", []):
        action = section.get("action") if section.get("type") == "download" else None
        if action in CARD_ACTIONS and getattr(project, "pk", None):
            actions[action] = reverse(CARD_ACTIONS[action], kwargs={"pk": project.pk})
        platform = section.get("platform") if section.get("type") == "benchmark_results" else None
        if platform and getattr(project, "pk", None):
            for action, url_name in BENCHMARK_ACTIONS.items():
                actions[action] = reverse(url_name, kwargs={"pk": project.pk, "platform": platform})
    return actions


# ---------------------------------------------------------------------------
# Checking the values a card posts back
# ---------------------------------------------------------------------------


def _get_path(data: Any, path: str) -> Any:
    current = data
    for part in path.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return _MISSING
        current = current[part]
    return current


def _set_path(data: MutableMapping[str, Any], path: str, value: Any) -> None:
    parts = path.split(".")
    current = data
    for part in parts[:-1]:
        nested = current.get(part)
        if not isinstance(nested, dict):
            nested = {}
            current[part] = nested
        current = nested
    current[parts[-1]] = value


def deep_merge(base: Any, updates: Mapping[str, Any]) -> Dict[str, Any]:
    """Return ``base`` with ``updates`` laid over it. Lists are replaced whole."""

    merged: Dict[str, Any] = dict(base) if isinstance(base, Mapping) else {}
    for key, value in updates.items():
        if isinstance(value, Mapping) and isinstance(merged.get(key), Mapping):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def _choice_values(choices: Any) -> List[str]:
    values: List[str] = []
    for choice in choices or []:
        if isinstance(choice, (list, tuple)) and choice:
            values.append(str(choice[0]))
        else:
            values.append(str(choice))
    return values


def coerce_field(field: Mapping[str, Any], value: Any) -> Any:
    """Return ``value`` as the type ``field`` holds, or ``None`` when it is not one."""

    field_type = field.get("type", "text")
    if field_type == "checkbox":
        if isinstance(value, str):
            return value.strip().lower() in {"true", "yes", "1", "on"}
        return bool(value)
    if value in (None, ""):
        return None
    if field_type in ("number", "decimal"):
        # The shared readers (rolodex/numbers.py), so a card takes exactly
        # the numbers every other way in takes. A yes or no is not a number.
        minimum = field.get("min", 0)
        maximum = field.get("max")
        if field_type == "number":
            # A whole number, read exactly: a fraction is not cut down to
            # one or rounded into one, and a figure too large to be a
            # count is not taken.
            return whole_number_between(value, minimum, MAX_COUNT if maximum is None else maximum)
        # A measure that may carry a fraction: finite, up to twelve decimal places.
        return finite_number(value, minimum=minimum, maximum=maximum)
    if field_type == "select":
        text = str(value).strip()
        return text if text in _choice_values(field.get("choices")) else None
    if field_type == "yesno":
        text = str(value).strip().lower()
        if text in {"yes", "y", "true", "1"}:
            return "Yes"
        if text in {"no", "n", "false", "0"}:
            return "No"
        return None
    if field_type == "token":
        text = str(value).strip()
        return text if _TOKEN_RE.fullmatch(text) else None
    if field_type == "date":
        text = str(value).strip()[:10]
        try:
            return date.fromisoformat(text).isoformat()
        except ValueError:
            return None
    limit = TEXTAREA_MAX if field_type == "textarea" else TEXT_MAX
    text = str(value).replace("\x00", "").strip()
    return text[: int(field.get("max_length") or limit)] or None


def _section_fields(section: Mapping[str, Any]) -> Iterable[Mapping[str, Any]]:
    """Yield every single-value field of a section, with its full path."""

    section_type = section.get("type")
    if section_type == "fields":
        for field in section.get("fields", []):
            if field.get("path") and not field.get("readonly"):
                yield field
    elif section_type == "grid":
        prefix = section.get("path_prefix", "")
        for row in section.get("rows", []):
            for column in section.get("columns", []):
                if column.get("readonly"):
                    continue
                cell = dict(column)
                cell["path"] = f"{prefix}{row.get('key')}{column.get('suffix', '')}"
                yield cell


def _match_rows(
    posted: List[Mapping[str, Any]], stored: List[Mapping[str, Any]], identity: str
) -> List[Optional[int]]:
    """The stored row each posted row stands for, one to one, by identity alone (review CW-CC-04-R2).

    A posted row stands for the stored row whose identity (``identity``,
    issued by the server and carried by the page through a rename, a
    reorder or a removal of another row) it posts. A row that posts none
    (null: added on the page), an identity no stored row has (stale: its row
    was removed since; or not one the server issues), or one an earlier row
    of the post already took, stands for none: it is new. A row is never
    matched by its place in the list (review CW-CC-04-R1) nor by its name: a
    facility removed and added again under its own name is a new row.
    """

    matches: List[Optional[int]] = [None] * len(posted)
    used: set = set()
    by_id: Dict[str, int] = {}
    for position, row in enumerate(stored):
        key = row_id(row.get(identity))
        if key and key not in by_id:
            by_id[key] = position
    for index, raw in enumerate(posted):
        key = row_id(raw.get(identity))
        position = by_id.get(key) if key else None
        if position is not None and position not in used:
            matches[index] = position
            used.add(position)
    return matches


def _normalize_list(
    section: Mapping[str, Any],
    value: Any,
    existing: Any = None,
    user: Any = None,
    *,
    defined: Optional[List[Mapping[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Return the posted rows of a list, each holding the fields the card offers.

    A list whose rows carry an identity (``section["identity"]``, the
    facility list) keeps what a save does not decide (review CW-CC-04-R1).
    Every row the page posts carries the identity key: a stored row's
    identity, or null for a row added on the page. A row posted without the
    key comes from a page drawn before identities were kept, which may have
    shown a stored answer as an empty box and posted it back as one: while
    any row is stored, such a save is refused (:class:`CardConflictError`,
    review CW-CC-04-R2), since it cannot say which stored row each row is
    nor whether an empty box was emptied. With no row stored there is
    nothing to lose, and its rows are new.

    A posted row is matched to the stored row it stands for
    (:func:`_match_rows`; ``existing`` is the stored rows in the card's
    present shape). Of a matched row, a field the post holds is taken as
    posted, an empty one or an unticked box included: the page showed it.
    A field the post does not hold and a field the card does not offer
    under the scope as it is now (``defined``, the section before the scope
    was applied) keep their stored values. A row matched to none is new: it
    takes nothing stored and is given a new identity. A list without
    identities is read as posted.
    """

    if not isinstance(value, list):
        return []
    fields = [field for field in section.get("fields", []) if field.get("path")]
    paths = [field["path"] for field in fields]
    stamped = [
        entry for entry in (existing if isinstance(existing, list) else []) if isinstance(entry, Mapping)
    ]
    posted = [raw for raw in value[: int(section.get("max") or LIST_MAX)] if isinstance(raw, Mapping)]
    identity = section.get("identity")
    matches: List[Optional[int]] = [None] * len(posted)
    hidden: List[str] = []
    if identity:
        if stamped and any(identity not in raw for raw in posted):
            title = str(section.get("title") or "The list")
            raise CardConflictError(STALE_LIST_MESSAGE.format(title=title), str(section.get("path") or ""))
        matches = _match_rows(posted, stamped, identity)
        hidden = [field["path"] for field in (defined or []) if field.get("path") and field["path"] not in paths]
    items: List[Dict[str, Any]] = []
    for raw, match in zip(posted, matches):
        stored_row = stamped[match] if match is not None else None
        item: Dict[str, Any] = {}
        for field in fields:
            path = field["path"]
            if stored_row is not None and path not in raw:
                item[path] = stored_row.get(path)
            else:
                item[path] = coerce_field(field, raw.get(path))
        if stored_row is not None:
            for path in hidden:
                if path in stored_row:
                    item[path] = stored_row[path]
        if not any(entry not in (None, "", False) for entry in item.values()):
            continue
        if identity:
            kept = row_id(stored_row.get(identity)) if stored_row is not None else None
            item[identity] = kept or new_row_id()
        if section.get("stamp"):
            # A row that reads as it did keeps its stamp; a new or changed row
            # is stamped with whoever saved it.
            previous = next(
                (entry for entry in stamped if all(entry.get(path) == item[path] for path in paths)), None
            )
            if previous is not None:
                item["by"] = previous.get("by")
                item["at"] = previous.get("at")
            else:
                item["by"] = user_label(user) or None
                item["at"] = timezone.now().isoformat(timespec="seconds")
        items.append(item)
    _check_unique(section, items)
    return items


def _check_unique(section: Mapping[str, Any], items: List[Dict[str, Any]]) -> None:
    """Refuse a list whose ``unique`` field is missing from a row or repeated (see the module notes)."""

    from ghostwriter.rolodex.option_uploads import clean_scope

    path = section.get("unique")
    if not path:
        return
    field = next((field for field in section.get("fields", []) if field.get("path") == path), {})
    label = str(field.get("label") or path)
    title = str(section.get("title") or "the list")
    reserved = {clean_scope(name).casefold() for name in section.get("reserved") or ()}
    seen: Dict[str, str] = {}
    for item in items:
        value = item.get(path)
        key = clean_scope(value).casefold()
        if not key:
            raise CardValueError(
                f"Each row of {title} needs a {label.lower()} made of letters or digits.",
                f"{section.get('path')}.{path}",
            )
        if key in reserved:
            raise CardValueError(
                str(section.get("reserved_message") or f"That {label.lower()} is kept for the application's use."),
                f"{section.get('path')}.{path}",
            )
        if key in seen:
            raise CardValueError(
                f"Two rows of {title} have the same {label.lower()} ({clean_scope(value)}). "
                "Give each row its own.",
                f"{section.get('path')}.{path}",
            )
        seen[key] = str(value)


def _stamp_field(values: MutableMapping[str, Any], path: str, value: Any, existing: Any, user: Any) -> None:
    """Record who turned a stamped field on and when; keep the stamp while it stays on."""

    by_path = f"{path}{STAMP_BY_SUFFIX}"
    at_path = f"{path}{STAMP_AT_SUFFIX}"
    if not value:
        _set_path(values, by_path, None)
        _set_path(values, at_path, None)
        return
    stored = _get_path(existing, path)
    if stored is not _MISSING and bool(stored):
        # Already on: this save did not turn it on, so it stamps nothing. A
        # field stored on with no stamp (from before stamps were kept) stays
        # without one, for whoever reads the stamp to treat as it sees fit.
        return
    _set_path(values, by_path, user_label(user) or None)
    _set_path(values, at_path, timezone.now().isoformat(timespec="seconds"))


def normalize_card_payload(
    definition: OptionDefinition,
    payload: Any,
    existing: Any,
    context: Mapping[str, Any],
    user: Any = None,
) -> Dict[str, Any]:
    """Return the values of ``payload`` that ``definition``'s card accepts, as a nested mapping.

    Only paths present in ``payload`` are returned, so a partial save leaves
    the rest alone. Anything the card does not define is dropped.
    """

    if not isinstance(payload, Mapping):
        return {}
    values: Dict[str, Any] = {}
    has_scores = False
    adapted = existing
    if definition.adapt_stored is not None and isinstance(existing, Mapping):
        adapted = definition.adapt_stored(existing)
    for section in filtered_sections(definition, context):
        section_type = section.get("type")
        if section_type == "scores":
            has_scores = True
        elif section_type == "list" and section.get("path"):
            posted = _get_path(payload, section["path"])
            if posted is not _MISSING:
                # Matched against the stored rows in the card's present shape (a row saved
                # before a field was offered holds it as the card shows it).
                stored = _get_path(adapted, section["path"])
                _set_path(
                    values,
                    section["path"],
                    _normalize_list(
                        section,
                        posted,
                        None if stored is _MISSING else stored,
                        user,
                        defined=_defined_fields(definition, section),
                    ),
                )
        else:
            for field in _section_fields(section):
                posted = _get_path(payload, field["path"])
                if posted is not _MISSING:
                    value = coerce_field(field, posted)
                    _set_path(values, field["path"], value)
                    if field.get("stamp"):
                        _stamp_field(values, field["path"], value, existing, user)
    if has_scores and definition.metric_keys:
        values.update(
            read_override_payload(definition.metric_keys, payload, existing, user, definition.metric_labels)
        )
    return values


def _defined_fields(definition: OptionDefinition, section: Mapping[str, Any]) -> List[Mapping[str, Any]]:
    """The fields of ``section`` as the card defines them, before the scope is applied."""

    for raw in (definition.card or {}).get("sections", []):
        same = isinstance(raw, Mapping) and raw.get("type") == section.get("type")
        if same and raw.get("path") == section.get("path"):
            return [field for field in raw.get("fields", []) if isinstance(field, Mapping)]
    return []


def adapt_stored_workbook(project: Any, workbook: Any) -> Any:
    """Return ``workbook`` with the in-scope cards' stored areas as the cards read them now.

    For the page and every answer it draws its workbook state from: a card
    draws what this returns. A stored area is brought into the card's
    present shape (``OptionDefinition.adapt_stored``), and the values a read
    works out again from the files are (``OptionDefinition.read_values``,
    from the project's stored artifacts). ``workbook`` is not changed; a copy
    is returned where anything is adapted.
    """

    if not getattr(project, "is_ca_model", False) or not isinstance(workbook, Mapping):
        return workbook
    adapted = None
    context = None
    artifacts = project.data_artifacts if isinstance(getattr(project, "data_artifacts", None), Mapping) else {}
    for definition in definitions_in_scope(project):
        area = workbook.get(definition.workbook_key)
        if not isinstance(area, Mapping) or (definition.adapt_stored is None and definition.read_values is None):
            continue
        shown = definition.adapt_stored(area) if definition.adapt_stored is not None else dict(area)
        if definition.read_values is not None:
            if context is None:
                context = build_scoring_context(project, workbook, artifacts)
            shown.update(definition.read_values(shown, artifacts, context) or {})
        adapted = dict(workbook) if adapted is None else adapted
        adapted[definition.workbook_key] = shown
    return workbook if adapted is None else adapted


def normalize_option_area_payload(
    project: Any,
    workbook_key: str,
    payload: Any,
    existing: Any,
    user: Any = None,
) -> Dict[str, Any]:
    """Return the card values posted for the workbook area ``workbook_key``.

    Several options may keep their values in the same area; each card
    contributes the paths it defines.
    """

    definitions = registry.definitions_for_workbook_key(workbook_key)
    if not definitions or not isinstance(payload, Mapping):
        return {}
    context = build_scoring_context(project, getattr(project, "workbook_data", None), {})
    in_scope = {definition.option_id for definition in definitions_in_scope(project, context.get("scoping"))}
    values: Dict[str, Any] = {}
    for definition in definitions:
        if definition.option_id not in in_scope:
            continue
        # Each card is checked against what is stored plus what the cards
        # before it accepted, so a list they share (the override history)
        # gains every card's entries.
        current = deep_merge(existing, values) if values else existing
        values = deep_merge(values, normalize_card_payload(definition, payload, current, context, user))
    return values


OVERRIDE_FIELD_SUFFIXES = (
    OVERRIDE_SUFFIX,
    OVERRIDE_NOTE_SUFFIX,
    OVERRIDE_BY_SUFFIX,
    OVERRIDE_AT_SUFFIX,
)
