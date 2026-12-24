"""What a report may read of the option-card files: the analyst's own never, the rest by the scope of now.

Two boundaries, both applied to the copy a report reads (``custom_serializers``)
and never to what is stored:

* Analyst-only files (``UploadSpec.client_export`` off: the manual validation
  files, the firewall rule review, the Nexpose hosts against Active Directory)
  never reach a report, whatever the scope (review CW-CC-01).
* Any other file reaches a report only while the scope as it is now takes it
  (``definitions_in_scope`` and ``upload_allowed``, the same rules as the
  upload and the client's ZIP): a file kept from an earlier scope stays with
  the project for the analyst, and is not a result of this assessment (review
  CW-CC-03-R1). The values worked out from the collection files are worked out
  again for the copy, by the scope and the rules of now, so neither a rebuild
  made before the scope changed nor one made by earlier rules (review
  CW-CC-06-R1) can speak for them. An option out of scope is worked out with
  none of its files.
* The survey workbooks of the wireless walkthrough reach a report only for the
  facilities the list names now, as the client's ZIP takes them (review
  CW-CC-03-R2): one kept for a facility since renamed or removed stays with the
  project, and is worked into neither the report's keys nor its values.
"""

from __future__ import annotations

# Standard Libraries
import logging
from copy import deepcopy
from typing import Any, Dict, Iterable, Mapping, Optional, Tuple

logger = logging.getLogger(__name__)

# The options whose values the collection files fill (CA collection additions spec, Parts A to E).
REDERIVED_OPTIONS: Tuple[str, ...] = ("external.nexpose", "internal.nexpose", "firewall.rules", "wireless.walkthru")
# Evidence of an option that is not one of its card's files: left out with them while it is out of scope.
_OTHER_EVIDENCE: Dict[str, Tuple[str, ...]] = {
    "wireless.walkthru": ("wireless_survey", "wireless_data_files", "wireless_data_file_name")
}


def _files_copy(artifacts: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    from ghostwriter.rolodex.option_uploads import OPTION_UPLOAD_FILES_KEY

    files = artifacts.get(OPTION_UPLOAD_FILES_KEY)
    if not isinstance(files, Mapping):
        return None
    return {key: dict(value) if isinstance(value, Mapping) else value for key, value in files.items()}


def _drop(artifacts: Dict[str, Any], files: Optional[Dict[str, Any]], option_id: str, spec: Any) -> None:
    """Take one file's rows (every site's) and its record out of copies; another file under the same key stays."""

    if spec.artifact_subkey is None:
        artifacts.pop(spec.artifact_key, None)
    elif isinstance(artifacts.get(spec.artifact_key), Mapping):
        section = dict(artifacts[spec.artifact_key])
        section.pop(spec.artifact_subkey, None)
        if section:
            artifacts[spec.artifact_key] = section
        else:
            artifacts.pop(spec.artifact_key)
    if files is not None and isinstance(files.get(option_id), dict):
        files[option_id].pop(spec.key, None)


def _with_files(artifacts: Dict[str, Any], files: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    from ghostwriter.rolodex.option_uploads import OPTION_UPLOAD_FILES_KEY

    if files is not None:
        kept = {key: value for key, value in files.items() if value}
        if kept:
            artifacts[OPTION_UPLOAD_FILES_KEY] = kept
        else:
            artifacts.pop(OPTION_UPLOAD_FILES_KEY, None)
    return artifacts


def withhold_analyst_evidence(artifacts: Any) -> Any:
    """Return a copy of ``artifacts`` without the analyst-only files and their records (review CW-CC-01)."""

    from ghostwriter.rolodex.scoring.registry import analyst_only_uploads

    if not isinstance(artifacts, Mapping):
        return artifacts
    kept = dict(artifacts)
    files = _files_copy(kept)
    for option_id, spec in analyst_only_uploads():
        _drop(kept, files, option_id, spec)
    return _with_files(kept, files)


def _held_to_facilities(artifacts: Dict[str, Any], project: Any) -> None:
    """Hold the survey keys of a copy to what the client's ZIP delivers (reviews CW-CC-03-R2, CW-CC-03-R3)."""

    from ghostwriter.rolodex.scoring import wireless_extra

    workbook = project.workbook_data if isinstance(project.workbook_data, Mapping) else {}
    wireless_extra.report_survey(
        artifacts, workbook.get(wireless_extra.WORKBOOK_KEY), wireless_extra.survey_files(project)
    )


def _without(
    artifacts: Mapping[str, Any], definition: Any, specs: Iterable[Any], whole: bool, project: Any
) -> Dict[str, Any]:
    """The evidence without ``specs`` of ``definition`` (and, ``whole``, the rest of its own evidence).

    The walkthrough in scope reads the survey workbooks of the facilities
    listed now only, as the report's artifacts hold them.
    """

    kept = dict(artifacts)
    files = _files_copy(kept)
    for spec in specs:
        _drop(kept, files, definition.option_id, spec)
    for key in _OTHER_EVIDENCE.get(definition.option_id, ()) if whole else ():
        kept.pop(key, None)
    if not whole and definition.option_id in _OTHER_EVIDENCE:
        _held_to_facilities(kept, project)
    return _with_files(kept, files)


def _scope_now(project: Any, workbook: Any) -> Tuple[Dict[str, Any], set, set, Mapping[str, Any]]:
    """The scoring context, the options in scope, their workbook areas and the stored artifacts, as they are now."""

    from ghostwriter.rolodex.scoring.apply import definitions_in_scope
    from ghostwriter.rolodex.scoring.context import build_scoring_context

    stored = project.data_artifacts if isinstance(project.data_artifacts, Mapping) else {}
    context = build_scoring_context(project, workbook if isinstance(workbook, Mapping) else {}, stored)
    scoped_definitions = definitions_in_scope(project, context.get("scoping"))
    in_scope = {definition.option_id for definition in scoped_definitions}
    # An area another option in scope shares (the firewall area, the wireless area) keeps its warnings.
    areas = {definition.workbook_key for definition in scoped_definitions}
    return context, in_scope, areas, stored


def _refused(definition: Any, scoped: bool, context: Mapping[str, Any]) -> list:
    """``definition``'s files the scope does not take now: all of them while the option is out of scope."""

    from ghostwriter.rolodex.option_cards import upload_allowed

    return [spec for spec in definition.uploads if not (scoped and upload_allowed(spec, definition, context))]


def report_workbook(project: Any, workbook: Any) -> Any:
    """Return a copy of a report's workbook values with the collection options' values worked out again now.

    Each option the collection files fill is worked out again, as the
    rebuild works it out, from the files as they are stored that the scope
    takes now (review CW-CC-03-R1), by the rules of now (review
    CW-CC-06-R1): an option out of scope from none of its files. For a
    project with a scope only; any other's values are returned as they are.
    """

    from ghostwriter.rolodex.scoring import registry

    if not getattr(project, "is_ca_model", False) or not isinstance(workbook, Mapping):
        return workbook
    values = dict(workbook)
    context, in_scope, areas, stored = _scope_now(project, values)
    for definition in registry.all_definitions():
        if definition.option_id not in REDERIVED_OPTIONS:
            continue
        scoped = definition.option_id in in_scope
        evidence = _without(stored, definition, _refused(definition, scoped, context), not scoped, project)
        _rederive(definition, values, evidence, context, scoped or definition.workbook_key in areas)
    return values


def report_artifacts(project: Any, artifacts: Any) -> Any:
    """Return a copy of a report's artifacts without the option-card files the scope does not take now.

    A file the scope does not take (its option out of scope, or the file not
    offered under the option's scope: ``upload_allowed``) is left out with
    its record; another file under the same key or in the same record map
    stays (review CW-CC-03-R1). A survey workbook of a facility the list no
    longer names is left out too (review CW-CC-03-R2). For a project with a
    scope only.
    """

    from ghostwriter.rolodex.scoring import registry

    if not getattr(project, "is_ca_model", False) or not isinstance(artifacts, Mapping):
        return artifacts
    kept = dict(artifacts)
    files = _files_copy(kept)
    context, in_scope, _areas, _stored = _scope_now(project, project.workbook_data)
    for definition in registry.all_definitions():
        scoped = definition.option_id in in_scope
        for spec in _refused(definition, scoped, context):
            _drop(kept, files, definition.option_id, spec)
        for key in _OTHER_EVIDENCE.get(definition.option_id, ()) if not scoped else ():
            kept.pop(key, None)
        if scoped and definition.option_id in _OTHER_EVIDENCE:
            _held_to_facilities(kept, project)
    return _with_files(kept, files)


def report_projection(project: Any, workbook: Any, artifacts: Any) -> Tuple[Any, Any]:
    """Both of the above: a report's workbook values and artifacts held to the scope as it is now."""

    return report_workbook(project, workbook), report_artifacts(project, artifacts)


def _rederive(definition: Any, values: Dict[str, Any], evidence: Mapping[str, Any], context: Any, kept: bool):
    """Work ``definition``'s values out again into ``values``, as the rebuild does (``apply.derive_option_data``).

    An option out of scope is worked out with none of its evidence, so what
    an earlier scope's files gave it is gone; its area's warnings go too,
    unless an option in scope shares the area (``kept``).
    """

    existing = values.get(definition.workbook_key)
    if definition.derive is None or not isinstance(existing, Mapping):
        return
    area = deepcopy(dict(existing))
    try:
        updates = definition.derive(area, evidence, context)
        merged = dict(existing)
        if isinstance(updates, Mapping):
            merged.update(updates)
        if definition.late_derive is not None:
            # As the rebuild does, once the rest is worked out: the sample's tags on the scan's hosts.
            late = definition.late_derive(deepcopy(merged), evidence, context)
            if isinstance(late, Mapping):
                merged.update(late)
    except Exception as exc:  # pylint: disable=broad-except
        # Named by its kind only: an error's text can hold a row's text. What cannot be worked
        # out by the scope and the rules of now is not reported, the area's other values with it.
        logger.error("Values of %s could not be worked out for a report: %s", definition.option_id, type(exc).__name__)
        values[definition.workbook_key] = {}
        return
    if not kept:
        merged.pop("warnings", None)
    values[definition.workbook_key] = merged
