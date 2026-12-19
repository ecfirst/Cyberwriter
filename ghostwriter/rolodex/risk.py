"""Helpers for deriving project risk summaries from uploaded workbooks."""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, Iterable, Optional, Sequence

from django.apps import apps as django_apps
from django.db.models import Q

from ghostwriter.reporting.models import GradeRiskMapping, RiskScoreRangeMapping
from ghostwriter.rolodex.report_card_grades import OVERALL_KEY, current_grade, has_provenance


_WORKBOOK_RISK_PATHS: Dict[str, Sequence[Sequence[str]]] = {
    "osint": (("external_internal_grades", "external", "osint", "risk"),),
    "dns": (("external_internal_grades", "external", "dns", "risk"),),
    "external_nexpose": (("external_internal_grades", "external", "nexpose", "risk"),),
    "web": (("external_internal_grades", "external", "web", "risk"),),
    "cloud_config": (("external_internal_grades", "internal", "cloud", "risk"),),
    "system_config": (("external_internal_grades", "internal", "configuration", "risk"),),
    "internal_nexpose": (("external_internal_grades", "internal", "nexpose", "risk"),),
    "endpoint": (("external_internal_grades", "internal", "endpoint", "risk"),),
    "snmp": (("external_internal_grades", "internal", "snmp", "risk"),),
    "sql": (("external_internal_grades", "internal", "sql", "risk"),),
    "iam": (("external_internal_grades", "internal", "iam", "risk"),),
    "ad": (("external_internal_grades", "iam", "ad", "risk"),),
    "ad_attack_paths": (
        ("external_internal_grades", "iam", "ad_attack_paths", "risk"),
    ),
    "password": (
        ("external_internal_grades", "iam", "password", "risk"),
        ("external_internal_grades", "internal", "password", "risk"),
    ),
    "wireless": (("external_internal_grades", "wireless", "grade"),),
    "firewall": (("external_internal_grades", "firewall", "grade"),),
    "cloud": (("external_internal_grades", "internal", "cloud", "risk"),),
    "configuration": (("external_internal_grades", "internal", "configuration", "risk"),),
    "iam_management": (("external_internal_grades", "cloud", "iam_management", "risk"),),
    "cloud_management": (("external_internal_grades", "cloud", "cloud_management", "risk"),),
    "system_configuration": (
        ("external_internal_grades", "cloud", "system_configuration", "risk"),
        ("external_internal_grades", "internal", "system_configuration", "risk"),
    ),
    # Options of the Profile, Depth and Size model.
    "shares": (("external_internal_grades", "internal", "shares", "risk"),),
    "virt_backup": (("external_internal_grades", "internal", "virt_backup", "risk"),),
    "db_benchmark": (("external_internal_grades", "internal", "db_benchmark", "risk"),),
    "entra_identity": (("external_internal_grades", "iam", "entra_identity", "risk"),),
    "rules": (("external_internal_grades", "firewall", "rules", "risk"),),
    "m365": (("external_internal_grades", "cloud", "m365", "risk"),),
    "azure": (("external_internal_grades", "cloud", "azure", "risk"),),
    "aws": (("external_internal_grades", "cloud", "aws", "risk"),),
    "oci": (("external_internal_grades", "cloud", "oci", "risk"),),
    "gcp": (("external_internal_grades", "cloud", "gcp", "risk"),),
    "iot_iomt_nexpose": (("external_internal_grades", "internal", "iot_iomt", "risk"),),
}

# Each grade the summary carries, with the names a workbook that does not
# yet record which grades were set by hand could keep it under (read only
# for a project scoped by tier: see ``report_card_grades``).
_GRADE_FIELD_MAP: Dict[str, Sequence[str]] = {
    "overall_risk": ("overall_grade", "overall"),
    "external": ("external_grade", "external"),
    "internal": ("internal_grade", "internal"),
    "wireless": ("wireless_grade", "wireless", "grade"),
    "firewall": ("firewall_grade", "firewall", "grade"),
}


def _get_nested_value(data: Any, path: Iterable[str]) -> Optional[Any]:
    current = data
    for key in path:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def _normalize_risk(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    return text


def _canonicalize_risk_label(value: str) -> str:
    """Return ``value`` in a canonical form suitable for risk-label matching."""

    compact = str(value or "").strip()
    if not compact:
        return ""
    compact = compact.replace("—", "-").replace("–", "-").replace("−", "-")
    compact = compact.replace("→", "-->")
    compact = re.sub(r"\s*-->\s*", "-->", compact)
    compact = re.sub(r"\s*-\s*>\s*", "-->", compact)
    return compact.lower()


def _known_risk_labels() -> set[str]:
    labels = {"low", "medium", "high"}
    score_map = RiskScoreRangeMapping.get_risk_score_map()
    for label in score_map.keys():
        canonical = _canonicalize_risk_label(str(label))
        if canonical:
            labels.add(canonical)
    return labels


def _collect_grade_sources(workbook_data: Dict[str, Any]) -> Sequence[Dict[str, Any]]:
    candidates: list[Dict[str, Any]] = []
    for key in ("report_card", "grades"):
        candidate = workbook_data.get(key)
        if isinstance(candidate, dict):
            candidates.append(candidate)
            nested = candidate.get("grades")
            if isinstance(nested, dict):
                candidates.append(nested)

    grade_section = workbook_data.get("external_internal_grades")
    if isinstance(grade_section, dict):
        for value in grade_section.values():
            if isinstance(value, dict):
                candidates.append(value)
    return candidates


def _resolve_grade_value(keys: Sequence[str], sources: Sequence[Dict[str, Any]]) -> Optional[Any]:
    for source in sources:
        for key in keys:
            value = source.get(key)
            if value not in (None, ""):
                return value
    return None


def build_project_risk_summary(
    workbook_data: Any, in_scope: Optional[Callable[[str, Optional[str]], bool]] = None
) -> Dict[str, str]:
    """Return a mapping of risk values derived from ``workbook_data``.

    ``in_scope`` is asked, for an area and one of its options (or ``None``
    for the area itself), whether it is part of the project's scope. A
    result stored for something that is not is left out, so the summary
    never carries the risk of an option or an area no longer assessed.
    Without it every stored result is read, as for a project scoped by tier.

    The grades (overall and each area's) come from the report card. Once
    the workbook records which grades were set by hand, or whenever
    ``in_scope`` is given, the report card's own entry is the only source:
    an empty one means no grade, and no older name for the grade is read
    in its place (``report_card_grades`` gives the whole rule). A tier
    project's workbook that records nothing yet is read as it always was.
    """

    if not isinstance(workbook_data, dict):
        return {}

    results: Dict[str, str] = {}

    for key, paths in _WORKBOOK_RISK_PATHS.items():
        for path in paths:
            if in_scope is not None and len(path) >= 3:
                # ("external_internal_grades", area, option, "risk"), or
                # (..., area, "grade") for an area read as a whole.
                option = path[2] if len(path) > 3 else None
                if not in_scope(path[1], option):
                    continue
            raw_value = _get_nested_value(workbook_data, path)
            normalized = _normalize_risk(raw_value)
            if normalized:
                results[key] = normalized
                break

    grade_sources = _collect_grade_sources(workbook_data)
    grade_map = GradeRiskMapping.get_grade_map()
    known_risk_labels = _known_risk_labels()

    area_grades = workbook_data.get("external_internal_grades")
    area_grades = area_grades if isinstance(area_grades, dict) else {}
    report_card_decides = in_scope is not None or has_provenance(workbook_data)
    for risk_key, grade_keys in _GRADE_FIELD_MAP.items():
        if in_scope is not None and risk_key != "overall_risk" and not in_scope(risk_key, None):
            results.pop(risk_key, None)
            continue
        if report_card_decides:
            # Whatever the first pass read from the area's stored total is
            # not the grade: the report card's entry is, empty or not.
            results.pop(risk_key, None)
            grade_value = current_grade(workbook_data, OVERALL_KEY if risk_key == "overall_risk" else risk_key)
        else:
            # ``grade`` is the name every area keeps its own grade under, so
            # it is read from this area only: looked for everywhere, it would
            # give an area with no grade the grade of whichever area came first.
            named_keys = [key for key in grade_keys if key != "grade"]
            grade_value = _resolve_grade_value(named_keys, grade_sources)
            if not grade_value and "grade" in grade_keys:
                own = area_grades.get(risk_key)
                grade_value = own.get("grade") if isinstance(own, dict) else None
        if not grade_value:
            continue
        grade_text = str(grade_value).strip()
        if not grade_text:
            continue
        risk_slug = grade_map.get(grade_text.upper())
        normalized = _normalize_risk(risk_slug)
        if normalized:
            results[risk_key] = normalized
            continue
        if _canonicalize_risk_label(grade_text) in known_risk_labels:
            # Preserve workbook formatting when values are already risk labels.
            results[risk_key] = grade_text

    return results


def stored_risk_differences(project: Any) -> Dict[str, Dict[str, Any]]:
    """Return each risk ``project`` has stored that is not what its workbook and scope give now.

    By key: ``stored`` (what ``Project.risks`` holds, ``None`` when it
    holds nothing for the key) and ``current`` (what the project's own
    summary gives now, ``None`` when it gives nothing). Empty when the
    stored copy is up to date. A project last saved by an older version of
    the application holds what that version worked out until its next
    save. Reads only.
    """

    stored = getattr(project, "risks", None)
    stored = dict(stored) if isinstance(stored, dict) else {}
    current = dict(project.current_risks())
    differences: Dict[str, Dict[str, Any]] = {}
    for key in sorted(set(stored) | set(current), key=str):
        before, now = stored.get(key), current.get(key)
        if before != now:
            differences[str(key)] = {"stored": before, "current": now}
    return differences


def backfill_missing_project_risks(*, using: str = "default", batch_size: int = 200) -> int:
    """Populate stored risk summaries for existing projects missing this data.

    The helper is intended for upgrade paths where :class:`~ghostwriter.rolodex.models.Project`
    instances already contain workbook data but were saved before ``Project.risks`` was
    introduced. Projects that already have risk information recorded are left untouched.

    Parameters
    ----------
    using
        Database alias to operate against.
    batch_size
        Chunk size to use when iterating through projects.

    Returns
    -------
    int
        The number of projects whose risks were backfilled.
    """

    Project = django_apps.get_model("rolodex", "Project")

    queryset = (
        Project.objects.using(using)
        .exclude(workbook_data__isnull=True)
        .exclude(workbook_data={})
        .filter(Q(risks__isnull=True) | Q(risks={}))
    )

    updated = 0
    for project in queryset.iterator(chunk_size=batch_size):
        summary = build_project_risk_summary(getattr(project, "workbook_data", {}))
        if not summary:
            continue
        Project.objects.using(using).filter(pk=project.pk).update(risks=summary)
        updated += 1

    return updated
