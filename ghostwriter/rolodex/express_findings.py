"""The findings summary an Express Cybersecurity Assessment reports in place of a CAP.

An Express does not get the Corrective Action Plan spreadsheet. Its report lists
the ten issues that matter most and up to three per assessment area, each with a
one-line action. The rows are read from ``Project.cap`` through the same
collection the spreadsheet uses, so an issue carries the same score in both.
"""

# Standard Libraries
import re
from typing import Any, Dict, List, Optional, Tuple

# Ghostwriter Libraries
from ghostwriter.modules.reportwriter.cap_rows import (
    CAP_SECTION_SCOPE,
    PRIORITY_HIGH,
    PRIORITY_MEDIUM,
    collect_cap_rows,
    determine_priority,
)

EXPRESS_TOP_LIMIT = 10
EXPRESS_AREA_LIMIT = 3
SHORT_ACTION_MAX_LENGTH = 140

RISK_HIGH = "High"
RISK_MEDIUM = "Medium"
RISK_LOW = "Low"

# Scan metrics in ``data_artifacts``, in the order a vulnerability title is
# looked for, with the scoping (area, option) each scan belongs to.
NEXPOSE_SCAN_SCOPE: Tuple[Tuple[str, Tuple[str, str]], ...] = (
    ("external_nexpose_metrics", ("external", "nexpose")),
    ("internal_nexpose_metrics", ("internal", "nexpose")),
    ("iot_iomt_nexpose_metrics", ("internal", "iot_iomt")),
)
NEXPOSE_DEFAULT_SCOPE = ("internal", "nexpose")

_SENTENCE_END_RE = re.compile(r"(?<=[.!?])\s")
_WHITESPACE_RE = re.compile(r"\s+")


def empty_express_findings() -> Dict[str, Any]:
    return {"top": [], "by_area": {}}


def _key(value: Any) -> str:
    return _WHITESPACE_RE.sub(" ", str(value or "")).strip().lower()


def shorten_action(text: Any, limit: int = SHORT_ACTION_MAX_LENGTH) -> str:
    """Return the first sentence of ``text``, cut at a word to ``limit`` characters."""

    cleaned = _WHITESPACE_RE.sub(" ", str(text or "")).strip()
    if not cleaned:
        return ""
    first = _SENTENCE_END_RE.split(cleaned, maxsplit=1)[0].strip()
    if len(first) <= limit:
        return first
    cut = first[: limit - 3]
    if " " in cut:
        cut = cut.rsplit(" ", 1)[0]
    return cut.rstrip(" ,;:-") + "..."


def _risk_label(section: str, score: Optional[float]) -> str:
    priority = determine_priority(section, score)
    if priority == PRIORITY_HIGH:
        return RISK_HIGH
    if priority == PRIORITY_MEDIUM:
        return RISK_MEDIUM
    return RISK_LOW


def _nexpose_title_scopes(artifacts: Any) -> Dict[str, Tuple[str, str]]:
    """Map each scanned vulnerability title to the first scan that reported it."""

    scopes: Dict[str, Tuple[str, str]] = {}
    if not isinstance(artifacts, dict):
        return scopes
    for metrics_key, scope in NEXPOSE_SCAN_SCOPE:
        metrics = artifacts.get(metrics_key)
        if not isinstance(metrics, dict):
            continue
        issues = metrics.get("unique_issues")
        if not isinstance(issues, list):
            continue
        for entry in issues:
            if not isinstance(entry, dict):
                continue
            title = _key(entry.get("issue"))
            if title:
                scopes.setdefault(title, scope)
    return scopes


def _area_totals(workbook_data: Any) -> Dict[str, float]:
    totals: Dict[str, float] = {}
    grades = workbook_data.get("external_internal_grades") if isinstance(workbook_data, dict) else None
    if not isinstance(grades, dict):
        return totals
    for area, values in grades.items():
        if not isinstance(values, dict):
            continue
        try:
            totals[area] = float(values.get("total"))
        except (TypeError, ValueError):
            continue
    return totals


def _short_action_lookup() -> Dict[Tuple[str, str], str]:
    """Return the reviewed one-line actions, keyed by (CAP section or "", issue text)."""

    from ghostwriter.rolodex.models import (
        DNSCapMapping,
        GeneralCapMapping,
        VulnerabilityMatrixEntry,
        WebIssueMatrixEntry,
    )

    lookup: Dict[Tuple[str, str], str] = {}
    sources = (
        ("", GeneralCapMapping, "issue_text"),
        ("dns", DNSCapMapping, "issue_text"),
        ("nexpose", VulnerabilityMatrixEntry, "vulnerability"),
        ("web", WebIssueMatrixEntry, "title"),
    )
    for section, model, field in sources:
        rows = model.objects.exclude(short_action="").values_list(field, "short_action")
        for issue_text, short_action in rows:
            action = (short_action or "").strip()
            if action:
                lookup[(section, _key(issue_text))] = action[:SHORT_ACTION_MAX_LENGTH]
    return lookup


def _in_scope_areas(project) -> List[str]:
    from ghostwriter.rolodex.models import normalize_project_scoping

    scoping = normalize_project_scoping(getattr(project, "scoping", None))
    config = project.get_scoping_configuration()
    return [area for area in config if scoping.get(area, {}).get("selected")]


def rank_express_rows(
    rows: List[Dict[str, Any]],
    *,
    title_scopes: Optional[Dict[str, Tuple[str, str]]] = None,
    area_totals: Optional[Dict[str, float]] = None,
    short_actions: Optional[Dict[Tuple[str, str], str]] = None,
) -> List[Dict[str, Any]]:
    """Group CAP rows into one finding per issue and return them, worst first.

    Order: score (highest first, unscored last), the area's total score
    (highest first), systems affected (most first), then issue text.
    """

    title_scopes = title_scopes or {}
    area_totals = area_totals or {}
    short_actions = short_actions or {}
    grouped: Dict[Tuple[str, str, str], Dict[str, Any]] = {}

    for row in rows:
        section = row.get("section") or ""
        issue = str(row.get("issue") or "").strip()
        if not issue:
            continue
        if section == "nexpose":
            area, option = title_scopes.get(_key(row.get("title")), NEXPOSE_DEFAULT_SCOPE)
        elif section in CAP_SECTION_SCOPE:
            area, option = CAP_SECTION_SCOPE[section]
        else:
            continue

        group_key = (area, option, _key(issue))
        finding = grouped.get(group_key)
        if finding is None:
            finding = {
                "issue": issue,
                "area": area,
                "option": option,
                "section": section,
                "score": None,
                "systems": set(),
                "unnamed": 0,
                "recommendation": "",
                "lookup_keys": [],
            }
            grouped[group_key] = finding

        score = row.get("numeric_score")
        recommendation = str(row.get("recommendation") or "").strip()
        is_worst = score is not None and (finding["score"] is None or score > finding["score"])
        if is_worst:
            finding["score"] = score
            finding["section"] = section
        if recommendation and (is_worst or not finding["recommendation"]):
            finding["recommendation"] = recommendation

        systems = [name for name in (row.get("systems") or []) if name]
        if systems:
            finding["systems"].update(_key(name) for name in systems)
        else:
            finding["unnamed"] += 1
        for text in (row.get("title"), issue):
            lookup_key = _key(text)
            if lookup_key and lookup_key not in finding["lookup_keys"]:
                finding["lookup_keys"].append(lookup_key)

    findings: List[Dict[str, Any]] = []
    for finding in grouped.values():
        # A row naming no system ("Various Systems") still counts as one.
        affected = len(finding["systems"]) or 1
        action = ""
        for lookup_key in finding["lookup_keys"]:
            action = short_actions.get((finding["section"], lookup_key)) or short_actions.get(("", lookup_key)) or ""
            if action:
                break
        if not action:
            action = shorten_action(finding["recommendation"])
        findings.append(
            {
                "issue": finding["issue"],
                "area": finding["area"],
                "option": finding["option"],
                "risk": _risk_label(finding["section"], finding["score"]),
                "affected": affected,
                "action": action[:SHORT_ACTION_MAX_LENGTH],
                "_score": finding["score"],
            }
        )

    findings.sort(
        key=lambda item: (
            item["_score"] is None,
            -(item["_score"] or 0.0),
            -area_totals.get(item["area"], 0.0),
            -item["affected"],
            item["issue"].lower(),
        )
    )
    return findings


def _public(finding: Dict[str, Any]) -> Dict[str, Any]:
    return {key: value for key, value in finding.items() if not key.startswith("_")}


def build_express_findings(project) -> Dict[str, Any]:
    """Return ``{"top": [...], "by_area": {area: [...]}}`` for an Express project.

    Empty on a Comprehensive or a legacy project, which get the CAP instead.
    """

    if not getattr(project, "ca_is_express", False):
        return empty_express_findings()

    areas = _in_scope_areas(project)
    rows = collect_cap_rows(getattr(project, "cap", None), include_unscored_text=True)
    ranked = rank_express_rows(
        rows,
        title_scopes=_nexpose_title_scopes(getattr(project, "data_artifacts", None)),
        area_totals=_area_totals(getattr(project, "workbook_data", None)),
        short_actions=_short_action_lookup() if rows else {},
    )
    ranked = [finding for finding in ranked if finding["area"] in areas]

    by_area: Dict[str, List[Dict[str, Any]]] = {area: [] for area in areas}
    for finding in ranked:
        bucket = by_area[finding["area"]]
        if len(bucket) < EXPRESS_AREA_LIMIT:
            bucket.append(_public(finding))
    return {
        "top": [_public(finding) for finding in ranked[:EXPRESS_TOP_LIMIT]],
        "by_area": by_area,
    }
