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
    coerce_score,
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


# A CAP section whose findings can come from more than one scoping option:
# the section is reported while any of them is in scope.
SECTION_OPTIONS: Dict[str, Tuple[str, ...]] = {
    "firewall": ("os", "configuration", "rules"),
    "wireless": ("walkthru", "segmentation"),
}


def empty_express_findings() -> Dict[str, Any]:
    return {"top": [], "by_area": {}, "unclassified": 0}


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


def _nexpose_title_scopes(artifacts: Any) -> Dict[str, List[Tuple[str, str]]]:
    """Map each scanned vulnerability title to every scan that reported it."""

    scopes: Dict[str, List[Tuple[str, str]]] = {}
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
            if title and scope not in scopes.setdefault(title, []):
                scopes[title].append(scope)
    return scopes


def _scan_systems(metrics: Dict[str, Any]) -> Optional[Dict[str, List[str]]]:
    """The systems one scan found each vulnerability on, or ``None`` if it kept none."""

    cap_systems = metrics.get("cap_systems")
    if not isinstance(cap_systems, list):
        return None
    systems: Dict[str, List[str]] = {}
    for entry in cap_systems:
        if not isinstance(entry, dict) or not isinstance(entry.get("systems"), list):
            continue
        title = _key(entry.get("key") or entry.get("title"))
        if title:
            systems.setdefault(title, []).extend(str(name) for name in entry["systems"] if name)
    return systems


def nexpose_scan_rows(
    artifacts: Any, cap_rows: List[Dict[str, Any]], *, distilled: bool = False
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Return the vulnerability rows scan by scan, and the CAP rows no scan accounts for.

    The CAP merges the external, internal and IoT scans into one entry for
    each vulnerability, so it cannot say which scan a finding or a system
    came from. Each scan's own metrics can: they hold its vulnerabilities and
    the systems it found each on. A row built here carries ``scope``, the
    (area, option) of its scan, and only that scan's systems.

    ``cap_rows`` are the CAP's vulnerability rows. One is returned in the
    second list when no stored scan reports its title, which is how a CAP
    saved before scans kept this detail shows up.
    """

    rows: List[Dict[str, Any]] = []
    title_scopes = _nexpose_title_scopes(artifacts)
    cap_by_title = {_key(row.get("title")): row for row in cap_rows}
    if isinstance(artifacts, dict):
        for metrics_key, scope in NEXPOSE_SCAN_SCOPE:
            metrics = artifacts.get(metrics_key)
            if not isinstance(metrics, dict) or not isinstance(metrics.get("unique_issues"), list):
                continue
            scan_systems = _scan_systems(metrics)
            for entry in metrics["unique_issues"]:
                if not isinstance(entry, dict):
                    continue
                title = str(entry.get("issue") or "").strip()
                title_key = _key(title)
                if not title_key:
                    continue
                action = str(entry.get("remediation") or "").strip()
                if scan_systems is not None:
                    systems = scan_systems.get(title_key, [])
                elif len(title_scopes.get(title_key, [])) == 1 and title_key in cap_by_title:
                    # An older scan record with no systems of its own. The
                    # CAP's systems are this scan's when no other scan
                    # reported the vulnerability; otherwise they stay unknown.
                    systems = list(cap_by_title[title_key].get("systems") or [])
                else:
                    systems = []
                issue = f"Action needed: {action}" if distilled and action else title
                rows.append(
                    {
                        "section": "nexpose",
                        "scope": scope,
                        "score": entry.get("severity"),
                        "numeric_score": coerce_score(entry.get("severity")),
                        "system": ", ".join(systems),
                        "systems": systems,
                        "issue": issue,
                        "title": title,
                        "recommendation": action,
                    }
                )
    unplaced = [row for row in cap_rows if _key(row.get("title")) not in title_scopes]
    return rows, unplaced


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


def _project_scoping(project) -> Dict[str, Dict[str, bool]]:
    from ghostwriter.rolodex.models import normalize_project_scoping

    return normalize_project_scoping(getattr(project, "scoping", None))


def _in_scope_areas(project) -> List[str]:
    scoping = _project_scoping(project)
    config = project.get_scoping_configuration()
    return [area for area in config if scoping.get(area, {}).get("selected")]


def finding_in_scope(scoping: Dict[str, Dict[str, bool]], finding: Dict[str, Any]) -> bool:
    """Say whether a finding's own scoping option is ticked on the project.

    The project's scoping options are what a report is built from: they start
    as what the scope resolves to, and an analyst may tick or untick one on
    purpose. A finding is reported only while its option is ticked, so
    results left from an option that is no longer in scope stay out even when
    the rest of its area is in.
    """

    category = scoping.get(finding["area"])
    if not isinstance(category, dict) or not category.get("selected"):
        return False
    options = SECTION_OPTIONS.get(finding.get("section") or "", (finding["option"],))
    if finding["option"] not in options:
        options = (finding["option"],)
    return any(category.get(option) for option in options)


def _first_scope(value: Any) -> Tuple[str, str]:
    """A caller-supplied scope for a title: one (area, option), or a list of them."""

    if isinstance(value, tuple) and len(value) == 2 and isinstance(value[0], str):
        return value
    if isinstance(value, list) and value:
        return value[0]
    return NEXPOSE_DEFAULT_SCOPE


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
        if isinstance(row.get("scope"), tuple) and len(row["scope"]) == 2:
            # The row says which scan it came from.
            area, option = row["scope"]
        elif section == "nexpose":
            area, option = _first_scope(title_scopes.get(_key(row.get("title"))))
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
                "_section": finding["section"],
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

    scoping = _project_scoping(project)
    areas = _in_scope_areas(project)
    cap = getattr(project, "cap", None)
    cap_rows = collect_cap_rows(cap, include_unscored_text=True)
    nexpose_section = cap.get("nexpose") if isinstance(cap, dict) else None
    distilled = bool(nexpose_section.get("distilled")) if isinstance(nexpose_section, dict) else False

    # Vulnerabilities are read scan by scan, so each is reported under the
    # area its scan belongs to, with that scan's systems.
    rows = [row for row in cap_rows if row.get("section") != "nexpose"]
    scan_rows, unplaced = nexpose_scan_rows(
        getattr(project, "data_artifacts", None),
        [row for row in cap_rows if row.get("section") == "nexpose"],
        distilled=distilled,
    )
    rows.extend(scan_rows)

    # A CAP entry no stored scan reports. It belongs to the one vulnerability
    # scan in scope when there is only one; with more, its scan is not known
    # and it is counted in ``unclassified`` instead of being guessed.
    unclassified = 0
    scans_in_scope = [
        scope
        for _metrics_key, scope in NEXPOSE_SCAN_SCOPE
        if finding_in_scope(scoping, {"area": scope[0], "option": scope[1], "section": "nexpose"})
    ]
    for row in unplaced:
        if len(scans_in_scope) == 1:
            rows.append(dict(row, scope=scans_in_scope[0]))
        elif scans_in_scope:
            unclassified += 1

    ranked = rank_express_rows(
        rows,
        area_totals=_area_totals(getattr(project, "workbook_data", None)),
        short_actions=_short_action_lookup() if rows else {},
    )
    ranked = [
        finding
        for finding in ranked
        if finding["area"] in areas
        and finding_in_scope(scoping, dict(finding, section=finding["_section"]))
    ]

    by_area: Dict[str, List[Dict[str, Any]]] = {area: [] for area in areas}
    for finding in ranked:
        bucket = by_area[finding["area"]]
        if len(bucket) < EXPRESS_AREA_LIMIT:
            bucket.append(_public(finding))
    return {
        "top": [_public(finding) for finding in ranked[:EXPRESS_TOP_LIMIT]],
        "by_area": by_area,
        "unclassified": unclassified,
    }
