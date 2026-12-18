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
# The scan marks a potential (unconfirmed) result on a system with "(P)".
_POTENTIAL_MARK_RE = re.compile(r"\s*\(p\)$")


# Where a firewall finding came from decides its scoping option. The Nipper
# parser records the audit on each finding (its ``Type``): the vulnerability
# audit is the OS review, the security audit the configuration review, and
# filter-rule and complexity findings the rule review.
FIREWALL_TYPE_OPTIONS: Dict[str, str] = {
    "vuln": "os",
    "config": "configuration",
    "rule": "rules",
    "complexity": "rules",
}

# The same for wireless, by the issue the workbook raises. Only the test of
# whether an open network reaches the internal network is the segmentation
# test; the rest come from the walk-through.
WIRELESS_ISSUE_OPTIONS: Dict[str, str] = {
    "psk's in use on wireless networks": "walkthru",
    "potentially rogue access points": "walkthru",
    "wep in use on wireless networks": "walkthru",
    "802.1x authentication not implemented for wireless networks": "walkthru",
    "weak psk's in use": "walkthru",
    "open wireless network connected to the internal network": "segmentation",
}

# What ``option`` holds for a finding that belongs to an area as a whole, such
# as an answer to the firewall questions. It is in scope while its area is.
AREA_LEVEL_OPTION = "selected"

AFFECTED_UNKNOWN_LABEL = "Not recorded"


def empty_express_findings() -> Dict[str, Any]:
    return {"top": [], "by_area": {}, "unclassified": 0, "identifiers_omitted": 0}


def _key(value: Any) -> str:
    return _WHITESPACE_RE.sub(" ", str(value or "")).strip().lower()


def _issue_key(value: Any) -> str:
    """``_key`` with typographic apostrophes folded, for matching CAP issue names."""

    return _key(value).replace("\u2019", "'").replace("\u2018", "'")


def row_scope(row: Dict[str, Any]) -> Optional[Tuple[str, str]]:
    """Return the scoping (area, option) a CAP row belongs to, or ``None`` if it cannot be told.

    A row that already says (a vulnerability row, by its scan) is taken at
    its word. A firewall or wireless row is placed by where it came from, not
    by its section, so a finding from an activity that is out of scope is
    not reported because another option of the same area is in. A row whose
    origin is not recorded is not placed at all.
    """

    scope = row.get("scope")
    if isinstance(scope, tuple) and len(scope) == 2:
        return scope
    section = row.get("section") or ""
    if section == "firewall":
        source = _key(row.get("source_type"))
        if source == "questionnaire":
            return ("firewall", AREA_LEVEL_OPTION)
        option = FIREWALL_TYPE_OPTIONS.get(source)
        return ("firewall", option) if option else None
    if section == "wireless":
        option = WIRELESS_ISSUE_OPTIONS.get(_issue_key(row.get("issue")))
        return ("wireless", option) if option else None
    if section == "nexpose":
        return None
    return CAP_SECTION_SCOPE.get(section)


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


def _scan_systems(metrics: Dict[str, Any]) -> Optional[Dict[str, Dict[str, Any]]]:
    """What one scan recorded for each vulnerability title, or ``None`` if it kept nothing.

    Each value holds ``systems``, the systems the scan found the title on;
    ``ids``, those systems again under each scanner identifier that shares
    the title (empty for a scan stored before identifiers were kept);
    ``details``, each identifier's own severity and fix where the scan kept
    them; and ``omitted``, how many identifiers were past the bound the scan
    keeps one by one, with their worst severity.
    """

    cap_systems = metrics.get("cap_systems")
    if not isinstance(cap_systems, list):
        return None
    recorded: Dict[str, Dict[str, Any]] = {}
    for entry in cap_systems:
        if not isinstance(entry, dict) or not isinstance(entry.get("systems"), list):
            continue
        title = _key(entry.get("key") or entry.get("title"))
        if not title:
            continue
        slot = recorded.setdefault(
            title, {"systems": [], "ids": {}, "details": {}, "omitted": 0, "omitted_severity": None}
        )
        slot["systems"].extend(str(name) for name in entry["systems"] if name)
        ids = entry.get("ids")
        if isinstance(ids, dict):
            for vulnerability_id, names in ids.items():
                if isinstance(names, list):
                    slot["ids"].setdefault(str(vulnerability_id), []).extend(str(name) for name in names if name)
        details = entry.get("id_details")
        if isinstance(details, dict):
            for vulnerability_id, detail in details.items():
                if isinstance(detail, dict):
                    slot["details"][str(vulnerability_id)] = detail
        omitted = entry.get("ids_omitted")
        if isinstance(omitted, dict):
            try:
                slot["omitted"] += max(int(omitted.get("count") or 0), 0)
            except (TypeError, ValueError):
                pass
            severity = coerce_score(omitted.get("severity"))
            if severity is not None and (slot["omitted_severity"] is None or severity > slot["omitted_severity"]):
                slot["omitted_severity"] = severity
    return recorded


def _asset_key(label: Any) -> str:
    """One system, however a finding wrote it: without the mark for a potential result."""

    return _POTENTIAL_MARK_RE.sub("", _key(label))


def _scan_title_rows(
    title: str,
    entries: List[Dict[str, Any]],
    recorded: Optional[Dict[str, Any]],
    scope: Tuple[str, str],
    distilled: bool,
) -> List[Dict[str, Any]]:
    """The rows one scan gives for one vulnerability title.

    ``entries`` are the scan's records for the title, one for each severity
    it was seen at. A scan that kept no identifier gives one row for each,
    with the systems it found the title on. One that kept identifiers gives
    a row for each identifier, with only what is recorded for that
    identifier: its own systems, and its own severity and fix where they
    were kept. An identifier with no systems recorded says so, and is given
    neither the title's whole list nor another identifier's. Systems that
    belong to no identifier that was kept get a row of their own, without one.

    A fix is carried only by the identifier it was recorded for. A record
    for the title holds the fix of whichever finding was read first, which
    with several identifiers under one title is one of them and not the
    others. So an identifier whose own details say it has no fix keeps none,
    one with no details takes the title record's fix only when that record
    can only be its own (it names that identifier alone, and no finding
    without an identifier can have been read into it), and the row for
    identifiers past the bound, whose fixes were not kept, has none. A fix that is not known is left empty, never
    filled in from the title.

    ``reviewed_action`` on a row says whether a reviewed one-line action
    filed under the title may stand for it. That holds while the title is
    one thing to fix: a single identifier, or several whose recorded fixes
    are the same. It does not when they differ or are not all known.

    Distilled into actions, a row is named for its fix and carries no
    identifier, so that every vulnerability one action corrects counts
    toward it. A row whose fix is not known stays under its title and counts
    toward no action.
    """

    def row(entry_like, vulnerability_id, systems, known, reviewed=True, **extra):
        action = str(entry_like.get("remediation") or "").strip()
        issue = f"Action needed: {action}" if distilled and action else title
        return dict(
            {
                "section": "nexpose",
                "scope": scope,
                "score": entry_like.get("severity"),
                "numeric_score": coerce_score(entry_like.get("severity")),
                "issue": issue,
                "title": title,
                "recommendation": action,
                "reviewed_action": reviewed,
                "vulnerability_id": "" if distilled else vulnerability_id,
                "source_ids": [vulnerability_id] if vulnerability_id else [],
                "systems": list(systems),
                "systems_known": known,
                "system": ", ".join(systems),
            },
            **extra,
        )

    by_id = recorded["ids"] if recorded else {}
    details = recorded["details"] if recorded else {}
    omitted = recorded["omitted"] if recorded else 0
    title_systems = list(recorded["systems"]) if recorded else []

    # Every identifier known for the title, each under the record that names it.
    named: List[Tuple[str, Optional[Dict[str, Any]]]] = []
    seen: set = set()
    for entry in entries:
        for value in entry.get("ids") or []:
            vulnerability_id = str(value or "")
            if vulnerability_id and vulnerability_id not in seen:
                seen.add(vulnerability_id)
                named.append((vulnerability_id, entry))
    for vulnerability_id in by_id:
        if vulnerability_id not in seen:
            seen.add(vulnerability_id)
            # Systems are recorded for it, and no record of the title names it.
            named.append((vulnerability_id, None))

    if not named:
        # Stored before identifiers were kept: the title is all there is.
        return [row(entry, "", title_systems, recorded is not None) for entry in entries]

    if len(named) == 1 and not omitted:
        vulnerability_id, entry = named[0]
        own = by_id.get(vulnerability_id)
        if entry is not None and vulnerability_id not in details and (
            own is None or {_asset_key(name) for name in own} == {_asset_key(name) for name in title_systems}
        ):
            # The title's only identifier, with nothing recorded apart from
            # it: every record of the title is this identifier.
            return [row(item, vulnerability_id, title_systems, recorded is not None) for item in entries]

    worst_entry = max(entries, key=lambda item: coerce_score(item.get("severity")) or 0.0)
    covered = {_asset_key(name) for vulnerability_id, _entry in named for name in by_id.get(vulnerability_id) or []}
    # Systems found with the title under no identifier that was kept, and the
    # records of the title that name no identifier.
    rest = [name for name in title_systems if _asset_key(name) not in covered]
    unnamed = [item for item in entries if not item.get("ids")]
    # An identifier named by the scan with no systems recorded for it: the
    # systems left over may be its own, so they say nothing about the rest.
    unmapped = any(by_id.get(vulnerability_id) is None for vulnerability_id, _entry in named)
    # Whether a finding without an identifier may share a record that names one.
    shared_with_unnamed = bool(rest) and not unmapped and not unnamed

    # What is recorded for each identifier itself. ``None`` for a fix that
    # cannot be told: the only record of it is shared with another identifier.
    described: List[Tuple[str, Dict[str, Any], Optional[str]]] = []
    for vulnerability_id, entry in named:
        detail = details.get(vulnerability_id)
        detail = detail if isinstance(detail, dict) else {}
        severity = detail.get("severity", (entry or worst_entry).get("severity"))
        fix: Optional[str] = None
        if "remediation" in detail:
            # Its own, as recorded. An empty one is the scan saying it has none.
            fix = str(detail.get("remediation") or "").strip()
        elif (
            entry is not None
            and [str(value) for value in entry.get("ids") or [] if value] == [vulnerability_id]
            and not shared_with_unnamed
        ):
            # No details of its own (a scan stored before they were kept):
            # the title record that names it alone is its record, unless
            # findings without an identifier may have been read into it too.
            fix = str(entry.get("remediation") or "").strip()
        described.append((vulnerability_id, {"severity": severity, "remediation": fix or ""}, fix))

    fixes = {fix for _vulnerability_id, _record, fix in described}
    # One title, one thing to fix: every identifier's fix is known and the same.
    uniform = not omitted and None not in fixes and len(fixes) == 1

    rows: List[Dict[str, Any]] = []
    for vulnerability_id, record, _fix in described:
        own = by_id.get(vulnerability_id)
        if own is None:
            # Named by the scan, with no systems recorded for it.
            rows.append(row(record, vulnerability_id, [], False, reviewed=uniform))
            continue
        rows.append(row(record, vulnerability_id, own, True, reviewed=uniform))

    if (rest and not unmapped) or omitted:
        # Reported for the title, never handed to an identifier. With
        # identifiers past the bound, these are a floor, not the count.
        worst = max(unnamed or entries, key=lambda item: coerce_score(item.get("severity")) or 0.0)
        record = {"severity": worst.get("severity"), "remediation": ""}
        reviewed = False
        if omitted:
            # Which fix the identifiers past the bound need was not kept, so
            # the row has none and counts toward no action: not a kept
            # identifier's, and not one filed under the title.
            if recorded and recorded.get("omitted_severity") is not None:
                record["severity"] = recorded["omitted_severity"]
        elif unnamed:
            # A record of the title that names no identifier describes
            # findings that had none, which is what these systems are.
            record["remediation"] = str(worst.get("remediation") or "").strip()
            reviewed = uniform and fixes == {record["remediation"]}
        rows.append(row(record, "", rest, not omitted, reviewed=reviewed, identifiers_omitted=omitted))
    return rows


def nexpose_scan_rows(
    artifacts: Any, cap_rows: List[Dict[str, Any]], *, distilled: bool = False
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Return the vulnerability rows scan by scan, and the CAP rows no scan accounts for.

    The CAP merges the external, internal and IoT scans into one entry for
    each vulnerability, so it cannot say which scan a finding or a system
    came from. Each scan's own metrics can: they hold its vulnerabilities,
    the systems it found each on and the scanner's identifiers. A row built
    here carries ``scope``, the (area, option) of its scan, and only what
    that scan recorded. Where a scan kept no systems for a vulnerability the
    row says so (``systems_known`` is false): they are not borrowed from the
    CAP, which may hold another scan's.

    Two identifiers that share a title in one scan give two rows, each with
    its own systems, severity and fix (see ``_scan_title_rows``): a fix that
    was not recorded for an identifier is left empty, not taken from another
    that shares its title. When the CAP is distilled into actions the rows
    carry no identifier, so one action is one finding however many
    vulnerabilities it corrects, and a row whose fix is not known stays
    under its title.

    ``cap_rows`` are the CAP's vulnerability rows. One is returned in the
    second list when no stored scan reports its title, which is how a CAP
    saved before scans kept this detail shows up. Nothing here says which
    scan such a row came from.
    """

    rows: List[Dict[str, Any]] = []
    title_scopes = _nexpose_title_scopes(artifacts)
    if isinstance(artifacts, dict):
        for metrics_key, scope in NEXPOSE_SCAN_SCOPE:
            metrics = artifacts.get(metrics_key)
            if not isinstance(metrics, dict) or not isinstance(metrics.get("unique_issues"), list):
                continue
            scan_systems = _scan_systems(metrics)
            by_title: Dict[str, List[Dict[str, Any]]] = {}
            titles: Dict[str, str] = {}
            for entry in metrics["unique_issues"]:
                if not isinstance(entry, dict):
                    continue
                title = str(entry.get("issue") or "").strip()
                title_key = _key(title)
                if not title_key:
                    continue
                by_title.setdefault(title_key, []).append(entry)
                titles.setdefault(title_key, title)
            for title_key, entries in by_title.items():
                rows.extend(
                    _scan_title_rows(
                        titles[title_key], entries, (scan_systems or {}).get(title_key), scope, distilled
                    )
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
    purpose. A finding is reported only while its own option is ticked, so
    results from an activity that is not in scope stay out even when another
    option of the same area is in. A finding that belongs to the area as a
    whole needs only the area.
    """

    category = scoping.get(finding["area"])
    if not isinstance(category, dict) or not category.get("selected"):
        return False
    if finding["option"] == AREA_LEVEL_OPTION:
        return True
    return bool(category.get(finding["option"]))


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

    ``action`` is the reviewed one-line action for the issue where there is
    one and the row allows it (see ``_scan_title_rows``), otherwise the
    finding's own recommendation, shortened. It is empty when neither is
    known. It is never another finding's.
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
        scope = row_scope(row)
        if scope is None and section == "nexpose" and _key(row.get("title")) in title_scopes:
            # A caller that already knows which scan a title belongs to.
            scope = _first_scope(title_scopes[_key(row.get("title"))])
        if scope is None:
            # Where the row came from is not known: it is not placed.
            continue
        area, option = scope
        vulnerability_id = str(row.get("vulnerability_id") or "")

        group_key = (area, option, _key(issue), vulnerability_id)
        finding = grouped.get(group_key)
        if finding is None:
            finding = {
                "issue": issue,
                "area": area,
                "option": option,
                "section": section,
                "score": None,
                "systems": set(),
                "unknown": False,
                "vulnerability_id": vulnerability_id,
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
        # One system counts once, however each finding wrote it.
        finding["systems"].update(_asset_key(name) for name in systems)
        if not systems or row.get("systems_known") is False:
            # A row that names no system, or a scan stored without them.
            finding["unknown"] = True
        # A reviewed action is looked up by title. A row whose title covers
        # identifiers with different or unknown fixes gives no key: an action
        # filed under the title is not known to be this row's.
        if row.get("reviewed_action", True):
            for text in (row.get("title"), issue):
                lookup_key = _key(text)
                if lookup_key and lookup_key not in finding["lookup_keys"]:
                    finding["lookup_keys"].append(lookup_key)

    findings: List[Dict[str, Any]] = []
    for finding in grouped.values():
        # ``affected`` counts the systems that are named. When some are not
        # recorded the count is a floor, and with none named there is no
        # count at all: it is never made up.
        named = len(finding["systems"])
        affected_known = named > 0 and not finding["unknown"]
        affected: Optional[int] = named if named else None
        if affected_known:
            affected_label = str(named)
        elif named:
            affected_label = f"At least {named}"
        else:
            affected_label = AFFECTED_UNKNOWN_LABEL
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
                "affected_known": affected_known,
                "affected_label": affected_label,
                "vulnerability_id": finding["vulnerability_id"],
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
            -(item["affected"] or 0),
            item["issue"].lower(),
            item["vulnerability_id"],
        )
    )
    return findings


def _public(finding: Dict[str, Any]) -> Dict[str, Any]:
    return {key: value for key, value in finding.items() if not key.startswith("_")}


def build_express_findings(project) -> Dict[str, Any]:
    """Return ``{"top": [...], "by_area": {area: [...]}, "unclassified": n, ...}`` for an Express project.

    ``unclassified`` counts the CAP rows left out because nothing stored says
    which scan or activity they came from. ``identifiers_omitted`` counts the
    scanner identifiers, in the scans in scope, that were past the number a
    scan keeps one by one for a title: their systems are reported under the
    title, as a floor, rather than each under its own identifier. Empty on a
    Comprehensive or a legacy project, which get the CAP instead.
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

    # A CAP entry no stored scan reports. Which scan it came from is not
    # recorded, and the scans in scope today do not say: it is counted in
    # ``unclassified`` and left out, whatever is in scope.
    unclassified = len(unplaced)

    # Every other row is placed by where it came from. One whose origin is
    # not recorded (a firewall finding with no audit, say) is counted too.
    placed: List[Dict[str, Any]] = []
    for row in rows:
        scope = row_scope(row)
        if scope is None:
            if (row.get("section") or "") in ("firewall", "wireless") and str(row.get("issue") or "").strip():
                unclassified += 1
            continue
        placed.append(dict(row, scope=scope))
    rows = placed

    ranked = rank_express_rows(
        rows,
        area_totals=_area_totals(getattr(project, "workbook_data", None)),
        short_actions=_short_action_lookup() if rows else {},
    )
    ranked = [
        finding
        for finding in ranked
        if finding["area"] in areas
        and finding_in_scope(scoping, finding)
    ]

    by_area: Dict[str, List[Dict[str, Any]]] = {area: [] for area in areas}
    for finding in ranked:
        bucket = by_area[finding["area"]]
        if len(bucket) < EXPRESS_AREA_LIMIT:
            bucket.append(_public(finding))
    identifiers_omitted = sum(
        int(row.get("identifiers_omitted") or 0)
        for row in rows
        if row["scope"][0] in areas and finding_in_scope(scoping, {"area": row["scope"][0], "option": row["scope"][1]})
    )
    return {
        "top": [_public(finding) for finding in ranked[:EXPRESS_TOP_LIMIT]],
        "by_area": by_area,
        "unclassified": unclassified,
        "identifiers_omitted": identifiers_omitted,
    }
