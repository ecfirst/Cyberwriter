"""Project-level values the report template reads for the Profile, Depth and Size model.

The keys are those of section 5.8 of ``Cyberwriter_CA_Model_Spec.md``. They are
named once, here. Every key is present on every project: a legacy (tier)
project gets false or empty values, so one template serves both.
"""

# Standard Libraries
from typing import Any, Dict, List, Optional

# Ghostwriter Libraries
from ghostwriter.rolodex import ca_scope as ca_scope_rules
from ghostwriter.rolodex.numbers import whole_number
from ghostwriter.rolodex.express_findings import (
    build_express_findings,
    empty_express_findings,
)

KEY_DEPTH = "ca_depth"
KEY_BAND = "ca_band"
KEY_PROFILE_LABEL = "ca_profile_label"
KEY_IS_EXPRESS = "ca_is_express"
KEY_USERS = "ca_users"
KEY_ENGAGEMENT_NAME = "ca_engagement_name"
KEY_ENGAGEMENT_NAME_ARTICLE = "ca_engagement_name_article"
KEY_EXPRESS_STATEMENT = "ca_express_statement"
KEY_PRIOR_WAS_TIER = "ca_prior_was_tier"
KEY_NOT_PERFORMED = "not_performed"
KEY_EXCLUDED_BY_AGREEMENT = "excluded_by_agreement"
KEY_CLOUD_NOT_ASSESSED = "cloud_not_assessed"
KEY_CIS_LEVELS = "cis_levels"
KEY_INTERNAL_COVERAGE = "internal_coverage"
KEY_BACKUP_EVIDENCE = "backup_evidence"
KEY_EXPRESS_FINDINGS = "express_findings"

CA_CONTEXT_KEYS = (
    KEY_DEPTH,
    KEY_BAND,
    KEY_PROFILE_LABEL,
    KEY_IS_EXPRESS,
    KEY_USERS,
    KEY_ENGAGEMENT_NAME,
    KEY_ENGAGEMENT_NAME_ARTICLE,
    KEY_EXPRESS_STATEMENT,
    KEY_PRIOR_WAS_TIER,
    KEY_NOT_PERFORMED,
    KEY_EXCLUDED_BY_AGREEMENT,
    KEY_CLOUD_NOT_ASSESSED,
    KEY_CIS_LEVELS,
    KEY_INTERNAL_COVERAGE,
    KEY_BACKUP_EVIDENCE,
    KEY_EXPRESS_FINDINGS,
)

CIS_LEVEL_ONE = "Level 1"
CIS_LEVEL_ONE_AND_TWO = "Levels 1 and 2"
BACKUP_SELF_REPORTED = ca_scope_rules.BACKUP_EVIDENCE_SELF_REPORTED
BACKUP_REVIEWED = ca_scope_rules.BACKUP_EVIDENCE_REVIEWED
BACKUP_NOT_ASSESSED = ca_scope_rules.BACKUP_EVIDENCE_NOT_ASSESSED


def empty_internal_coverage() -> Dict[str, Any]:
    """The shape of ``internal_coverage``. Its counts arrive with sample selection (7.2).

    ``ad_comparison`` holds the counts of the Nexpose and Active Directory
    comparison files, and ``ad_comparison_text`` the sentence for the
    coverage statement (CA collection additions spec C.4); empty with no file.
    ``full_scan`` and ``full_scan_text`` do the same for a Comprehensive's
    build selection (Part E).
    """

    return {
        "hosts_discovered": None,
        "hosts_scanned": None,
        "selection": "",
        "exclusions": [],
        "ad_comparison": None,
        "ad_comparison_text": "",
        "full_scan": None,
        "full_scan_text": "",
    }


def empty_ca_report_context() -> Dict[str, Any]:
    return {
        KEY_DEPTH: "",
        KEY_BAND: "",
        KEY_PROFILE_LABEL: "",
        KEY_IS_EXPRESS: False,
        KEY_USERS: None,
        KEY_ENGAGEMENT_NAME: "",
        KEY_ENGAGEMENT_NAME_ARTICLE: "",
        KEY_EXPRESS_STATEMENT: "",
        KEY_PRIOR_WAS_TIER: False,
        KEY_NOT_PERFORMED: [],
        KEY_EXCLUDED_BY_AGREEMENT: [],
        KEY_CLOUD_NOT_ASSESSED: [],
        KEY_CIS_LEVELS: [],
        KEY_INTERNAL_COVERAGE: empty_internal_coverage(),
        KEY_BACKUP_EVIDENCE: "",
        KEY_EXPRESS_FINDINGS: empty_express_findings(),
    }


def prior_project_was_tier(project) -> bool:
    """True when the client's most recent earlier assessment was sold as a tier."""

    from ghostwriter.rolodex.models import Project

    client_id = getattr(project, "client_id", None)
    if not client_id:
        return False
    # Only the type and the scope record are read. The evidence and results
    # each earlier project holds can be tens of megabytes, so they are left in
    # the database: a report for one project does not pay for the others.
    earlier = (
        Project.objects.filter(client_id=client_id)
        .select_related("project_type")
        .defer("data_artifacts", "workbook_data", "cap", "data_responses", "risks", "ai_review", "bloodhound_results")
    )
    if getattr(project, "pk", None):
        earlier = earlier.exclude(pk=project.pk)
    start_date = getattr(project, "start_date", None)
    if start_date:
        earlier = earlier.filter(start_date__lte=start_date)
    ca_name = ca_scope_rules.CA_PROJECT_TYPE_NAME.lower()
    for candidate in earlier.order_by("-start_date", "-pk"):
        type_name = str(getattr(candidate.project_type, "project_type", "") or "").strip().lower()
        if type_name in ca_scope_rules.LEGACY_TIER_TYPE_NAMES:
            return True
        if type_name == ca_name:
            # A project of the new type that still has no scope was a tier project.
            return not candidate.is_ca_model
    return False


def _text_list(value: Any) -> List[str]:
    if not isinstance(value, (list, tuple)):
        return []
    return [str(item) for item in value if item not in (None, "")]


def _sample_coverage(project, selection: str) -> Dict[str, Any]:
    """Return the coverage counts the sample selection upload (7.2) gives, added up across sites.

    On a sampled scan the hosts scanned are the hosts selected. A count no
    site's files give stays empty.
    """

    workbook = project.workbook_data if isinstance(project.workbook_data, dict) else {}
    area = workbook.get("internal_nexpose")
    sample = area.get("sample") if isinstance(area, dict) else None
    sites = sample.get("sites") if isinstance(sample, dict) else None
    if not isinstance(sites, list) or not sites:
        return {}

    def _total(key: str) -> Optional[int]:
        # The card's own total where it has one: it is empty while any site
        # lacks the figure, so part of the estate is never given as all of it.
        if key in sample:
            value = sample.get(key)
            return value if isinstance(value, int) and not isinstance(value, bool) else None
        values = [
            site.get(key)
            for site in sites
            if isinstance(site, dict) and isinstance(site.get(key), int) and not isinstance(site.get(key), bool)
        ]
        return sum(values) if values else None

    exclusions: List[Dict[str, str]] = []
    for site in sites:
        rows = site.get("exclusions") if isinstance(site, dict) else None
        for row in rows if isinstance(rows, list) else []:
            if isinstance(row, dict) and row.get("host"):
                exclusions.append({"host": str(row.get("host")), "reason": str(row.get("reason") or "")})

    coverage: Dict[str, Any] = {"hosts_discovered": _total("hosts_discovered"), "exclusions": exclusions}
    if selection == "sample":
        coverage["hosts_scanned"] = _total("hosts_selected")
    return coverage


def _plural(count: int, word: str, plural: str = "") -> str:
    return f"{count} {word if count == 1 else (plural or word + 's')}"


def ad_comparison_sentence(counts: Dict[str, Any]) -> str:
    """The coverage statement's sentence on discovery against Active Directory."""

    matched, missed, windows = counts["matched"], counts["ad_only_active"], counts["nexpose_only_windows"]
    active = matched + missed
    if active:
        first = (
            f"Discovery found {matched} of the {_plural(active, 'active computer')} in Active Directory, "
            f"and did not find {missed}."
        )
    else:
        first = "Active Directory listed no active computers to compare with discovery."
    if windows == 0:
        second = "Every Windows host discovery found is in Active Directory."
    elif windows == 1:
        second = "Of the Windows hosts discovery found, one is not in Active Directory."
    else:
        second = f"Of the Windows hosts discovery found, {windows} are not in Active Directory."
    return f"{first} {second}"


def collection_area(project, collection: Any = None) -> Dict[str, Any]:
    """The Internal Nexpose values a report reads, as ``report_scope`` works them out (review CW-CC-06-R2).

    ``collection``: the report's workbook values, already worked out by
    ``report_scope.report_workbook`` (the serializer's); without it they are
    worked out here, the same way. One projection for the workbook values
    and the coverage keys: by the scope and the rules of now, from the files
    as they are stored, never a count a rebuild stored. What cannot be read
    is empty there, with a warning, and so it is here.
    """

    if collection is None:
        from ghostwriter.rolodex.scoring import report_scope

        collection = report_scope.report_workbook(project, project.workbook_data)
    area = collection.get("internal_nexpose") if isinstance(collection, dict) else None
    return area if isinstance(area, dict) else {}


def _ad_comparison_coverage(area: Dict[str, Any]) -> Dict[str, Any]:
    """Return the comparison counts and sentence, while Active Directory is in scope and a file is held.

    The caller asks only while the internal scan is in scope. ``area`` is
    the report's projection (:func:`collection_area`): by the rules and the
    scope of now, never what a rebuild stored (review CW-CC-06-R1).

    Only the counts: the files' rows are the analyst's, and are not listed in the report.
    """

    stored = area.get("ad_comparison")
    if not isinstance(stored, dict) or not stored.get("sites"):
        return {}
    keys = ("matched", "ad_only_active", "nexpose_only_windows", "no_name")
    counts: Dict[str, Any] = {key: whole_number(stored.get(key)) for key in keys}
    if any(value is None for value in counts.values()):
        return {}
    share = stored.get("ad_only_active_pct")
    counts["ad_only_active_pct"] = share if isinstance(share, (int, float)) and not isinstance(share, bool) else None
    return {"ad_comparison": counts, "ad_comparison_text": ad_comparison_sentence(counts)}


FULL_SCAN_REPORT_KEYS = (
    "hosts_discovered",
    "servers_and_devices",
    "builds",
    "workstations_selected",
    "unassigned_selected",
    "reference_missing",
)


def full_scan_sentence(counts: Dict[str, Any]) -> str:
    """The coverage statement's sentence for a Comprehensive's selection, as the sampler words it."""

    discovered, servers = counts["hosts_discovered"], counts["servers_and_devices"]
    builds, chosen, unassigned = counts["builds"], counts["workstations_selected"], counts["unassigned_selected"]
    if servers == 1:
        servers_text = "1 server or infrastructure device was"
    else:
        servers_text = f"{servers} servers and infrastructure devices were"
    sentence = (
        f"Of the {_plural(discovered, 'host')} discovery identified, {servers_text} selected for credentialed "
        "scanning"
    )
    if builds:
        sentence += (
            f", and {_plural(chosen - unassigned, 'workstation')} across the "
            f"{_plural(builds, 'workstation build')} the client described"
        )
        if unassigned:
            sentence += f", with {unassigned} more from workstations that matched none of those builds"
        sentence += "."
    elif chosen:
        sentence += f", and {_plural(chosen, 'workstation')} that matched no build the client described."
    else:
        sentence += ". No workstations were selected."
    missing = counts["reference_missing"]
    if missing:
        sentence += f" Discovery did not find the reference machine of {_plural(missing, 'build')}."
    return sentence


def _full_selection_coverage(full_scan: Dict[str, Any]) -> Dict[str, Any]:
    """Return a Comprehensive's selection counts and sentence, once every figure is known.

    The caller takes the hosts discovered from the summary files on their
    own, for a full scan the sample gives no figure for.
    """

    stored = full_scan
    counts = {key: whole_number(stored.get(key)) for key in FULL_SCAN_REPORT_KEYS}
    coverage: Dict[str, Any] = {}
    if all(value is not None for value in counts.values()):
        coverage.update({"full_scan": counts, "full_scan_text": full_scan_sentence(counts)})
    return coverage


def _full_scan_hosts(project) -> Optional[int]:
    """Return the hosts a full scan covered: the access report's three counts, else the typed number.

    The same order the Internal Nexpose score uses. The access report counts
    only when all three of its counts are recorded; a count of none is no
    figure for a report.
    """

    workbook = project.workbook_data if isinstance(project.workbook_data, dict) else {}
    area = workbook.get("internal_nexpose")
    if not isinstance(area, dict):
        return None
    access = [whole_number(area.get(key)) for key in ("access_full", "access_limited", "access_failed")]
    if all(value is not None for value in access) and sum(access) > 0:
        return sum(access)
    typed = whole_number(area.get("hosts_scanned"))
    return typed if typed else None


def build_ca_report_context(
    project, *, workbook: Any = None, cap: Any = None, collection: Any = None
) -> Dict[str, Any]:
    """Return every 5.8 project-level key for ``project``.

    ``workbook`` and ``cap``: the copies the caller reads instead of the
    project's own, for the Express findings (``build_express_findings``).
    ``collection``: the report's workbook values as ``report_scope`` worked
    them out, which the coverage keys read (:func:`collection_area`).
    """

    context = empty_ca_report_context()
    context[KEY_PRIOR_WAS_TIER] = prior_project_was_tier(project)
    if not getattr(project, "is_ca_model", False):
        return context

    scope = project.ca_scope if isinstance(project.ca_scope, dict) else {}
    resolved = scope.get("resolved") if isinstance(scope.get("resolved"), dict) else {}
    option_flags = resolved.get("option_flags") if isinstance(resolved.get("option_flags"), dict) else {}
    is_express = project.ca_is_express

    context[KEY_DEPTH] = project.ca_depth or ""
    context[KEY_BAND] = project.ca_band or ""
    context[KEY_PROFILE_LABEL] = project.ca_profile_label or ""
    context[KEY_IS_EXPRESS] = is_express
    context[KEY_USERS] = project.ca_users
    context[KEY_ENGAGEMENT_NAME] = project.ca_engagement_name or ""
    context[KEY_ENGAGEMENT_NAME_ARTICLE] = project.ca_engagement_name_article or ""
    context[KEY_EXPRESS_STATEMENT] = ca_scope_rules.EXPRESS_STATEMENT if is_express else ""
    context[KEY_NOT_PERFORMED] = _text_list(resolved.get("not_performed")) if is_express else []
    context[KEY_CLOUD_NOT_ASSESSED] = _text_list(resolved.get("not_assessed"))

    excluded = resolved.get("excluded_by_agreement")
    if isinstance(excluded, list):
        context[KEY_EXCLUDED_BY_AGREEMENT] = [
            {"item": str(row.get("item") or ""), "reason": str(row.get("reason") or "")}
            for row in excluded
            if isinstance(row, dict) and row.get("item")
        ]

    level_two = set(_text_list(resolved.get("l2")))
    context[KEY_CIS_LEVELS] = [
        {
            "platform": platform,
            "benchmark": ca_scope_rules.platform_name(platform),
            "level": CIS_LEVEL_ONE_AND_TWO if platform in level_two else CIS_LEVEL_ONE,
        }
        for platform in _text_list(resolved.get("l1"))
    ]

    coverage = empty_internal_coverage()
    if project.ca_item_in_scope("int-sample") or project.ca_item_in_scope("int-full"):
        nexpose_flags = option_flags.get("internal.nexpose")
        if isinstance(nexpose_flags, dict):
            coverage["selection"] = str(nexpose_flags.get("selection") or "")
        coverage.update(_sample_coverage(project, coverage["selection"]))
        if coverage["selection"] == "full" and coverage.get("hosts_scanned") is None:
            coverage["hosts_scanned"] = _full_scan_hosts(project)
        # The build selection is the full scan's, at Comprehensive: a selection kept from a scope
        # that no longer applies (an Express, a sample) is not this assessment's (review CW-CC-03).
        # Its figures and the comparison's are the report projection's (review CW-CC-06-R2).
        area = collection_area(project, collection)
        if not is_express and coverage["selection"] == "full":
            full_scan = area.get("full_scan")
            full_scan = full_scan if isinstance(full_scan, dict) else {}
            coverage.update(_full_selection_coverage(full_scan))
            if coverage.get("hosts_discovered") is None:
                coverage["hosts_discovered"] = whole_number(full_scan.get("hosts_discovered"))
        # Discovery is the internal scan's: with the scan out of scope its comparison is not reported,
        # whatever is still stored (review CW-CC-03).
        coverage.update(_ad_comparison_coverage(area))
    context[KEY_INTERNAL_COVERAGE] = coverage

    # From the items in scope, not the depth: an adjustment can add the
    # evidence review to an Express or take it out of a Comprehensive.
    context[KEY_BACKUP_EVIDENCE] = ca_scope_rules.backup_evidence(_text_list(resolved.get("item_ids")))
    context[KEY_EXPRESS_FINDINGS] = build_express_findings(project, workbook=workbook, cap=cap)
    return context
