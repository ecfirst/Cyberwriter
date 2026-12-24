"""Sample selection, credentialed access and validation fields for Internal Nexpose.

Master spec sections 7.2 and 7.3, and the ``validated_*`` fields of 5.8.
Nothing here is scored: the option's score stays typed by the analyst.

The files come from ``nexpose_sampler.py`` (``nexpose_sampler_Spec.md``,
section 9) and ``nexpose_accessreport.py`` (``ScanAccess_Kit_Spec.md``,
section 8.3). Each is uploaded once per Nexpose site, as is the assessor's
validation file (``validation_results``, CA collection additions spec Part A).
"""

from __future__ import annotations

import ipaddress
import logging
import re
from typing import Any, Dict, List, Mapping, Optional, Tuple

from ghostwriter.rolodex.numbers import MAX_COUNT
from ghostwriter.rolodex.option_uploads import stored_upload, upload_present, upload_rows
from ghostwriter.rolodex.scoring import validation_results
from ghostwriter.rolodex.scoring.common import norm
from ghostwriter.rolodex.scoring.context import option_flag
from ghostwriter.rolodex.scoring.types import CellRule, OptionDefinition, UploadSpec

logger = logging.getLogger(__name__)

OPTION_ID = "internal.nexpose"
WORKBOOK_KEY = "internal_nexpose"

BUCKET_REQUIRED = "required"
BUCKET_RISK_FLAGGED = "risk_flagged"
BUCKET_RANDOM = "random"
BUCKETS = (BUCKET_REQUIRED, BUCKET_RISK_FLAGGED, BUCKET_RANDOM)
# The sampler's ``Bucket`` column, with case and spaces taken out.
_BUCKET_WORDS = {"required": BUCKET_REQUIRED, "risk-flagged": BUCKET_RISK_FLAGGED, "random": BUCKET_RANDOM}

# The share of scanned hosts with full access below which the card warns (decided 2026-12-10).
ACCESS_WARNING_PERCENT = 50
# The access report's ``AccessStatus`` column, with case and spaces taken out.
_ACCESS_KEYS = {
    "full": "access_full",
    "limited": "access_limited",
    "failed": "access_failed",
    "notassessed": "access_not_assessed",
}
# Rows of the access report whose status is none of the four. They are counted here and
# in none of the four counts.
ACCESS_UNREAD_KEY = "access_unread"

# Typed on the card while validation by hand is in scope (5.8). No tool writes them yet.
VALIDATED_COUNT_KEYS = validation_results.VALIDATED_COUNT_KEYS
VALIDATED_ROWS_KEY = validation_results.VALIDATED_ROWS_KEY

HOST_MAX = 120
REASON_MAX = 300
TYPE_MAX = 40
SEED_MAX = 120

SAMPLE_SELECTION = UploadSpec(
    key="sample_selection",
    label="Sample selection",
    artifact_key="internal_sample_selection",
    artifact_subkey="selection",
    required_headers=("IP", "Bucket"),
    file_hint="<site>_Sample-Selection.csv",
    scope="site",
    help_text="From nexpose_sampler.py. Needed when the internal scan covers a sample of hosts.",
    cell_rules={
        "IP": CellRule("text", required=True),
        "Bucket": CellRule("choice", ("Required", "Risk-flagged", "Random"), required=True),
    },
)
SAMPLE_SUMMARY = UploadSpec(
    key="sample_summary",
    label="Sample summary",
    artifact_key="internal_sample_selection",
    artifact_subkey="summary",
    file_hint="<site>_Sample-Summary.txt",
    fmt="text",
    scope="site",
    help_text="The selection log. Gives the hosts discovered, the hosts eligible and the engagement ID.",
)
SAMPLE_EXCLUSIONS = UploadSpec(
    key="sample_exclusions",
    label="Sample exclusions",
    artifact_key="internal_sample_selection",
    artifact_subkey="exclusions",
    required_headers=("Host", "Reason"),
    optional_headers=("Type",),
    file_hint="<site>_Sample-Exclusions.csv",
    scope="site",
    help_text="Only written when hosts were excluded from the draw.",
    # The sampler refuses an exclusion with no reason or with a type it does not know.
    cell_rules={
        "Host": CellRule("text", required=True),
        "Reason": CellRule("text", required=True),
        "Type": CellRule("choice", ("ClientExclusion", "ScopeExclusion", "AuthFailure", "Unreachable")),
    },
    free_text_headers=("Reason",),
)
# The assessor's ``<site>_Validation.csv``, one per Nexpose site (CA collection additions spec, Part A).
VALIDATION = validation_results.validation_spec("validation_results", "internal_validation", scope="site")

# Discovery's hosts against the computers in Active Directory, one ``<site>_Nexpose-AD-Diff.csv`` per
# Nexpose site (CA collection additions spec, Part C). It is the analyst's working evidence, so its rows
# are not sent to the client. Its control shows only while Active Directory is in scope.
AD_GROUPS: Tuple[str, ...] = (
    "Matched",
    "AD only, active",
    "AD only, stale",
    "Nexpose only, Windows",
    "Nexpose only, other",
    "No name",
)
AD_COMPARISON = UploadSpec(
    key="ad_comparison",
    label="Nexpose hosts against Active Directory",
    artifact_key="internal_ad_comparison",
    required_headers=("Name", "Group"),
    optional_headers=("IP", "OS", "ADEnabled", "ADLastLogon", "HostClass", "Note"),
    file_hint="<site>_Nexpose-AD-Diff.csv",
    scope="site",
    flag="ad_in_scope",
    client_export=False,
    help_text="Discovery's hosts compared with the computers in Active Directory (runbook 6.5).",
    cell_rules={"Group": CellRule("choice", AD_GROUPS, required=True)},
    free_text_headers=("Note",),
)
AD_COMPARISON_KEY = "ad_comparison"
# The groups counted, by the key each count is kept under. "AD only, stale" is reported by the AD
# audit, and "Nexpose only, other" is no question about the domain: both are stored and not counted.
AD_COUNTED_GROUPS: Tuple[Tuple[str, str], ...] = (
    ("matched", "Matched"),
    ("ad_only_active", "AD only, active"),
    ("nexpose_only_windows", "Nexpose only, Windows"),
    ("no_name", "No name"),
)
# Above this share of the active computers in Active Directory not found by discovery, the card warns
# that part of the network may not have been reached (spec section 9, accepted 2026-12-23).
AD_MISSED_PERCENT = 10

ACCESS_REPORT = UploadSpec(
    key="access_report",
    label="Credentialed access report",
    artifact_key="internal_access_report",
    required_headers=("IP", "AccessStatus"),
    optional_headers=("Hostname", "AuthMethod"),
    file_hint="<site>_Access-Report.csv",
    scope="site",
    help_text="From nexpose_accessreport.py, run after the credentialed scan.",
    cell_rules={
        "IP": CellRule("text", required=True),
        "AccessStatus": CellRule("choice", ("Full", "Limited", "Failed", "Not Assessed"), required=True),
    },
)

# The Comprehensive scan's selection, one pair of files per Nexpose site (CA collection additions spec,
# Part E; nexpose_sampler builds spec, section 7). The selection goes to the client as the Express
# sample selection does; the summary, a text file, does not. Both are the full scan's: they are taken
# only while the internal scan covers every host (the ``full_selection`` flag) at Comprehensive.
UNASSIGNED_BUILD = "(unassigned)"
FULL_SELECTION_FLAG = "full_selection"


def _is_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def build_row_problem(row: Mapping[str, Any]) -> Optional[str]:
    """What makes a build selection row contradict itself, in words that repeat no cell; ``None`` for a sound row.

    The sampler writes one row per workstation target (``InPool`` Yes, with
    its address) and one per reference machine discovery did not find
    (``Basis`` Reference, ``InPool`` No, no address), which is not a target
    (review CW-CC-06). A file with no ``InPool`` column is read the same way
    where it can be told apart: a reference machine with no address was not
    found, and any other row is a target that needs its address.
    """

    basis = norm(row.get("Basis"))
    in_pool = norm(row.get("InPool"))
    address = str(row.get("IP") or "").strip()
    if in_pool == "no":
        if basis != "reference":
            return (
                "InPool is No on a row whose Basis is not Reference; only a reference machine can be outside "
                "the pool"
            )
        if address:
            return "InPool is No on a row with an IP; a reference machine discovery did not find has no address"
        return None
    if not address:
        if not in_pool and basis == "reference":
            return None
        return "IP is blank on a workstation selected for scanning"
    if not _is_address(address):
        return "IP is not an IPv4 or IPv6 address"
    return None


def _reference_missing(row: Mapping[str, Any]) -> bool:
    """Whether a sound row is a reference machine discovery did not find (no target)."""

    if norm(row.get("InPool")) == "no":
        return True
    unplaced = not norm(row.get("InPool")) and not str(row.get("IP") or "").strip()
    return unplaced and norm(row.get("Basis")) == "reference"


BUILD_SELECTION = UploadSpec(
    key="build_selection",
    label="Build selection",
    artifact_key="internal_full_selection",
    artifact_subkey="selection",
    required_headers=("Build", "IP", "Basis"),
    optional_headers=("Hostname", "OS", "OSVersion", "InPool"),
    file_hint="<site>_Build-Selection.csv",
    scope="site",
    comprehensive_only=True,
    flag=FULL_SELECTION_FLAG,
    help_text="From nexpose_sampler.py at Comprehensive depth: the workstations chosen for each build.",
    # A reference machine discovery did not find has no IP: it is listed, and it is not a target.
    cell_rules={
        "Build": CellRule("text", required=True),
        "Basis": CellRule("choice", ("Reference", "Selected"), required=True),
        "InPool": CellRule("choice", ("Yes", "No")),
    },
    row_rule=build_row_problem,
)
FULL_SUMMARY = UploadSpec(
    key="full_summary",
    label="Full scan summary",
    artifact_key="internal_full_selection",
    artifact_subkey="summary",
    file_hint="<site>_Full-Summary.txt",
    fmt="text",
    scope="site",
    comprehensive_only=True,
    flag=FULL_SELECTION_FLAG,
    help_text="The selection log. Gives the hosts discovered and the servers and devices selected.",
)
FULL_SCAN_KEY = "full_scan"
FULL_SCAN_COUNT_KEYS: Tuple[str, ...] = (
    "builds",
    "workstations_selected",
    "reference_missing",
    "unassigned_selected",
    "hosts_discovered",
    "servers_and_devices",
)

# The labelled lines of the summary, lower-cased. The sampler writes the first of each.
_DISCOVERED_LABELS = ("hosts in the pool", "hosts discovered")
_ELIGIBLE_LABELS = ("eligible hosts", "hosts eligible")
_SEED_LABELS = ("engagement id", "seed")
_INFRA_LABELS = ("servers and devices",)
_LEADING_NUMBER_RE = re.compile(r"^(\d[\d,]*)")
_SENTENCE_RE = re.compile(
    r"Discovery identified ([\d,]+) hosts?, of which ([\d,]+) (?:was|were) eligible", re.IGNORECASE
)


# The most digits a summary figure can have and still be a count (``numbers.MAX_COUNT``).
_MAX_DIGITS = len(str(MAX_COUNT))


def _whole_number(text: Any) -> Optional[int]:
    """The figure a summary line starts with, or ``None``: no figure, or more than any count (review CW-CC-06-R2).

    A figure past ``MAX_COUNT`` is a fault of the file, not a count: it is
    not read, and the line's other figures stand. Its digits are counted
    before it is turned into a number, so a line of thousands of digits is
    refused as one of fourteen is.
    """

    match = _LEADING_NUMBER_RE.match(str(text or "").strip())
    if not match:
        return None
    digits = match.group(1).replace(",", "").lstrip("0") or "0"
    if len(digits) > _MAX_DIGITS:
        return None
    number = int(digits)
    return number if number <= MAX_COUNT else None


def _typed_number(value: Any) -> Optional[int]:
    """Return a number the analyst typed, or ``None`` when the box is empty."""

    if isinstance(value, bool) or value in (None, ""):
        return None
    try:
        number = int(float(str(value).strip()))
    except (TypeError, ValueError, OverflowError):
        return None
    return number if number >= 0 else None


def parse_sample_summary(text: Any) -> Dict[str, Any]:
    """Read the hosts discovered, the hosts eligible and the seed from a summary file.

    A value whose line is not found is ``None``.
    """

    found: Dict[str, Any] = {"hosts_discovered": None, "hosts_eligible": None, "seed": None}
    if not isinstance(text, str):
        return found
    for line in text.splitlines():
        label, separator, value = line.partition(":")
        if not separator:
            continue
        label = " ".join(label.split()).lower()
        value = value.strip()
        if label in _DISCOVERED_LABELS and found["hosts_discovered"] is None:
            found["hosts_discovered"] = _whole_number(value)
        elif label in _ELIGIBLE_LABELS and found["hosts_eligible"] is None:
            found["hosts_eligible"] = _whole_number(value)
        elif label in _SEED_LABELS and found["seed"] is None and value:
            found["seed"] = value[:SEED_MAX]
    if found["hosts_discovered"] is None or found["hosts_eligible"] is None:
        # The report sentence at the end of the file carries the same two figures.
        sentence = _SENTENCE_RE.search(" ".join(text.split()))
        if sentence:
            if found["hosts_discovered"] is None:
                found["hosts_discovered"] = _whole_number(sentence.group(1))
            if found["hosts_eligible"] is None:
                found["hosts_eligible"] = _whole_number(sentence.group(2))
    return found


def parse_full_summary(text: Any) -> Dict[str, Optional[int]]:
    """Read the hosts discovered and the servers and devices selected from a full scan summary.

    The first line of each label counts, as ``parse_sample_summary`` reads
    the sample's; a figure whose line is not found is ``None``.
    """

    found: Dict[str, Optional[int]] = {"hosts_discovered": None, "servers_and_devices": None}
    if not isinstance(text, str):
        return found
    for line in text.splitlines():
        label, separator, value = line.partition(":")
        if not separator:
            continue
        label = " ".join(label.split()).lower()
        if label in _DISCOVERED_LABELS and found["hosts_discovered"] is None:
            found["hosts_discovered"] = _whole_number(value)
        elif label in _INFRA_LABELS and found["servers_and_devices"] is None:
            found["servers_and_devices"] = _whole_number(value)
    return found


def _selection_counts(rows: Any) -> Dict[str, Optional[int]]:
    """Count one site's build selection.

    A reference machine discovery did not find is counted apart and is not
    a workstation selected. A row the upload would refuse now
    (``build_row_problem``), kept from before that was checked, leaves
    every count of the site empty (``invalid`` says how many rows): a count
    taken from it would not be one.
    """

    builds = set()
    counts: Dict[str, Optional[int]] = {"workstations_selected": 0, "reference_missing": 0, "unassigned_selected": 0}
    invalid = 0
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, Mapping) or build_row_problem(row):
            invalid += 1
            continue
        build = " ".join(str(row.get("Build") or "").split())
        unassigned = norm(build) == norm(UNASSIGNED_BUILD)
        if build and not unassigned:
            builds.add(build.casefold())
        if _reference_missing(row):
            counts["reference_missing"] += 1
            continue
        counts["workstations_selected"] += 1
        if unassigned:
            counts["unassigned_selected"] += 1
    if invalid:
        return {"builds": None, **{key: None for key in counts}, "invalid": invalid}
    return {"builds": len(builds), **counts}


def empty_full_scan() -> Dict[str, Any]:
    """The full scan's values while it is not this assessment's: every count empty, no sites."""

    return {**{key: None for key in FULL_SCAN_COUNT_KEYS}, "sites": []}


def full_scan_allowed(context: Mapping[str, Any]) -> bool:
    """Whether the build selection is this assessment's: a full internal scan at Comprehensive."""

    return bool(option_flag(context, OPTION_ID, FULL_SELECTION_FLAG)) and not context.get("is_express")


def build_full_scan(artifacts: Any) -> Dict[str, Any]:
    """Count the Comprehensive selection per site and for the sites together.

    A total is empty while any site lacks the figure, as the sample's are.
    """

    selections = _scoped(artifacts, BUILD_SELECTION)
    summaries = _scoped(artifacts, FULL_SUMMARY)
    sites: List[Dict[str, Any]] = []
    for site in sorted(set(selections) | set(summaries)):
        entry: Dict[str, Any] = {"site": site}
        if site in selections:
            entry.update(_selection_counts(selections[site]))
        else:
            entry.update({key: None for key in FULL_SCAN_COUNT_KEYS[:4]})
        entry.update(
            parse_full_summary(summaries.get(site))
            if site in summaries
            else {"hosts_discovered": None, "servers_and_devices": None}
        )
        sites.append(entry)
    full_scan: Dict[str, Any] = {
        key: (_total([site[key] for site in sites]) if sites else None) for key in FULL_SCAN_COUNT_KEYS
    }
    full_scan["sites"] = sites
    return full_scan


def _address(value: Any) -> str:
    """Return the address part of a host label, in one spelling.

    The Nexpose rows name a host as ``address (names)``, as the address
    alone, or as a name when the scanner gave no address.
    """

    text = str(value or "").strip().split(" (", 1)[0].strip()
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return text.lower()


def bucket_of(value: Any) -> Optional[str]:
    """Return the bucket a sampler ``Bucket`` value names, or ``None``."""

    return _BUCKET_WORDS.get(norm(value))


def sample_buckets(artifacts: Any) -> Dict[str, str]:
    """Return address -> bucket for every host in the uploaded selection files.

    A host listed more than once keeps the first of Required, Risk-flagged, Random.
    """

    buckets: Dict[str, str] = {}
    for row in upload_rows(artifacts, SAMPLE_SELECTION):
        address = _address(row.get("IP"))
        bucket = bucket_of(row.get("Bucket"))
        if not address or bucket is None:
            continue
        known = buckets.get(address)
        if known is None or BUCKETS.index(bucket) < BUCKETS.index(known):
            buckets[address] = bucket
    return buckets


def host_bucket(host: Any, buckets: Mapping[str, str]) -> Optional[str]:
    """Return the bucket of a Nexpose host label, matched on its address."""

    return buckets.get(_address(host))


def _scoped(artifacts: Any, spec: UploadSpec) -> Dict[str, Any]:
    stored = stored_upload(artifacts, spec)
    return {str(site): value for site, value in stored.items()} if isinstance(stored, Mapping) else {}


def _total(values: List[Optional[int]]) -> Optional[int]:
    """Add up a figure across the sites. ``None`` when any site does not have it."""

    if not values or any(value is None for value in values):
        return None
    return sum(value for value in values if value is not None)


def _clip(value: Any, limit: int) -> str:
    return " ".join(str(value or "").split())[:limit]


def _exclusion_rows(rows: Any) -> List[Dict[str, str]]:
    exclusions: List[Dict[str, str]] = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, Mapping):
            continue
        host = _clip(row.get("Host"), HOST_MAX)
        if not host:
            continue
        exclusions.append(
            {
                "host": host,
                "reason": _clip(row.get("Reason"), REASON_MAX),
                "type": _clip(row.get("Type"), TYPE_MAX),
            }
        )
    return exclusions


def _site_entry(site: str, selection: Any, summary: Any, exclusions: Any) -> Dict[str, Any]:
    entry: Dict[str, Any] = {
        "site": site,
        "hosts_discovered": None,
        "hosts_eligible": None,
        "hosts_selected": None,
        BUCKET_REQUIRED: None,
        BUCKET_RISK_FLAGGED: None,
        BUCKET_RANDOM: None,
        "exclusions": _exclusion_rows(exclusions),
        "seed": None,
    }
    if isinstance(selection, list):
        rows = [row for row in selection if isinstance(row, Mapping)]
        entry["hosts_selected"] = len(rows)
        # With rows and none of them naming a bucket, the three counts are unknown, not 0.
        if not rows or unread_buckets(rows) < len(rows):
            for bucket in BUCKETS:
                entry[bucket] = sum(1 for row in rows if bucket_of(row.get("Bucket")) == bucket)
    entry.update(parse_sample_summary(summary))
    return entry


def unread_buckets(rows: Any) -> int:
    """Count the selected hosts whose row names none of the three buckets."""

    return sum(
        1
        for row in (rows if isinstance(rows, list) else [])
        if isinstance(row, Mapping) and bucket_of(row.get("Bucket")) is None
    )


def build_sample(area: Mapping[str, Any], artifacts: Any) -> Dict[str, Any]:
    """Return the ``sample`` block: one entry per site, the totals and the typed figures."""

    selections = _scoped(artifacts, SAMPLE_SELECTION)
    summaries = _scoped(artifacts, SAMPLE_SUMMARY)
    exclusions = _scoped(artifacts, SAMPLE_EXCLUSIONS)
    names = sorted(set(selections) | set(summaries) | set(exclusions), key=lambda name: (name.lower(), name))
    sites = [
        _site_entry(name, selections.get(name), summaries.get(name), exclusions.get(name)) for name in names
    ]

    existing = area.get("sample") if isinstance(area, Mapping) else None
    existing = existing if isinstance(existing, Mapping) else {}
    discovered_typed = _typed_number(existing.get("hosts_discovered_typed"))
    eligible_typed = _typed_number(existing.get("hosts_eligible_typed"))

    discovered = _total([site["hosts_discovered"] for site in sites])
    eligible = _total([site["hosts_eligible"] for site in sites])
    sample: Dict[str, Any] = {
        "sites": sites,
        # A figure the summaries do not give for every site falls back to what the analyst typed.
        "hosts_discovered": discovered if discovered is not None else discovered_typed,
        "hosts_eligible": eligible if eligible is not None else eligible_typed,
        "hosts_selected": _total([site["hosts_selected"] for site in sites]),
        "exclusions": [
            {"site": site["site"], **exclusion} for site in sites for exclusion in site["exclusions"]
        ],
        "hosts_discovered_typed": discovered_typed,
        "hosts_eligible_typed": eligible_typed,
    }
    for bucket in BUCKETS:
        sample[bucket] = _total([site[bucket] for site in sites])
    return sample


def access_counts(artifacts: Any) -> Dict[str, Optional[int]]:
    """Return the four access counts, and the rows that carry none of the four statuses.

    Each is ``None`` when no access report is uploaded. When the report holds
    rows and none has a status, the four counts are ``None`` as well: there
    is nothing to say "0 hosts failed" on.
    """

    keys = (*_ACCESS_KEYS.values(), ACCESS_UNREAD_KEY)
    if not upload_present(artifacts, ACCESS_REPORT):
        return {key: None for key in keys}
    rows = upload_rows(artifacts, ACCESS_REPORT)
    counts: Dict[str, Optional[int]] = {key: 0 for key in keys}
    for row in rows:
        key = _ACCESS_KEYS.get(norm(row.get("AccessStatus")), ACCESS_UNREAD_KEY)
        counts[key] = (counts[key] or 0) + 1
    if rows and counts[ACCESS_UNREAD_KEY] == len(rows):
        for key in _ACCESS_KEYS.values():
            counts[key] = None
    return counts


def access_warning(counts: Mapping[str, Optional[int]]) -> Optional[str]:
    """Return the 7.3 warning when full access is below half of the scanned hosts.

    Scanned hosts are those with a status of Full, Limited or Failed. A host
    with discovery data only (Not Assessed) was not scanned.
    """

    full = counts.get("access_full")
    if full is None:
        return None
    scanned = full + (counts.get("access_limited") or 0) + (counts.get("access_failed") or 0)
    if scanned <= 0 or full * 100 >= scanned * ACCESS_WARNING_PERCENT:
        return None
    return (
        f"Full credentialed access was confirmed on {full} of {scanned} scanned hosts "
        f"({full * 100 // scanned}%), below {ACCESS_WARNING_PERCENT}%. "
        "The vulnerability counts understate the estate."
    )


def access_unread_warning(counts: Mapping[str, Optional[int]]) -> Optional[str]:
    """Return a warning when rows of the access report carry none of the four statuses."""

    unread = counts.get(ACCESS_UNREAD_KEY) or 0
    if not unread:
        return None
    return (
        f"{unread} {'row' if unread == 1 else 'rows'} of the credentialed access report "
        f"{'carries' if unread == 1 else 'carry'} no status the report uses (Full, Limited, Failed, "
        "Not Assessed). They are in none of the counts, so the share of hosts with full access may be "
        "lower than shown."
    )


def _sample_warnings(sample: Mapping[str, Any], context: Mapping[str, Any]) -> List[str]:
    warnings: List[str] = []
    sites = sample.get("sites") or []
    with_selection = [site for site in sites if site.get("hosts_selected") is not None]
    if not with_selection:
        if option_flag(context, OPTION_ID, "selection") == "sample":
            warnings.append(
                "The internal scan covers a sample of hosts, but no sample selection file has been uploaded."
            )
        return warnings
    missing = [str(site.get("site")) for site in sites if site.get("hosts_selected") is None]
    if missing:
        warnings.append(
            "No sample selection file has been uploaded for: " + ", ".join(missing) + ". "
            "The sample totals are left empty until every site has one."
        )
    return warnings


def _bucket_warnings(artifacts: Any) -> List[str]:
    """Name the sites whose selection file has hosts in none of the three buckets."""

    unread = {
        site: unread_buckets(rows) for site, rows in sorted(_scoped(artifacts, SAMPLE_SELECTION).items())
    }
    unread = {site: count for site, count in unread.items() if count}
    if not unread:
        return []
    listed = ", ".join(f"{site} ({count})" for site, count in unread.items())
    return [
        "Selected hosts whose row names no bucket (Required, Risk-flagged or Random): " + listed + ". "
        "They are counted as selected and in none of the three buckets."
    ]


def _ad_share(missed: int, matched: int) -> Optional[float]:
    """The share of the active computers in Active Directory that discovery did not find, in per cent."""

    active = matched + missed
    return round(missed * 100 / active, 1) if active else None


def _ad_counts(rows: Any) -> Dict[str, Any]:
    keys = {norm(label): key for key, label in AD_COUNTED_GROUPS}
    counts: Dict[str, Any] = {key: 0 for key, _label in AD_COUNTED_GROUPS}
    for row in rows if isinstance(rows, list) else []:
        key = keys.get(norm(row.get("Group"))) if isinstance(row, Mapping) else None
        if key:
            counts[key] += 1
    counts["ad_only_active_pct"] = _ad_share(counts["ad_only_active"], counts["matched"])
    return counts


def empty_ad_comparison() -> Dict[str, Any]:
    """The comparison's values while there is none to report: every count empty, no sites."""

    comparison: Dict[str, Any] = {key: None for key, _label in AD_COUNTED_GROUPS}
    comparison.update({"ad_only_active_pct": None, "sites": []})
    return comparison


def ad_comparison(artifacts: Any, context: Mapping[str, Any]) -> Dict[str, Any]:
    """Count each site's comparison file, and the sites together.

    Every count is empty while Active Directory is out of scope or no file
    is held, so a report never takes a figure from a test that was not run.
    """

    comparison = empty_ad_comparison()
    if not option_flag(context, OPTION_ID, "ad_in_scope"):
        return comparison
    sites = [{"site": site, **_ad_counts(rows)} for site, rows in sorted(_scoped(artifacts, AD_COMPARISON).items())]
    if not sites:
        return comparison
    for key, _label in AD_COUNTED_GROUPS:
        comparison[key] = sum(site[key] for site in sites)
    comparison["ad_only_active_pct"] = _ad_share(comparison["ad_only_active"], comparison["matched"])
    comparison["sites"] = sites
    return comparison


def ad_comparison_warning(comparison: Mapping[str, Any]) -> Optional[str]:
    missed, matched = comparison.get("ad_only_active"), comparison.get("matched")
    if not isinstance(missed, int) or not isinstance(matched, int):
        return None
    active = missed + matched
    # Compared in whole numbers, so a share of exactly the limit does not warn.
    if missed * 100 <= AD_MISSED_PERCENT * active:
        return None
    return (
        f"{AD_WARNING_PREFIX}{missed} of the {active} active computers in Active Directory. "
        "Part of the network may not have been reached."
    )


AD_WARNING_PREFIX = "Discovery did not find "
AD_COMPARISON_UNREAD_WARNING = (
    "The hosts compared with Active Directory could not be read again. Upload the comparison again to report its "
    "counts."
)


def safe_ad_comparison(artifacts: Any, context: Mapping[str, Any]) -> Tuple[Dict[str, Any], List[str]]:
    """The comparison's values and its warning, as every read works them out (review CW-CC-06-R2).

    Where the files cannot be read, every count is empty and a warning says
    so: no earlier count is shown, and the card's other values stand.
    """

    try:
        comparison = ad_comparison(artifacts, context)
        warning = ad_comparison_warning(comparison)
    except Exception as exc:  # pylint: disable=broad-except
        # Named by its kind only: an error's text can hold a row's text.
        logger.error("The hosts compared with Active Directory could not be read: %s", type(exc).__name__)
        return empty_ad_comparison(), [AD_COMPARISON_UNREAD_WARNING]
    return comparison, [warning] if warning else []


def safe_full_scan(artifacts: Any, context: Mapping[str, Any]) -> Tuple[Dict[str, Any], List[str]]:
    """The build selection's values and their warnings, as every read works them out (review CW-CC-06-R2).

    The rebuild, the card and a report all take them from here. Empty while
    the scope takes no build selection. Where the files cannot be read,
    every count is empty and a warning says so: no earlier count is shown,
    and the card's other values stand.
    """

    try:
        full_scan = build_full_scan(artifacts) if full_scan_allowed(context) else empty_full_scan()
        warnings = _full_scan_warnings(full_scan)
    except Exception as exc:  # pylint: disable=broad-except
        # Named by its kind only: an error's text can hold a row's text.
        logger.error("The build selection could not be read: %s", type(exc).__name__)
        return empty_full_scan(), [FULL_SCAN_UNREAD_WARNING]
    return full_scan, warnings


def derive(area: Dict[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]) -> Dict[str, Any]:
    """Work the sampler, access and validation files into ``sample``, the counts and ``warnings``.

    The validation counts and confirmed rows come from the validation files,
    every site's together, while there is one; otherwise they are as typed
    (``validation_results``).
    """

    sample = build_sample(area, artifacts)
    counts = access_counts(artifacts)
    warnings = _sample_warnings(sample, context) + _bucket_warnings(artifacts)
    for warning in (access_warning(counts), access_unread_warning(counts)):
        if warning:
            warnings.append(warning)
    validation, validation_warnings = validation_results.derive(area, artifacts, context, VALIDATION, OPTION_ID)
    warnings.extend(validation_warnings)
    comparison, comparison_warnings = safe_ad_comparison(artifacts, context)
    warnings.extend(comparison_warnings)
    full_scan, full_scan_warnings = safe_full_scan(artifacts, context)
    warnings.extend(full_scan_warnings)
    values: Dict[str, Any] = {
        "sample": sample,
        "warnings": warnings,
        AD_COMPARISON_KEY: comparison,
        FULL_SCAN_KEY: full_scan,
    }
    values.update(counts)
    values.update(validation)
    return values


FULL_SCAN_WARNING_PREFIX = "The build selection of "
FULL_SCAN_UNREAD_WARNING = "The build selection could not be read again. Upload it again to report its counts."


def read_full_scan(area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]):
    """The build selection's and the comparison's values as a read shows them, worked out from the files again.

    A rebuild by earlier rules counted rows the upload refuses now, and a
    rebuild under an earlier scope counted a selection or a comparison the
    scope no longer takes (review CW-CC-06-R1): no stored count is shown.
    The card's warnings about the two are worked out again with them; its
    other warnings are kept. Where a file cannot be read, its counts are
    empty, with a warning (review CW-CC-06-R2).
    """

    full_scan, full_scan_warnings = safe_full_scan(artifacts, context)
    comparison, comparison_warnings = safe_ad_comparison(artifacts, context)
    stored = area.get("warnings") if isinstance(area, Mapping) else None
    kept = [
        warning
        for warning in (stored if isinstance(stored, list) else [])
        if not (
            isinstance(warning, str)
            and (warning.startswith(FULL_SCAN_WARNING_PREFIX) or warning.startswith(AD_WARNING_PREFIX))
        )
        and warning not in (FULL_SCAN_UNREAD_WARNING, AD_COMPARISON_UNREAD_WARNING)
    ]
    return {
        FULL_SCAN_KEY: full_scan,
        AD_COMPARISON_KEY: comparison,
        "warnings": kept + comparison_warnings + full_scan_warnings,
    }


def _full_scan_warnings(full_scan: Mapping[str, Any]) -> List[str]:
    """Name the sites whose build selection holds rows the upload would refuse now."""

    unsound = [
        f"{site.get('site')} ({site['invalid']})"
        for site in full_scan.get("sites") or []
        if isinstance(site, Mapping) and site.get("invalid")
    ]
    if not unsound:
        return []
    return [
        FULL_SCAN_WARNING_PREFIX + ", ".join(unsound) + " holds rows that contradict themselves (a workstation "
        "with no address, or a row outside the pool that is not a missing reference machine). Its counts are left "
        "empty until the file is uploaded again."
    ]


def _tagged(rows: Any, buckets: Mapping[str, str]) -> List[Any]:
    tagged: List[Any] = []
    for row in rows:
        if isinstance(row, Mapping):
            row = dict(row)
            row["bucket"] = host_bucket(row.get("host"), buckets)
        tagged.append(row)
    return tagged


def late_derive(
    area: Dict[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Dict[str, Any]:
    """Tag each Nexpose host row with its sample bucket, matched on address.

    Runs once the internal Nexpose export has filled ``top_hosts`` and
    ``host_counts``. With no selection file a row keeps no tag: one left by
    a selection that is gone, or that a report does not read under the scope
    of now (``report_scope``), is not a bucket of this assessment's. Rows
    that carry no tag are left as they are.
    """

    if not upload_present(artifacts, SAMPLE_SELECTION):
        untagged: Dict[str, Any] = {}
        for key in ("top_hosts", "host_counts"):
            rows = area.get(key)
            if isinstance(rows, list) and any(isinstance(row, Mapping) and row.get("bucket") for row in rows):
                untagged[key] = _tagged(rows, {})
        return untagged
    buckets = sample_buckets(artifacts)
    values: Dict[str, Any] = {}
    for key in ("top_hosts", "host_counts"):
        rows = area.get(key)
        if isinstance(rows, list):
            values[key] = _tagged(rows, buckets)
    return values


CARD: Dict[str, Any] = {
    "intro": (
        "Sample selection and credentialed access for the internal scan. "
        "Upload each file once per Nexpose site, under the same site name."
    ),
    "sections": [
        {"type": "warnings", "title": "Warnings", "path": "warnings"},
        {
            "type": "uploads",
            "title": "Sample selection",
            "keys": ["sample_selection", "sample_summary", "sample_exclusions"],
        },
        {
            "type": "metrics",
            "title": "Sample, all sites",
            "items": [
                {"path": "sample.hosts_discovered", "label": "Hosts discovered"},
                {"path": "sample.hosts_eligible", "label": "Hosts eligible"},
                {"path": "sample.hosts_selected", "label": "Hosts selected"},
                {"path": "sample.required", "label": "Required"},
                {"path": "sample.risk_flagged", "label": "Risk-flagged"},
                {"path": "sample.random", "label": "Random"},
            ],
        },
        {
            "type": "table",
            "title": "Sample by site",
            "path": "sample.sites",
            "empty": "No sample files uploaded yet.",
            "columns": [
                {"key": "site", "label": "Site"},
                {"key": "hosts_discovered", "label": "Discovered"},
                {"key": "hosts_eligible", "label": "Eligible"},
                {"key": "hosts_selected", "label": "Selected"},
                {"key": "required", "label": "Required"},
                {"key": "risk_flagged", "label": "Risk-flagged"},
                {"key": "random", "label": "Random"},
                {"key": "seed", "label": "Engagement ID (seed)"},
            ],
        },
        {
            "type": "table",
            "title": "Hosts excluded from the draw",
            "path": "sample.exclusions",
            "empty": "No exclusions.",
            "columns": [
                {"key": "site", "label": "Site"},
                {"key": "host", "label": "Host"},
                {"key": "type", "label": "Type"},
                {"key": "reason", "label": "Reason"},
            ],
        },
        {
            "type": "fields",
            "title": "Figures a summary file does not give",
            "help": (
                "Totals for the whole project. They are used only when the summary files do not give "
                "the figure for every site."
            ),
            "fields": [
                {"path": "sample.hosts_discovered_typed", "label": "Hosts discovered", "type": "number"},
                {"path": "sample.hosts_eligible_typed", "label": "Hosts eligible", "type": "number"},
            ],
        },
        {
            "type": "uploads",
            "title": "Comprehensive selection",
            "keys": ["build_selection", "full_summary"],
            "comprehensive_only": True,
            "flag": FULL_SELECTION_FLAG,
        },
        {
            "type": "metrics",
            "title": "Comprehensive selection, all sites",
            "comprehensive_only": True,
            "flag": FULL_SELECTION_FLAG,
            "items": [
                {"path": "full_scan.hosts_discovered", "label": "Hosts discovered"},
                {"path": "full_scan.servers_and_devices", "label": "Servers and devices selected"},
                {"path": "full_scan.builds", "label": "Workstation builds"},
                {"path": "full_scan.workstations_selected", "label": "Workstations selected"},
                {"path": "full_scan.unassigned_selected", "label": "Of them, matching no build"},
                {"path": "full_scan.reference_missing", "label": "Reference machines discovery did not find"},
            ],
        },
        {
            "type": "table",
            "title": "Comprehensive selection by site",
            "path": "full_scan.sites",
            "comprehensive_only": True,
            "flag": FULL_SELECTION_FLAG,
            "empty": "No Comprehensive selection files uploaded yet.",
            "columns": [
                {"key": "site", "label": "Site"},
                {"key": "hosts_discovered", "label": "Discovered"},
                {"key": "servers_and_devices", "label": "Servers and devices"},
                {"key": "builds", "label": "Builds"},
                {"key": "workstations_selected", "label": "Workstations"},
                {"key": "unassigned_selected", "label": "Matching no build"},
                {"key": "reference_missing", "label": "References not found"},
            ],
        },
        {"type": "uploads", "title": "Credentialed access", "keys": ["access_report"]},
        {
            "type": "metrics",
            "title": "Credentialed access, hosts",
            "items": [
                {"path": "access_full", "label": "Full"},
                {"path": "access_limited", "label": "Limited"},
                {"path": "access_failed", "label": "Failed"},
                {"path": "access_not_assessed", "label": "Not assessed"},
                {"path": ACCESS_UNREAD_KEY, "label": "Rows with no status (not counted)"},
            ],
        },
        *validation_results.card_sections("Confirmed exploitable vulnerabilities", site_column=True),
        {
            "type": "uploads",
            "title": "Nexpose hosts against Active Directory",
            "keys": ["ad_comparison"],
            "flag": "ad_in_scope",
        },
        {
            "type": "metrics",
            "title": "Hosts against Active Directory, all sites",
            "flag": "ad_in_scope",
            "items": [
                {"path": "ad_comparison.matched", "label": "Active computers in Active Directory that were found"},
                {"path": "ad_comparison.ad_only_active", "label": "Active computers in Active Directory not found"},
                {"path": "ad_comparison.ad_only_active_pct", "label": "Share not found (%)"},
                {"path": "ad_comparison.nexpose_only_windows", "label": "Windows hosts not in the domain"},
                {"path": "ad_comparison.no_name", "label": "Hosts with no name"},
            ],
        },
        {
            "type": "table",
            "title": "Hosts against Active Directory by site",
            "path": "ad_comparison.sites",
            "flag": "ad_in_scope",
            "empty": "No comparison files uploaded yet.",
            "columns": [
                {"key": "site", "label": "Site"},
                {"key": "matched", "label": "Found"},
                {"key": "ad_only_active", "label": "Not found"},
                {"key": "ad_only_active_pct", "label": "Share not found (%)"},
                {"key": "nexpose_only_windows", "label": "Windows, not in the domain"},
                {"key": "no_name", "label": "No name"},
            ],
        },
    ],
}

DEFINITIONS = (
    OptionDefinition(
        area="internal",
        option="nexpose",
        workbook_key=WORKBOOK_KEY,
        label="Internal Nexpose",
        uploads=(
            SAMPLE_SELECTION,
            SAMPLE_SUMMARY,
            SAMPLE_EXCLUSIONS,
            BUILD_SELECTION,
            FULL_SUMMARY,
            ACCESS_REPORT,
            VALIDATION,
            AD_COMPARISON,
        ),
        card=CARD,
        derive=derive,
        late_derive=late_derive,
        read_values=read_full_scan,
    ),
)
