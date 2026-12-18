"""File Shares (``internal.shares``): what any domain user can reach on the network's shares.

The data is the CSV output of ``cifs_verify.py`` (modes ``discover`` and
``sample``). The counts, the seven scored metrics and the CAP entries follow
``cifs_verify_ShareDiscovery_Scoring_Spec.md``.

A path inside a share can hold a person's name, so nothing built here holds
one: the counts, explanations, warnings and CAP texts carry numbers, and at
most a host and a share name. The paths stay in the uploaded rows and reach a
document only through :mod:`ghostwriter.rolodex.share_paths`.

A share is counted three ways: the regular user was shown to have the access
(positive), was shown not to have it (tested and refused), or the row does
not say (blank, not tested, an error, a DFS referral). Only the first two are
answers. A metric scores 1 only when every share it depends on was answered;
with a positive it is scored from the positives and the coverage notes say
how many shares could not be judged; otherwise it is not assessed.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Mapping, Optional, Set, Tuple

from ghostwriter.rolodex.option_uploads import upload_present, upload_rows
from ghostwriter.rolodex.scoring.common import as_int, finalize, norm
from ghostwriter.rolodex.scoring.context import option_flag
from ghostwriter.rolodex.scoring.types import CellRule, OptionDefinition, OptionScore, UploadSpec
from ghostwriter.rolodex.share_paths import (
    EXPORT_NOTICE,
    SHARE_COLUMN_WORDS,
    SHARE_RULE_IDS,
    display_host,
    display_share,
)

OPTION_ID = "internal.shares"
CONTENT_SAMPLING_FLAG = "content_sampling"

# ---------------------------------------------------------------------------
# Uploads
# ---------------------------------------------------------------------------

# What each column may hold: the words ``cifs_verify.py`` writes (section 4 of
# the scoring spec), whole numbers for the counts, and a value in every cell
# the tool always fills. A file with any other cell is refused when it is read.


def _word(column: str, required: bool = False) -> CellRule:
    return CellRule(kind="choice", choices=SHARE_COLUMN_WORDS[column], required=required)


_NAME = CellRule(kind="text", required=True)
_COUNT = CellRule(kind="count")

SHARES_UPLOAD = UploadSpec(
    key="shares",
    label="Share inventory",
    artifact_key="shares",
    required_headers=("Host", "Share", "ShareClass", "Type", "Tested", "RegularRead", "RegularWrite"),
    optional_headers=("Remark", "EnumeratedAs", "RegularEntries", "AdminEntries", "Expected", "Notes"),
    file_hint="cifs-discovery_shares.csv",
    required=True,
    help_text="One row per share: what a regular domain user can read and write.",
    cell_rules={
        "Host": _NAME,
        "Share": _NAME,
        "ShareClass": _word("ShareClass", required=True),
        "Type": _word("Type", required=True),
        "Tested": _word("Tested", required=True),
        # Blank on a share that was not tested.
        "RegularRead": _word("RegularRead"),
        "RegularWrite": _word("RegularWrite", required=True),
        "EnumeratedAs": _word("EnumeratedAs"),
        "RegularEntries": _COUNT,
        "AdminEntries": _COUNT,
        "Expected": _word("Expected"),
    },
    free_text_headers=("Remark", "Notes"),
)
# The ``Snippet`` column is not named, so it is dropped when the file is read
# and never stored.
FINDINGS_UPLOAD = UploadSpec(
    key="findings",
    label="Content findings",
    artifact_key="shares_findings",
    required_headers=("Host", "Share", "Path", "Stage", "Category", "RuleID", "MatchCount"),
    optional_headers=("SizeBytes", "Modified"),
    file_hint="cifs-discovery_findings.csv",
    comprehensive_only=True,
    flag=CONTENT_SAMPLING_FLAG,
    help_text="One row per file per rule. The snippet column is not kept.",
    cell_rules={
        "Host": _NAME,
        "Share": _NAME,
        "Path": _NAME,
        "Stage": _word("Stage", required=True),
        "Category": _word("Category", required=True),
        "RuleID": CellRule(kind="choice", choices=SHARE_RULE_IDS, required=True),
        "MatchCount": CellRule(kind="count", required=True),
        "SizeBytes": CellRule(kind="number"),
        "Modified": CellRule(kind="date"),
    },
)
SUMMARY_UPLOAD = UploadSpec(
    key="summary",
    label="Sampling summary",
    artifact_key="shares_summary",
    required_headers=("Host", "Share", "Truncated"),
    optional_headers=(
        "EntriesListed",
        "FilesOpened",
        "CredentialFindings",
        "PHIFindings",
        "PIIFindings",
        "SensitiveFileFindings",
        "AccessDeniedDirs",
        "Seconds",
    ),
    file_hint="cifs-discovery_summary.csv",
    comprehensive_only=True,
    flag=CONTENT_SAMPLING_FLAG,
    help_text="One row per sampled share, with whether a limit cut it short.",
    cell_rules={
        "Host": _NAME,
        "Share": _NAME,
        "Truncated": _word("Truncated", required=True),
        "EntriesListed": _COUNT,
        "FilesOpened": _COUNT,
        "CredentialFindings": _COUNT,
        "PHIFindings": _COUNT,
        "PIIFindings": _COUNT,
        "SensitiveFileFindings": _COUNT,
        "AccessDeniedDirs": _COUNT,
        "Seconds": CellRule(kind="number"),
    },
)
ERRORS_UPLOAD = UploadSpec(
    key="errors",
    label="Errors",
    artifact_key="shares_errors",
    required_headers=("Host", "Share", "Stage", "Error"),
    file_hint="cifs-discovery_errors.csv",
    help_text="Hosts that could not be reached and shares that could not be listed or read.",
    # ``Share`` is blank on an error that concerns the whole host.
    cell_rules={"Host": _NAME, "Stage": _word("ErrorStage", required=True)},
    free_text_headers=("Error",),
)
CLEANUP_UPLOAD = UploadSpec(
    key="cleanup",
    label="Write-test files left behind",
    artifact_key="shares_cleanup",
    required_headers=("Host", "Share", "Path"),
    file_hint="cifs-discovery_cleanup.csv",
    help_text="Written only when a write-test file could not be deleted.",
    cell_rules={"Host": _NAME, "Share": _NAME, "Path": _NAME},
)
SHARES_UPLOADS: Tuple[UploadSpec, ...] = (
    SHARES_UPLOAD,
    FINDINGS_UPLOAD,
    SUMMARY_UPLOAD,
    ERRORS_UPLOAD,
    CLEANUP_UPLOAD,
)

# ---------------------------------------------------------------------------
# Metrics, CAP entries
# ---------------------------------------------------------------------------

SHARES_METRIC_KEYS: Tuple[str, ...] = (
    "admin_share_access",
    "system_share_write",
    "exposed_credentials",
    "exposed_regulated_data",
    "writable_shares",
    "sensitive_filenames",
    "readable_shares",
)
SHARES_METRIC_LABELS: Dict[str, str] = {
    "admin_share_access": "Administrative share access",
    "system_share_write": "Write access to SYSVOL or NETLOGON",
    "exposed_credentials": "Credentials in file content",
    "exposed_regulated_data": "Regulated data in file content",
    "writable_shares": "Writable shares",
    "sensitive_filenames": "Sensitive file names",
    "readable_shares": "Readable shares",
}

CAP_SYSTEM_WRITABLE = "Domain users can modify SYSVOL or NETLOGON"
CAP_ADMIN_SHARES = "Domain users have administrative share access"
CAP_CREDENTIALS = "Credentials stored in files readable by all domain users"
CAP_REGULATED = "Sensitive data stored in file shares readable by all domain users"
CAP_WRITABLE = "File shares writable by all domain users"
CAP_FILENAMES = "Potentially sensitive files stored in broadly accessible file shares"
CAP_READABLE = "File shares readable by all domain users"

SHARES_CAP_ISSUES: Tuple[str, ...] = (
    CAP_SYSTEM_WRITABLE,
    CAP_ADMIN_SHARES,
    CAP_CREDENTIALS,
    CAP_REGULATED,
    CAP_WRITABLE,
    CAP_FILENAMES,
    CAP_READABLE,
)

SHORT_ACTION_MAX = 140


def _cap_default(recommendation: str, score: int, short_action: Optional[str] = None) -> Dict[str, Any]:
    action = short_action or recommendation
    return {"recommendation": recommendation, "score": score, "short_action": action[:SHORT_ACTION_MAX]}


SHARES_CAP_DEFAULTS: Dict[str, Dict[str, Any]] = {
    CAP_SYSTEM_WRITABLE: _cap_default(
        "Restrict write access on SYSVOL and NETLOGON to Domain Admins and review existing scripts and "
        "policies for unauthorized changes.",
        10,
    ),
    CAP_ADMIN_SHARES: _cap_default(
        "Remove Domain Users and other broad groups from the local Administrators group on the affected "
        "systems.",
        9,
    ),
    CAP_CREDENTIALS: _cap_default(
        "Remove the files or restrict access to them, and change every credential they contain.",
        9,
    ),
    CAP_REGULATED: _cap_default(
        "Restrict the affected shares to the workforce members who need the data and move regulated data to "
        "a managed repository.",
        8,
    ),
    CAP_WRITABLE: _cap_default(
        "Limit write access to the groups that need it and remove Everyone, Authenticated Users and Domain "
        "Users from share and NTFS write permissions.",
        6,
        "Limit write access to the groups that need it and remove broad groups from share and NTFS write "
        "permissions.",
    ),
    CAP_FILENAMES: _cap_default(
        "Review the identified password stores, key files, backups and archives, and remove or restrict them.",
        5,
    ),
    CAP_READABLE: _cap_default(
        "Review each share that any domain user can read and restrict access according to least privilege.",
        4,
    ),
}

_SYSTEM_SHARE_NAMES = frozenset({"sysvol", "netlogon"})
FileKey = Tuple[str, str, str]
_GPP_RULE = "c-cpassword"

# Every value ``derive`` owns, as it stands with nothing uploaded.
_NOTHING_UPLOADED: Dict[str, Any] = {
    "hosts_enumerated": None,
    "hosts_unreachable": None,
    "total_shares": None,
    "readable_shares": None,
    "readable_hosts": None,
    "write_tested": None,
    "writable_shares": None,
    "admin_shares_readable": None,
    "admin_share_hosts": None,
    "system_shares_writable": None,
    "manual_shares": None,
    "sampled": "No",
    "shares_sampled": None,
    "shares_truncated": None,
    "credential_content_files": None,
    "credential_filename_files": None,
    "regulated_content_files": None,
    "regulated_match_total": None,
    "sensitive_filename_files": None,
    "cleanup_files": None,
    # Coverage, beside the counts of section 5.
    "enumerate_errors": None,
    "admin_shares_tested": None,
    "system_shares_write_tested": None,
    "cleanup_action_required": False,
    "cleanup_shares": [],
    "warnings": [],
}


def _name(value: Any) -> str:
    """Return a host or share name for comparing: trimmed, without regard to case."""

    return str(value or "").strip().casefold()


def _yes_no(flag: bool) -> str:
    return "Yes" if flag else "No"


def _count(number: int, one: str, many: str) -> str:
    return f"{number} {one if number == 1 else many}"


def content_sampling_in_scope(context: Mapping[str, Any]) -> bool:
    """Return ``True`` when sampling file contents is part of the project's scope.

    Sampling is a Comprehensive item. A project that is not scoped by the
    Profile, Depth and Size model has no such limit.
    """

    if not context.get("is_ca_model"):
        return True
    if context.get("is_express"):
        return False
    return bool(option_flag(context, OPTION_ID, CONTENT_SAMPLING_FLAG))


_POSITIVE = "positive"
_NEGATIVE = "negative"
_UNKNOWN = "unknown"
_TYPE_WORDS = frozenset(norm(word) for word in SHARE_COLUMN_WORDS["Type"])
_CLASS_WORDS = frozenset(norm(word) for word in SHARE_COLUMN_WORDS["ShareClass"])
_STAGE_WORDS = frozenset(norm(word) for word in SHARE_COLUMN_WORDS["Stage"])
_CATEGORY_WORDS = frozenset(norm(word) for word in SHARE_COLUMN_WORDS["Category"])
_ERROR_STAGE_WORDS = frozenset(norm(word) for word in SHARE_COLUMN_WORDS["ErrorStage"])
_TRUNCATED_WORDS = frozenset(norm(word) for word in SHARE_COLUMN_WORDS["Truncated"])
Tally = Dict[str, int]
# A metric's score (``None`` when it is not assessed) and the sentence explaining it.
Scored = Tuple[Optional[int], str]


def _read_state(row: Mapping[str, Any]) -> str:
    """Return what a row says about read access: shown, refused when tested, or not known.

    A blank, ``Manual`` (a DFS referral), ``Error`` and a ``No`` on a row
    that was not tested are all "not known": none of them is a clean result.
    """

    read = norm(row.get("RegularRead"))
    if read == "yes":
        return _POSITIVE
    if read == "no" and norm(row.get("Tested")) == "yes":
        return _NEGATIVE
    return _UNKNOWN


def _write_state(row: Mapping[str, Any], *, explicit: bool = False) -> str:
    """Return what a row says about write access.

    The tool write-tests only a share the regular user can list, so a share
    that was tested and refused the listing counts as not writable unless
    ``explicit`` asks for a written ``Yes`` or ``No``. ``Not Tested`` on any
    other row, and a blank, are "not known".
    """

    write = norm(row.get("RegularWrite"))
    if write == "yes":
        return _POSITIVE
    if write == "no":
        return _NEGATIVE
    if not explicit and _read_state(row) == _NEGATIVE:
        return _NEGATIVE
    return _UNKNOWN


def _tally(states: Iterable[str], unknown: int = 0) -> Tally:
    tally: Tally = {_POSITIVE: 0, _NEGATIVE: 0, _UNKNOWN: unknown}
    for state in states:
        tally[state] += 1
    return tally


def _inventory_metrics(rows: List[Dict[str, Any]]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Return the inventory counts and, beside them, how many shares each metric could judge."""

    disk = [row for row in rows if norm(row.get("Type")) == "disk"]
    standard = [row for row in disk if norm(row.get("ShareClass")) == "standard"]
    admin = [row for row in disk if norm(row.get("ShareClass")) == "admin"]
    system = [row for row in disk if _name(row.get("Share")) in _SYSTEM_SHARE_NAMES]
    # A row whose type or class is not a word the tool writes may be a share of any kind.
    untyped = [row for row in rows if norm(row.get("Type")) not in _TYPE_WORDS]
    unclassed = [row for row in disk if norm(row.get("ShareClass")) not in _CLASS_WORDS]
    unread = len(untyped) + len(unclassed)
    untyped_system = sum(1 for row in untyped if _name(row.get("Share")) in _SYSTEM_SHARE_NAMES)

    readable = [row for row in standard if _read_state(row) == _POSITIVE]
    admin_readable = [row for row in admin if _read_state(row) == _POSITIVE]
    metrics = {
        "hosts_enumerated": len({_name(row.get("Host")) for row in rows}),
        "total_shares": len(disk),
        "readable_shares": len(readable),
        "readable_hosts": len({_name(row.get("Host")) for row in readable}),
        "write_tested": _yes_no(any(norm(row.get("RegularWrite")) in ("yes", "no") for row in rows)),
        "writable_shares": sum(1 for row in standard if _write_state(row) == _POSITIVE),
        "admin_shares_readable": len(admin_readable),
        "admin_share_hosts": len({_name(row.get("Host")) for row in admin_readable}),
        "system_shares_writable": sum(1 for row in system if _write_state(row) == _POSITIVE),
        "manual_shares": sum(1 for row in disk if norm(row.get("RegularRead")) == "manual"),
        "admin_shares_tested": _yes_no(any(norm(row.get("Tested")) == "yes" for row in admin)),
        "system_shares_write_tested": _yes_no(
            any(norm(row.get("RegularWrite")) in ("yes", "no") for row in system)
        ),
    }
    coverage = {
        "inventory_unread": unread,
        "read": _tally((_read_state(row) for row in standard), unread),
        "write": _tally((_write_state(row) for row in standard), unread),
        "admin": _tally((_read_state(row) for row in admin), unread),
        # SYSVOL and NETLOGON are readable by design, so only a written answer counts.
        "system": _tally((_write_state(row, explicit=True) for row in system), untyped_system),
    }
    return metrics, coverage


def _file_key(row: Mapping[str, Any]) -> FileKey:
    """A file is one ``(Host, Share, Path)``. The key is used for counting only."""

    return (_name(row.get("Host")), _name(row.get("Share")), _name(row.get("Path")))


def _credential_content_files(rows: Iterable[Mapping[str, Any]]) -> Set[FileKey]:
    return {
        _file_key(row)
        for row in rows
        if norm(row.get("Category")) == "credential" and norm(row.get("Stage")) == "content"
    }


def _finding_metrics(rows: List[Dict[str, Any]]) -> Tuple[Dict[str, Any], int]:
    """Return the findings counts and the number of rows whose stage or category could not be read."""

    credential_content = _credential_content_files(rows)
    credential_filename: Set[FileKey] = set()
    regulated: Set[FileKey] = set()
    sensitive: Set[FileKey] = set()
    regulated_matches = 0
    unread = 0
    for row in rows:
        category = norm(row.get("Category"))
        stage = norm(row.get("Stage"))
        if stage not in _STAGE_WORDS or category not in _CATEGORY_WORDS:
            unread += 1
        elif stage == "content" and category in ("phi", "pii"):
            regulated.add(_file_key(row))
            # A row is at least one match, whatever its count cell holds.
            regulated_matches += max(as_int(row.get("MatchCount"), 1), 1)
        elif stage == "filename" and category == "credential":
            credential_filename.add(_file_key(row))
        elif stage == "filename" and category in ("sensitivefile", "phi"):
            sensitive.add(_file_key(row))
    metrics = {
        "credential_content_files": len(credential_content),
        "credential_filename_files": len(credential_filename - credential_content),
        "regulated_content_files": len(regulated),
        "regulated_match_total": regulated_matches,
        "sensitive_filename_files": len(sensitive),
    }
    return metrics, unread


def _cleanup_shares(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Return the shares holding a write-test file, by host and share. No path is kept."""

    shares: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for row in rows:
        # A cell that is not a host or share name is not copied into the workbook.
        entry = shares.setdefault(
            (_name(row.get("Host")), _name(row.get("Share"))),
            {"host": display_host(row.get("Host")), "share": display_share(row.get("Share")), "files": 0},
        )
        entry["files"] += 1
    return [shares[key] for key in sorted(shares)]


_NOT_JUDGED = "(not tested, an error or a DFS referral)"


def _not_judged(tally: Tally, access: str, one: str, many: str) -> Optional[str]:
    """Return how many of a metric's shares gave no answer, or ``None`` when every share answered.

    ``access`` is ``Read`` or ``Write``. The words carry numbers only.
    """

    unknown = tally[_UNKNOWN]
    if not unknown:
        return None
    shares = _count(sum(tally.values()), one, many)
    return f"{access} access could not be judged for {unknown} of {shares} {_NOT_JUDGED}"


def _coverage_note(tally: Tally, access: str, one: str, many: str, metric: str) -> Optional[str]:
    """Return the coverage note for shares a metric could not judge, or ``None`` when it judged them all."""

    lead = _not_judged(tally, access, one, many)
    if lead is None:
        return None
    able = "readable" if access == "Read" else "writable"
    if tally[_POSITIVE]:
        return f"{lead}. The count of those found {able} covers the rest."
    return f"{lead} and none was found {able}, so {metric} not scored."


def _warnings(
    metrics: Mapping[str, Any],
    uploaded: Mapping[str, bool],
    sampling_in_scope: bool,
    coverage: Mapping[str, Any],
) -> List[str]:
    """The coverage notes shown beside the score, so a low number is not read as clean."""

    notes: List[str] = []
    cleanup_files = metrics.get("cleanup_files") or 0
    if cleanup_files:
        notes.append(
            f"{_count(cleanup_files, 'write-test file was', 'write-test files were')} left on a share and "
            "must be removed by hand. This is an action for the assessor, not a finding against the client."
        )
    if not uploaded["shares"]:
        return notes

    if metrics.get("hosts_enumerated") == 0:
        notes.append("The share inventory lists no hosts, so nothing is scored.")
    if not uploaded["errors"]:
        notes.append(
            "The errors file has not been uploaded, so hosts that could not be reached are not counted."
        )
    unreachable = metrics.get("hosts_unreachable") or 0
    if unreachable:
        notes.append(f"{_count(unreachable, 'host', 'hosts')} could not be reached.")
    enumerate_errors = metrics.get("enumerate_errors") or 0
    if enumerate_errors:
        notes.append(
            f"The shares of a host could not be listed {_count(enumerate_errors, 'time', 'times')} "
            "(errors while enumerating)."
        )
    manual = metrics.get("manual_shares") or 0
    if manual:
        notes.append(
            f"{_count(manual, 'share is a DFS referral and needs', 'shares are DFS referrals and need')} "
            "manual verification."
        )
    unread = coverage.get("inventory_unread") or 0
    if unread:
        notes.append(
            f"{_count(unread, 'row of the share inventory has', 'rows of the share inventory have')} a share "
            "type or class that could not be read, so the access recorded there is not counted."
        )
    error_stages_unread = coverage.get("error_stages_unread") or 0
    if error_stages_unread:
        notes.append(
            f"{_count(error_stages_unread, 'row of the errors file has', 'rows of the errors file have')} a "
            "stage that could not be read and is not counted."
        )
    judged: List[Optional[str]] = [
        _coverage_note(coverage["read"], "Read", "standard share", "standard shares", "readable shares are")
    ]
    admin_untested = metrics.get("admin_shares_tested") == "No" and not metrics.get("admin_shares_readable")
    if metrics.get("hosts_enumerated") and admin_untested:
        notes.append("No administrative share was tested, so administrative share access is not scored.")
    else:
        judged.append(
            _coverage_note(
                coverage["admin"],
                "Read",
                "administrative share",
                "administrative shares",
                "administrative share access is",
            )
        )
    if metrics.get("write_tested") == "No":
        notes.append(
            "Write access was not tested, so writable shares and write access to SYSVOL and NETLOGON are "
            "not scored."
        )
    else:
        judged.append(
            _coverage_note(coverage["write"], "Write", "standard share", "standard shares", "writable shares are")
        )
        if metrics.get("system_shares_write_tested") == "No":
            notes.append(
                "No SYSVOL or NETLOGON share was write-tested, so write access to them is not scored."
            )
        else:
            judged.append(
                _coverage_note(
                    coverage["system"],
                    "Write",
                    "SYSVOL or NETLOGON share",
                    "SYSVOL or NETLOGON shares",
                    "write access to SYSVOL and NETLOGON is",
                )
            )
    notes.extend(note for note in judged if note)

    if not sampling_in_scope:
        notes.append("File contents were not sampled: content sampling is not in this project's scope.")
    elif metrics.get("sampled") == "No":
        notes.append(
            "File contents were not sampled, so credentials, regulated data and sensitive file names are "
            "not scored."
        )
    else:
        if not uploaded["findings"]:
            notes.append(
                "The findings file has not been uploaded, so credentials, regulated data and sensitive file "
                "names are not scored."
            )
        findings_unread = coverage.get("findings_unread") or 0
        if findings_unread:
            notes.append(
                f"{_count(findings_unread, 'row of the findings file has', 'rows of the findings file have')} "
                "a stage or category that could not be read and is not counted, so a metric with no other "
                "finding is not scored."
            )
        if not uploaded["summary"]:
            notes.append(
                "The sampling summary has not been uploaded, so it is not known how many shares were cut short."
            )
        elif metrics.get("shares_sampled") == 0:
            notes.append("The sampling summary lists no sampled share.")
        truncation_unread = coverage.get("truncation_unread") or 0
        if truncation_unread:
            shares = _count(truncation_unread, "sampled share was", "sampled shares were")
            notes.append(f"It is not known whether {shares} cut short.")
        truncated = metrics.get("shares_truncated") or 0
        if truncated:
            notes.append(
                f"{truncated} of {metrics.get('shares_sampled')} sampled shares were cut short by a depth, "
                "entry, file-count or time limit. A share that was cut short and has no findings was not "
                "fully sampled; it is not clean."
            )
    return notes


def _no_coverage() -> Dict[str, Any]:
    return {
        "inventory_unread": 0,
        "read": _tally(()),
        "write": _tally(()),
        "admin": _tally(()),
        "system": _tally(()),
        "findings_unread": 0,
        "truncation_unread": 0,
        "error_stages_unread": 0,
    }


def shares_metrics(artifacts: Mapping[str, Any], context: Mapping[str, Any]) -> Dict[str, Any]:
    """Return the workbook values of the File Shares area, worked out from the uploaded rows.

    A count whose file is not uploaded is ``None``, never 0. Nothing returned
    holds a path.
    """

    return _analyse(artifacts, context)[0]


def _analyse(artifacts: Mapping[str, Any], context: Mapping[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Return the workbook values and, for the scorer, what each metric could and could not judge."""

    sampling_in_scope = content_sampling_in_scope(context)
    uploaded = {
        "shares": upload_present(artifacts, SHARES_UPLOAD),
        "findings": sampling_in_scope and upload_present(artifacts, FINDINGS_UPLOAD),
        "summary": sampling_in_scope and upload_present(artifacts, SUMMARY_UPLOAD),
        "errors": upload_present(artifacts, ERRORS_UPLOAD),
        "cleanup": upload_present(artifacts, CLEANUP_UPLOAD),
    }
    metrics: Dict[str, Any] = dict(_NOTHING_UPLOADED)
    metrics["cleanup_shares"] = []
    coverage = _no_coverage()

    if uploaded["shares"]:
        inventory, judged = _inventory_metrics(upload_rows(artifacts, SHARES_UPLOAD))
        metrics.update(inventory)
        coverage.update(judged)
    if uploaded["errors"]:
        stages = [norm(row.get("Stage")) for row in upload_rows(artifacts, ERRORS_UPLOAD)]
        metrics["hosts_unreachable"] = stages.count("reachability")
        metrics["enumerate_errors"] = stages.count("enumerate")
        coverage["error_stages_unread"] = sum(1 for stage in stages if stage not in _ERROR_STAGE_WORDS)

    metrics["sampled"] = _yes_no(uploaded["findings"] or uploaded["summary"])
    if uploaded["summary"]:
        truncated = [norm(row.get("Truncated")) for row in upload_rows(artifacts, SUMMARY_UPLOAD)]
        metrics["shares_sampled"] = len(truncated)
        metrics["shares_truncated"] = truncated.count("yes")
        coverage["truncation_unread"] = sum(1 for word in truncated if word not in _TRUNCATED_WORDS)
    if uploaded["findings"]:
        findings, coverage["findings_unread"] = _finding_metrics(upload_rows(artifacts, FINDINGS_UPLOAD))
        metrics.update(findings)

    # The tool writes the cleanup file only when it left a file behind, so
    # with the inventory uploaded and no cleanup file there is nothing to remove.
    if uploaded["cleanup"]:
        cleanup_rows = upload_rows(artifacts, CLEANUP_UPLOAD)
        metrics["cleanup_files"] = len(cleanup_rows)
        metrics["cleanup_shares"] = _cleanup_shares(cleanup_rows)
    elif uploaded["shares"]:
        metrics["cleanup_files"] = 0
    metrics["cleanup_action_required"] = bool(metrics["cleanup_files"])

    metrics["warnings"] = _warnings(metrics, uploaded, sampling_in_scope, coverage)
    return metrics, coverage


def derive_shares(
    area: Dict[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> Dict[str, Any]:
    """Work the uploaded rows into the counts and coverage notes of ``workbook_data["shares"]``."""

    return shares_metrics(artifacts, context)


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------

_NO_INVENTORY = "The share inventory has not been uploaded."
_NO_HOSTS = "The share inventory lists no hosts."
_NOT_WRITE_TESTED = "Write access was not tested."
_NOT_SAMPLED = "File contents were not sampled."
_NO_FINDINGS_FILE = "The findings file has not been uploaded."
_NOTHING_SAMPLED = "No share was sampled."
_FINDING_COUNT_KEYS = (
    "credential_content_files",
    "credential_filename_files",
    "regulated_content_files",
    "sensitive_filename_files",
)


def _unanswered(tally: Tally, access: str, one: str, many: str) -> Optional[str]:
    """Return why a metric with no positive cannot be scored 1, or ``None`` when every share answered."""

    lead = _not_judged(tally, access, one, many)
    if lead is None:
        return None
    return f"{lead}, and none was found {'readable' if access == 'Read' else 'writable'}."


def _score_admin_share_access(metrics: Mapping[str, Any], coverage: Mapping[str, Any]) -> Scored:
    readable = metrics["admin_shares_readable"]
    if readable == 0:
        if metrics["admin_shares_tested"] != "Yes":
            return None, "No administrative share was tested."
        gap = _unanswered(coverage["admin"], "Read", "administrative share", "administrative shares")
        if gap:
            return None, gap
        return 1, "A regular domain user cannot read any administrative share."
    hosts = max(metrics["admin_share_hosts"], 1)
    return (
        6 if hosts >= 3 else 5,
        f"A regular domain user can read {_count(readable, 'administrative share', 'administrative shares')} "
        f"on {_count(hosts, 'host', 'hosts')}.",
    )


def _score_system_share_write(metrics: Mapping[str, Any], coverage: Mapping[str, Any]) -> Scored:
    if metrics["write_tested"] != "Yes":
        return None, _NOT_WRITE_TESTED
    if metrics["system_shares_write_tested"] != "Yes":
        return None, "No SYSVOL or NETLOGON share was write-tested."
    writable = metrics["system_shares_writable"]
    if writable == 0:
        gap = _unanswered(coverage["system"], "Write", "SYSVOL or NETLOGON share", "SYSVOL or NETLOGON shares")
        if gap:
            return None, gap
        return 1, "A regular domain user cannot write to SYSVOL or NETLOGON."
    shares = _count(writable, "SYSVOL or NETLOGON share", "SYSVOL or NETLOGON shares")
    return 6, f"A regular domain user can write to {shares}."


def _score_writable_shares(metrics: Mapping[str, Any], coverage: Mapping[str, Any]) -> Scored:
    if metrics["write_tested"] != "Yes":
        return None, _NOT_WRITE_TESTED
    writable = metrics["writable_shares"]
    if writable == 0:
        gap = _unanswered(coverage["write"], "Write", "standard share", "standard shares")
        if gap:
            return None, gap
        return 1, "A regular domain user cannot write to any standard share."
    return (
        5 if writable >= 10 else 4,
        f"A regular domain user can write to {_count(writable, 'standard share', 'standard shares')}.",
    )


def _score_readable_shares(metrics: Mapping[str, Any], coverage: Mapping[str, Any]) -> Scored:
    readable = metrics["readable_shares"]
    if readable == 0:
        gap = _unanswered(coverage["read"], "Read", "standard share", "standard shares")
        if gap:
            return None, gap
        return 1, "A regular domain user cannot read any standard share."
    return (
        3 if readable > 10 else 2,
        f"A regular domain user can read {_count(readable, 'standard share', 'standard shares')} "
        f"on {_count(max(metrics['readable_hosts'], 1), 'host', 'hosts')}.",
    )


def _sampling_gap(metrics: Mapping[str, Any]) -> Optional[str]:
    """Return why the sampled metrics cannot be scored, or ``None`` when they can."""

    if metrics["sampled"] != "Yes":
        return _NOT_SAMPLED
    if metrics["credential_content_files"] is None:
        return _NO_FINDINGS_FILE
    if metrics["shares_sampled"] == 0 and not any(metrics[key] for key in _FINDING_COUNT_KEYS):
        return _NOTHING_SAMPLED
    return None


def _findings_unread(coverage: Mapping[str, Any]) -> Optional[str]:
    """Return why a sampled metric with no finding cannot be scored 1, or ``None`` when every row was read."""

    unread = coverage["findings_unread"]
    if not unread:
        return None
    return (
        f"{_count(unread, 'row of the findings file has', 'rows of the findings file have')} a stage or "
        "category that could not be read, and no other finding counts here."
    )


def _score_exposed_credentials(metrics: Mapping[str, Any], coverage: Mapping[str, Any]) -> Scored:
    files = metrics["credential_content_files"]
    if files == 0:
        gap = _findings_unread(coverage)
        if gap:
            return None, gap
        return 1, "No credentials were found in the content of the sampled files."
    return 5, f"Credentials were found in the content of {_count(files, 'file', 'files')}."


def _score_exposed_regulated_data(metrics: Mapping[str, Any], coverage: Mapping[str, Any]) -> Scored:
    files = metrics["regulated_content_files"]
    matches = metrics["regulated_match_total"]
    if files == 0:
        gap = _findings_unread(coverage)
        if gap:
            return None, gap
        return 1, "No health or personal information patterns were found in the content of the sampled files."
    return (
        5 if files >= 3 or matches >= 10 else 4,
        f"Health or personal information patterns were found in {_count(files, 'file', 'files')} "
        f"({_count(matches, 'match', 'matches')} in all).",
    )


def _score_sensitive_filenames(metrics: Mapping[str, Any], coverage: Mapping[str, Any]) -> Scored:
    credential = metrics["credential_filename_files"]
    sensitive = metrics["sensitive_filename_files"]
    if credential > 0:
        others = ""
        if sensitive > 0:
            others = f" {_count(sensitive, 'other file has', 'other files have')} a sensitive name."
        return (
            4,
            f"{_count(credential, 'file has', 'files have')} a name that points to stored credentials "
            f"(password stores, keys, directory dumps or configuration files).{others} None was opened.",
        )
    if sensitive > 0:
        return (
            3,
            f"{_count(sensitive, 'file has', 'files have')} a sensitive name (backups, disk images, mail "
            "archives or health-related names). None was opened.",
        )
    gap = _findings_unread(coverage)
    if gap:
        return None, gap
    return 1, "No file was flagged by its name alone."


def score_shares(
    area: Mapping[str, Any], artifacts: Mapping[str, Any], context: Mapping[str, Any]
) -> OptionScore:
    """Score the seven File Shares metrics from the uploaded rows.

    A metric that was not tested is not assessed: it has no score and is left
    out of the aggregate. So is a metric with nothing found whose shares (or
    findings rows) did not all give an answer: "not known" is never a 1. The
    assessor's overrides, read from ``area``, win.
    """

    metrics, coverage = _analyse(artifacts, context)
    scores: Dict[str, Optional[int]] = {}
    notes: Dict[str, str] = {}

    if metrics["hosts_enumerated"] in (None, 0):
        reason = _NO_INVENTORY if metrics["hosts_enumerated"] is None else _NO_HOSTS
        inventory = {key: (None, reason) for key in SHARES_METRIC_KEYS}
    else:
        inventory = {
            "admin_share_access": _score_admin_share_access(metrics, coverage),
            "system_share_write": _score_system_share_write(metrics, coverage),
            "writable_shares": _score_writable_shares(metrics, coverage),
            "readable_shares": _score_readable_shares(metrics, coverage),
        }

    gap = _sampling_gap(metrics)
    if gap is not None:
        sampled = {
            key: (None, gap) for key in ("exposed_credentials", "exposed_regulated_data", "sensitive_filenames")
        }
    else:
        sampled = {
            "exposed_credentials": _score_exposed_credentials(metrics, coverage),
            "exposed_regulated_data": _score_exposed_regulated_data(metrics, coverage),
            "sensitive_filenames": _score_sensitive_filenames(metrics, coverage),
        }

    for key in SHARES_METRIC_KEYS:
        # The findings are scored on their own file: they do not wait on the inventory.
        score, note = sampled[key] if key in sampled else inventory[key]
        scores[key] = score
        notes[key] = note
    return finalize(scores, area, notes)


# ---------------------------------------------------------------------------
# CAP
# ---------------------------------------------------------------------------

# The cross-option fact naming the Active Directory domains (lower case) for
# which the AD Attack Paths Group Policy Preferences password entry is raised
# on this rebuild, with AD Attack Paths in the project's scope.
GPP_CAP_DOMAINS_FACT = "gpp_passwords_cap_domains"
_PATH_SEPARATOR_RE = re.compile(r"[\\/]+")


def _gpp_cap_domains(context: Mapping[str, Any]) -> Set[str]:
    facts = context.get("facts") if isinstance(context.get("facts"), Mapping) else {}
    listed = facts.get(GPP_CAP_DOMAINS_FACT)
    if not isinstance(listed, (list, tuple, set, frozenset)):
        return set()
    return {name.strip().rstrip(".").casefold() for name in listed if isinstance(name, str) and name.strip()}


def _gpp_policy_domain(row: Mapping[str, Any]) -> Optional[str]:
    """Return the domain whose Group Policy folder holds a finding's file, or ``None``.

    Group Policy Preferences files live under ``SYSVOL\\<domain>\\Policies``.
    A file in any other share, outside a ``Policies`` folder, or on a path
    that steps through ``.`` or ``..`` is tied to no domain.
    """

    share = _name(row.get("Share"))
    if share not in _SYSTEM_SHARE_NAMES:
        return None
    raw = str(row.get("Path") or "").strip()
    parts = [part.strip() for part in _PATH_SEPARATOR_RE.split(raw) if part.strip()]
    # A path written in full starts with its host and share.
    if raw.startswith(("\\\\", "//")) and len(parts) >= 2 and parts[1].casefold() == share:
        parts = parts[2:]
    if len(parts) < 3 or parts[1].casefold() != "policies" or any(part in (".", "..") for part in parts):
        return None
    return parts[0].rstrip(".").casefold()


def cap_shares(
    area: Mapping[str, Any],
    option_score: Optional[OptionScore],
    artifacts: Mapping[str, Any],
    context: Mapping[str, Any],
) -> List[str]:
    """Return the CAP issues to raise, worst first. Each is raised from a count, not from a score.

    A Group Policy Preferences password in a file is the issue the AD Attack
    Paths ``gpp_passwords`` metric already raises. A ``C-CPASSWORD`` finding
    is left to that entry only when the entry is really raised for the same
    domain: the file sits under ``SYSVOL\\<domain>\\Policies`` and
    ``<domain>`` is in the ``gpp_passwords_cap_domains`` fact. Any other
    credential, and any such finding that cannot be tied to a listed domain,
    raises the credentials entry here.
    """

    metrics = shares_metrics(artifacts, context)

    def _positive(key: str) -> bool:
        return (metrics.get(key) or 0) > 0

    credentials = _positive("credential_content_files")
    domains = _gpp_cap_domains(context)
    if credentials and domains:
        findings = [
            row
            for row in upload_rows(artifacts, FINDINGS_UPLOAD)
            if not (norm(row.get("RuleID")) == _GPP_RULE and _gpp_policy_domain(row) in domains)
        ]
        credentials = bool(_credential_content_files(findings))

    raised = {
        CAP_SYSTEM_WRITABLE: _positive("system_shares_writable"),
        CAP_ADMIN_SHARES: _positive("admin_shares_readable"),
        CAP_CREDENTIALS: credentials,
        CAP_REGULATED: _positive("regulated_content_files"),
        CAP_WRITABLE: _positive("writable_shares"),
        CAP_FILENAMES: _positive("credential_filename_files") or _positive("sensitive_filename_files"),
        CAP_READABLE: _positive("readable_shares"),
    }
    return [issue for issue in SHARES_CAP_ISSUES if raised[issue]]


# ---------------------------------------------------------------------------
# Card
# ---------------------------------------------------------------------------

# The card's request for the full-path findings list (see ``option_cards.CARD_ACTIONS``).
EXPORT_ACTION = "share_findings_export"

CLEANUP_NOTICE = (
    "Write-test files were left on the shares listed below and could not be deleted. Remove them by hand "
    "(each is named ecfirst-<8 characters>.txt, at the top of the share). This is an action for the "
    "assessor, not a finding against the client."
)

SHARES_CARD: Dict[str, Any] = {
    "intro": (
        "What a regular domain user can reach on the network's file shares, from cifs_verify.py. Full file "
        "paths stay in the uploaded rows; the report prints them masked."
    ),
    "sections": [
        {"type": "uploads", "title": "Files"},
        {
            "type": "notice",
            "style": "danger",
            "text": CLEANUP_NOTICE,
            "show_if": {"path": "cleanup_action_required", "equals": True},
        },
        {
            "type": "table",
            "title": "Shares with a write-test file to remove",
            "path": "cleanup_shares",
            "columns": [
                {"key": "host", "label": "Host"},
                {"key": "share", "label": "Share"},
                {"key": "files", "label": "Files"},
            ],
            "limit": 200,
            "show_if": {"path": "cleanup_action_required", "equals": True},
        },
        {
            "type": "warnings",
            "title": "Coverage",
            "help": "Read these with the scores: a low score is not a clean result where a test was not run.",
            "path": "warnings",
        },
        {
            "type": "metrics",
            "title": "Share inventory",
            "items": [
                {"path": "hosts_enumerated", "label": "Hosts with shares listed"},
                {"path": "hosts_unreachable", "label": "Hosts that could not be reached"},
                {"path": "enumerate_errors", "label": "Errors while listing shares"},
                {"path": "total_shares", "label": "Disk shares found"},
                {"path": "readable_shares", "label": "Standard shares readable by any domain user"},
                {"path": "readable_hosts", "label": "Hosts with a readable standard share"},
                {"path": "write_tested", "label": "Write access tested"},
                {"path": "writable_shares", "label": "Standard shares writable by any domain user"},
                {"path": "admin_shares_readable", "label": "Administrative shares readable"},
                {"path": "admin_share_hosts", "label": "Hosts with a readable administrative share"},
                {"path": "system_shares_writable", "label": "SYSVOL or NETLOGON shares writable"},
                {"path": "manual_shares", "label": "DFS referrals to verify by hand"},
                {"path": "cleanup_files", "label": "Write-test files left behind"},
            ],
        },
        {
            "type": "metrics",
            "title": "Content sampling",
            "help": "A file counted by its name was not opened: it is a lead, not confirmed exposure.",
            "comprehensive_only": True,
            "flag": CONTENT_SAMPLING_FLAG,
            "items": [
                {"path": "sampled", "label": "File contents sampled"},
                {"path": "shares_sampled", "label": "Shares sampled"},
                {"path": "shares_truncated", "label": "Shares cut short by a limit"},
                {"path": "credential_content_files", "label": "Files with credentials in their content"},
                {"path": "credential_filename_files", "label": "Files named like credential stores"},
                {"path": "regulated_content_files", "label": "Files with health or personal information"},
                {"path": "regulated_match_total", "label": "Health or personal information matches"},
                {"path": "sensitive_filename_files", "label": "Files with a sensitive name"},
            ],
        },
        {
            "type": "download",
            "title": "Findings list",
            "label": "Export findings list (full paths)",
            "text": (
                "One row for every stored finding, with the reference the report prints and the path in full. "
                + EXPORT_NOTICE
            ),
            "action": EXPORT_ACTION,
            "comprehensive_only": True,
            "flag": CONTENT_SAMPLING_FLAG,
            "show_if": {"path": "sampled", "equals": "Yes"},
        },
        {"type": "scores", "title": "Scores"},
    ],
}

DEFINITIONS: Tuple[OptionDefinition, ...] = (
    OptionDefinition(
        area="internal",
        option="shares",
        workbook_key="shares",
        label="File Shares",
        uploads=SHARES_UPLOADS,
        card=SHARES_CARD,
        metric_keys=SHARES_METRIC_KEYS,
        metric_labels=SHARES_METRIC_LABELS,
        derive=derive_shares,
        score=score_shares,
        cap=cap_shares,
        cap_section="shares",
        cap_defaults=SHARES_CAP_DEFAULTS,
    ),
)
