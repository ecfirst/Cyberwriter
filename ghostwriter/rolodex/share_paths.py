"""How a file share path is written into a generated document.

A path inside a share can hold a patient's name, an employee's name, a date
of birth or an account number. :func:`mask_share_path` is the one rule for
writing such a path where a client will read it; the report rows built here
carry only its output. The full path leaves a project only through the rows
of :func:`build_share_export_rows`, which an assessor asks for by hand.

Pure Python: nothing here needs Django.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

MASK = "\u2022\u2022\u2022"
USER_PLACEHOLDER = "<user>"
REPORT_ROWS_PER_SHARE = 25

EXPORT_NOTICE = (
    "Contains full file paths, which may include personal information. Send only through a protected channel."
)
EXPORT_COLUMNS: Tuple[str, ...] = (
    "Reference",
    "Host",
    "Share",
    "Path",
    "Category",
    "What matched",
    "Opened or matched on name",
    "Modified",
    "Path as written in the report",
)

# The ``Project.data_artifacts`` keys whose rows carry a raw path: the
# findings and cleanup files in their ``Path`` column, the errors file in the
# text of its ``Error`` column.
SHARE_PATH_ARTIFACT_KEYS: Tuple[str, ...] = ("shares_findings", "shares_cleanup", "shares_errors")

# A folder with one of these names holds one folder per person.
_USER_PARENTS = frozenset(
    {
        "users",
        "home",
        "homes",
        "profiles",
        "userdata",
        "redirected",
        "folderredirection",
        "documentsandsettings",
    }
)

_MONTH = (
    r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?"
    r"|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)"
)
# What must not be read in a part of a path that is still shown.
_IDENTIFIER_RE = re.compile(
    # an email address
    r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+"
    # anything shaped like a Social Security number
    r"|(?<!\d)\d{3}[-. ]\d{2}[-. ]\d{4}(?!\d)"
    # a date in figures, year first or year last
    r"|(?<!\d)\d{4}[-._/ ]\d{1,2}[-._/ ]\d{1,2}(?!\d)"
    r"|(?<!\d)\d{1,2}[-._/ ]\d{1,2}[-._/ ]\d{2,4}(?!\d)"
    # a date with the month in words
    r"|(?<![A-Za-z])" + _MONTH + r"\.?[ ._,\-]*\d{1,2}(?:st|nd|rd|th)?[ ._,\-]+\d{2,4}(?!\d)"
    r"|(?<!\d)\d{1,2}(?:st|nd|rd|th)?[ ._\-]*" + _MONTH + r"\.?[ ._,\-]*\d{2,4}(?!\d)"
    # a run of six or more digits
    r"|\d{6,}",
    re.IGNORECASE,
)
_EXTENSION_RE = re.compile(r"^[A-Za-z0-9]{1,12}$")
_SEPARATOR_RE = re.compile(r"[\\/]+")
# A full path inside a sentence: host, share, and whatever follows them. A path
# may hold spaces, commas and quotes, so its end cannot be found and everything
# from the share on is taken.
_UNC_IN_TEXT_RE = re.compile(r"(?:\\{2,}|//)([^\\/\s'\"]+)[\\/]+([^\\/]+)([\\/].*)?", re.DOTALL)

_CATEGORY_LABELS = {
    "credential": "Credential",
    "phi": "Health information",
    "pii": "Personal information",
    "sensitivefile": "Sensitive file",
}
_CATEGORY_ORDER = ("credential", "phi", "pii", "sensitivefile")
_OTHER_CATEGORY = "Other"

_STAGE_LABELS = {"content": "Opened", "filename": "Matched on name"}
_STAGE_ORDER = ("content", "filename")

_RULE_LABELS = {
    "F-KEEPASS": "password manager database",
    "F-PRIVKEY": "private key file",
    "F-CREDNAME": "file named for passwords or credentials",
    "F-CONFIG": "configuration file of a kind that often holds credentials",
    "F-DIRDUMP": "account database or memory dump",
    "C-PASSASSIGN": "password assignment in a script",
    "C-CONNSTR": "connection string with a password",
    "C-NETUSE": "drive mapping or stored credential command with a password",
    "C-PSSECURE": "PowerShell password written in plain text",
    "C-PRIVKEY": "private key in the file",
    "C-AWSKEY": "AWS access key",
    "C-CPASSWORD": "Group Policy Preferences password",
    "C-BEARER": "authorization token in a request header",
    "F-PHINAME": "file named for health information",
    "C-MRN": "medical record number",
    "C-DOB": "date of birth",
    "C-HL7": "HL7 health message",
    "C-PATIENT": "patient name or identifier",
    "C-SSN": "Social Security number pattern",
    "C-CARD": "payment card number pattern",
    "F-BACKUP": "database backup or dump file",
    "F-DISK": "virtual disk image",
    "F-MAIL": "mail archive",
}
_UNKNOWN_RULE_LABELS = {"content": "match in the file", "filename": "match on the file name"}


def _text(value: Any) -> str:
    return "" if value is None else str(value).strip()


def _squash(value: Any) -> str:
    """Lower-case ``value`` with the spaces taken out, for comparing a tool's words."""

    return "".join(_text(value).split()).casefold()


def _is_user_parent(name: Any) -> bool:
    return _squash(_text(name).rstrip("$")) in _USER_PARENTS


def scrub_identifiers(text: Any) -> str:
    """Replace an email address, a date, a Social Security number shape or six or more digits by the mask."""

    return _IDENTIFIER_RE.sub(MASK, _text(text))


def _split_extension(name: str) -> Tuple[str, str]:
    """Return ``(name without its extension, extension with its dot)``.

    Only letters and figures after the last dot count as an extension, so a
    name such as ``Dr. Smith notes`` has none.
    """

    dot = name.rfind(".")
    if dot <= 0:
        return name, ""
    extension = name[dot + 1 :]
    if not _EXTENSION_RE.match(extension) or _IDENTIFIER_RE.search(extension):
        return name, ""
    return name[:dot], "." + extension


def _mask_file_name(name: str) -> str:
    """Return the first two characters, the mask and the extension of ``name``.

    A name of three characters or fewer, or one whose leading characters are
    part of an identifier, is masked whole.
    """

    stem, extension = _split_extension(name)
    lead = stem[:2]
    if len(stem) <= 3 or any(match.start() < 2 for match in _IDENTIFIER_RE.finditer(name)):
        lead = ""
    return f"{lead}{MASK}{extension}"


def _hidden_marker(count: int) -> str:
    return f"\u2026{count} folder{'' if count == 1 else 's'}\u2026"


def _split_path(host: str, share: str, path: Any) -> Tuple[List[str], Optional[str]]:
    """Return the folders of ``path`` and its file name (``None`` when it names a folder)."""

    raw = _text(path)
    names_folder = raw.endswith(("\\", "/"))
    parts = [part for part in _SEPARATOR_RE.split(raw) if part.strip() and part.strip() != "."]
    # A path written in full: drop the host and share it starts with.
    if (
        raw.startswith(("\\\\", "//"))
        and len(parts) >= 2
        and parts[0].strip().casefold() == host.casefold()
        and parts[1].strip().casefold() == share.casefold()
    ):
        parts = parts[2:]
    if names_folder or not parts:
        return parts, None
    return parts[:-1], parts[-1]


def mask_share_path(host: Any, share: Any, path: Any) -> str:
    """Return ``path`` as it may be written in a document a client reads.

    The host, the share and the first folder under the share are kept. Deeper
    folders are replaced by one marker giving their number. A person's folder
    is written ``<user>``. The file name keeps two characters and its
    extension. An email address, a date, a Social Security number shape or a
    run of six or more digits is taken out of whatever is still shown.
    """

    host_text = _text(host).strip("\\/")
    share_text = _text(share).strip("\\/")
    folders, file_name = _split_path(host_text, share_text, path)

    shown: List[str] = []
    hidden = len(folders)
    if folders:
        hidden -= 1
        if _is_user_parent(share_text):
            shown.append(USER_PLACEHOLDER)
        else:
            shown.append(scrub_identifiers(folders[0]))
            if _is_user_parent(folders[0]) and len(folders) > 1:
                shown.append(USER_PLACEHOLDER)
                hidden -= 1
    if hidden > 0:
        shown.append(_hidden_marker(hidden))
    if file_name is not None:
        shown.append(_mask_file_name(file_name))

    prefix = "\\\\" + "\\".join(part for part in (host_text, share_text) if part)
    return "\\".join([prefix] + shown)


def mask_paths_in_text(text: Any) -> str:
    """Return ``text`` with any path in it taken out.

    A full path is cut back to its host and share. Any other text holding a
    backslash is cut where the path seems to start (the last quote or colon
    before the backslash), since where a path ends cannot be told.
    """

    value = "" if text is None else str(text)
    match = _UNC_IN_TEXT_RE.search(value)
    if match and "\\" not in value[: match.start()]:
        if not match.group(3):
            return value
        kept = "\\".join(part.strip() for part in (match.group(1), match.group(2)))
        return f"{value[: match.start()]}\\\\{kept}\\\u2026"
    slash = value.find("\\")
    if slash < 0:
        return value
    quote = max(value.rfind("'", 0, slash), value.rfind('"', 0, slash))
    colon = value.rfind(":", 0, slash)
    cut = max(quote, colon + 1 if colon >= 0 else -1, 0)
    kept = value[:cut].rstrip()
    return f"{kept} \u2026" if kept else "\u2026"


def mask_rows(
    rows: Any,
    path_column: str = "Path",
    *,
    host_column: str = "Host",
    share_column: str = "Share",
    text_columns: Sequence[str] = ("Error",),
) -> List[Dict[str, Any]]:
    """Return copies of cleanup or error rows that a document may print.

    The path in ``path_column`` is masked, and a full path quoted in the text
    of a ``text_columns`` cell is cut back to its host and share.
    """

    masked: List[Dict[str, Any]] = []
    for row in rows if isinstance(rows, (list, tuple)) else []:
        if not isinstance(row, Mapping):
            continue
        copy = dict(row)
        if path_column in copy:
            copy[path_column] = mask_share_path(
                row.get(host_column), row.get(share_column), row.get(path_column)
            )
        for column in text_columns:
            if column in copy and column != path_column:
                copy[column] = mask_paths_in_text(copy[column])
        masked.append(copy)
    return masked


# ---------------------------------------------------------------------------
# Findings rows: the report's table and the full-path export
# ---------------------------------------------------------------------------


def category_label(category: Any) -> str:
    """Return a finding's category in plain words."""

    return _CATEGORY_LABELS.get(_squash(category), _OTHER_CATEGORY)


def what_matched_label(rule_id: Any, stage: Any = None) -> str:
    """Return what a rule looks for, in plain words. An unknown rule is not echoed."""

    label = _RULE_LABELS.get(_text(rule_id).upper())
    if label:
        return label
    return _UNKNOWN_RULE_LABELS.get(_squash(stage), "match")


def matched_on_label(stage: Any) -> str:
    """Return whether the file was opened or matched on its name."""

    return _STAGE_LABELS.get(_squash(stage), "")


def _rank(value: str, order: Sequence[str]) -> int:
    return order.index(value) if value in order else len(order)


def _referenced(findings: Any) -> List[Tuple[str, Mapping[str, Any]]]:
    """Return every stored finding with its reference, in host, share, path order.

    The numbering runs over all the stored rows, so the report (which
    collapses and limits them) and the export name a row alike.
    """

    stored = findings if isinstance(findings, (list, tuple)) else []
    rows = [row for row in stored if isinstance(row, Mapping)]

    def _order(item: Tuple[int, Mapping[str, Any]]) -> Tuple[Any, ...]:
        index, row = item
        return (
            _text(row.get("Host")).casefold(),
            _text(row.get("Share")).casefold(),
            _SEPARATOR_RE.sub("\\\\", _text(row.get("Path"))).casefold(),
            _rank(_squash(row.get("Stage")), _STAGE_ORDER),
            _text(row.get("RuleID")).upper(),
            index,
        )

    ordered = sorted(enumerate(rows), key=_order)
    return [(f"FS-{number:04d}", row) for number, (_, row) in enumerate(ordered, start=1)]


def _modified_date(value: Any) -> str:
    text = _text(value)
    return text[:10] if re.match(r"^\d{4}-\d{2}-\d{2}", text) else text


def build_share_report_rows(findings: Iterable[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Return the findings rows the report prints. None of them holds a raw path.

    Each row has ``reference`` (``FS-0001``), ``references``, ``host``,
    ``share``, ``path`` (masked), ``category``, ``what_matched``,
    ``matched_on``, ``modified``, ``count``, ``more`` and ``text``. Rows that
    read alike once the path is masked are one row whose ``count`` is the
    number of findings behind it and whose ``reference`` is the first of
    them. A share shows at most 25 rows: credentials, health information,
    personal information, then sensitive files, opened files before files
    matched on name. What is left over is one closing row with ``more`` set,
    ``count`` rows left out and ``text`` reading "and N more in this share".
    """

    shares: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for reference, row in _referenced(findings):
        host = _text(row.get("Host"))
        share = _text(row.get("Share"))
        category = _squash(row.get("Category"))
        stage = _squash(row.get("Stage"))
        entry = {
            "reference": reference,
            "references": [reference],
            "host": host,
            "share": share,
            "path": mask_share_path(host, share, row.get("Path")),
            "category": category_label(category),
            "what_matched": what_matched_label(row.get("RuleID"), stage),
            "matched_on": matched_on_label(stage),
            "modified": _modified_date(row.get("Modified")),
            "count": 1,
            "more": False,
            "text": "",
        }
        group = shares.setdefault(
            (host.casefold(), share.casefold()), {"host": host, "share": share, "rows": {}, "order": {}}
        )
        identity = (entry["path"], entry["category"], entry["what_matched"], entry["matched_on"])
        existing = group["rows"].get(identity)
        if existing is None:
            group["rows"][identity] = entry
            group["order"][identity] = (_rank(category, _CATEGORY_ORDER), _rank(stage, _STAGE_ORDER))
        else:
            existing["count"] += 1
            existing["references"].append(reference)
            existing["modified"] = max(existing["modified"], entry["modified"])

    report_rows: List[Dict[str, Any]] = []
    for key in sorted(shares):
        group = shares[key]
        # References were given in order, so sorting is stable on them.
        ordered = sorted(group["rows"], key=lambda identity: group["order"][identity])
        report_rows.extend(group["rows"][identity] for identity in ordered[:REPORT_ROWS_PER_SHARE])
        left_over = [group["rows"][identity] for identity in ordered[REPORT_ROWS_PER_SHARE:]]
        if left_over:
            report_rows.append(
                {
                    "reference": "",
                    "references": [],
                    "host": group["host"],
                    "share": group["share"],
                    "path": "",
                    "category": "",
                    "what_matched": "",
                    "matched_on": "",
                    "modified": "",
                    "count": len(left_over),
                    "more": True,
                    "text": f"and {len(left_over)} more in this share",
                }
            )
    return report_rows


def build_share_export_rows(findings: Iterable[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Return one row per stored finding for the full-path findings list.

    The rows are keyed by :data:`EXPORT_COLUMNS` and hold the path in full.
    The references are the ones :func:`build_share_report_rows` gives.
    """

    rows: List[Dict[str, Any]] = []
    for reference, row in _referenced(findings):
        host = _text(row.get("Host"))
        share = _text(row.get("Share"))
        stage = _squash(row.get("Stage"))
        rows.append(
            {
                "Reference": reference,
                "Host": host,
                "Share": share,
                "Path": _text(row.get("Path")),
                "Category": category_label(row.get("Category")),
                "What matched": what_matched_label(row.get("RuleID"), stage),
                "Opened or matched on name": matched_on_label(stage),
                "Modified": _text(row.get("Modified")),
                "Path as written in the report": mask_share_path(host, share, row.get("Path")),
            }
        )
    return rows
