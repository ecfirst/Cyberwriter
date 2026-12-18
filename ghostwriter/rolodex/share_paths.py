"""How the rows of the file share files are written where a client reads them.

A path inside a share can hold a patient's name, an employee's name, a date
of birth or an account number. :func:`mask_share_path` is the one rule for
writing such a path where a client will read it; the report rows built here
carry only its output. The full path leaves a project only through the rows
of :func:`iter_share_export_rows`, which an assessor asks for by hand.

Nothing an uploaded cell holds is trusted to be what its column says. Every
row that reaches a report or an ordinary export is built here, column by
column, from an allow list: a host or share name is checked and scrubbed, a
word must be one the tool writes, a count must be a number, a date must be a
date, and prose (an error text, a remark, a note) is never copied at all.

Pure Python: nothing here needs Django.
"""

from __future__ import annotations

import datetime
import ipaddress
import re
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple

MASK = "\u2022\u2022\u2022"
USER_PLACEHOLDER = "<user>"
# Written in place of a host or share cell that does not hold a host or share name.
HOST_PLACEHOLDER = "<host>"
SHARE_PLACEHOLDER = "<share>"
MAX_HOST_CHARS = 255
MAX_SHARE_CHARS = 80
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

# Every ``Project.data_artifacts`` key a file share upload writes.
SHARE_ARTIFACT_KEYS: Tuple[str, ...] = (
    "shares",
    "shares_findings",
    "shares_summary",
    "shares_errors",
    "shares_cleanup",
)
# The keys whose rows carry a raw path: the findings and cleanup files in
# their ``Path`` column, the errors file in the text of its ``Error`` column.
# None of them goes into an ordinary export, masked or not.
SHARE_PATH_ARTIFACT_KEYS: Tuple[str, ...] = ("shares_findings", "shares_cleanup", "shares_errors")
# The keys whose client-facing rows an ordinary supplemental export may hold.
SHARE_BUNDLE_ARTIFACT_KEYS: Tuple[str, ...] = ("shares", "shares_summary")

# The words ``cifs_verify.py`` writes in each column that holds a word. A cell
# is shown only as one of these, spelled as here.
SHARE_COLUMN_WORDS: Dict[str, Tuple[str, ...]] = {
    "ShareClass": ("Standard", "Admin", "System"),
    "Type": ("Disk", "Printer", "Device", "IPC", "Unknown"),
    "EnumeratedAs": ("admin", "regular"),
    "Tested": ("Yes", "No"),
    "RegularRead": ("Yes", "No", "Manual", "Error"),
    "RegularWrite": ("Yes", "No", "Not Tested"),
    "Expected": ("Yes", "No"),
    "Truncated": ("Yes", "No"),
    "Stage": ("filename", "content"),
    "Category": ("Credential", "PHI", "PII", "SensitiveFile"),
    "ErrorStage": ("reachability", "enumerate", "read", "write", "sample"),
}

# The columns of each client-facing row, in order. ``Remark``, ``Notes`` and
# the text of ``Error`` are prose and are in none of them.
SHARE_INVENTORY_COLUMNS: Tuple[str, ...] = (
    "Host",
    "Share",
    "ShareClass",
    "Type",
    "EnumeratedAs",
    "Tested",
    "RegularRead",
    "RegularWrite",
    "RegularEntries",
    "AdminEntries",
    "Expected",
)
SHARE_SUMMARY_COLUMNS: Tuple[str, ...] = (
    "Host",
    "Share",
    "EntriesListed",
    "FilesOpened",
    "Truncated",
    "CredentialFindings",
    "PHIFindings",
    "PIIFindings",
    "SensitiveFileFindings",
    "AccessDeniedDirs",
    "Seconds",
)
# ``Error`` holds one of the fixed phrases of :func:`error_category`, never the uploaded text.
SHARE_ERROR_COLUMNS: Tuple[str, ...] = ("Host", "Share", "Stage", "Error", "Count")
# ``Path`` holds the output of :func:`mask_share_path`.
SHARE_CLEANUP_COLUMNS: Tuple[str, ...] = ("Host", "Share", "Path", "Count")
_INVENTORY_COUNT_COLUMNS = frozenset({"RegularEntries", "AdminEntries"})
_SUMMARY_NUMBER_COLUMNS = frozenset({"Seconds"})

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
# A host name: letters, figures, dots, hyphens and underscores (and the mask,
# so a name already scrubbed reads the same when it is checked again).
_HOST_RE = re.compile(r"^[\w.\-\u2022]+$")
# A share name: letters, figures, spaces and the punctuation a share name is
# given in practice (and the mask). A path separator, a colon, a quote, a
# control character and any look-alike of a separator are not among them.
_SHARE_RE = re.compile(r"^[\w $.\-&'()#!@~+,;=\[\]{}^%\u2022]+$")
_IP_CHARACTERS_RE = re.compile(r"^[0-9A-Fa-f:.]+$")
_WHOLE_NUMBER_RE = re.compile(r"^\d{1,15}$")
_NUMBER_RE = re.compile(r"^\d{1,15}(?:\.\d{1,6})?$")
# A date, or a date and time, written year first. Nothing else is a date here.
_MODIFIED_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})"
    r"(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:[.,]\d{1,9})?)?(?: ?(?:Z|[+-]\d{2}(?::?\d{2})?))?)?$"
)

_CATEGORY_LABELS = {
    "credential": "Credential",
    "phi": "Health information",
    "pii": "Personal information",
    "sensitivefile": "Sensitive file",
}
_CATEGORY_ORDER = ("credential", "phi", "pii", "sensitivefile")
_OTHER_CATEGORY = "Other"

# What went wrong on a row of the errors file, as a fixed phrase. The first
# entry with a word found in the tool's text gives the phrase; the text
# itself is never shown.
ERROR_UNREACHABLE = "Host unreachable"
ERROR_OTHER = "Other error"
ERROR_STAGE_OTHER = "other"
_ERROR_CATEGORIES: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("Write-test file could not be deleted", ("DELETE FAILED",)),
    ("Skipped after repeated authentication failures", ("RUN STOPPED", "SKIPPED")),
    (
        "Authentication failed",
        (
            "LOGON_FAILURE",
            "LOGONFAILURE",
            "ACCOUNT_LOCKED",
            "ACCOUNT_DISABLED",
            "PASSWORD_EXPIRED",
            "PASSWORD_MUST_CHANGE",
            "ACCOUNT_RESTRICTION",
            "AUTHENTICATION",
        ),
    ),
    ("DFS referral", ("PATH_NOT_COVERED",)),
    ("Access denied", ("ACCESS_DENIED", "PERMISSION DENIED")),
    ("Connection failed", ("TIMEOUT", "TIMED OUT", "CONNECTION", "GAIERROR")),
)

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
# Every rule the tool's specification lists, as it writes them in ``RuleID``.
SHARE_RULE_IDS: Tuple[str, ...] = tuple(_RULE_LABELS)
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


def _is_ip_address(text: str) -> bool:
    # Figures, dots and colons only: an IPv6 zone name is free text and is not let through.
    if not _IP_CHARACTERS_RE.match(text):
        return False
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def display_host(value: Any) -> str:
    """Return a host cell as it may be written where a client reads it.

    A host name or an IP address is kept, with an email address, a date, a
    Social Security number shape or a run of six or more digits taken out of
    it. A cell that is not a host name (it holds a path separator, a space or
    other characters, or is over-long) is written as the placeholder. A blank
    stays blank.
    """

    text = _text(value).strip("\\/").strip()
    if not text:
        return ""
    if len(text) > MAX_HOST_CHARS:
        return HOST_PLACEHOLDER
    address = text[1:-1] if text.startswith("[") and text.endswith("]") else text
    if _is_ip_address(address):
        return address
    if not _HOST_RE.match(text):
        return HOST_PLACEHOLDER
    return scrub_identifiers(text)


def display_share(value: Any) -> str:
    """Return a share cell as it may be written where a client reads it.

    A share name is kept, with the same identifiers taken out of it as from a
    host name. A cell that cannot be a share name (it holds a path separator
    or another character a share name does not hold, or is over-long) is
    written as the placeholder. A blank stays blank.
    """

    text = _text(value).strip("\\/").strip()
    if not text:
        return ""
    if len(text) > MAX_SHARE_CHARS or not _SHARE_RE.match(text):
        return SHARE_PLACEHOLDER
    return scrub_identifiers(text)


def mask_share_path(host: Any, share: Any, path: Any) -> str:
    """Return ``path`` as it may be written in a document a client reads.

    The host, the share and the first folder under the share are kept. Deeper
    folders are replaced by one marker giving their number. A person's folder
    is written ``<user>``. The file name keeps two characters and its
    extension. An email address, a date, a Social Security number shape or a
    run of six or more digits is taken out of whatever is still shown, the
    host and the share included; a host or share cell that is not a host or
    share name is written as its placeholder.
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

    prefix = "\\\\" + "\\".join(part for part in (display_host(host), display_share(share)) if part)
    return "\\".join([prefix] + shown)


# ---------------------------------------------------------------------------
# Cells: a word, a count, a date
# ---------------------------------------------------------------------------


def column_word(column: str, value: Any) -> str:
    """Return ``value`` as the tool spells it when it is one of ``column``'s words, otherwise blank."""

    wanted = _squash(value)
    for word in SHARE_COLUMN_WORDS.get(column, ()):
        if _squash(word) == wanted:
            return word
    return ""


def _whole_number(value: Any) -> str:
    text = _text(value)
    return str(int(text)) if _WHOLE_NUMBER_RE.match(text) else ""


def _number(value: Any) -> str:
    text = _text(value)
    return text if _NUMBER_RE.match(text) else ""


def _parse_modified(value: Any) -> Tuple[Optional[datetime.datetime], bool]:
    """Return the date and time ``value`` writes and whether it gives a time; ``None`` when it is not a date."""

    text = _text(value)
    match = _MODIFIED_RE.match(text)
    if match:
        year, month, day, hour, minute, second = (int(part) if part else 0 for part in match.groups())
        try:
            return datetime.datetime(year, month, day, hour, minute, second), match.group(4) is not None
        except ValueError:
            return None, False
    # Any other spelling the standard library reads as an ISO 8601 date or
    # date and time (the same test an upload's date column has to pass).
    if not text or len(text) > 40:
        return None, False
    try:
        return datetime.datetime.combine(datetime.date.fromisoformat(text), datetime.time()), False
    except ValueError:
        pass
    try:
        return datetime.datetime.fromisoformat(text).replace(tzinfo=None, microsecond=0), True
    except ValueError:
        return None, False


def modified_date(value: Any) -> str:
    """Return a ``Modified`` cell as ``YYYY-MM-DD``. Anything that is not a date gives a blank."""

    parsed, _ = _parse_modified(value)
    return parsed.date().isoformat() if parsed else ""


def modified_timestamp(value: Any) -> str:
    """Return a ``Modified`` cell as ``YYYY-MM-DD HH:MM:SS``, or as a date when it gives no time.

    Anything that is not a date gives a blank: the cell is never returned as it was uploaded.
    """

    parsed, has_time = _parse_modified(value)
    if not parsed:
        return ""
    return parsed.isoformat(sep=" ") if has_time else parsed.date().isoformat()


# ---------------------------------------------------------------------------
# The inventory, summary, errors and cleanup files as a client may read them
# ---------------------------------------------------------------------------


def _stored_rows(rows: Any) -> List[Mapping[str, Any]]:
    return [row for row in rows if isinstance(row, Mapping)] if isinstance(rows, (list, tuple)) else []


def _named(row: Mapping[str, Any]) -> Dict[str, str]:
    return {"Host": display_host(row.get("Host")), "Share": display_share(row.get("Share"))}


def build_share_inventory_rows(rows: Any) -> List[Dict[str, str]]:
    """Return the share inventory rows a document may print: :data:`SHARE_INVENTORY_COLUMNS` only.

    The share comment (``Remark``) and ``Notes`` are prose and are left out.
    """

    built: List[Dict[str, str]] = []
    for row in _stored_rows(rows):
        entry = _named(row)
        for column in SHARE_INVENTORY_COLUMNS[2:]:
            if column in _INVENTORY_COUNT_COLUMNS:
                entry[column] = _whole_number(row.get(column))
            else:
                entry[column] = column_word(column, row.get(column))
        built.append(entry)
    return built


def build_share_summary_rows(rows: Any) -> List[Dict[str, str]]:
    """Return the sampling summary rows a document may print: :data:`SHARE_SUMMARY_COLUMNS` only."""

    built: List[Dict[str, str]] = []
    for row in _stored_rows(rows):
        entry = _named(row)
        for column in SHARE_SUMMARY_COLUMNS[2:]:
            if column == "Truncated":
                entry[column] = column_word(column, row.get(column))
            elif column in _SUMMARY_NUMBER_COLUMNS:
                entry[column] = _number(row.get(column))
            else:
                entry[column] = _whole_number(row.get(column))
        built.append(entry)
    return built


def error_stage(stage: Any) -> str:
    """Return the stage of an error row as the tool spells it, or ``other``."""

    return column_word("ErrorStage", stage) or ERROR_STAGE_OTHER


def error_category(stage: Any, error: Any) -> str:
    """Return what went wrong on an error row as one of a fixed set of phrases.

    The phrase comes from the stage and from words the tool is known to
    write. The text of the ``Error`` cell is never returned: it can quote a
    path, in any spelling.
    """

    text = _text(error).upper()
    if error_stage(stage) == "reachability" or text == "UNREACHABLE":
        return ERROR_UNREACHABLE
    for phrase, words in _ERROR_CATEGORIES:
        if any(word in text for word in words):
            return phrase
    return ERROR_OTHER


def _counted(rows: Iterable[Tuple[str, ...]], columns: Sequence[str]) -> List[Dict[str, Any]]:
    """Return one row per distinct tuple, in the order first met, with how often it was met."""

    counts: Dict[Tuple[str, ...], int] = {}
    for row in rows:
        counts[row] = counts.get(row, 0) + 1
    return [dict(zip(columns, row + (count,))) for row, count in counts.items()]


def build_share_error_rows(rows: Any) -> List[Dict[str, Any]]:
    """Return the error rows a document may print: host, share, stage, a fixed phrase and a count.

    Rows that read alike are one row whose ``Count`` is their number.
    """

    return _counted(
        (
            (
                display_host(row.get("Host")),
                display_share(row.get("Share")),
                error_stage(row.get("Stage")),
                error_category(row.get("Stage"), row.get("Error")),
            )
            for row in _stored_rows(rows)
        ),
        SHARE_ERROR_COLUMNS,
    )


def build_share_cleanup_rows(rows: Any) -> List[Dict[str, Any]]:
    """Return the cleanup rows a document may print: host, share, the masked path and a count."""

    return _counted(
        (
            (
                display_host(row.get("Host")),
                display_share(row.get("Share")),
                mask_share_path(row.get("Host"), row.get("Share"), row.get("Path")),
            )
            for row in _stored_rows(rows)
        ),
        SHARE_CLEANUP_COLUMNS,
    )


_CLIENT_ROW_BUILDERS = {
    "shares": (SHARE_INVENTORY_COLUMNS, build_share_inventory_rows),
    "shares_summary": (SHARE_SUMMARY_COLUMNS, build_share_summary_rows),
    "shares_errors": (SHARE_ERROR_COLUMNS, build_share_error_rows),
    "shares_cleanup": (SHARE_CLEANUP_COLUMNS, build_share_cleanup_rows),
}


def share_client_columns(artifact_key: str) -> Tuple[str, ...]:
    """Return the columns of the client-facing rows of a share artifact (none for the findings)."""

    return _CLIENT_ROW_BUILDERS[artifact_key][0] if artifact_key in _CLIENT_ROW_BUILDERS else ()


def build_share_client_rows(artifact_key: str, rows: Any) -> List[Dict[str, Any]]:
    """Return the rows of a share artifact as a client may read them.

    The findings have no such rows here: a report prints
    :func:`build_share_report_rows`.
    """

    if artifact_key not in _CLIENT_ROW_BUILDERS:
        return []
    return _CLIENT_ROW_BUILDERS[artifact_key][1](rows)


def build_share_client_artifacts(artifacts: Any) -> Dict[str, List[Dict[str, Any]]]:
    """Return the client-facing rows of every share artifact ``artifacts`` holds.

    The findings key is never among them. The stored rows are not changed.
    """

    if not isinstance(artifacts, Mapping):
        return {}
    present = [key for key in _CLIENT_ROW_BUILDERS if key in artifacts]
    return {key: build_share_client_rows(key, artifacts.get(key)) for key in present}


def clean_cleanup_shares(rows: Any) -> List[Dict[str, Any]]:
    """Return the ``cleanup_shares`` list of the File Shares workbook values, checked again.

    Each entry keeps its host, its share and its number of files; a host or
    share that is not a name is written as its placeholder.
    """

    cleaned: List[Dict[str, Any]] = []
    for row in _stored_rows(rows):
        files = row.get("files")
        cleaned.append(
            {
                "host": display_host(row.get("host")),
                "share": display_share(row.get("share")),
                "files": files if isinstance(files, int) and not isinstance(files, bool) and files >= 0 else 0,
            }
        )
    return cleaned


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

    ``host`` and ``share`` are :func:`display_host` and :func:`display_share`
    of the stored cells, and ``modified`` is a date or blank. The rows are
    grouped by the stored host and share, as the export lists them, so two
    shares stay two groups even when their names are written alike.
    """

    shares: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for reference, row in _referenced(findings):
        host = _text(row.get("Host"))
        share = _text(row.get("Share"))
        shown_host = display_host(host)
        shown_share = display_share(share)
        category = _squash(row.get("Category"))
        stage = _squash(row.get("Stage"))
        entry = {
            "reference": reference,
            "references": [reference],
            "host": shown_host,
            "share": shown_share,
            "path": mask_share_path(host, share, row.get("Path")),
            "category": category_label(category),
            "what_matched": what_matched_label(row.get("RuleID"), stage),
            "matched_on": matched_on_label(stage),
            "modified": modified_date(row.get("Modified")),
            "count": 1,
            "more": False,
            "text": "",
        }
        group = shares.setdefault(
            (host.casefold(), share.casefold()),
            {"host": shown_host, "share": shown_share, "rows": {}, "order": {}},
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


def iter_share_export_rows(findings: Iterable[Mapping[str, Any]]) -> Iterator[Dict[str, Any]]:
    """Yield one row per stored finding for the full-path findings list, in reference order.

    The rows are keyed by :data:`EXPORT_COLUMNS`. This is the one place the
    path, the host and the share leave as they are stored. The references
    are the ones :func:`build_share_report_rows` gives. ``Modified`` is a
    date and time or blank, never the cell as uploaded.
    """

    for reference, row in _referenced(findings):
        host = _text(row.get("Host"))
        share = _text(row.get("Share"))
        stage = _squash(row.get("Stage"))
        yield {
            "Reference": reference,
            "Host": host,
            "Share": share,
            "Path": _text(row.get("Path")),
            "Category": category_label(row.get("Category")),
            "What matched": what_matched_label(row.get("RuleID"), stage),
            "Opened or matched on name": matched_on_label(stage),
            "Modified": modified_timestamp(row.get("Modified")),
            "Path as written in the report": mask_share_path(host, share, row.get("Path")),
        }


def build_share_export_rows(findings: Iterable[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Return the rows of :func:`iter_share_export_rows` as a list."""

    return list(iter_share_export_rows(findings))
