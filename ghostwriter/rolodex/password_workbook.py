"""The detailed password workbook, as the analyst downloads it and as the client receives it.

One renderer for both, so the two never drift apart.

* Every cell is written as what it holds. The workbook does not interpret
  text: a recovered password such as ``=1+1`` stays that text, never a
  formula, and nothing becomes a hyperlink (review finding CW-PW-01).
* The ``duplicates`` tab is worked out from the stored rows of the cracking
  file whenever they are kept, whatever layout the stored list has
  (CW-PW-02), with the rules of ``password_scope.group_duplicate_hashes``
  (CW-PW-03).
* A cell holds at most what Excel allows. A list of usernames too long for
  one cell holds the names that fit and points to a sheet that lists every
  account of the group (CW-PW-04). Any other over-long text is cut with a
  mark saying so, never silently.
"""

from __future__ import annotations

# Standard Libraries
import io
import re
from typing import Any, Iterable, List, Mapping, Optional, Sequence, Set

# 3rd Party Libraries
from xlsxwriter import Workbook

# Ghostwriter Libraries
from ghostwriter.rolodex.data_parsers import _write_literal_cell
from ghostwriter.rolodex.password_scope import (
    DUPLICATES_HEADERS,
    USERNAME_SEPARATOR,
    csv_exact,
    group_duplicate_hashes,
    is_password_column,
    rows_by_domain,
    stored_duplicate_groups,
)

# Written under a domain's duplicates when the cracking file's rows for it are not kept,
# so shared hashes cannot be worked out from them (review CW-PW-03).
UNVERIFIED_SUMMARY_NOTE = (
    "Not verified: the cracking file's rows for this domain are not kept, so these groups come from a summary "
    "stored earlier and were checked only against what it holds. Upload the cracking file again to confirm them."
)
NOT_ASSESSED_NOTE = (
    "Not assessed: the cracking file's rows for this domain are not kept, so shared hashes cannot be worked out. "
    "Upload the cracking file again."
)

# Excel's limit on the text of one cell, counted in UTF-16 code units.
MAX_CELL_CHARS = 32767
# Excel's limit on a sheet name, also counted in UTF-16 code units.
MAX_SHEET_NAME_CHARS = 31
OVERFLOW_HEADERS = ("NTLM Hash", "Username")
# What Excel refuses in a sheet name, and control characters, which would make the workbook XML unreadable.
_SHEET_NAME_FORBIDDEN = re.compile(r"[\[\]:*?/\\\x00-\x1f]")
# A name Excel keeps for itself.
_RESERVED_SHEET_NAMES = frozenset({"history"})

_RAW_HEADERS = (
    "Domain",
    "Username",
    "NTLM Hash",
    "NTLM Password",
    "NTLM State",
    "User Info",
    "Last Changed Time",
    "Lockout",
    "Disabled",
    "Expired",
    "No Expire",
    "LM Hash",
)
_CRACKED_HEADERS = _RAW_HEADERS[:-1]
_ENABLED_HEADERS = (
    "Domain",
    "Username",
    "NTLM Password",
    "User Info",
    "Last Changed Time",
    "Lockout",
    "Disabled",
    "Expired",
    "No Expire",
)
_LANMAN_HEADERS = ("Username", "LM Hash")


def text_length(text: str) -> int:
    """The length Excel measures: UTF-16 code units, so a character outside the BMP counts twice."""

    return len(text.encode("utf-16-le")) // 2


def _prefix_within(text: str, limit: int) -> str:
    """The longest start of ``text`` whose length, as Excel counts it, is at most ``limit``."""

    if text_length(text) <= limit:
        return text
    size = 0
    for index, char in enumerate(text):
        size += 2 if ord(char) > 0xFFFF else 1
        if size > limit:
            return text[:index]
    return text


def fit_cell_text(text: str) -> str:
    """``text`` as one cell may hold it: unchanged when it fits, else cut with a mark that says how much."""

    if text_length(text) <= MAX_CELL_CHARS:
        return text
    total = text_length(text)
    # The mark's own length depends on the number in it; reserve for the largest.
    reserve = text_length(f" [cut: {total} more characters]")
    kept = _prefix_within(text, MAX_CELL_CHARS - reserve)
    return f"{kept} [cut: {total - text_length(kept)} more characters]"


def usernames_cell(accounts: Sequence[str], overflow_sheet: str) -> tuple:
    """The Usernames cell of a group, and whether its accounts are listed on ``overflow_sheet`` instead.

    The cell holds whole names only. When they do not all fit, it ends with
    how many more there are and the sheet that lists every one of them.
    """

    joined = USERNAME_SEPARATOR.join(accounts)
    if text_length(joined) <= MAX_CELL_CHARS:
        return joined, False
    reserve = text_length(f"{USERNAME_SEPARATOR}… and {len(accounts)} more: see sheet '{overflow_sheet}'")
    names: List[str] = []
    size = 0
    for name in accounts:
        added = text_length(name) + (text_length(USERNAME_SEPARATOR) if names else 0)
        if size + added + reserve > MAX_CELL_CHARS:
            break
        names.append(name)
        size += added
    remaining = len(accounts) - len(names)
    suffix = f"… and {remaining} more: see sheet '{overflow_sheet}'"
    return USERNAME_SEPARATOR.join(names + [suffix]), True


class _SheetNames:
    """Worksheet names that Excel accepts and that never repeat within one workbook."""

    def __init__(self) -> None:
        self._taken: Set[str] = set()

    def claim(self, wanted: str) -> str:
        base = _SHEET_NAME_FORBIDDEN.sub("_", str(wanted or "")).strip("'") or "Sheet"
        base = _prefix_within(base, MAX_SHEET_NAME_CHARS).strip("'") or "Sheet"
        name = base
        number = 2
        while name.lower() in self._taken or name.lower() in _RESERVED_SHEET_NAMES:
            suffix = f"~{number}"
            name = _prefix_within(base, MAX_SHEET_NAME_CHARS - len(suffix)) + suffix
            number += 1
        self._taken.add(name.lower())
        return name


def _tab_name(base: str, domain: str) -> str:
    """``<base>-<domain>``, the domain cut so the whole fits a sheet name, as the upload names its tabs."""

    domain_label = domain or "NoDomain"
    full = f"{base}-{domain_label}"
    if len(full) <= MAX_SHEET_NAME_CHARS:
        return full
    return f"{base}-{domain_label[: MAX_SHEET_NAME_CHARS - (len(base) + 1)]}"


def _row_value(entry: Mapping[str, Any], key: str) -> str:
    """A cell of a row: a recovered password exactly as stored, anything else trimmed."""

    value = csv_exact(entry, key)
    return value if is_password_column(key) else value.strip()


def _duplicate_groups(domain_key: str, domain_payload: Mapping[str, Any], raw_by_domain: Mapping[str, list]):
    """The groups of a domain's ``duplicates`` tab, and whether they were worked out from its rows.

    From the stored rows of the cracking file when they are kept. Else from
    the stored summary, held to the same rules, and marked as not verified.
    """

    domain_rows = raw_by_domain.get(str(domain_key or "").strip().lower() or "nodomain")
    if domain_rows:
        return group_duplicate_hashes(domain_rows)[0], True
    return stored_duplicate_groups(domain_payload), False


def render_password_workbook(
    raw_rows: Iterable[Any],
    domains: Mapping[str, Any],
    *,
    include_ntlm_state: bool,
) -> Optional[bytes]:
    """Write the password workbook: the raw rows, then per domain its cracked, admin, enabled,
    LANMAN and (when a hash is shared) duplicates tabs.

    ``include_ntlm_state`` is the analyst's copy: the client's copy leaves out
    the NTLM State column. Returns the XLSX bytes.
    """

    raw_rows = [row for row in raw_rows or [] if isinstance(row, Mapping)]
    raw_by_domain = rows_by_domain(raw_rows)

    buffer = io.BytesIO()
    workbook = Workbook(
        buffer,
        {
            "in_memory": True,
            "strings_to_formulas": False,
            "strings_to_urls": False,
            "strings_to_numbers": False,
        },
    )
    header_format = workbook.add_format({"bold": True, "border": 1, "bg_color": "#0066CC", "font_color": "white"})
    text_format = workbook.add_format({"text_wrap": True, "border": 1})
    banded_text_format = workbook.add_format({"text_wrap": True, "border": 1, "bg_color": "#99CCFF"})
    names = _SheetNames()

    def write_table(sheet_name: str, headers: Sequence[str], data_rows: Iterable[Sequence[Any]]) -> None:
        worksheet = workbook.add_worksheet(sheet_name)
        widths = [len(header) for header in headers]
        for column, header in enumerate(headers):
            _write_literal_cell(worksheet, 0, column, header, header_format)
        for row_index, values in enumerate(data_rows, start=1):
            row_format = banded_text_format if row_index % 2 == 0 else text_format
            for column, value in enumerate(values):
                if isinstance(value, str):
                    value = fit_cell_text(value)
                _write_literal_cell(worksheet, row_index, column, value, row_format)
                if column >= len(widths):
                    widths.append(0)
                widths[column] = max(widths[column], len(str(value)))
        for column, width in enumerate(widths):
            worksheet.set_column(column, column, min(max(width + 2, 10), 60))

    def columns(headers: Sequence[str]) -> List[str]:
        return [header for header in headers if include_ntlm_state or header != "NTLM State"]

    raw_headers = columns(_RAW_HEADERS)
    cracked_headers = columns(_CRACKED_HEADERS)

    raw_cells = ([_row_value(row, header.lower()) for header in raw_headers] for row in raw_rows)
    write_table(names.claim("raw"), raw_headers, raw_cells)

    for domain_key, domain_payload in (domains or {}).items():
        if not isinstance(domain_payload, Mapping):
            continue
        sheets = domain_payload.get("sheets") if isinstance(domain_payload.get("sheets"), Mapping) else {}
        domain_name = str(domain_payload.get("domain") or "NoDomain")[:MAX_SHEET_NAME_CHARS] or "NoDomain"

        def rows_of(key: str, headers: Sequence[str]) -> List[List[str]]:
            return [
                [_row_value(row, header.lower()) for header in headers]
                for row in domain_payload.get(key) or []
                if isinstance(row, Mapping)
            ]

        for key, base, headers in (
            ("cracked", "cracked", cracked_headers),
            ("admin", "admin", cracked_headers),
            ("enabled", "enabled", _ENABLED_HEADERS),
            ("lanman", "LANMAN", _LANMAN_HEADERS),
        ):
            write_table(names.claim(sheets.get(key) or _tab_name(base, domain_name)), headers, rows_of(key, headers))

        # No tab when the rows show no shared hash, as in passwordProcessing.ps1. Without the
        # rows nothing is known either way, and the tab says so rather than being left out.
        groups, from_rows = _duplicate_groups(domain_key, domain_payload, raw_by_domain)
        if not groups and from_rows:
            continue
        duplicates_sheet = names.claim(sheets.get("duplicates") or _tab_name("duplicates", domain_name))
        overflow_sheet = None
        summary_rows: List[List[Any]] = []
        overflow_rows: List[List[str]] = []
        for group in groups:
            accounts = list(group.get("accounts") or [])
            if text_length(USERNAME_SEPARATOR.join(accounts)) > MAX_CELL_CHARS and overflow_sheet is None:
                overflow_sheet = names.claim(_tab_name("dupaccounts", domain_name))
            cell, overflowed = usernames_cell(accounts, overflow_sheet or "")
            if overflowed:
                overflow_rows.extend([group.get("hash", ""), name] for name in accounts)
            summary_rows.append([group.get("hash", ""), group.get("password", ""), len(accounts), cell])
        if not from_rows:
            summary_rows += [[None] * len(DUPLICATES_HEADERS)]
            summary_rows.append([UNVERIFIED_SUMMARY_NOTE if groups else NOT_ASSESSED_NOTE, None, None, None])
        write_table(duplicates_sheet, DUPLICATES_HEADERS, summary_rows)
        if overflow_sheet:
            write_table(overflow_sheet, OVERFLOW_HEADERS, overflow_rows)

    workbook.close()
    return buffer.getvalue()

