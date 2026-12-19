"""Reading the cloud benchmark scripts' result files, and what the app keeps of them.

A result file is tab-separated with the columns ``Item``, ``Status``,
``Details`` and ``CIS Controls``. The scripts wrap the last two in quotes of
their own and do not escape a quote inside them, and ``Details`` runs over
many lines and holds tabs, so the file is not something a CSV reader can be
trusted with. A row starts at the beginning of a line with the item (it
starts with its CIS number), a tab, a status, a tab, and it is over only once
its own text is a whole row: Details closed, a tab, CIS Controls closed. A
line inside Details that looks like the start of a row is therefore not one.
Where the file leaves it open which reading is right, the check is marked as
not read with certainty and its status is held as ``Unknown``.

A check the script left as ``Unknown`` or ``Manual`` can be given a final
status by an analyst, with a note. Nothing else can be changed: a status the
script decided stays as the script wrote it.

How much is kept
----------------
One project keeps at most ``MAX_PROJECT_CHECKS`` checks and
``MAX_PROJECT_TEXT_BYTES`` of their text (the checks, their long details and
the notes on them), one tenant or account at most ``MAX_RUN_TEXT_BYTES``, and
the history of decisions at most ``MAX_PROJECT_EVENTS`` entries. A workbook is
built from one tenant's or account's text, so those are also the most a
workbook, a preview or a bundle is built from. Each limit can be changed with
``CA_BENCHMARK_LIMITS`` in the Django settings.
"""

from __future__ import annotations

# Standard Libraries
import codecs
import hashlib
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

# Django Imports
from django.conf import settings
from django.db import transaction
from django.db.models import BigIntegerField, Count, Func, Sum
from django.db.models.functions import Length, Substr
from django.utils import timezone

# Ghostwriter Libraries
from ghostwriter.rolodex import benchmark_catalog as catalog
from ghostwriter.rolodex.models_benchmarks import (
    EVENT_CARRIED,
    EVENT_CHANGED,
    EVENT_DETAILS,
    EVENT_DROPPED,
    EVENT_HELD,
    EVENT_RESET,
    EVENT_SET,
    FINAL_STATUSES,
    REVIEWABLE_STATUSES,
    STATUS_COMPLIANT,
    STATUS_MANUAL,
    STATUS_NA,
    STATUS_NOT_COMPLIANT,
    STATUS_UNKNOWN,
    BenchmarkCheck,
    BenchmarkCheckEvent,
    BenchmarkResultFile,
)
from ghostwriter.rolodex.option_uploads import MAX_TEXT_CHARS, MAX_UPLOAD_BYTES
from ghostwriter.rolodex.scoring.overrides import user_label

SUMMARY_KEY = catalog.SUMMARY_KEY
platform_summary = catalog.platform_summary

HEADER: Tuple[str, ...] = ("item", "status", "details", "cis controls")
# What a script writes in Details when it moved the text to a file of its own.
EXTERNAL_MARKER = "See external results"
# What a preview run (-P) writes in place of the details. It keeps a random half of the checks.
PREVIEW_MARKER = "Information available with full report"

_DEFAULT_LIMITS: Dict[str, int] = {
    # One file. An area of a benchmark has tens of checks, a few hundred at most.
    "MAX_CHECKS_PER_FILE": 5000,
    # Lines of one file that have the shape of a row, checks or not. Past
    # this the file is refused while it is still being read.
    "MAX_ROW_LINES_PER_FILE": 20000,
    # One tenant or account: its checks, their long details and the notes on
    # them. The largest full run seen is a few megabytes.
    "MAX_RUN_TEXT_BYTES": 24 * 1024 * 1024,
    # One project, over every platform and every tenant or account.
    "MAX_PROJECT_CHECKS": 60000,
    "MAX_PROJECT_TEXT_BYTES": 96 * 1024 * 1024,
    "MAX_RUNS_PER_PLATFORM": 50,
    # Entries of the decision history. Each holds a note of at most MAX_NOTE_CHARS.
    "MAX_PROJECT_EVENTS": 50000,
}


def _limit(name: str) -> int:
    configured = getattr(settings, "CA_BENCHMARK_LIMITS", None)
    if isinstance(configured, Mapping):
        value = configured.get(name)
        if isinstance(value, int) and not isinstance(value, bool) and value > 0:
            return value
    return _DEFAULT_LIMITS[name]


MAX_FILE_BYTES = MAX_UPLOAD_BYTES
MAX_CHECKS_PER_FILE = _limit("MAX_CHECKS_PER_FILE")
MAX_ROW_LINES = _limit("MAX_ROW_LINES_PER_FILE")
MAX_ITEM_CHARS = 1000
MAX_DETAIL_CHARS = 100000
MAX_CONTROL_CHARS = 8000
MAX_EXTERNAL_CHARS = MAX_TEXT_CHARS
MAX_FILES_PER_UPLOAD = catalog.MAX_FILES_PER_UPLOAD
MAX_RUNS_PER_PLATFORM = _limit("MAX_RUNS_PER_PLATFORM")
MAX_PROJECT_CHECKS = _limit("MAX_PROJECT_CHECKS")
MAX_RUN_TEXT_BYTES = _limit("MAX_RUN_TEXT_BYTES")
MAX_PROJECT_TEXT_BYTES = _limit("MAX_PROJECT_TEXT_BYTES")
MAX_PROJECT_EVENTS = _limit("MAX_PROJECT_EVENTS")
MAX_NOTE_CHARS = 2000
# The longest name a file of the bundle is given, extension included.
MAX_BUNDLE_NAME_CHARS = 180
# What one cell of the workbook is given. Excel holds 32,767 characters in a cell.
REPORT_CELL_CHARS = 32000
CUT_MARKER = " [cut here: the text is longer than Cyberwriter keeps]"

COUNT_KEYS: Tuple[str, ...] = ("compliant", "not_compliant", "na", "unknown", "manual")
_COUNT_KEY_BY_STATUS: Dict[str, str] = {
    STATUS_COMPLIANT: "compliant",
    STATUS_NOT_COMPLIANT: "not_compliant",
    STATUS_NA: "na",
    STATUS_UNKNOWN: "unknown",
    STATUS_MANUAL: "manual",
}
_STATUS_WORDS: Dict[str, str] = {
    "compliant": STATUS_COMPLIANT,
    "not-compliant": STATUS_NOT_COMPLIANT,
    "not compliant": STATUS_NOT_COMPLIANT,
    "n/a": STATUS_NA,
    "unknown": STATUS_UNKNOWN,
    # As the OCI script spells it in one place.
    "unknwon": STATUS_UNKNOWN,
    "manual": STATUS_MANUAL,
}

# A line that could open a check: an item, a tab, a status cell, then a tab or
# the end of the line. Whether it does open one is decided in ``_scan_records``.
_ROW_START_RE = re.compile(r"^(?P<item>[^\t\n]+)\t(?P<status>[^\t\n]*)(?P<tab>\t|$)", re.M)
_ITEM_NUMBER_RE = re.compile(r"^(\d+(?:\.\d+)*)")
_LEVEL_RE = re.compile(r"\((L[12])\)")
_NAME_UNSAFE_RE = re.compile(r'[\\/:*?"<>|]')
_RUN_TOGETHER_CONTROLS_RE = re.compile(r"\](?=\d)")


class ResultFileError(Exception):
    """A file cannot be taken as it is. ``str()`` is a message for the analyst."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


class ReviewError(Exception):
    """A decision on a check cannot be saved as posted. Nothing of the request is kept."""

    def __init__(self, message: str, check: Any = None, status: int = 400):
        super().__init__(message)
        self.check = check
        self.status = status


@dataclass
class ParsedResult:
    checks: List[Dict[str, Any]] = field(default_factory=list)
    unread_statuses: int = 0
    warnings: List[str] = field(default_factory=list)
    # What the reader was not sure of, as counts. Kept with the stored file.
    notes: Dict[str, int] = field(default_factory=dict)


# What ``parse_notes`` of a stored file can hold, and how each is said.
PARSE_NOTE_KEYS: Tuple[str, ...] = (
    "doubtful_checks",
    "embedded_lines",
    "stray_lines",
    "not_closed",
    "odd_rows",
    "cut_rows",
    "leading_text",
    "unread_statuses",
)


def clean_parse_notes(notes: Any) -> Dict[str, int]:
    """The counts a stored file keeps of what its reader was unsure of: known keys, whole numbers."""

    if not isinstance(notes, Mapping):
        return {}
    cleaned: Dict[str, int] = {}
    for key in PARSE_NOTE_KEYS:
        value = notes.get(key)
        if isinstance(value, int) and not isinstance(value, bool) and value > 0:
            cleaned[key] = value
    return cleaned


def parse_note_lines(notes: Any) -> List[str]:
    """Say what a file's reader was unsure of. No text of the file is repeated."""

    notes = clean_parse_notes(notes)
    lines: List[str] = []
    doubtful = notes.get("doubtful_checks", 0)
    if doubtful:
        lines.append(
            f"{doubtful} check(s) could not be read with certainty: a line inside their text looks like the "
            "start of another check, or the row is not closed the way the scripts write it. They are held as "
            "Unknown, whatever status the row carried, until an analyst has compared them with the script's "
            "file and decided them."
        )
    if notes.get("embedded_lines"):
        lines.append(
            f"{notes['embedded_lines']} line(s) that look like a check sit inside the details of another and "
            "were kept there. Compare the number of checks with the script's file."
        )
    if notes.get("stray_lines"):
        lines.append(
            f"{notes['stray_lines']} line(s) between two checks belong to neither and were kept with the check "
            "before them."
        )
    if notes.get("unread_statuses"):
        lines.append(
            f"{notes['unread_statuses']} check(s) carry a status the scripts do not write. They are held as "
            "Unknown, to be reviewed."
        )
    if notes.get("odd_rows"):
        lines.append(
            f"{notes['odd_rows']} check(s) are not laid out as the scripts write them. Look at their details "
            "in the review."
        )
    if notes.get("cut_rows"):
        lines.append(f"{notes['cut_rows']} check(s) were longer than Cyberwriter keeps and were cut.")
    if notes.get("leading_text"):
        lines.append("Text before the first check could not be read as a check and was left out.")
    return lines


# --- reading a file -----------------------------------------------------------


def _has_rows(text: str) -> bool:
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n", 1)
    return len(lines) > 1 and bool(_ROW_START_RE.search(lines[1]))


def _status_word(cell: str) -> Optional[str]:
    """The status a cell holds, as the scripts spell it, or ``None`` for anything else."""

    return _STATUS_WORDS.get(" ".join(cell.replace('"', " ").lower().split()))


@dataclass
class _Record:
    """One row of a result file, from where it starts to where the next one starts."""

    match: Any
    end: int = 0
    # Lines inside the row that have the shape of a row themselves.
    embedded: int = 0
    # Lines with a tab after the row was whole that start no row.
    stray: int = 0
    # Where the row was first seen whole, when something that is no row followed it.
    closed_at: Optional[int] = None
    closed: bool = False
    after_stray: bool = False

    @property
    def doubtful(self) -> bool:
        return bool(self.embedded or self.stray or self.after_stray or not self.closed)


def _record_closed(body: str, match: Any, upto: int) -> bool:
    """Whether a row's own text, up to ``upto``, is a whole row as the scripts write one.

    The scripts write ``item<tab>status<tab>"details"<tab>"controls"``. A row
    is whole when what follows its status opens with a quote, holds the
    ``"<tab>"`` between the two quoted columns and ends with a quote. A
    quote alone does not end a row: Details hold quotes of their own. A row
    written without quotes is whole only while it is one line.
    """

    rest = body[match.end() : upto].rstrip()
    if not rest.lstrip(" ").startswith('"'):
        return "\n" not in rest
    return rest.endswith('"') and '"\t"' in rest


def _scan_records(body: str) -> Tuple[List[_Record], bool]:
    """Find each row of the file. Returns the rows, and whether text came before the first.

    A line starts a row when it has the shape of one (a numbered item or a
    status the scripts write, then quoted Details or such a status) *and*
    the row before it is whole by then. A line of that shape inside a row
    that is not yet whole stays in it and is counted, as is a tabbed line
    after a whole row that starts none: either way the file can be read two
    ways there, and the rows around it are marked.

    The file is walked once. It is refused as soon as it holds more
    row-shaped lines or more rows than a result file has, before anything
    is built from them.
    """

    records: List[_Record] = []
    current: Optional[_Record] = None
    leading = False
    lines = 0
    for match in _ROW_START_RE.finditer(body):
        lines += 1
        if lines > MAX_ROW_LINES:
            raise ResultFileError(
                f"The file holds more than {MAX_ROW_LINES} lines laid out like a check, which is more than a "
                "benchmark result file has.",
                status=413,
            )
        tab = bool(match.group("tab"))
        known = _status_word(match.group("status")) is not None
        quoted = tab and body[match.end() : match.end() + 1] == '"'
        shaped = (match.group("item")[:1].isdigit() or known) and (quoted or known)
        if current is None:
            if not shaped:
                continue
            leading = bool(body[: match.start()].strip())
            current = _Record(match)
            records.append(current)
            continue
        closed = current.closed_at is not None or _record_closed(body, current.match, match.start())
        if closed and shaped:
            if len(records) >= MAX_CHECKS_PER_FILE:
                raise ResultFileError(
                    f"The file holds more than {MAX_CHECKS_PER_FILE} checks, which is more than a benchmark "
                    "area has.",
                    status=413,
                )
            current.end = match.start()
            current.closed = True
            following = _Record(match, after_stray=bool(current.stray))
            records.append(following)
            current = following
        elif closed:
            if current.closed_at is None:
                current.closed_at = match.start()
            current.stray += 1
        elif shaped:
            current.embedded += 1
    if current is not None:
        current.end = len(body)
        current.closed = current.closed_at is not None or _record_closed(body, current.match, len(body))
    return records, leading


def _decode_after_utf16_header(raw: bytes) -> Optional[str]:
    """Read a file whose header line is UTF-16 and whose rows were appended in another encoding.

    The Azure scripts write the header with ``-Encoding unicode`` and append
    each row without naming one. Where the rows did not follow the header's
    encoding, the header ends at the first UTF-16 line feed and the rest is
    single-byte text.
    """

    little = raw.startswith(codecs.BOM_UTF16_LE)
    line_feed = b"\n\x00" if little else b"\x00\n"
    end = raw.find(line_feed, 2)
    if end < 0:
        return None
    end += 2
    rest = raw[end:]
    if b"\x00" in rest:
        return None
    try:
        header = raw[2:end].decode("utf-16-le" if little else "utf-16-be")
    except UnicodeDecodeError:
        return None
    return header + _decode_single_byte(rest)


def _decode_single_byte(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        # AWS and OCI results written on Windows use the machine's code page.
        return raw.decode("cp1252", errors="replace")


def decode_result_bytes(raw: bytes) -> str:
    """Decode a result file: UTF-8, UTF-16 with a byte order mark, or a Windows code page."""

    not_text = "The file is not text. Upload the file the script wrote, as it wrote it."
    if raw.startswith(codecs.BOM_UTF8):
        if b"\x00" in raw:
            raise ResultFileError(not_text)
        return raw[len(codecs.BOM_UTF8) :].decode("utf-8", errors="replace")
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        try:
            text: Optional[str] = raw.decode("utf-16")
        except UnicodeDecodeError:
            text = None
        if text is not None and "\x00" not in text and _has_rows(text):
            return text
        mixed = _decode_after_utf16_header(raw)
        if mixed is not None:
            return mixed
        if text is None or "\x00" in text:
            raise ResultFileError(not_text)
        return text
    if b"\x00" in raw:
        sample = raw[:4096]
        encoding = "utf-16-le" if sample[1::2].count(0) >= sample[0::2].count(0) else "utf-16-be"
        try:
            text = raw.decode(encoding)
        except UnicodeDecodeError:
            raise ResultFileError(not_text)
        if "\x00" in text:
            raise ResultFileError(not_text)
        return text
    return _decode_single_byte(raw)


def _cut(text: str, limit: int) -> Tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    return text[:limit] + CUT_MARKER, True


def _split_quoted(rest: str) -> Tuple[str, str, bool]:
    """Split what follows a row's status into Details and CIS Controls.

    Returns the two texts and whether the row had the shape the scripts
    write. The split is at the last ``"<tab>"``: a quote inside Details is
    not escaped, so the first one cannot be trusted.
    """

    rest = rest.rstrip()
    if not rest.startswith('"'):
        details, tab, controls = rest.partition("\t")
        return details.strip(), controls.strip().strip('"').strip(), bool(tab) or not rest
    body = rest[1:]
    index = body.rfind('"\t"')
    if index >= 0:
        details, controls = body[:index], body[index + 3 :]
        if controls.endswith('"'):
            controls = controls[:-1]
        return details.strip("\n"), controls.strip(), True
    # No second quoted column: the row is Details alone.
    if body.endswith('"'):
        body = body[:-1]
    return body.strip("\n"), "", False


def parse_result_text(text: str) -> ParsedResult:
    """Return the checks of a decoded result file, or raise :class:`ResultFileError`."""

    text = text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n", 1)
    while lines and not lines[0].strip() and len(lines) > 1:
        lines = lines[1].split("\n", 1)
    header = [cell.strip().strip('"').strip().lower() for cell in lines[0].split("\t")] if lines else []
    if tuple(header) != HEADER:
        raise ResultFileError(
            "This is not a benchmark result file: its first line is not Item, Status, Details, CIS Controls."
        )
    body = lines[1] if len(lines) > 1 else ""
    records, leading = _scan_records(body)
    if not records:
        raise ResultFileError("The file holds no check: nothing follows its header line.")
    embedded = sum(record.embedded for record in records)
    doubtful = sum(1 for record in records if record.doubtful)
    if embedded >= 3 and doubtful * 2 >= len(records):
        # Rows folded into one another throughout: nothing read from such a
        # file could be relied on, so none of it is kept.
        raise ResultFileError(
            "The rows of this file are not closed the way the scripts write them, so its checks cannot be told "
            "apart. Upload the file the script wrote, as it wrote it."
        )
    result = ParsedResult()
    odd_rows = 0
    cut_rows = 0
    for position, record in enumerate(records):
        match = record.match
        rest = body[match.end() : record.end]
        details, controls, well_formed = _split_quoted(rest)
        if not well_formed or not rest.lstrip(" ").startswith('"'):
            odd_rows += 1
        if details.strip() == EXTERNAL_MARKER:
            details = EXTERNAL_MARKER
        if details.strip() == PREVIEW_MARKER:
            raise ResultFileError(
                "This file comes from a preview run of the script (-P), which keeps a random half of the "
                "checks and none of their details. Upload the results of a full run."
            )
        status = _status_word(match.group("status"))
        as_read = ""
        if status is None:
            # Never read as a result: it waits for an analyst like any other Unknown.
            status = STATUS_UNKNOWN
            result.unread_statuses += 1
        if record.doubtful:
            # Where this row starts or ends is open, so what it says is not
            # taken as the script's answer: an analyst decides it.
            as_read = status
            status = STATUS_UNKNOWN
        item, item_cut = _cut(" ".join(match.group("item").split()), MAX_ITEM_CHARS)
        details, details_cut = _cut(details, MAX_DETAIL_CHARS)
        controls, controls_cut = _cut(controls, MAX_CONTROL_CHARS)
        cut_rows += 1 if (item_cut or details_cut or controls_cut) else 0
        number = _ITEM_NUMBER_RE.match(item)
        level = _LEVEL_RE.search(item[:80])
        result.checks.append(
            {
                "position": position,
                "item": item,
                "item_number": number.group(1)[:64] if number else "",
                "level": level.group(1) if level else "",
                "script_status": status,
                "boundary_doubt": record.doubtful,
                "status_as_read": as_read,
                "details": details,
                "cis_controls": controls,
            }
        )
    result.notes = clean_parse_notes(
        {
            "doubtful_checks": doubtful,
            "embedded_lines": embedded,
            "stray_lines": sum(record.stray for record in records),
            "not_closed": sum(1 for record in records if not record.closed),
            "odd_rows": odd_rows,
            "cut_rows": cut_rows,
            "leading_text": 1 if leading else 0,
            "unread_statuses": result.unread_statuses,
        }
    )
    result.warnings = parse_note_lines(result.notes)
    return result


def parse_result_file(raw: bytes) -> ParsedResult:
    if len(raw) > MAX_FILE_BYTES:
        megabytes = max(1, MAX_FILE_BYTES // (1024 * 1024))
        raise ResultFileError(f"The file is too large. The limit is {megabytes} MB.", status=413)
    return parse_result_text(decode_result_bytes(raw))


def file_digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


# --- what is kept -------------------------------------------------------------


def clean_name(value: Any, limit: int = 255) -> str:
    """A file's or a run's name as it is kept: its last path part, with no control character."""

    text = str(value or "").replace("\\", "/").rsplit("/", 1)[-1]
    return "".join(char for char in text if char >= " " and char != "\x7f")[:limit]


def clean_run(value: Any) -> Optional[str]:
    """A run named in a request, or ``None`` for none. Never holds a character the database refuses."""

    text = "".join(char for char in str(value or "") if char >= " " and char != "\x7f").strip()[:255]
    return text or None


def _item_key(item: Any) -> str:
    return " ".join(str(item or "").lower().split())


def _name_key(text: Any) -> str:
    """A check's title as a file name would hold it: the characters a file name cannot have taken out."""

    return " ".join(_NAME_UNSAFE_RE.sub(" ", str(text or "")).lower().split())


def _log(
    file: BenchmarkResultFile,
    check: Any,
    action: str,
    *,
    before: str,
    after: str,
    note: str,
    by: str,
    source: Any = None,
    source_sha256: str = "",
    current: bool = True,
) -> None:
    """Write one entry of the decision history.

    ``check`` is the row the entry is about. With ``current`` it is a row of
    ``file``, and the entry carries that file's digest and the row's number.
    ``source`` is the row of the replaced file a decision came from, and
    ``source_sha256`` that file's digest: together they say which decision
    went where, after both files are gone.
    """

    BenchmarkCheckEvent.objects.create(
        project_id=file.project_id,
        platform=file.platform,
        benchmark=file.benchmark,
        area=file.area,
        run=file.run,
        item_number=getattr(check, "item_number", "") or "",
        item=getattr(check, "item", "") or "",
        action=action,
        from_status=before,
        to_status=after,
        note=note,
        by=by,
        file_sha256=(file.sha256 or "") if current else "",
        position=getattr(check, "position", None) if current else None,
        from_file_sha256=source_sha256 or "",
        from_position=getattr(source, "position", None) if source is not None else None,
    )


class _OctetLength(Func):
    """How many bytes a text column's value takes. The database answers from the row's header."""

    function = "OCTET_LENGTH"
    output_field = BigIntegerField()


# Every text column of a check that an upload, a long-details file or a note can fill.
_TEXT_COLUMNS: Tuple[str, ...] = ("item", "details", "cis_controls", "external_details", "review_note", "prior_note")


def stored_bytes(
    project: Any, *, platform: Optional[str] = None, run: Optional[str] = None, without_file: Any = None
) -> int:
    """How much text the project keeps for its benchmark checks, or for one tenant or account of a platform."""

    checks = BenchmarkCheck.objects.filter(result_file__project=project)
    if platform is not None:
        checks = checks.filter(result_file__platform=platform)
    if run is not None:
        checks = checks.filter(result_file__run=run)
    if without_file is not None:
        checks = checks.exclude(result_file=without_file)
    size = _OctetLength(_TEXT_COLUMNS[0])
    for column in _TEXT_COLUMNS[1:]:
        size = size + _OctetLength(column)
    return int(checks.aggregate(total=Sum(size))["total"] or 0)


def _text_bytes(*texts: Any) -> int:
    return sum(len(str(text or "").encode("utf-8", errors="replace")) for text in texts)


def check_bytes(check: Any) -> int:
    return _text_bytes(*(getattr(check, column, "") for column in _TEXT_COLUMNS))


def _megabytes(size: int) -> int:
    return max(1, size // (1024 * 1024))


def _check_text_room(
    project: Any, platform: str, run: str, added: int, *, without_file: Any = None, error: Any = None
) -> None:
    """Refuse text that would take one tenant or account, or the project, past what is kept.

    ``added`` is what would be written, in bytes; ``without_file`` is a
    stored file being replaced, whose text is not counted twice.
    """

    error = error or ResultFileError
    if added <= 0:
        return
    held_run = stored_bytes(project, platform=platform, run=run, without_file=without_file)
    if held_run + added > MAX_RUN_TEXT_BYTES:
        raise error(
            f"The results of this tenant or account would come to more than {_megabytes(MAX_RUN_TEXT_BYTES)} MB "
            "of text, which is more than a benchmark run writes. Nothing was changed.",
            status=413,
        )
    held = stored_bytes(project, without_file=without_file)
    if held + added > MAX_PROJECT_TEXT_BYTES:
        raise error(
            f"The project would hold more than {_megabytes(MAX_PROJECT_TEXT_BYTES)} MB of benchmark results. "
            "Remove results that are no longer needed first. Nothing was changed.",
            status=413,
        )


def _check_event_room(project: Any, added: int, error: Any = None) -> None:
    error = error or ResultFileError
    if added <= 0:
        return
    if BenchmarkCheckEvent.objects.filter(project=project).count() + added > MAX_PROJECT_EVENTS:
        raise error(
            f"The history of decisions on this project's benchmark checks holds {MAX_PROJECT_EVENTS} entries, "
            "which is as many as are kept. Nothing was changed. Ask an administrator to raise the limit.",
            status=413,
        )


def _check_limits(project: Any, platform: str, match: catalog.FileMatch, new_rows: int, replaced: Any) -> None:
    files = BenchmarkResultFile.objects.filter(project=project)
    runs = set(files.filter(platform=platform).values_list("run", flat=True))
    if match.run not in runs and len(runs) >= MAX_RUNS_PER_PLATFORM:
        raise ResultFileError(
            f"This platform already holds results for {MAX_RUNS_PER_PLATFORM} tenants or accounts. "
            "Remove one before adding another.",
            status=413,
        )
    held = sum(files.values_list("row_count", flat=True)) - (replaced.row_count if replaced else 0)
    if held + new_rows > MAX_PROJECT_CHECKS:
        raise ResultFileError(
            f"The project would hold more than {MAX_PROJECT_CHECKS} benchmark checks. Remove results "
            "that are no longer needed first.",
            status=413,
        )


def _evidence_key(check: Any) -> Tuple[str, str, bool, str]:
    """What the script said about a check: its title, its status, and its details, word for word."""

    return (
        _item_key(check.item),
        check.status_as_read or check.script_status,
        bool(check.boundary_doubt),
        check.details or "",
    )


def _pair_checks(
    old_checks: Sequence[Any], new_checks: Sequence[Any], same_file: bool
) -> Dict[int, Tuple[Any, bool]]:
    """Say which check of the new file each check of the replaced file is.

    Returns, by the old check's place in ``old_checks``, the new check and
    whether the script's evidence for it is unchanged. An old check with no
    entry could not be matched to exactly one new check.

    * The same file again (same digest): row for row.
    * Otherwise a check is the same check with the same evidence when its
      title, status and details are found once in each file. This holds for
      rows that changed places, and for two checks of one title whose
      details differ.
    * Of what is left, a title found once in each file is the same check
      with changed evidence.
    * Anything else is not matched: where a title is held by several checks
      whose details changed, nothing says which is which, and a decision is
      never given to one of them on its place in the file alone.
    """

    pairs: Dict[int, Tuple[Any, bool]] = {}
    if same_file:
        for index, (old, new) in enumerate(zip(old_checks, new_checks)):
            if _evidence_key(old) == _evidence_key(new):
                pairs[index] = (new, True)
        if len(pairs) == len(old_checks):
            return pairs
        pairs = {}

    def grouped(checks: Sequence[Any], key: Any) -> Dict[Any, List[int]]:
        groups: Dict[Any, List[int]] = {}
        for index, check in enumerate(checks):
            groups.setdefault(key(check), []).append(index)
        return groups

    taken_new: Set[int] = set()
    new_by_evidence = grouped(new_checks, _evidence_key)
    for key, old_indexes in grouped(old_checks, _evidence_key).items():
        new_indexes = new_by_evidence.get(key, [])
        if len(old_indexes) == 1 and len(new_indexes) == 1:
            pairs[old_indexes[0]] = (new_checks[new_indexes[0]], True)
            taken_new.add(new_indexes[0])
    left_old = [index for index in range(len(old_checks)) if index not in pairs]
    left_new = [index for index in range(len(new_checks)) if index not in taken_new]
    new_by_title = grouped([new_checks[index] for index in left_new], lambda check: _item_key(check.item))
    old_by_title = grouped([old_checks[index] for index in left_old], lambda check: _item_key(check.item))
    for title, old_places in old_by_title.items():
        new_places = new_by_title.get(title, [])
        if len(old_places) == 1 and len(new_places) == 1:
            pairs[left_old[old_places[0]]] = (new_checks[left_new[new_places[0]]], False)
    return pairs


def _decision_of(check: Any) -> Optional[Tuple[str, str, str, Any]]:
    """The decision a check holds, or the earlier one offered on it: status, note, who, when."""

    if check.review_status:
        return check.review_status, check.review_note, check.reviewed_by, check.reviewed_at
    if check.prior_status:
        return check.prior_status, check.prior_note, check.prior_by, check.prior_at
    return None


def store_result_file(
    project: Any,
    match: catalog.FileMatch,
    parsed: ParsedResult,
    *,
    file_name: str,
    sha256: str,
    user: Any = None,
) -> BenchmarkResultFile:
    """Keep a parsed result file, in place of the one held for the same area and run.

    A decision made on a check stays with that check in the new file only
    when it is plainly the same check and the script says the same about it
    (:func:`_pair_checks`). Where the script's evidence changed, the decision
    is not the check's status any more: it is kept beside the check as an
    earlier decision, for the analyst to confirm or replace. Where the check
    is gone, is decided by the script now, or cannot be told from another of
    the same title, the decision is not applied to anything. The history
    says which of these happened, with the digest and row of both files.

    A long-details file stays with its check only when the result file is
    the same file again: a new run writes new details.

    The returned file has ``carry``: how many decisions were carried, held
    and dropped, and how many long-details files have to be uploaded again.
    """

    by = user_label(user)
    with transaction.atomic():
        previous = BenchmarkResultFile.objects.filter(
            project=project, platform=match.platform, benchmark=match.benchmark, area=match.area, run=match.run
        ).first()
        _check_limits(project, match.platform, match, len(parsed.checks), previous)
        old_checks: List[BenchmarkCheck] = list(previous.checks.order_by("position")) if previous else []
        previous_sha = previous.sha256 if previous else ""
        same_file = bool(previous) and previous_sha == sha256 and len(old_checks) == len(parsed.checks)
        stored = BenchmarkResultFile(
            project=project,
            platform=match.platform,
            benchmark=match.benchmark,
            area=match.area,
            run=match.run,
            file_name=clean_name(file_name),
            sha256=sha256,
            row_count=len(parsed.checks),
            unread_statuses=parsed.unread_statuses,
            parse_notes=clean_parse_notes(parsed.notes),
            uploaded_by=by,
        )
        checks = [BenchmarkCheck(result_file=stored, **values) for values in parsed.checks]
        pairs = _pair_checks(old_checks, checks, same_file)
        # Titles of the new checks that no old check was matched to: where one
        # of these is an old check's title, the two could be the same check.
        matched = {id(new) for new, _same in pairs.values()}
        titles_in_new = {_item_key(check.item) for check in checks if id(check) not in matched}
        carry = {"carried": 0, "held": 0, "dropped": 0, "details_again": 0}
        events: List[Dict[str, Any]] = []
        for index, old in enumerate(old_checks):
            new, same = pairs.get(index, (None, False))
            if old.external_details:
                if new is not None and same and same_file and new.details == EXTERNAL_MARKER:
                    new.external_file_name = old.external_file_name
                    new.external_details = old.external_details
                elif new is not None and new.details == EXTERNAL_MARKER:
                    carry["details_again"] += 1
            decision = _decision_of(old)
            if decision is None:
                continue
            status, note, who, when = decision
            was_applied = bool(old.review_status)
            # A check whose details are in a file of their own was decided on
            # that file, and it stays only with the same result file.
            same = same and (same_file or old.details != EXTERNAL_MARKER)
            if new is not None and same and new.reviewable:
                if was_applied:
                    new.review_status, new.review_note, new.reviewed_by, new.reviewed_at = status, note, who, when
                    carry["carried"] += 1
                    events.append(
                        dict(
                            check=new,
                            action=EVENT_CARRIED,
                            before=new.script_status,
                            after=status,
                            note=note,
                            old=old,
                        )
                    )
                else:
                    new.prior_status, new.prior_note, new.prior_by, new.prior_at = status, note, who, when
                continue
            if not was_applied and new is None:
                # An earlier decision that was only on offer, and its check is gone.
                continue
            if new is not None and new.reviewable:
                new.prior_status, new.prior_note, new.prior_by, new.prior_at = status, note, who, when
                reason = "the script's details for this check changed, so the decision has to be made again"
                action, target = EVENT_HELD, new
            elif new is not None:
                reason = f"the script now reports this check as {new.script_status}"
                action, target = EVENT_DROPPED, new
            elif _item_key(old.item) in titles_in_new:
                reason = (
                    "the new file holds this title more than once, or its details changed, and nothing says "
                    "which check the decision belongs to"
                )
                action, target = EVENT_HELD, None
            else:
                reason = "the new file does not hold this check"
                action, target = EVENT_DROPPED, None
            if was_applied:
                carry["held" if action == EVENT_HELD else "dropped"] += 1
                events.append(
                    dict(
                        check=target,
                        action=action,
                        before=status,
                        after="",
                        note=f"{note}\n[Not carried over: {reason}.]",
                        old=old,
                    )
                )
        _check_event_room(project, len(events))
        added = sum(check_bytes(check) for check in checks)
        _check_text_room(project, match.platform, match.run, added, without_file=previous)
        if previous is not None:
            previous.delete()
        stored.save()
        BenchmarkCheck.objects.bulk_create(checks, batch_size=500)
        for event in events:
            target = event["check"]
            _log(
                stored,
                target if target is not None else event["old"],
                event["action"],
                before=event["before"],
                after=event["after"],
                note=event["note"],
                by=by,
                source=event["old"],
                source_sha256=previous_sha,
                current=target is not None,
            )
    stored.carry = carry
    return stored


def carry_notes(carry: Mapping[str, int]) -> List[str]:
    """Say what became of the decisions and long-details files of a replaced file."""

    notes: List[str] = []
    if carry.get("carried"):
        notes.append(f"{carry['carried']} decision(s) were carried over: the script says the same about those checks.")
    if carry.get("held"):
        notes.append(
            f"{carry['held']} decision(s) were not carried over, because the check's details changed or the "
            "check could not be told from another of the same title. Decide those checks again in Review checks."
        )
    if carry.get("dropped"):
        notes.append(
            f"{carry['dropped']} decision(s) no longer apply: the script decides the check now, or the file no "
            "longer holds it."
        )
    if carry.get("details_again"):
        notes.append(
            f"{carry['details_again']} long-details file(s) belonged to the replaced file. Upload them again "
            "from the same run."
        )
    return notes


def clean_external_text(text: Any) -> str:
    """A long-details file's text as it is kept: as written, less any NUL and byte order mark."""

    return str(text or "").replace("\x00", "").lstrip("\ufeff")


def attach_external_details(
    project: Any,
    platform: str,
    file_name: str,
    text: str,
    *,
    run: Optional[str] = None,
    check_id: Optional[int] = None,
    user: Any = None,
) -> BenchmarkCheck:
    """Keep a long-details file against the one check it belongs to.

    The scripts name the file after the check's title. It is kept only when
    exactly one check of the platform (of ``run``, when given) says its
    details were written elsewhere under that name. With several, nothing
    says which one the file is for and it is kept against none: the analyst
    attaches it to the check itself (``check_id``). A file with nothing in
    it is not evidence and is refused; what the check holds stays as it was.

    The returned check has ``external_cut``: whether the text was longer
    than is kept.
    """

    text = clean_external_text(text)
    if not text.strip():
        raise ResultFileError("The file is empty. A long-details file has to hold the details the script wrote.")
    checks = BenchmarkCheck.objects.filter(
        result_file__project=project, result_file__platform=platform, details=EXTERNAL_MARKER
    ).select_related("result_file")
    if run:
        checks = checks.filter(result_file__run=run)
    if check_id is not None:
        matches = list(checks.filter(pk=check_id))
        if not matches:
            raise ResultFileError(
                'That check does not say "See external results", or is no longer part of these results.',
                status=404,
            )
    else:
        stem, _extension = catalog.split_extension(file_name)
        wanted = _name_key(stem)
        if not wanted:
            raise ResultFileError("The file has no name to match to a check.")
        matches = []
        for check in checks:
            title = _name_key(check.item)
            # A title with a slash in it leaves only its last part as the file's name.
            tail = _name_key(str(check.item).replace("\\", "/").rsplit("/", 1)[-1])
            if wanted in (title, tail):
                matches.append(check)
        if not matches:
            raise ResultFileError(
                'No check of these results says "See external results" under this file\'s name. Upload the '
                "result files first, and the .txt file under the name the script gave it."
            )
        if len({check.result_file.run for check in matches}) > 1:
            raise ResultFileError(
                "More than one tenant or account has a check of this name. Upload the file with the "
                '"Add long-details files" button of the tenant or account it belongs to.'
            )
        if len(matches) > 1:
            raise ResultFileError(
                f"{len(matches)} checks of this tenant or account could be the one this file belongs to, so it "
                "was kept against none of them. Open Review checks and attach the file to the check itself."
            )
    check = matches[0]
    text, cut_short = _cut(text, MAX_EXTERNAL_CHARS)
    stored = check.result_file
    with transaction.atomic():
        _check_event_room(project, 1)
        _check_text_room(
            project, platform, stored.run, _text_bytes(text) - _text_bytes(check.external_details)
        )
        replaced = bool(check.external_details)
        check.external_file_name = clean_name(file_name) or "details.txt"
        check.external_details = text
        check.save(update_fields=["external_file_name", "external_details"])
        digest = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()
        _log(
            stored,
            check,
            EVENT_DETAILS,
            before="",
            after="",
            note=(
                f"Long-details file {'replaced' if replaced else 'kept'}: {check.external_file_name} "
                f"({len(text)} characters{', cut' if cut_short else ''}; sha256 {digest})"
            ),
            by=user_label(user),
        )
    check.external_cut = cut_short
    return check


def remove_result_files(
    project: Any, platform: str, *, file_id: Any = None, run: Optional[str] = None, user: Any = None
) -> int:
    """Remove one result file, or every file of a run. Returns how many were removed."""

    files = BenchmarkResultFile.objects.filter(project=project, platform=platform)
    if file_id is not None:
        files = files.filter(pk=file_id)
    elif run is not None:
        files = files.filter(run=run)
    else:
        return 0
    by = user_label(user)
    removed = 0
    with transaction.atomic():
        for stored in list(files):
            decided = list(stored.checks.exclude(review_status=""))
            _check_event_room(project, len(decided))
            for check in decided:
                _log(
                    stored,
                    check,
                    EVENT_DROPPED,
                    before=check.review_status,
                    after="",
                    note=f"{check.review_note}\n[The result file was removed.]",
                    by=by,
                )
            stored.delete()
            removed += 1
    return removed


def _clean_note(value: Any, check: BenchmarkCheck) -> str:
    if not isinstance(value, str):
        raise ReviewError("The note must be text.", check=check.pk)
    # Control and format characters are not evidence: a note of nothing else is empty.
    text = "".join(
        char for char in value if char in "\n\t" or unicodedata.category(char) not in ("Cc", "Cf", "Cs", "Co", "Cn")
    ).strip()
    if not text:
        raise ReviewError(
            "Give the evidence or the reason for the status. Nothing was saved.", check=check.pk
        )
    if len(text) > MAX_NOTE_CHARS:
        raise ReviewError(f"The note is longer than {MAX_NOTE_CHARS} characters.", check=check.pk)
    return text


def apply_reviews(project: Any, platform: str, entries: Any, user: Any = None) -> int:
    """Save the analyst's decisions on checks. All of them, or none. Returns how many changed."""

    with transaction.atomic():
        return _apply_reviews(project, platform, entries, user)


def _apply_reviews(project: Any, platform: str, entries: Any, user: Any) -> int:
    """Check every entry, then save them.

    Each entry is ``{"check": id, "status": ..., "note": ...}`` or
    ``{"check": id, "reset": true}``. Only a check the script left Unknown or
    Manual can be decided, the status is one of the three final ones, and a
    note is required. Who and when are stamped here.
    """

    if not isinstance(entries, list) or not entries:
        raise ReviewError("Nothing to save was sent.")
    if len(entries) > MAX_CHECKS_PER_FILE:
        raise ReviewError("Too many checks were sent at once.", status=413)
    ids = []
    for entry in entries:
        check_id = entry.get("check") if isinstance(entry, Mapping) else None
        if isinstance(check_id, bool) or not isinstance(check_id, int) or not 0 < check_id < 2**62:
            raise ReviewError("The request is not in the form the page sends.")
        ids.append(check_id)
    if len(set(ids)) != len(ids):
        raise ReviewError("A check was sent twice.")
    checks = {
        check.pk: check
        for check in BenchmarkCheck.objects.select_for_update()
        .filter(pk__in=ids, result_file__project=project, result_file__platform=platform)
        .select_related("result_file")
    }
    by = user_label(user)
    now = timezone.now()
    planned: List[Tuple[BenchmarkCheck, str, str, str]] = []
    for entry, check_id in zip(entries, ids):
        check = checks.get(check_id)
        if check is None:
            raise ReviewError(
                "A check is no longer part of these results. Load the list again.", check=check_id, status=409
            )
        if not check.reviewable:
            raise ReviewError(
                f"The script reported this check as {check.script_status}. Only a check it left Unknown or "
                "Manual can be given a status.",
                check=check_id,
            )
        if entry.get("reset") is True:
            if check.review_status:
                planned.append((check, EVENT_RESET, "", ""))
            continue
        status = entry.get("status")
        if status not in FINAL_STATUSES:
            raise ReviewError(
                f"Choose {', '.join(FINAL_STATUSES[:-1])} or {FINAL_STATUSES[-1]}.", check=check_id
            )
        note = _clean_note(entry.get("note"), check)
        if status == check.review_status and note == check.review_note:
            continue
        planned.append((check, EVENT_CHANGED if check.review_status else EVENT_SET, status, note))
    _check_event_room(project, len(planned), error=ReviewError)
    grown: Dict[str, int] = {}
    for check, _action, _status, note in planned:
        run = check.result_file.run
        grown[run] = grown.get(run, 0) + _text_bytes(note) - _text_bytes(check.review_note)
    for run, added in grown.items():
        _check_text_room(project, platform, run, added, error=ReviewError)
    for check, action, status, note in planned:
        before = check.review_status or check.script_status
        check.review_status = status
        check.review_note = note
        check.reviewed_by = by if status else ""
        check.reviewed_at = now if status else None
        fields = ["review_status", "review_note", "reviewed_by", "reviewed_at"]
        if status and check.prior_status:
            # Decided again: the earlier decision is no longer an offer. The history keeps it.
            check.prior_status, check.prior_note, check.prior_by, check.prior_at = "", "", "", None
            fields += ["prior_status", "prior_note", "prior_by", "prior_at"]
        check.save(update_fields=fields)
        _log(
            check.result_file,
            check,
            action,
            before=before,
            after=status or check.script_status,
            note=note,
            by=by,
        )
    return len(planned)


# --- counts -------------------------------------------------------------------


def empty_counts() -> Dict[str, int]:
    return {key: 0 for key in COUNT_KEYS}


def final_status(script_status: str, review_status: str) -> str:
    if script_status in REVIEWABLE_STATUSES and review_status in FINAL_STATUSES:
        return review_status
    return script_status


def _add(target: Dict[str, int], counts: Mapping[str, int]) -> None:
    for key in COUNT_KEYS:
        target[key] = target.get(key, 0) + int(counts.get(key, 0) or 0)


def _number_order(number: str) -> Tuple[int, ...]:
    return tuple(int(part) for part in number.split(".") if part.isdigit())


def summary(project: Any, platforms: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    """Return the counts of the platforms' results, for ``data_artifacts``.

    ``platforms`` names the platforms to answer for: the ones in the
    project's scope. Results held for a platform that is out of scope are
    kept in their tables and are in no summary, so nothing of them (a
    tenant's name, a file's name, a count) reaches a card, a score or a
    report. ``None`` answers for every platform.

    No check's text is in it: counts, names of files and runs, and the item
    numbers of the checks not met.
    """

    if getattr(project, "pk", None) is None:
        return {}
    wanted = None if platforms is None else {str(key) for key in platforms}
    if wanted is not None and not wanted:
        return {}
    stored_files = BenchmarkResultFile.objects.filter(project=project)
    if wanted is not None:
        stored_files = stored_files.filter(platform__in=wanted)
    files = list(stored_files)
    if not files:
        return {}
    per_file: Dict[int, Dict[str, int]] = {stored.pk: empty_counts() for stored in files}
    checks = BenchmarkCheck.objects.filter(result_file__in=[stored.pk for stored in files])
    grouped = checks.values("result_file_id", "script_status", "review_status").annotate(total=Count("id"))
    for row in grouped:
        key = _COUNT_KEY_BY_STATUS.get(final_status(row["script_status"], row["review_status"]))
        if key:
            per_file[row["result_file_id"]][key] += row["total"]
    # The item numbers not met. A platform with several benchmarks numbers
    # each from 1, so there the benchmark is named with the number.
    failed: Dict[str, Dict[Tuple[int, str], str]] = {}
    for platform, benchmark_key, number, script_status, review_status in checks.exclude(
        item_number=""
    ).values_list("result_file__platform", "result_file__benchmark", "item_number", "script_status", "review_status"):
        if final_status(script_status, review_status) != STATUS_NOT_COMPLIANT:
            continue
        held = catalog.get_platform(platform)
        if held is None:
            continue
        keys = [benchmark.key for benchmark in held.benchmarks]
        order = keys.index(benchmark_key) if benchmark_key in keys else len(keys)
        named = held.benchmark(benchmark_key) if len(keys) > 1 else None
        failed.setdefault(platform, {})[(order, number)] = f"{named.short} {number}" if named else number
    level2: Dict[str, int] = {}
    for row in checks.filter(level="L2").values("result_file__platform").annotate(total=Count("id")):
        level2[row["result_file__platform"]] = row["total"]
    external_missing: Dict[str, int] = {}
    # A long-details file counts once its text is held. A name with no text is not one.
    waiting = checks.filter(details=EXTERNAL_MARKER, external_details="")
    for row in waiting.values("result_file__platform").annotate(total=Count("id")):
        external_missing[row["result_file__platform"]] = row["total"]
    # Checks not read with certainty that nobody has decided yet.
    doubtful: Dict[str, int] = {}
    undecided_doubt = checks.filter(boundary_doubt=True).exclude(review_status__in=FINAL_STATUSES)
    for row in undecided_doubt.values("result_file__platform").annotate(total=Count("id")):
        doubtful[row["result_file__platform"]] = row["total"]

    out: Dict[str, Any] = {}
    for key, platform in catalog.PLATFORMS.items():
        own = [stored for stored in files if stored.platform == key]
        if not own:
            continue
        entry: Dict[str, Any] = dict(empty_counts(), runs=[])
        runs: List[str] = []
        for stored in own:
            if stored.run not in runs:
                runs.append(stored.run)
        for run in runs:
            run_entry: Dict[str, Any] = dict(empty_counts(), run=run, benchmarks=[], benchmarks_without_files=[])
            for benchmark in platform.benchmarks:
                held = {
                    stored.area: stored
                    for stored in own
                    if stored.run == run and stored.benchmark == benchmark.key
                }
                if not held:
                    # Not assessed, or not uploaded: the files cannot say which.
                    run_entry["benchmarks_without_files"].append(benchmark.short)
                    continue
                benchmark_entry: Dict[str, Any] = dict(
                    empty_counts(),
                    key=benchmark.key,
                    name=benchmark.name,
                    version=benchmark.version,
                    short=benchmark.short,
                    areas=[],
                    missing_areas=[area.label for area in benchmark.areas if area.key not in held],
                )
                for area in benchmark.areas:
                    stored = held.get(area.key)
                    if stored is None:
                        continue
                    counts = per_file[stored.pk]
                    benchmark_entry["areas"].append(
                        dict(
                            counts,
                            key=area.key,
                            tab=area.tab,
                            label=area.label,
                            file_id=stored.pk,
                            file_name=stored.file_name,
                            rows=stored.row_count,
                            unread_statuses=stored.unread_statuses,
                            parse_notes=clean_parse_notes(stored.parse_notes),
                            uploaded_by=stored.uploaded_by,
                            uploaded_at=stored.uploaded_at.isoformat() if stored.uploaded_at else None,
                        )
                    )
                    _add(benchmark_entry, counts)
                _add(run_entry, benchmark_entry)
                run_entry["benchmarks"].append(benchmark_entry)
            run_entry["unresolved"] = run_entry["unknown"] + run_entry["manual"]
            _add(entry, run_entry)
            entry["runs"].append(run_entry)
        entry["unresolved"] = entry["unknown"] + entry["manual"]
        refs = failed.get(key, {})
        entry["failed_refs"] = [
            refs[ref] for ref in sorted(refs, key=lambda ref: (ref[0], _number_order(ref[1]), ref[1]))
        ]
        entry["level2_rows"] = level2.get(key, 0)
        entry["external_missing"] = external_missing.get(key, 0)
        entry["unread_statuses"] = sum(stored.unread_statuses for stored in own)
        entry["doubtful_checks"] = doubtful.get(key, 0)
        notes: Dict[str, int] = {}
        for stored in own:
            for note, value in clean_parse_notes(stored.parse_notes).items():
                notes[note] = notes.get(note, 0) + value
        entry["parse_notes"] = notes
        entry["missing_areas"] = sum(
            len(benchmark["missing_areas"]) for run_entry in entry["runs"] for benchmark in run_entry["benchmarks"]
        )
        out[key] = entry
    return out


def runs_of(project: Any, platform: str) -> List[str]:
    runs: List[str] = []
    for run in BenchmarkResultFile.objects.filter(project=project, platform=platform).values_list("run", flat=True):
        if run not in runs:
            runs.append(run)
    return runs


# --- the report ---------------------------------------------------------------


def controls_for_display(text: str) -> str:
    """Put each CIS Control on a line of its own where a script ran them together."""

    return _RUN_TOGETHER_CONTROLS_RE.sub("]\n", str(text or "")).strip()


_FILE_NAME_UNSAFE_RE = re.compile(r'[\\/:*?"<>|\x00-\x1f]')
# Room kept in a cell for the lines this module adds to a check's Details.
_CELL_MARGIN_CHARS = 600


def clean_file_part(text: Any, limit: int = 120) -> str:
    """Text as part of a file name: nothing a file system refuses, single spaces, bounded."""

    return " ".join(_FILE_NAME_UNSAFE_RE.sub(" ", str(text or "")).split())[:limit].strip()


def unique_name(name: str, taken: set) -> str:
    """``name``, or ``name`` with a number before its extension when the bundle holds it already.

    Names are compared without regard to case, as the file systems a bundle
    is unpacked on compare them. ``taken`` is added to.
    """

    stem, dot, extension = name.rpartition(".")
    if not dot:
        stem, extension = name, ""
    candidate = name
    number = 1
    while candidate.lower() in taken:
        number += 1
        candidate = f"{stem} ({number}){dot}{extension}"
    taken.add(candidate.lower())
    return candidate


def companion_name(stem: str, local: str, extension: str, taken: set) -> str:
    """The name of a file delivered beside a workbook, settled before the workbook is written.

    ``stem`` is the workbook's name without its extension, ``local`` says
    which check the file is for (the tab and the row of the workbook, then
    the check's title or the uploaded file's name). The name is unique in
    the bundle and no longer than :data:`MAX_BUNDLE_NAME_CHARS`; it is the
    name the workbook's cell quotes, so the two cannot differ.
    """

    extension = re.sub(r"[^A-Za-z0-9]", "", str(extension or ""))[:8] or "txt"
    prefix = f"{clean_file_part(stem, 110)} - " if stem else ""
    # Room is left for the number ``unique_name`` may add.
    room = MAX_BUNDLE_NAME_CHARS - len(prefix) - len(extension) - 1 - 8
    base = clean_file_part(local, max(room, 24)) or "details"
    return unique_name(f"{prefix}{base}.{extension}", taken)


def _split_name(name: Any) -> Tuple[str, str]:
    base, dot, extension = str(name or "").rpartition(".")
    if not dot or not base or len(extension) > 8:
        return str(name or ""), "txt"
    return base, extension


def _area_rows(
    stored: BenchmarkResultFile,
    area: Any,
    model: Dict[str, Any],
    *,
    stem: str,
    taken: set,
    preview_chars: Optional[int],
    max_rows: Optional[int],
) -> List[Dict[str, Any]]:
    """The rows of one tab, with each check's Details as the cell will hold them.

    Read from the database a few hundred at a time. For a preview only the
    start of each check's Details is read, and no long-details text at all.
    """

    full = preview_chars is None
    query = (
        BenchmarkCheck.objects.filter(result_file=stored)
        .order_by("position")
        .annotate(details_chars=Length("details"), external_chars=Length("external_details"))
    )
    fields = [
        "id",
        "position",
        "item",
        "script_status",
        "review_status",
        "review_note",
        "boundary_doubt",
        "status_as_read",
        "cis_controls",
        "external_file_name",
        "details_chars",
        "external_chars",
    ]
    if full:
        values = query.values(*fields, "details", "external_details")
    else:
        values = query.annotate(details_part=Substr("details", 1, preview_chars + 1)).values(*fields, "details_part")
    if max_rows is not None:
        values = values[:max_rows]
    rows: List[Dict[str, Any]] = []
    for row in values.iterator(chunk_size=200):
        status = final_status(row["script_status"], row["review_status"])
        reviewed = status != row["script_status"]
        note = f"Assessor note: {row['review_note']}" if reviewed and row["review_note"] else ""
        details = (row["details"] if full else row["details_part"]) or ""
        # The row of the tab this check is written on: the header is row 1.
        where = f"{area.tab} row {row['position'] + 2}"
        room = REPORT_CELL_CHARS - _CELL_MARGIN_CHARS - len(note)
        if row["details_chars"] > room:
            title = clean_file_part(row["item"], 60)
            name = companion_name(stem, f"{where} {title} (details)", "txt", taken)
            model["external"].append(
                {"name": name, "text": row["details"] if full else None, "check": row["id"], "kind": "long"}
            )
            details = (
                f'{details[: max(room, 0)]}\n[Cut here. The whole text is in "{name}", delivered with this workbook.]'
            )
        elif details == EXTERNAL_MARKER:
            if row["external_chars"]:
                base, extension = _split_name(row["external_file_name"])
                name = companion_name(stem, f"{where} {base}", extension, taken)
                model["external"].append(
                    {
                        "name": name,
                        "text": row["external_details"] if full else None,
                        "check": row["id"],
                        "kind": "uploaded",
                    }
                )
                details = f'{EXTERNAL_MARKER}\n[The details are in "{name}", delivered with this workbook.]'
            else:
                details = f"{EXTERNAL_MARKER}\n[The file holding them was not supplied.]"
        if row["boundary_doubt"] and not reviewed:
            read = f"; the status read from it was {row['status_as_read']}" if row["status_as_read"] else ""
            details = (
                f"[This row of the result file could not be read with certainty{read}. It is held as Unknown "
                f"until an analyst decides it.]\n{details}"
            )
        if note:
            details = f"{details}\n\n{note}" if details.strip() else note
        rows.append(
            {
                "id": row["id"],
                "item": row["item"],
                "status": status,
                "details": details,
                "cis_controls": controls_for_display(row["cis_controls"]),
                "reviewed": reviewed,
            }
        )
    return rows


def report_model(
    project: Any,
    platform_key: str,
    run: str,
    *,
    stem: str = "",
    taken: Optional[set] = None,
    preview_chars: Optional[int] = None,
    max_rows: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    """Return one run's results laid out as its workbook is: benchmarks, areas, rows and counts.

    ``None`` when the platform holds nothing for the run. An area with no
    file gets no tab; it is named in ``missing_areas`` of its benchmark, and
    a benchmark with no file at all in ``missing_benchmarks``, so that the
    workbook can say what it does not cover.

    ``stem`` is the workbook's file name without its extension and ``taken``
    the names the bundle already holds. Every file delivered beside the
    workbook is named here, before a cell is written, and ``external`` lists
    them (``name``, ``text``, ``check``, ``kind``): the name in a check's
    Details and the name of its file are the same string.

    With ``preview_chars`` the model is for showing on a page: only that
    much of each check's Details is read, at most ``max_rows`` rows of each
    area, and no file's text (``text`` is ``None``). The counts are worked
    out by the database either way, so they cover every check.
    """

    platform = catalog.get_platform(platform_key)
    if platform is None:
        return None
    files = list(BenchmarkResultFile.objects.filter(project=project, platform=platform.key, run=run))
    if not files:
        return None
    taken = taken if taken is not None else set()
    by_area = {(stored.benchmark, stored.area): stored for stored in files}
    checks = BenchmarkCheck.objects.filter(result_file__in=[stored.pk for stored in files])
    counts_by_file: Dict[int, Dict[str, int]] = {stored.pk: empty_counts() for stored in files}
    for row in checks.values("result_file_id", "script_status", "review_status").annotate(total=Count("id")):
        key = _COUNT_KEY_BY_STATUS.get(final_status(row["script_status"], row["review_status"]))
        if key:
            counts_by_file[row["result_file_id"]][key] += row["total"]
    model: Dict[str, Any] = {
        "platform": platform,
        "run": run,
        "benchmarks": [],
        "external": [],
        "missing_benchmarks": [],
        "missing_areas": [],
    }
    totals = empty_counts()
    notes: Dict[str, int] = {}
    several = len(platform.benchmarks) > 1
    for benchmark in platform.benchmarks:
        benchmark_counts = empty_counts()
        areas = []
        missing: List[str] = []
        for area in benchmark.areas:
            stored = by_area.get((benchmark.key, area.key))
            if stored is None:
                missing.append(area.label)
                continue
            counts = counts_by_file[stored.pk]
            rows = _area_rows(
                stored, area, model, stem=stem, taken=taken, preview_chars=preview_chars, max_rows=max_rows
            )
            file_notes = clean_parse_notes(stored.parse_notes)
            for note, value in file_notes.items():
                notes[note] = notes.get(note, 0) + value
            areas.append(
                {
                    "area": area,
                    "counts": counts,
                    "rows": rows,
                    "rows_total": stored.row_count,
                    "file_name": stored.file_name,
                    "parse_notes": file_notes,
                }
            )
            _add(benchmark_counts, counts)
        if not areas:
            model["missing_benchmarks"].append(benchmark.short)
            continue
        model["benchmarks"].append(
            {"benchmark": benchmark, "counts": benchmark_counts, "areas": areas, "missing_areas": missing}
        )
        model["missing_areas"].extend(f"{benchmark.short}: {label}" if several else label for label in missing)
        _add(totals, benchmark_counts)
    model["counts"] = totals
    model["total"] = sum(totals.values())
    model["decided"] = totals["compliant"] + totals["not_compliant"] + totals["na"]
    model["unresolved"] = totals["unknown"] + totals["manual"]
    model["doubtful"] = checks.filter(boundary_doubt=True).exclude(review_status__in=FINAL_STATUSES).count()
    model["external_missing"] = checks.filter(details=EXTERNAL_MARKER, external_details="").count()
    model["parse_notes"] = notes
    model["complete"] = not (model["unresolved"] or model["missing_areas"] or model["external_missing"])
    model["coverage"] = coverage_lines(model)
    return model


def coverage_lines(model: Mapping[str, Any]) -> List[str]:
    """Say what a run's workbook does not settle or does not cover, in sentences a client can read.

    Empty when every check has a final status, every area of each benchmark
    in the workbook has its result file and every long-details file is held.
    The workbook's summary, the preview and the card all show these lines.
    """

    lines: List[str] = []
    counts = model.get("counts") or {}
    unresolved = int(model.get("unresolved") or 0)
    if unresolved:
        lines.append(
            f"DRAFT: {unresolved} of {int(model.get('total') or 0)} checks have no final status "
            f"({int(counts.get('unknown') or 0)} Unknown, {int(counts.get('manual') or 0)} Manual). They are in "
            "none of the Compliant, Not-Compliant or N/A counts and in neither chart."
        )
    missing = [str(label) for label in model.get("missing_areas") or []]
    if missing:
        lines.append(
            f"No result file was supplied for {len(missing)} area(s): {'; '.join(missing)}. They are not part "
            "of this workbook or of its counts."
        )
    without = [str(name) for name in model.get("missing_benchmarks") or []]
    if without:
        lines.append(
            f"This workbook holds no results for: {', '.join(without)}. Whether those benchmarks were part of "
            "the assessment is not recorded in the result files."
        )
    doubtful = int(model.get("doubtful") or 0)
    if doubtful:
        lines.append(
            f"{doubtful} check(s) could not be read with certainty from the result file. They are held as "
            "Unknown and are among the checks with no final status."
        )
    external = int(model.get("external_missing") or 0)
    if external:
        lines.append(
            f'{external} check(s) say "See external results" and the file holding their details was not supplied.'
        )
    return lines


def companion_files(model: Mapping[str, Any]) -> List[Tuple[str, bytes]]:
    """The files delivered beside a run's workbook, under the names its cells quote."""

    return [
        (entry["name"], str(entry.get("text") or "").encode("utf-8", errors="replace"))
        for entry in model.get("external") or []
    ]


def iter_report_models(project: Any, platform_key: str, **options: Any) -> Iterable[Dict[str, Any]]:
    for run in runs_of(project, platform_key):
        model = report_model(project, platform_key, run, **options)
        if model is not None:
            yield model
