"""Reading the cloud benchmark scripts' result files, and what the app keeps of them.

A result file is tab-separated with the columns ``Item``, ``Status``,
``Details`` and ``CIS Controls``. The scripts wrap the last two in quotes of
their own and do not escape a quote inside them, and ``Details`` runs over
many lines and holds tabs, so the file is not something a CSV reader can be
trusted with. A row is found by how it starts, at the beginning of a line:
the item (it starts with its CIS number), a tab, a status, a tab. Everything
up to the next such start belongs to that row.

A check the script left as ``Unknown`` or ``Manual`` can be given a final
status by an analyst, with a note. Nothing else can be changed: a status the
script decided stays as the script wrote it.
"""

from __future__ import annotations

# Standard Libraries
import codecs
import hashlib
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

# Django Imports
from django.db import transaction
from django.db.models import Count
from django.utils import timezone

# Ghostwriter Libraries
from ghostwriter.rolodex import benchmark_catalog as catalog
from ghostwriter.rolodex.models_benchmarks import (
    EVENT_CARRIED,
    EVENT_CHANGED,
    EVENT_DROPPED,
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

MAX_FILE_BYTES = MAX_UPLOAD_BYTES
MAX_CHECKS_PER_FILE = 5000
MAX_ITEM_CHARS = 1000
MAX_DETAIL_CHARS = 100000
MAX_CONTROL_CHARS = 8000
MAX_EXTERNAL_CHARS = MAX_TEXT_CHARS
MAX_FILES_PER_UPLOAD = catalog.MAX_FILES_PER_UPLOAD
MAX_RUNS_PER_PLATFORM = 50
MAX_PROJECT_CHECKS = 60000
MAX_NOTE_CHARS = 2000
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
# the end of the line. Whether it does open one is decided in ``_row_starts``.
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


# --- reading a file -----------------------------------------------------------


def _has_rows(text: str) -> bool:
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n", 1)
    return len(lines) > 1 and bool(_ROW_START_RE.search(lines[1]))


def _status_word(cell: str) -> Optional[str]:
    """The status a cell holds, as the scripts spell it, or ``None`` for anything else."""

    return _STATUS_WORDS.get(" ".join(cell.replace('"', " ").lower().split()))


def _closed_before(body: str, index: int) -> bool:
    """Whether the text before ``index`` ends a check: nothing but space, or a closing quote."""

    index -= 1
    while index >= 0 and body[index] in " \t\n":
        index -= 1
    return index < 0 or body[index] == '"'


def _row_starts(body: str) -> Tuple[List[Any], int, bool]:
    """Find where each check starts. Returns the starts, the lines left in doubt, and the mode.

    A check's Details run over lines and hold tabs, so a line inside them
    can look like the start of a check. The scripts close every check with
    a quote, and open Details with one. A line starts a check only when the
    text before it ends with that closing quote, and then when its item is
    numbered or its status is one the scripts write, and Details open with a
    quote or the status is one they write. A line after a closing quote that
    has the shape and fails those tests is counted, so the upload can say so:
    it stays in the Details of the check before it.

    A file in which no check is closed with a quote, the last one included,
    was not written the usual way. It is read by a looser rule (a numbered
    item with a quote or a known status), and the third value says so.
    """

    rows = []
    for match in _ROW_START_RE.finditer(body):
        rows.append(
            {
                "match": match,
                "closed": _closed_before(body, match.start()),
                "numbered": match.group("item")[:1].isdigit(),
                "known": _status_word(match.group("status")) is not None,
                "tab": bool(match.group("tab")),
                "quoted": bool(match.group("tab")) and body[match.end() : match.end() + 1] == '"',
            }
        )
    by_number = [row for row in rows if row["numbered"] and row["tab"] and (row["quoted"] or row["known"])]
    loose = (
        len(by_number) > 1
        and not any(row["closed"] for row in by_number[1:])
        and not body.rstrip().endswith('"')
    )
    if loose:
        return [row["match"] for row in by_number], 0, True
    starts: List[Any] = []
    doubtful = 0
    # Where the last check ends when its Details did not open with a quote:
    # such a check is the one line, and the next line is free to start another.
    line_end: Optional[int] = None
    for row in rows:
        match = row["match"]
        after_line = line_end is not None and not body[line_end : match.start()].strip()
        if not (row["closed"] or after_line):
            continue
        if (row["numbered"] or row["known"]) and (row["quoted"] or row["known"]):
            starts.append(match)
            line_end = None
            if not row["quoted"]:
                found = body.find("\n", match.end())
                line_end = len(body) if found < 0 else found
        elif row["tab"]:
            doubtful += 1
    return starts, doubtful, False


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
    starts, doubtful, loose = _row_starts(body)
    if not starts:
        raise ResultFileError("The file holds no check: nothing follows its header line.")
    if len(starts) > MAX_CHECKS_PER_FILE:
        raise ResultFileError(
            f"The file holds more than {MAX_CHECKS_PER_FILE} checks, which is more than a benchmark area has.",
            status=413,
        )
    result = ParsedResult()
    if body[: starts[0].start()].strip():
        result.warnings.append("Text before the first check could not be read as a check and was left out.")
    odd_rows = 0
    cut_rows = 0
    for position, match in enumerate(starts):
        end = starts[position + 1].start() if position + 1 < len(starts) else len(body)
        rest = body[match.end() : end]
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
        if status is None:
            # Never read as a result: it waits for an analyst like any other Unknown.
            status = STATUS_UNKNOWN
            result.unread_statuses += 1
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
                "details": details,
                "cis_controls": controls,
            }
        )
    if result.unread_statuses:
        result.warnings.append(
            f"{result.unread_statuses} check(s) carry a status the scripts do not write. They are held as "
            "Unknown, to be reviewed."
        )
    if odd_rows:
        result.warnings.append(
            f"{odd_rows} check(s) are not laid out as the scripts write them. Look at their details in the review."
        )
    if doubtful:
        result.warnings.append(
            f"{doubtful} line(s) after the end of a check look like a check and could not be read as one. They "
            "are kept in the details of the check before them. Compare the number of checks with the script's file."
        )
    if loose:
        result.warnings.append(
            "The checks of this file do not end with the quote the scripts write. They were read by where a "
            "numbered item starts a line. Compare the number of checks with the script's file."
        )
    if cut_rows:
        result.warnings.append(f"{cut_rows} check(s) were longer than Cyberwriter keeps and were cut.")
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


def _log(file: BenchmarkResultFile, check: Any, action: str, *, before: str, after: str, note: str, by: str) -> None:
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
    )


def _check_limits(project: Any, platform: str, match: catalog.FileMatch, new_rows: int) -> None:
    files = BenchmarkResultFile.objects.filter(project=project)
    replaced = files.filter(
        platform=platform, benchmark=match.benchmark, area=match.area, run=match.run
    ).first()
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

    A decision made on a check is carried to the new file when the same item
    is still for an analyst to decide there. Otherwise it is dropped, and the
    history says so.
    """

    by = user_label(user)
    with transaction.atomic():
        _check_limits(project, match.platform, match, len(parsed.checks))
        previous = BenchmarkResultFile.objects.filter(
            project=project, platform=match.platform, benchmark=match.benchmark, area=match.area, run=match.run
        ).first()
        # By the item's text, and in the file's order where a text is there
        # more than once: the first decision goes to the first such check.
        decided: Dict[str, List[BenchmarkCheck]] = {}
        external: Dict[str, List[BenchmarkCheck]] = {}
        if previous is not None:
            for check in previous.checks.order_by("position"):
                if check.review_status:
                    decided.setdefault(_item_key(check.item), []).append(check)
                if check.external_file_name:
                    external.setdefault(_item_key(check.item), []).append(check)
            previous.delete()
        stored = BenchmarkResultFile.objects.create(
            project=project,
            platform=match.platform,
            benchmark=match.benchmark,
            area=match.area,
            run=match.run,
            file_name=clean_name(file_name),
            sha256=sha256,
            row_count=len(parsed.checks),
            unread_statuses=parsed.unread_statuses,
            uploaded_by=by,
        )
        checks: List[BenchmarkCheck] = []
        carried: List[Tuple[BenchmarkCheck, BenchmarkCheck]] = []
        for values in parsed.checks:
            check = BenchmarkCheck(result_file=stored, **values)
            key = _item_key(check.item)
            if check.reviewable and decided.get(key):
                old = decided[key].pop(0)
                check.review_status = old.review_status
                check.review_note = old.review_note
                check.reviewed_by = old.reviewed_by
                check.reviewed_at = old.reviewed_at
                carried.append((old, check))
            if check.details == EXTERNAL_MARKER and external.get(key):
                kept = external[key].pop(0)
                check.external_file_name = kept.external_file_name
                check.external_details = kept.external_details
            checks.append(check)
        BenchmarkCheck.objects.bulk_create(checks, batch_size=500)
        for old, check in carried:
            _log(
                stored,
                check,
                EVENT_CARRIED,
                before=check.script_status,
                after=check.review_status,
                note=old.review_note,
                by=by,
            )
        for left in decided.values():
            for old in left:
                # The script now decides the check itself, or no longer lists it.
                _log(stored, old, EVENT_DROPPED, before=old.review_status, after="", note=old.review_note, by=by)
    return stored


def attach_external_details(
    project: Any, platform: str, file_name: str, text: str, *, run: Optional[str] = None
) -> BenchmarkCheck:
    """Keep a long-details file against the check it belongs to.

    The scripts name the file after the check's title. It is matched to a
    check of this platform whose details say they were written elsewhere.
    """

    stem, _extension = catalog.split_extension(file_name)
    wanted = _name_key(stem)
    if not wanted:
        raise ResultFileError("The file has no name to match to a check.")
    checks = BenchmarkCheck.objects.filter(
        result_file__project=project, result_file__platform=platform, details=EXTERNAL_MARKER
    ).select_related("result_file")
    if run:
        checks = checks.filter(result_file__run=run)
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
    text, _cut_short = _cut(text.replace("\x00", ""), MAX_EXTERNAL_CHARS)
    for check in matches:
        check.external_file_name = clean_name(file_name)
        check.external_details = text
        check.save(update_fields=["external_file_name", "external_details"])
    return matches[0]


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
            for check in stored.checks.exclude(review_status=""):
                _log(stored, check, EVENT_DROPPED, before=check.review_status, after="", note=check.review_note, by=by)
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
    for check, action, status, note in planned:
        before = check.review_status or check.script_status
        check.review_status = status
        check.review_note = note
        check.reviewed_by = by if status else ""
        check.reviewed_at = now if status else None
        check.save(update_fields=["review_status", "review_note", "reviewed_by", "reviewed_at"])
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


def summary(project: Any) -> Dict[str, Any]:
    """Return the counts of every platform's results, for ``data_artifacts``.

    No check's text is in it: counts, names of files and runs, and the item
    numbers of the checks not met.
    """

    if getattr(project, "pk", None) is None:
        return {}
    files = list(BenchmarkResultFile.objects.filter(project=project))
    if not files:
        return {}
    per_file: Dict[int, Dict[str, int]] = {stored.pk: empty_counts() for stored in files}
    grouped = (
        BenchmarkCheck.objects.filter(result_file__project=project)
        .values("result_file_id", "script_status", "review_status")
        .annotate(total=Count("id"))
    )
    for row in grouped:
        key = _COUNT_KEY_BY_STATUS.get(final_status(row["script_status"], row["review_status"]))
        if key:
            per_file[row["result_file_id"]][key] += row["total"]
    checks = BenchmarkCheck.objects.filter(result_file__project=project)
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
    waiting = checks.filter(details=EXTERNAL_MARKER, external_file_name="")
    for row in waiting.values("result_file__platform").annotate(total=Count("id")):
        external_missing[row["result_file__platform"]] = row["total"]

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
            run_entry: Dict[str, Any] = dict(empty_counts(), run=run, benchmarks=[])
            for benchmark in platform.benchmarks:
                held = {
                    stored.area: stored
                    for stored in own
                    if stored.run == run and stored.benchmark == benchmark.key
                }
                if not held:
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


def long_details_name(check: BenchmarkCheck) -> str:
    """The file a check's Details go to when they are longer than a cell holds."""

    title = " ".join(_NAME_UNSAFE_RE.sub(" ", str(check.item or "")).split())[:100].strip() or "check"
    return f"{title} (details).txt"


def details_for_report(check: BenchmarkCheck) -> Tuple[str, Optional[str]]:
    """A check's Details as the workbook shows them: the script's text, then the analyst's note.

    A cell holds less than the scripts can write. Text that would not fit is
    cut in the cell, which then names the file it is delivered whole in; the
    second value is that file's name, or ``None``. The note is never cut.
    """

    details = check.details or ""
    note = ""
    if check.reviewable and check.review_status in FINAL_STATUSES and check.review_note:
        note = f"Assessor note: {check.review_note}"
    file_name = None
    room = REPORT_CELL_CHARS - (len(note) + 2 if note else 0)
    if len(details) > room:
        file_name = long_details_name(check)
        marker = f'\n[Cut here. The whole text is in "{file_name}", delivered with this workbook.]'
        details = details[: max(room - len(marker), 0)] + marker
    if note:
        return (f"{details}\n\n{note}" if details.strip() else note), file_name
    return details, file_name


def report_model(project: Any, platform_key: str, run: str) -> Optional[Dict[str, Any]]:
    """Return one run's results laid out as its workbook is: benchmarks, areas, rows and counts.

    ``None`` when the platform holds nothing for the run. An area with no
    file is left out: it gets no tab and no summary row.
    """

    platform = catalog.get_platform(platform_key)
    if platform is None:
        return None
    files = list(BenchmarkResultFile.objects.filter(project=project, platform=platform.key, run=run))
    if not files:
        return None
    by_area = {(stored.benchmark, stored.area): stored for stored in files}
    rows_by_file: Dict[int, List[BenchmarkCheck]] = {stored.pk: [] for stored in files}
    for check in BenchmarkCheck.objects.filter(result_file__in=files).order_by("result_file_id", "position"):
        rows_by_file[check.result_file_id].append(check)
    model: Dict[str, Any] = {"platform": platform, "run": run, "benchmarks": [], "external": []}
    totals = empty_counts()
    for benchmark in platform.benchmarks:
        benchmark_counts = empty_counts()
        areas = []
        for area in benchmark.areas:
            stored = by_area.get((benchmark.key, area.key))
            if stored is None:
                continue
            counts = empty_counts()
            rows = []
            for check in rows_by_file[stored.pk]:
                status = check.final_status
                counts[_COUNT_KEY_BY_STATUS[status]] += 1
                details, long_file = details_for_report(check)
                if long_file:
                    model["external"].append((long_file, check.details))
                rows.append(
                    {
                        "id": check.pk,
                        "item": check.item,
                        "status": status,
                        "details": details,
                        "cis_controls": controls_for_display(check.cis_controls),
                        "reviewed": status != check.script_status,
                    }
                )
                if check.external_file_name and check.external_details:
                    model["external"].append((check.external_file_name, check.external_details))
            areas.append({"area": area, "counts": counts, "rows": rows, "file_name": stored.file_name})
            _add(benchmark_counts, counts)
        if areas:
            model["benchmarks"].append({"benchmark": benchmark, "counts": benchmark_counts, "areas": areas})
            _add(totals, benchmark_counts)
    model["counts"] = totals
    model["unresolved"] = totals["unknown"] + totals["manual"]
    return model


def iter_report_models(project: Any, platform_key: str) -> Iterable[Dict[str, Any]]:
    for run in runs_of(project, platform_key):
        model = report_model(project, platform_key, run)
        if model is not None:
            yield model
