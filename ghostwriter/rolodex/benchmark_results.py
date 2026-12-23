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

What this reader cannot do
--------------------------
Quotes inside Details are not escaped, so text in Details can be laid out
exactly like the end of one row and the start of the next. A file holding
such text can be read two ways and nothing in it says which is right. The
reader takes a row as certain only when it has the one shape the scripts
write and nothing more (:class:`_Record`), holds every other row as Unknown,
and keeps what it was unsure of with the stored file. A file with any such
note is not treated as verified until an analyst records that it was
compared with the script's own file (:func:`reconcile_file`).

Text that mimics a whole, well-formed row inside another row's Details
leaves no trace in the file. What is known without the file is which checks
a script writes at all (:mod:`ghostwriter.rolodex.benchmark_checklists`):
each has a fixed title, and a file holds each at most once. So a row is
taken as the script's answer only when its title is on its benchmark's list
and no other row of the file carries its number (:func:`apply_checklist`).
Any other row is held as Unknown, with the row before it, whose text it may
be. A file with such a row, a file of a benchmark no list is held for, and
a file stored before rows were checked against a list are none of them
verified: the first two until an analyst has settled each such row and
recorded the comparison with a count of the script's checks, the last until
it is uploaded again. A row that turns out to be no check is set aside
(``STATUS_SET_ASIDE``): kept, with who and why, on no tab and in no count.

None of this makes the scripts' layout say where a row ends. A line inside
one check's Details can carry the exact title of a check the script did not
write in that run, in the layout of a row, and nothing in the file tells it
from a row: the list says such a title is possible, not that the script
wrote it. So a file in the scripts' layout is never relied on as it was
read, however cleanly it reads. It is not verified until an analyst has
compared its rows with the script's file and recorded that, with their own
count of the script's checks (:func:`reconcile_file`). Any row of such a
file can be set aside as not being a check. Until then its counts are
provisional and the workbook built from it is a draft.

Counted records
---------------
The layout that does say where each check ends is one JSON record a line,
with a header that counts them (:func:`parse_records_text`, files ending in
``.jsonl``). A file in it is refused whole unless every line is a record of
the right shape and there are as many as the header says, so a row cannot
be made of another row's text. One a script wrote is relied on as read
once every row is a check of the benchmark's list. One a person wrote to
correct a script's file (:func:`records_text` gives the file to start from)
says what its author read: it replaces exactly the file it corrects, the
history says so, and it is relied on only once the comparison is recorded.

What the layout settles is where each record begins and ends, and how many
there are. Who wrote a file is what its header says, and nothing in the file
proves it: the scripts and Cyberwriter share no key to sign with. The upload
is logged with who sent it and the file's digest, as every upload is.

Evidence and decisions
----------------------
A check carries a digest of its whole row, taken before anything is cut,
and a check with a long-details file a digest of that file's whole text. A
decision stays a check's status only while both are what they were when it
was made: a replaced result file carries a decision over on an equal row
digest, and a changed long-details file takes the decision off the check.
The digest is of the row as it was read, so it says nothing for a row the
reader was unsure of: a decision on such a row stays with it only when the
file is the same file, byte for byte.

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
import json
import logging
import re
import unicodedata
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, NamedTuple, Optional, Sequence, Tuple

# Django Imports
from django.conf import settings
from django.db import transaction
from django.db.models import BigIntegerField, Case, CharField, Count, F, Func, Q, Sum, Value, When
from django.db.models.functions import Length, Substr
from django.utils import timezone

# Ghostwriter Libraries
from ghostwriter.rolodex import artifact_storage
from ghostwriter.rolodex import benchmark_catalog as catalog
from ghostwriter.rolodex import benchmark_checklists as checklists
from ghostwriter.rolodex.models_benchmarks import (
    RECONCILE_CONTRACT,
    DECISION_STATUSES,
    DOUBT_AREA,
    DOUBT_REPEATED,
    DOUBT_UNLISTED,
    EVENT_CARRIED,
    EVENT_CHANGED,
    EVENT_CORRECTION,
    EVENT_COVERAGE,
    EVENT_DETAILS,
    EVENT_DROPPED,
    EVENT_HELD,
    EVENT_INVALIDATED,
    EVENT_RECONCILED,
    EVENT_RESET,
    EVENT_SET,
    EXTERNAL_MARKER,
    FINAL_STATUSES,
    FORMAT_RECORDS,
    FORMAT_TEXT,
    LIST_DIFFERS,
    LIST_LISTED,
    LIST_NONE,
    LIST_UNCHECKED,
    REVIEWABLE_STATUSES,
    SCRIPT_STATUSES,
    STATUS_COMPLIANT,
    STATUS_MANUAL,
    STATUS_NA,
    STATUS_NOT_COMPLIANT,
    STATUS_SET_ASIDE,
    STATUS_UNKNOWN,
    BenchmarkCheck,
    BenchmarkCheckEvent,
    BenchmarkCoverageNote,
    BenchmarkCoverageRevision,
    BenchmarkResultFile,
)
from ghostwriter.rolodex.option_uploads import MAX_TEXT_CHARS, MAX_UPLOAD_BYTES
from ghostwriter.rolodex.scoring.overrides import user_label

logger = logging.getLogger(__name__)

SUMMARY_KEY = catalog.SUMMARY_KEY
platform_summary = catalog.platform_summary

HEADER: Tuple[str, ...] = ("item", "status", "details", "cis controls")
# What a preview run (-P) writes in place of the details. It keeps a random half of the checks.
PREVIEW_MARKER = "Information available with full report"
# How a row opens after its status when its details are in a file of their own.
_EXTERNAL_OPENING = EXTERNAL_MARKER + '\t"'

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
    # Entries kept free for removing result files once the history is full,
    # so that a full history never stops a project from being cleaned up.
    "MAX_REMOVAL_EVENTS_RESERVE": 5000,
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
MAX_REMOVAL_EVENTS_RESERVE = _limit("MAX_REMOVAL_EVENTS_RESERVE")
MAX_NOTE_CHARS = 2000
# The longest name a file of the bundle is given, extension included, in
# bytes of UTF-8: what a file system counts, and room is left for the folder
# the bundle is unpacked in.
MAX_BUNDLE_NAME_BYTES = 200
MAX_BUNDLE_NAME_CHARS = MAX_BUNDLE_NAME_BYTES
# How much of a file's name the client's name and a tenant's or account's may
# take, in bytes, so that a whole name fits with what the document is called.
CLIENT_NAME_BYTES = 64
RUN_NAME_BYTES = 72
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
_NOT_SPACE_RE = re.compile(r"\S")
# Between the two quoted columns of a row.
_SEPARATOR = '"\t"'
# Characters that take up room in a line and show nothing.
_BLANK_CHARACTERS = frozenset("\u115f\u1160\u2800\u3164\uffa0")


def has_readable_text(text: Any) -> bool:
    """Whether text holds anything a person can read: a letter, a digit, punctuation or a symbol.

    Spaces, line ends, control and format characters (a zero-width space, a
    byte order mark) and the blank fillers are not evidence of anything, so
    text of nothing else is treated as empty wherever evidence is asked for.
    """

    for char in str(text or ""):
        if char in _BLANK_CHARACTERS:
            continue
        if unicodedata.category(char)[0] in "LNPS":
            return True
    return False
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
    # How many characters the reader looked at while finding the rows.
    work: int = 0
    # How the rows stand against the script's list of checks (``LIST_*``),
    # once :func:`apply_checklist` has looked. ``None`` until then.
    list_state: Optional[str] = None
    # How the file is written (``FORMAT_*``). For counted records: what the
    # header says wrote the file, and the digest of the file it corrects.
    source_format: str = FORMAT_TEXT
    producer: str = ""
    corrected_from: str = ""
    # For a correction: the stored file it was written from, by its digest
    # and by the ``generation`` of that stored file.
    corrected_base: str = ""
    base_generation: str = ""


# What ``parse_notes`` of a stored file can hold, and how each is said.
PARSE_NOTE_KEYS: Tuple[str, ...] = (
    "doubtful_checks",
    "embedded_lines",
    "stray_lines",
    "not_closed",
    "odd_rows",
    "split_doubt",
    "number_breaks",
    "unlisted_checks",
    "repeated_checks",
    "other_area_checks",
    "version_differs",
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
    if notes.get("split_doubt"):
        lines.append(
            f"{notes['split_doubt']} check(s) hold more quoted columns than a row has, so where their Details "
            "end and their CIS Controls begin, or where the check before them ends, is not certain."
        )
    if notes.get("number_breaks"):
        lines.append(
            f"{notes['number_breaks']} check(s) carry no CIS number, or one from another section than most of "
            "the file. A line inside another check's details can look like a check: compare them with the "
            "script's file."
        )
    if notes.get("unlisted_checks"):
        lines.append(
            f"{notes['unlisted_checks']} row(s) do not carry the title of a check the benchmark's script "
            "writes. Such a row can be text of the check before it, or a check Cyberwriter's list does not "
            "hold yet. Each is held as Unknown: decide it, or set it aside as not being a check."
        )
    if notes.get("repeated_checks"):
        lines.append(
            f"{notes['repeated_checks']} row(s) carry a CIS number another row of the same file carries. A "
            "script writes each check once, so at most one of them is the check. Each is held as Unknown: "
            "decide it, or set it aside as not being a check."
        )
    if notes.get("other_area_checks"):
        lines.append(
            f"{notes['other_area_checks']} row(s) carry the title of a check of another area of the benchmark "
            "than this file's. A script writes each area's checks to that area's file, so such a row can be "
            "text of the check before it. Each is held as Unknown: decide it, or set it aside as not being a "
            "check."
        )
    if notes.get("version_differs"):
        lines.append(
            "The file names another version of the benchmark than the one Cyberwriter's workbook is titled "
            "with. Compare the file's checks with the benchmark the workbook names."
        )
    if notes.get("cut_rows"):
        lines.append(f"{notes['cut_rows']} check(s) were longer than Cyberwriter keeps and were cut.")
    if notes.get("leading_text"):
        lines.append("Text before the first check could not be read as a check and was left out.")
    return lines


LIST_STATE_LINES: Dict[str, str] = {
    LIST_UNCHECKED: (
        "This file was read by an earlier version of Cyberwriter, before rows were checked against the list "
        "of checks the benchmark's script writes. Upload it again."
    ),
    LIST_NONE: (
        "Cyberwriter holds no list of the checks this benchmark's script writes, so the rows of this file "
        "could not be checked against one."
    ),
}


# Said of every file in the scripts' own layout, however it read.
TEXT_FORMAT_LINE = (
    "This file is in the scripts' own layout, which does not mark where a check's details end: a line inside "
    "one check's details can read as another check. Its rows are not relied on until they are compared with "
    "the file the script wrote."
)
CORRECTION_LINE = (
    "This file was written by a person as a correction of a script's result file. It says what its author "
    "read, and is not relied on until that is compared with the file the script wrote."
)


def known_checks(platform: str, benchmark: str) -> Optional[Mapping[str, str]]:
    """The checks a benchmark's script can write: CIS number to the key of the title. ``None`` with no list."""

    return checklists.checklist(platform, benchmark)


def area_section(platform: str, benchmark: str, area: str) -> str:
    """The section of the benchmark a file's area holds: the first part of its checks' CIS numbers, or ``""``."""

    held_platform = catalog.get_platform(platform)
    held_benchmark = held_platform.benchmark(benchmark) if held_platform else None
    held_area = held_benchmark.area(area) if held_benchmark and area else None
    return held_area.section if held_area else ""


def apply_checklist(parsed: ParsedResult, platform: str, benchmark: str, area: str = "") -> str:
    """Hold every row that is not a check of the script's list, once. Returns the file's ``LIST_*`` state.

    A row is a check of the script when its title is on the benchmark's
    list, no other row of the file carries its CIS number, and its number
    is of the section the file's ``area`` holds. Any other row may be text
    of another check that the file's layout made look like a row: it is
    held as Unknown, whatever status it carried (kept in
    ``status_as_read``), and so is the row before it, whose details and CIS
    Controls end wherever that row begins. Nothing is guessed about which
    of two rows with one number is the check.

    Passing this says a row's title is possible, not that the script wrote
    the row: it is one check among others, and proves no row's boundaries.

    Done once for a parsed file, before it is stored. The digest of a row
    is of what the file held and does not change with any of this.
    """

    if parsed.list_state is not None:
        return parsed.list_state
    listed = known_checks(platform, benchmark)
    if listed is None:
        parsed.list_state = LIST_NONE
        for check in parsed.checks:
            check["list_doubt"] = ""
        return parsed.list_state
    numbers: Dict[str, int] = {}
    for check in parsed.checks:
        if check["item_number"]:
            numbers[check["item_number"]] = numbers.get(check["item_number"], 0) + 1
    section = area_section(platform, benchmark, area)
    unlisted = repeated = elsewhere = 0
    for check in parsed.checks:
        number = check["item_number"]
        expected = listed.get(number) if number else None
        if expected is None or expected != checklists.title_key(check["item"]):
            # A title that was cut cannot be compared in full: it is longer than any on a list.
            check["list_doubt"] = DOUBT_UNLISTED
            unlisted += 1
        elif numbers[number] > 1:
            check["list_doubt"] = DOUBT_REPEATED
            repeated += 1
        elif section and number.split(".", 1)[0] != section:
            check["list_doubt"] = DOUBT_AREA
            elsewhere += 1
        else:
            check["list_doubt"] = ""
    held: List[int] = []
    for index, check in enumerate(parsed.checks):
        if check["list_doubt"]:
            held.append(index)
            if index:
                held.append(index - 1)
    for index in held:
        check = parsed.checks[index]
        if check["boundary_doubt"]:
            continue
        check["boundary_doubt"] = True
        check["status_as_read"] = check["script_status"]
        check["script_status"] = STATUS_UNKNOWN
    notes = dict(parsed.notes)
    notes["unlisted_checks"] = unlisted
    notes["repeated_checks"] = repeated
    notes["other_area_checks"] = elsewhere
    notes["doubtful_checks"] = sum(1 for check in parsed.checks if check["boundary_doubt"])
    parsed.notes = clean_parse_notes(notes)
    parsed.warnings = parse_note_lines(parsed.notes)
    parsed.list_state = LIST_DIFFERS if unlisted or repeated or elsewhere else LIST_LISTED
    return parsed.list_state


def needs_record(stored: Any) -> bool:
    """Whether a stored file cannot be relied on as it was read.

    True for every file in the scripts' own layout: that layout does not
    say where a row ends, so a file that reads cleanly proves nothing about
    its rows. True as well for a file a person wrote as a correction, where
    the reader noted something, where a row is not a check of the script's
    list, where no list is held for the benchmark, and where the file was
    stored before rows were checked against a list. Only counted records
    written by a script, every row a check of the list, need no record.
    """

    return (
        stored.source_format != FORMAT_RECORDS
        or bool(stored.corrected_from)
        or stored.list_state != LIST_LISTED
        or bool(clean_parse_notes(stored.parse_notes))
    )


def record_stands(stored: Any) -> bool:
    """Whether an analyst's comparison of this file with the script's file is held, and says enough.

    A comparison recorded before it covered what one covers now
    (``RECONCILE_CONTRACT``) does not, whoever made it and however
    carefully: what it covered is all that is known of it. Nor does any
    record for a file stored before rows were checked against a list.
    """

    return stored.list_state != LIST_UNCHECKED and bool(stored.record_in_effect)


def file_settled(stored: Any) -> bool:
    """Whether a stored file can be relied on: counted records, or compared with the script's by an analyst.

    The one answer every reader of the results goes by: the summary and so
    the cards and the scores, the list of checks, the preview, the workbook
    and the bundle.
    """

    if stored.list_state == LIST_UNCHECKED:
        return False
    return not needs_record(stored) or record_stands(stored)


def file_note_lines(stored: Any) -> List[str]:
    """What is not certain about a stored file, as sentences: what its reader noted, and its list state."""

    lines = parse_note_lines(stored.parse_notes)
    line = LIST_STATE_LINES.get(stored.list_state)
    opening = [line] if line else []
    if stored.corrected_from:
        opening.append(CORRECTION_LINE)
    elif stored.source_format != FORMAT_RECORDS and stored.list_state != LIST_UNCHECKED:
        opening.append(TEXT_FORMAT_LINE)
    return opening + lines


def can_set_aside(check: Any) -> bool:
    """Whether a row may be recorded as not being a check.

    Any row of a file in the scripts' own layout: a line of one check's
    details can read as a row there, with the title of a real check and
    any status, and only a comparison with the script's file shows it. In
    counted records a row is a record its author wrote, so only one that
    is not a check of the script's list, or any row where no list is held.
    """

    stored = check.result_file
    return bool(check.list_doubt) or stored.list_state == LIST_NONE or stored.source_format != FORMAT_RECORDS


# --- reading a file -----------------------------------------------------------


def _has_rows(text: str) -> bool:
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n", 1)
    return len(lines) > 1 and bool(_ROW_START_RE.search(lines[1]))


def _status_word(cell: str) -> Optional[str]:
    """The status a cell holds, as the scripts spell it, or ``None`` for anything else."""

    return _STATUS_WORDS.get(" ".join(cell.replace('"', " ").lower().split()))


@dataclass
class ScanWork:
    """How many characters the reader looked at while finding a file's rows.

    Kept so that the reader's cost can be checked against the size of the
    file: it reads each part of a file a fixed number of times, however the
    file is laid out.
    """

    characters: int = 0


@dataclass
class _Record:
    """One row of a result file, from where it starts to where the next one starts.

    A row is taken as the script's answer only when it has the one shape the
    scripts write: quoted Details, a tab, quoted CIS Controls, and nothing
    else that could be read as a column or as another row. The scripts also
    write ``See external results`` without quotes in place of Details, and
    that is the only unquoted Details they write.
    """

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
    # Details open with a quote, or are the unquoted note that they are in a file of their own.
    quoted: bool = False
    external: bool = False
    # How many times the row holds what separates its two quoted columns.
    separators: int = 0
    # The row after this one holds more columns than a row has, so it may be
    # text of this row and this row may be longer than it was read.
    runs_on: bool = False

    @property
    def split_doubt(self) -> bool:
        return self.separators > (0 if self.external else 1)

    @property
    def plain(self) -> bool:
        """Details written without quotes, which the scripts never do."""

        return not self.quoted and not self.external

    @property
    def doubtful(self) -> bool:
        return bool(
            self.embedded
            or self.stray
            or self.after_stray
            or not self.closed
            or self.split_doubt
            or self.runs_on
            or self.plain
        )


class _OpenRow:
    """Says whether the row being read is whole yet, without reading its text again.

    The scripts write ``item<tab>status<tab>"details"<tab>"controls"``. A
    row is whole when what follows its status opens with a quote, holds the
    ``"<tab>"`` between the two quoted columns and ends with a quote. A
    quote alone does not end a row: Details hold quotes of their own. A row
    whose Details are ``See external results`` is whole once its quoted CIS
    Controls are closed, and any other row written without quotes only
    while it is one line.

    It is asked at each line that could start the next row. What it learned
    at the last line is kept, so each part of the row is looked at once.
    """

    def __init__(self, body: str, match: Any, work: ScanWork):
        start = match.end()
        size = len(body)
        while start < size and body[start] == " ":
            start += 1
        self.body = body
        self.work = work
        self.start = start
        self.quoted = body.startswith('"', start)
        self.external = not self.quoted and body.startswith(_EXTERNAL_OPENING, start)
        self.first_line_end = body.find("\n", match.end())
        work.characters += (start - match.end()) + 1
        # How far the row has been looked at, and where its text ended before that.
        self.checked = start
        self.trimmed = start
        self.searched = start
        self.has_separator = False

    def whole(self, upto: int) -> bool:
        body = self.body
        end = upto
        floor = self.checked
        while end > floor and body[end - 1].isspace():
            end -= 1
        self.work.characters += upto - end + 1
        if end <= floor:
            # Nothing but white space since the last look.
            end = self.trimmed
        self.checked = max(self.checked, upto)
        self.trimmed = end
        if self.external:
            return end - self.start > len(_EXTERNAL_OPENING) and body[end - 1] == '"'
        if not self.quoted:
            return self.first_line_end < 0 or self.first_line_end >= end
        if end - self.start < 2 or body[end - 1] != '"':
            return False
        if not self.has_separator:
            begin = max(self.start, self.searched - len(_SEPARATOR))
            self.has_separator = body.find(_SEPARATOR, begin, end) >= 0
            self.work.characters += end - begin
            self.searched = end
        return self.has_separator


def _scan_records(body: str, work: Optional[ScanWork] = None) -> Tuple[List[_Record], bool]:
    """Find each row of the file. Returns the rows, and whether text came before the first.

    A line starts a row when it has the shape of one (a numbered item or a
    status the scripts write, then quoted Details or such a status) *and*
    the row before it is whole by then. A line of that shape inside a row
    that is not yet whole stays in it and is counted, as is a tabbed line
    after a whole row that starts none: either way the file can be read two
    ways there, and the rows around it are marked.

    The file is walked once, and whether the row being read is whole is
    kept up as it goes (:class:`_OpenRow`), so the work grows with the size
    of the file and not with how its rows are laid out. It is refused as
    soon as it holds more row-shaped lines or more rows than a result file
    has, before anything is built from them.
    """

    work = work if work is not None else ScanWork()
    records: List[_Record] = []
    current: Optional[_Record] = None
    row: Optional[_OpenRow] = None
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
        quoted = tab and body.startswith('"', match.end())
        shaped = (match.group("item")[:1].isdigit() or known) and (quoted or known)
        if current is None:
            if not shaped:
                continue
            leading = bool(_NOT_SPACE_RE.search(body, 0, match.start()))
            current = _Record(match)
            row = _OpenRow(body, match, work)
            records.append(current)
            continue
        closed = current.closed_at is not None or row.whole(match.start())
        if closed and shaped:
            if len(records) >= MAX_CHECKS_PER_FILE:
                raise ResultFileError(
                    f"The file holds more than {MAX_CHECKS_PER_FILE} checks, which is more than a benchmark "
                    "area has.",
                    status=413,
                )
            current.end = match.start()
            current.closed = True
            current.quoted, current.external = row.quoted, row.external
            following = _Record(match, after_stray=bool(current.stray))
            records.append(following)
            current = following
            row = _OpenRow(body, match, work)
        elif closed:
            if current.closed_at is None:
                current.closed_at = match.start()
            current.stray += 1
        elif shaped:
            current.embedded += 1
    if current is not None:
        current.end = len(body)
        current.closed = current.closed_at is not None or row.whole(len(body))
        current.quoted, current.external = row.quoted, row.external
    for index, record in enumerate(records):
        # Each row's own text, counted once.
        record.separators = body.count(_SEPARATOR, record.match.end(), record.end)
        work.characters += record.end - record.match.end()
        if record.split_doubt and index:
            records[index - 1].runs_on = True
    if work.characters > 16 * len(body) + 4096 * (len(records) + 1):
        # Cannot happen while the reader looks at each part a fixed number of
        # times. Checked so that a change which breaks that is refused, not run.
        raise ResultFileError("The file could not be read within the work a result file takes.", status=413)
    return records, leading


def _number_breaks(items: Sequence[str]) -> int:
    """How many checks carry no CIS number, or one from another section than most of the file.

    An area's result file holds the checks of one section of a benchmark. A
    row numbered for another section, or not numbered at all, is what a
    line of some check's details looks like when it is read as a check. It
    is counted, not judged: the file's analyst compares it with the script's.
    With no section held by more than half the numbered rows, none is odd.
    """

    sections: Dict[str, int] = {}
    numbered: List[Optional[str]] = []
    for item in items:
        number = _ITEM_NUMBER_RE.match(item)
        section = number.group(1).split(".", 1)[0] if number else None
        numbered.append(section)
        if section is not None:
            sections[section] = sections.get(section, 0) + 1
    total = sum(sections.values())
    most = max(sections, key=sections.get) if sections else None
    if most is None or sections[most] * 2 <= total:
        return sum(1 for section in numbered if section is None)
    return sum(1 for section in numbered if section != most)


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
    if rest.startswith(_EXTERNAL_OPENING):
        # The one row the scripts write without quoting Details.
        controls = rest[len(_EXTERNAL_OPENING) :]
        closed = controls.endswith('"')
        return EXTERNAL_MARKER, (controls[:-1] if closed else controls).strip(), closed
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


def evidence_digest(item: str, status: str, details: str, controls: str) -> str:
    """A digest of one row as the file held it, before any of it is cut to what is kept.

    Each part is counted in with its length, so no two rows that differ in
    where one part ends and the next begins share a digest.
    """

    digest = hashlib.sha256()
    for part in (item, status, details, controls):
        data = str(part).encode("utf-8", errors="replace")
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
    return digest.hexdigest()


def parse_result_text(text: str) -> ParsedResult:
    """Return the checks of a decoded result file, or raise :class:`ResultFileError`."""

    text = text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    # The header is the first line that holds anything. Found by where it
    # is, so that a file opening with many empty lines costs no more to read.
    first = _NOT_SPACE_RE.search(text)
    if first is None:
        header_line, body = "", ""
    else:
        line_start = text.rfind("\n", 0, first.start()) + 1
        line_end = text.find("\n", first.start())
        header_line = text[line_start : line_end if line_end >= 0 else len(text)]
        body = text[line_end + 1 :] if line_end >= 0 else ""
    header = [cell.strip().strip('"').strip().lower() for cell in header_line.split("\t")]
    if tuple(header) != HEADER:
        raise ResultFileError(
            "This is not a benchmark result file: its first line is not Item, Status, Details, CIS Controls."
        )
    work = ScanWork()
    records, leading = _scan_records(body, work)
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
    result.work = work.characters
    odd_rows = 0
    cut_rows = 0
    items: List[str] = []
    for position, record in enumerate(records):
        match = record.match
        rest = body[match.end() : record.end]
        details, controls, well_formed = _split_quoted(rest)
        if not well_formed or record.plain:
            odd_rows += 1
        if details.strip() == EXTERNAL_MARKER:
            details = EXTERNAL_MARKER
        if details.strip() == PREVIEW_MARKER:
            raise ResultFileError(
                "This file comes from a preview run of the script (-P), which keeps a random half of the "
                "checks and none of their details. Upload the results of a full run."
            )
        status_cell = " ".join(match.group("status").split())
        status = _status_word(match.group("status"))
        as_read = ""
        if status is None:
            # Never read as a result: it waits for an analyst like any other Unknown.
            status = STATUS_UNKNOWN
            result.unread_statuses += 1
        uncertain = record.doubtful or not well_formed
        if uncertain:
            # Where this row starts or ends, or where its columns are, is
            # open, so what it says is not taken as the script's answer: an
            # analyst decides it.
            as_read = status
            status = STATUS_UNKNOWN
        whole_item = " ".join(match.group("item").split())
        # Taken from the whole row, before anything is cut.
        digest = evidence_digest(whole_item, status_cell, details, controls)
        item, item_cut = _cut(whole_item, MAX_ITEM_CHARS)
        details, details_cut = _cut(details, MAX_DETAIL_CHARS)
        controls, controls_cut = _cut(controls, MAX_CONTROL_CHARS)
        was_cut = bool(item_cut or details_cut or controls_cut)
        cut_rows += 1 if was_cut else 0
        number = _ITEM_NUMBER_RE.match(item)
        level = _LEVEL_RE.search(item[:80])
        items.append(item)
        result.checks.append(
            {
                "position": position,
                "item": item,
                "item_number": number.group(1)[:64] if number else "",
                "level": level.group(1) if level else "",
                "script_status": status,
                "boundary_doubt": uncertain,
                "status_as_read": as_read,
                "details": details,
                "cis_controls": controls,
                "evidence_sha256": digest,
                "text_cut": was_cut,
            }
        )
    result.notes = clean_parse_notes(
        {
            "doubtful_checks": sum(1 for check in result.checks if check["boundary_doubt"]),
            "embedded_lines": embedded,
            "stray_lines": sum(record.stray for record in records),
            "not_closed": sum(1 for record in records if not record.closed),
            "odd_rows": odd_rows,
            "split_doubt": sum(1 for record in records if record.split_doubt),
            "number_breaks": _number_breaks(items),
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


# --- counted records ----------------------------------------------------------

# The key of a header line that says the file is counted records, and their version.
RECORDS_MARKER = "cyberwriter_benchmark_result"
RECORDS_VERSION = 1
# Who wrote a file of counted records: a benchmark script, or a person correcting a script's file.
SOURCE_SCRIPT = "script"
SOURCE_CORRECTION = "correction"
_HEADER_KEYS = frozenset({RECORDS_MARKER, "platform", "benchmark", "area", "run", "source", "checks"})
_HEADER_OPTIONAL = frozenset({"benchmark_version", "producer", "corrected_from", "base", "base_generation"})
_GENERATION_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
STALE_CORRECTION_MESSAGE = (
    "This correction was not written from the result file held now for this area of this tenant or account: "
    "that file was replaced, or corrected by someone else, after the rows were downloaded. Nothing was kept. "
    "Download the rows again and make the correction in that file."
)
_RECORD_KEYS = frozenset({"id", "title", "status", "details", "cis_controls"})
_RECORD_ID_RE = re.compile(r"\d+(?:\.\d+)*")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
MAX_PRODUCER_CHARS = 200


class _RepeatedKey(ValueError):
    pass


def _no_repeated_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    record: Dict[str, Any] = {}
    for key, value in pairs:
        if key in record:
            raise _RepeatedKey(key)
        record[key] = value
    return record


def _record_line(line: str, number: int) -> Dict[str, Any]:
    try:
        record = json.loads(line, object_pairs_hook=_no_repeated_keys)
    except _RepeatedKey:
        raise ResultFileError(f"Line {number} names one of its fields twice. Nothing of the file was kept.")
    except (ValueError, RecursionError):
        raise ResultFileError(f"Line {number} is not a JSON record. Nothing of the file was kept.")
    if not isinstance(record, dict):
        raise ResultFileError(f"Line {number} is not a JSON record. Nothing of the file was kept.")
    return record


def _record_text(record: Mapping[str, Any], key: str, number: int, *, one_line: bool = False) -> str:
    value = record.get(key)
    if not isinstance(value, str):
        raise ResultFileError(f'Line {number}: "{key}" has to be text. Nothing of the file was kept.')
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise ResultFileError(f'Line {number}: "{key}" holds text that cannot be kept. Nothing of the file was kept.')
    if "\x00" in value or (one_line and any(char in value for char in "\r\n\t")):
        raise ResultFileError(f'Line {number}: "{key}" holds a character it cannot. Nothing of the file was kept.')
    return value


def parse_records_text(text: str, match: catalog.FileMatch) -> ParsedResult:
    """Return the checks of a file of counted records, or raise :class:`ResultFileError`.

    The layout, version 1. UTF-8, one JSON object a line, no empty line
    but a last one. The first line is the header::

        {"cyberwriter_benchmark_result": 1, "platform": "m365",
         "benchmark": "M365_CIS_Benchmark", "area": "1AdminCenter",
         "run": "<tenant>", "source": "script", "checks": 15,
         "benchmark_version": "7.0.0", "producer": "<script and version>"}

    ``benchmark`` and ``area`` are the two parts of the file's name the
    scripts already write, ``run`` the part before them, and all four have
    to agree with the name. ``checks`` is how many records follow.
    ``benchmark_version`` and ``producer`` may be left out. ``source`` is
    ``script``, or ``correction`` for a file a person wrote. A correction
    names three things and a script's file none of them: ``corrected_from``,
    the SHA-256 of the script's file the line of corrections started from;
    ``base``, the SHA-256 of the stored file this one was written from;
    and ``base_generation``, which stored file that was. The download of a
    stored file's rows (:func:`records_text`) fills in all three. A
    correction takes the place of its base and of nothing else, so one
    written from a file that has since been replaced is refused: a
    correction written outside Cyberwriter starts from a fresh download.

    Who wrote a file is what its header says. Nothing in the file proves
    it: this is a layout, not a signature.

    Every other line is one check, with these five fields and no other::

        {"id": "1.1.1", "title": "1.1.1 (L1) Ensure ...", "status": "Compliant",
         "details": "...", "cis_controls": "..."}

    ``id`` is the check's CIS number, ``title`` opens with it, and no two
    records carry one ``id``. ``status`` is one of the five the scripts
    write, spelled as here. ``details`` is the whole text, with line breaks
    and tabs escaped as JSON escapes them, or ``See external results``.

    A line is a record or the file is refused: there is no text between
    records to take for one, and a record's text is never taken for
    another, so each check ends where its line does. Fewer or more records
    than the header counts, a field too many or too few, a repeated ``id``
    and a status that is not one of the five all refuse the whole file,
    with the line's number and none of its text.
    """

    platform = catalog.get_platform(match.platform)
    benchmark = platform.benchmark(match.benchmark) if platform else None
    area = benchmark.area(match.area) if benchmark else None
    if area is None:
        raise ResultFileError("This is not a result file of this platform.")
    text = text.lstrip("\ufeff").replace("\r\n", "\n")
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if not lines:
        raise ResultFileError("The file is empty.")
    if len(lines) > MAX_CHECKS_PER_FILE + 1:
        raise ResultFileError(f"The file holds more than {MAX_CHECKS_PER_FILE} records.", status=413)
    header = _record_line(lines[0], 1)
    version = header.get(RECORDS_MARKER)
    if isinstance(version, bool) or version != RECORDS_VERSION:
        raise ResultFileError(
            f'This is not a file of benchmark result records: its first line does not say "{RECORDS_MARKER}": '
            f"{RECORDS_VERSION}."
        )
    keys = set(header)
    if not _HEADER_KEYS <= keys or keys - _HEADER_KEYS - _HEADER_OPTIONAL:
        raise ResultFileError("The file's first line does not hold the fields a header has, or holds others.")
    named = {
        "platform": platform.key,
        "benchmark": benchmark.marker,
        "area": area.suffix,
        "run": match.run,
    }
    for key, expected in named.items():
        if _record_text(header, key, 1, one_line=True) != expected:
            raise ResultFileError(
                f'The file\'s header and its name do not agree on "{key}". Upload the file as it was written, '
                "under the name it was given."
            )
    count = header.get("checks")
    if isinstance(count, bool) or not isinstance(count, int) or count < 1:
        raise ResultFileError('The header\'s "checks" is not a count of the records that follow.')
    if count != len(lines) - 1:
        raise ResultFileError(
            f"The header counts {count} check(s) and {len(lines) - 1} record(s) follow it. The file is not "
            "whole, or not as it was written. Nothing of it was kept."
        )
    source = header.get("source")
    corrected_from = header.get("corrected_from", "")
    base, base_generation = header.get("base", ""), header.get("base_generation", "")
    if source == SOURCE_CORRECTION:
        if not isinstance(corrected_from, str) or not _SHA256_RE.fullmatch(corrected_from):
            raise ResultFileError('A correction names the file it corrects in "corrected_from", by its SHA-256.')
        if "base" not in header and "base_generation" not in header:
            # Written from a download that did not say which stored file it was of.
            raise ResultFileError(STALE_CORRECTION_MESSAGE, status=409)
        if not isinstance(base, str) or not _SHA256_RE.fullmatch(base):
            raise ResultFileError('A correction names the stored file it was written from in "base", by its SHA-256.')
        if not isinstance(base_generation, str) or not _GENERATION_RE.fullmatch(base_generation):
            raise ResultFileError('A correction says which stored file it was written from in "base_generation".')
    elif source != SOURCE_SCRIPT or any(key in header for key in ("corrected_from", "base", "base_generation")):
        raise ResultFileError(f'The header\'s "source" has to be "{SOURCE_SCRIPT}" or "{SOURCE_CORRECTION}".')
    producer = _record_text(header, "producer", 1, one_line=True) if "producer" in header else ""
    result = ParsedResult(source_format=FORMAT_RECORDS)
    result.producer = " ".join(producer.split())[:MAX_PRODUCER_CHARS]
    result.corrected_from = corrected_from if source == SOURCE_CORRECTION else ""
    result.corrected_base = base if source == SOURCE_CORRECTION else ""
    result.base_generation = base_generation if source == SOURCE_CORRECTION else ""
    seen: set = set()
    cut_rows = 0
    for position, line in enumerate(lines[1:]):
        number = position + 2
        record = _record_line(line, number)
        if set(record) != _RECORD_KEYS:
            raise ResultFileError(
                f"Line {number} does not hold the five fields of a check and no other. Nothing of the file was kept."
            )
        check_id = _record_text(record, "id", number, one_line=True)
        title = _record_text(record, "title", number, one_line=True)
        status = _record_text(record, "status", number, one_line=True)
        details = _record_text(record, "details", number)
        controls = _record_text(record, "cis_controls", number)
        if not _RECORD_ID_RE.fullmatch(check_id) or len(check_id) > 64:
            raise ResultFileError(f'Line {number}: "id" is not a CIS number. Nothing of the file was kept.')
        if title != " ".join(title.split()) or not title.startswith(check_id + " "):
            raise ResultFileError(
                f'Line {number}: "title" does not open with the check\'s "id". Nothing of the file was kept.'
            )
        if check_id in seen:
            raise ResultFileError(
                f'Line {number} carries an "id" an earlier line carries. A check is written once. Nothing of '
                "the file was kept."
            )
        seen.add(check_id)
        if status not in SCRIPT_STATUSES:
            raise ResultFileError(
                f'Line {number}: "status" is not one of {", ".join(SCRIPT_STATUSES)}. Nothing of the file was kept.'
            )
        if details.strip() == PREVIEW_MARKER:
            raise ResultFileError(
                "This file comes from a preview run of the script (-P), which keeps a random half of the "
                "checks and none of their details. Upload the results of a full run."
            )
        if details.strip() == EXTERNAL_MARKER:
            details = EXTERNAL_MARKER
        # Taken from the whole record, before anything is cut.
        digest = evidence_digest(title, status, details, controls)
        item, item_cut = _cut(title, MAX_ITEM_CHARS)
        details, details_cut = _cut(details, MAX_DETAIL_CHARS)
        controls, controls_cut = _cut(controls, MAX_CONTROL_CHARS)
        was_cut = bool(item_cut or details_cut or controls_cut)
        cut_rows += 1 if was_cut else 0
        level = _LEVEL_RE.search(item[:80])
        result.checks.append(
            {
                "position": position,
                "item": item,
                "item_number": check_id,
                "level": level.group(1) if level else "",
                "script_status": status,
                "boundary_doubt": False,
                "status_as_read": "",
                "details": details,
                "cis_controls": controls,
                "evidence_sha256": digest,
                "text_cut": was_cut,
            }
        )
    said = header.get("benchmark_version")
    if "benchmark_version" in header and (not isinstance(said, str) or len(said) > 32):
        raise ResultFileError('The header\'s "benchmark_version" has to be a short text.')
    result.notes = clean_parse_notes(
        {"cut_rows": cut_rows, "version_differs": 1 if said is not None and said != benchmark.version else 0}
    )
    result.warnings = parse_note_lines(result.notes)
    return result


def parse_records_file(raw: bytes, match: catalog.FileMatch) -> ParsedResult:
    if len(raw) > MAX_FILE_BYTES:
        megabytes = max(1, MAX_FILE_BYTES // (1024 * 1024))
        raise ResultFileError(f"The file is too large. The limit is {megabytes} MB.", status=413)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ResultFileError("A file of benchmark result records is UTF-8 text. This one is not.")
    return parse_records_text(text, match)


def parse_upload(raw: bytes, file_name: str, match: catalog.FileMatch) -> ParsedResult:
    """Read an uploaded result file in the layout its name says it is in."""

    _stem, extension = catalog.split_extension(file_name)
    if extension == catalog.RECORDS_EXTENSION:
        return parse_records_file(raw, match)
    return parse_result_file(raw)


def records_text(stored: BenchmarkResultFile) -> Tuple[str, str]:
    """A stored file's rows as counted records, to be corrected by hand. Returns the file's name and its text.

    For a file in the scripts' layout whose rows are not the script's
    checks: one that holds a line of some check's details as a row, or two
    checks run together. Either way a check is kept here without part of
    its own text, and nothing done to the stored rows puts that back. The
    analyst puts the rows right in this file against the script's own, and
    uploads it in the stored file's place. Its header says it is a
    correction, of which script's file (``corrected_from``) and written
    from which stored file (``base``, ``base_generation``): the upload is
    recorded as one, is not relied on unread, and is kept only while that
    stored file is still the one held.

    Every row is in it as it was read, the ones set aside too, with the
    status the row itself carried. Text that was cut when it was stored is
    cut here: the script's file holds the whole of it.
    """

    platform = catalog.get_platform(stored.platform)
    benchmark = platform.benchmark(stored.benchmark) if platform else None
    area = benchmark.area(stored.area) if benchmark else None
    rows = list(
        stored.checks.order_by("position").values_list(
            "item_number", "item", "script_status", "status_as_read", "details", "cis_controls"
        )
    )
    header = {
        RECORDS_MARKER: RECORDS_VERSION,
        "platform": stored.platform,
        "benchmark": benchmark.marker if benchmark else stored.benchmark,
        "area": area.suffix if area else stored.area,
        "run": stored.run,
        "source": SOURCE_CORRECTION,
        # Where the line of corrections started, and the stored file this download is of.
        "corrected_from": stored.corrected_from or stored.sha256,
        "base": stored.sha256,
        "base_generation": str(stored.generation),
        "checks": len(rows),
        "benchmark_version": benchmark.version if benchmark else "",
        "producer": f"Cyberwriter, from {stored.file_name}"[:MAX_PRODUCER_CHARS],
    }
    lines = [json.dumps(header, ensure_ascii=False)]
    for number, item, script_status, as_read, details, controls in rows:
        record = {
            "id": number,
            "title": item,
            "status": as_read or script_status,
            "details": details,
            "cis_controls": controls,
        }
        lines.append(json.dumps(record, ensure_ascii=False))
    stem, _extension = catalog.split_extension(stored.file_name)
    return f"{stem}.{catalog.RECORDS_EXTENSION}", "\n".join(lines) + "\n"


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
    file: Any,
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
    ``file``, and the entry carries that file's digest, the row's number and
    the digests of the row and of its long-details file as they stand, so a
    decision can be read against the evidence it was made on. ``source`` is
    the row of the replaced file a decision came from, and ``source_sha256``
    that file's digest: together they say which decision went where, after
    both files are gone. An entry about a whole file has no ``check``.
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
        file_sha256=(getattr(file, "sha256", "") or "") if current else "",
        position=getattr(check, "position", None) if current else None,
        from_file_sha256=source_sha256 or "",
        from_position=getattr(source, "position", None) if source is not None else None,
        evidence_sha256=(getattr(check, "evidence_sha256", "") or "") if current else "",
        details_sha256=(getattr(check, "external_sha256", "") or "") if current else "",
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
    """How much text the project keeps for its benchmark results, or for one tenant or account of a platform.

    The checks' text, and what analysts recorded about the files: the note
    of a comparison with the script's file, and the note of each area or
    benchmark recorded as not assessed. All of it counts against one limit.
    """

    checks = BenchmarkCheck.objects.filter(result_file__project=project)
    files = BenchmarkResultFile.objects.filter(project=project)
    records = BenchmarkCoverageNote.objects.filter(project=project)
    if platform is not None:
        checks = checks.filter(result_file__platform=platform)
        files = files.filter(platform=platform)
        records = records.filter(platform=platform)
    if run is not None:
        checks = checks.filter(result_file__run=run)
        files = files.filter(run=run)
        records = records.filter(run=run)
    if without_file is not None:
        checks = checks.exclude(result_file=without_file)
        files = files.exclude(pk=getattr(without_file, "pk", without_file))
    size = _OctetLength(_TEXT_COLUMNS[0])
    for column in _TEXT_COLUMNS[1:]:
        size = size + _OctetLength(column)
    total = int(checks.aggregate(total=Sum(size))["total"] or 0)
    total += int(files.aggregate(total=Sum(_OctetLength("reconciled_note")))["total"] or 0)
    total += int(records.aggregate(total=Sum(_OctetLength("note")))["total"] or 0)
    return total


def _text_bytes(*texts: Any) -> int:
    return sum(len(str(text or "").encode("utf-8", errors="replace")) for text in texts)


def check_bytes(check: Any) -> int:
    return _text_bytes(*(getattr(check, column, "") for column in _TEXT_COLUMNS))


def _megabytes(size: int) -> int:
    return max(1, size // (1024 * 1024))


def _check_text_growth(
    project: Any, platform: str, growth: Mapping[str, int], *, without_file: Any = None, error: Any = None
) -> None:
    """Refuse a change that would take a tenant or account, or the project, past what is kept.

    ``growth`` is what the whole change adds to each tenant or account, in
    bytes, with what it takes away counted off. Each is checked against its
    own limit, and their sum once against the project's: several changes
    that each fit are not let through when together they do not. A change
    that adds nothing is never refused, so text can always be removed.
    ``without_file`` is a stored file being replaced, whose text is not
    counted twice.
    """

    error = error or ResultFileError
    for run, added in growth.items():
        if added <= 0:
            continue
        held_run = stored_bytes(project, platform=platform, run=run, without_file=without_file)
        if held_run + added > MAX_RUN_TEXT_BYTES:
            raise error(
                f"The results of this tenant or account would come to more than "
                f"{_megabytes(MAX_RUN_TEXT_BYTES)} MB of text, which is more than a benchmark run writes. "
                "Nothing was changed.",
                status=413,
            )
    total = sum(growth.values())
    if total <= 0:
        return
    held = stored_bytes(project, without_file=without_file)
    if held + total > MAX_PROJECT_TEXT_BYTES:
        raise error(
            f"The project would hold more than {_megabytes(MAX_PROJECT_TEXT_BYTES)} MB of benchmark results. "
            "Remove results that are no longer needed first. Nothing was changed.",
            status=413,
        )


def _check_text_room(
    project: Any, platform: str, run: str, added: int, *, without_file: Any = None, error: Any = None
) -> None:
    """Refuse text that would take one tenant or account, or the project, past what is kept."""

    _check_text_growth(project, platform, {run: added}, without_file=without_file, error=error)


def _check_event_room(project: Any, added: int, error: Any = None, *, removing: bool = False) -> None:
    """Refuse a change whose history entries would not fit.

    Removing result files draws on a reserve kept for it, so a history that
    is full for decisions does not stop files from being removed. Entries
    are never dropped to make room: an administrator writes them to a file
    first (``manage.py archive_benchmark_history``).
    """

    error = error or ResultFileError
    if added <= 0:
        return
    limit = MAX_PROJECT_EVENTS + (MAX_REMOVAL_EVENTS_RESERVE if removing else 0)
    if BenchmarkCheckEvent.objects.filter(project=project).count() + added > limit:
        raise error(
            f"The history of decisions on this project's benchmark checks holds {MAX_PROJECT_EVENTS} entries, "
            "which is as many as are kept. Nothing was changed. Ask an administrator to archive the history "
            "(manage.py archive_benchmark_history) or to raise the limit.",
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


def _held_keys(project: Any, platform: str) -> set:
    """The result files a platform holds, as (run, benchmark, area)."""

    return set(
        BenchmarkResultFile.objects.filter(project=project, platform=platform).values_list("run", "benchmark", "area")
    )


def _stale_coverage(
    project: Any, platform: str, held: set, fresh_runs: Iterable[str] = ()
) -> List[Tuple[BenchmarkCoverageNote, str]]:
    """The coverage records that no longer say anything about the files held, each with why.

    A record says an area or a benchmark of a tenant's or account's results
    has no result file because it was not assessed. It means something only
    while that tenant or account has result files and the area or benchmark
    has none. ``held`` is the files as they will be once the change being
    made is done, as (run, benchmark, area). ``fresh_runs`` are tenants or
    accounts that had no file before it: a record found for one of those
    was made for results that have since been removed, and says nothing
    about the new ones. So does a record made for other results than the
    ones its tenant or account holds now (:func:`run_generations`).
    """

    runs = {run for run, _benchmark, _area in held}
    benchmarks = {(run, benchmark) for run, benchmark, _area in held}
    fresh = set(fresh_runs)
    generations = run_generations(project, platform)
    stale: List[Tuple[BenchmarkCoverageNote, str]] = []
    for record in BenchmarkCoverageNote.objects.select_for_update().filter(project=project, platform=platform):
        if record.run not in runs:
            reason = "every result file of this tenant or account was removed"
        elif record.run in fresh or record.run_generation != generations.get(record.run):
            reason = "it was recorded for results that were removed, and new results were uploaded"
        elif (record.run, record.benchmark, record.area) in held or (
            not record.area and (record.run, record.benchmark) in benchmarks
        ):
            reason = "a result file was uploaded for it"
        elif record.area and (record.run, record.benchmark) not in benchmarks:
            reason = "every result file of its benchmark was removed"
        else:
            continue
        stale.append((record, reason))
    return stale


def run_generations(project: Any, platform: str) -> Dict[str, Any]:
    """Which results each tenant or account of a platform holds now: its files' ``run_generation``."""

    held = BenchmarkResultFile.objects.filter(project=project, platform=platform)
    return dict(held.order_by("id").values_list("run", "run_generation"))


def _retire_coverage(stale: Sequence[Tuple[BenchmarkCoverageNote, str]], by: str) -> None:
    """Remove coverage records that no longer apply. The history keeps what each said, and why it went."""

    for record, reason in stale:
        _log(
            record,
            None,
            EVENT_COVERAGE,
            before=COVERAGE_NOT_ASSESSED,
            after="",
            note=f"{record.note}\n[Record retired: {reason}.]",
            by=by,
            current=False,
        )
        record.delete()


def _stored_key(check: Any) -> Tuple[str, str, bool, str, str]:
    """A row as it is stored: title, status, details and CIS Controls, each as far as it is kept."""

    return (
        _item_key(check.item),
        check.status_as_read or check.script_status,
        bool(check.boundary_doubt),
        check.details or "",
        check.cis_controls or "",
    )


def _same_row(old: Any, new: Any) -> bool:
    """Whether two rows of the same file, read twice, are the same row."""

    if old.evidence_sha256 and new.evidence_sha256:
        return (
            old.evidence_sha256 == new.evidence_sha256
            and bool(old.boundary_doubt) == bool(new.boundary_doubt)
            and (old.list_doubt or "") == (new.list_doubt or "")
        )
    # A row stored before digests were kept. The file is the same file, byte
    # for byte, so what is stored of the row is enough to tell it by.
    return _stored_key(old) == _stored_key(new)


def _evidence_key(check: Any, place: int) -> Tuple[Any, ...]:
    """What the script said about a check, in full: the digest of its whole row.

    The digest is taken before a long title, long details or long CIS
    Controls are cut, so two rows that differ only past the cut, or only in
    their controls, are not the same evidence. A row stored before digests
    were kept has none, and what it said in full is not known: it is the
    same evidence as nothing, and a decision on it is made again.
    """

    if not check.evidence_sha256:
        return ("no digest", place)
    return (check.evidence_sha256, bool(check.boundary_doubt))


def _pair_checks(
    old_checks: Sequence[Any], new_checks: Sequence[Any], same_file: bool
) -> Dict[int, Tuple[Any, bool]]:
    """Say which check of the new file each check of the replaced file is.

    Returns, by the old check's place in ``old_checks``, the new check and
    whether the script's evidence for it is unchanged. An old check with no
    entry could not be matched to exactly one new check.

    * The same file again (same digest): row for row.
    * Otherwise a check is the same check with the same evidence when the
      digest of its whole row is found once in each file. This holds for
      rows that changed places, and for two checks of one title whose
      details differ. It does not hold for a row the reader was unsure of
      in either file: its digest is of what the reader made of the row,
      which may be a piece of a check or two checks run together, so equal
      digests do not make it the same check with the same evidence. Such a
      row is matched, and its decision is offered again, never applied.
    * Of what is left, a title found once in each file is the same check
      with changed evidence.
    * Anything else is not matched: where a title is held by several checks
      whose details changed, nothing says which is which, and a decision is
      never given to one of them on its place in the file alone.
    """

    pairs: Dict[int, Tuple[Any, bool]] = {}
    if same_file:
        for index, (old, new) in enumerate(zip(old_checks, new_checks)):
            if _same_row(old, new):
                pairs[index] = (new, True)
        if len(pairs) == len(old_checks):
            return pairs
        pairs = {}

    def grouped(checks: Sequence[Any], key: Any) -> Dict[Any, List[int]]:
        groups: Dict[Any, List[int]] = {}
        for index, check in enumerate(checks):
            groups.setdefault(key(check, index), []).append(index)
        return groups

    taken_new = set()
    new_by_evidence = grouped(new_checks, _evidence_key)
    for key, old_indexes in grouped(old_checks, _evidence_key).items():
        new_indexes = new_by_evidence.get(key, [])
        if len(old_indexes) == 1 and len(new_indexes) == 1:
            old, new = old_checks[old_indexes[0]], new_checks[new_indexes[0]]
            certain = not (old.boundary_doubt or new.boundary_doubt or old.list_doubt or new.list_doubt)
            pairs[old_indexes[0]] = (new, certain)
            taken_new.add(new_indexes[0])
    left_old = [index for index in range(len(old_checks)) if index not in pairs]
    left_new = [index for index in range(len(new_checks)) if index not in taken_new]

    def by_title(check: Any, _place: int) -> str:
        return _item_key(check.item)

    new_by_title = grouped([new_checks[index] for index in left_new], by_title)
    old_by_title = grouped([old_checks[index] for index in left_old], by_title)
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
    the same file again: a new run writes new details. So does an analyst's
    record that the file was compared with the script's: it is about these
    bytes and what the reader made of them, and is kept only for both.

    A record that the file's area, or its benchmark, was not part of the
    assessment is retired: a result file for it says otherwise. So is every
    record left for a tenant or account that had no result file until now.

    Each row is checked against the list of checks the benchmark's script
    writes before anything is kept (:func:`apply_checklist`).

    A file a person wrote as a correction is kept only in the place of the
    file it corrects, and the history says which file that was.

    Every stored file is a new one: its checks, its ``generation`` and so
    every value handed out for it (:func:`check_token`, :func:`file_token`)
    are new, also when the same bytes are stored again.

    The returned file has ``carry``: how many decisions were carried, held
    and dropped, and how many long-details files have to be uploaded again.
    """

    by = user_label(user)
    list_state = apply_checklist(parsed, match.platform, match.benchmark, match.area)
    with transaction.atomic():
        previous = BenchmarkResultFile.objects.filter(
            project=project, platform=match.platform, benchmark=match.benchmark, area=match.area, run=match.run
        ).first()
        corrected_base = ""
        if parsed.corrected_from:
            # A correction takes the place of the stored file it was written
            # from, and of nothing else. Two things are asked of it, and they
            # are not the same thing. Its line of corrections has to be the
            # held file's: both go back to one script's file. And the held
            # file has to be the very one it was written from, by digest and
            # by which stored file that was: a correction written from a
            # file since replaced, by a later correction of the same
            # script's file too, would put older rows over newer ones.
            # The file held, sent again byte for byte, replaces nothing.
            same_again = previous is not None and previous.sha256 == sha256
            if previous is None or (
                not same_again and parsed.corrected_from != (previous.corrected_from or previous.sha256)
            ):
                raise ResultFileError(
                    "This file says it corrects a result file that is not the one held for this area of this "
                    "tenant or account. A correction replaces the file it was written from. Nothing was kept."
                )
            if not same_again and (
                parsed.corrected_base != previous.sha256 or parsed.base_generation != str(previous.generation)
            ):
                raise ResultFileError(STALE_CORRECTION_MESSAGE, status=409)
            corrected_base = previous.corrected_base if same_again else previous.sha256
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
            list_state=list_state,
            source_format=parsed.source_format,
            producer=parsed.producer,
            corrected_from=parsed.corrected_from,
            corrected_base=corrected_base,
            uploaded_by=by,
        )
        # The results this tenant or account holds: the ones its other files
        # belong to, or new ones where it holds no file.
        stored.run_generation = (
            BenchmarkResultFile.objects.filter(project=project, platform=match.platform, run=match.run)
            .values_list("run_generation", flat=True)
            .first()
            or uuid.uuid4()
        )
        # A comparison with the script's file is about these bytes as they
        # were read then. It stays only when both are what they were.
        read_alike = (
            same_file
            and clean_parse_notes(previous.parse_notes) == stored.parse_notes
            and previous.list_state == stored.list_state
            and previous.source_format == stored.source_format
            and previous.corrected_from == stored.corrected_from
        )
        held_before = _held_keys(project, match.platform)
        fresh_runs = () if any(run == match.run for run, _benchmark, _area in held_before) else (match.run,)
        withdrawn = _stale_coverage(
            project, match.platform, held_before | {(match.run, match.benchmark, match.area)}, fresh_runs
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
                    new.external_sha256 = old.external_sha256
                    new.external_usable = old.external_usable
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
            settable = new is not None and (
                can_set_aside(new) if status == STATUS_SET_ASIDE else new.reviewable
            )
            # Made while a file of unknown attribution stood for the check's
            # details: never carried as the check's status, same file or not.
            untrusted = was_applied and old.decision_untrusted
            if new is not None and same and settable and not untrusted:
                if was_applied:
                    new.review_status, new.review_note, new.reviewed_by, new.reviewed_at = status, note, who, when
                    new.review_without_details = old.review_without_details
                    new.aside_separate = status == STATUS_SET_ASIDE and (
                        old.aside_separate or stored.source_format == FORMAT_RECORDS
                    )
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
            if new is not None and status == STATUS_SET_ASIDE and not can_set_aside(new):
                # Set aside as no check, and the new file's reader takes the row for one.
                reason = "the row had been set aside as not being a check, and the new file holds it as a check"
                action, target = EVENT_DROPPED, new
            elif new is not None and (new.reviewable or status == STATUS_SET_ASIDE):
                new.prior_status, new.prior_note, new.prior_by, new.prior_at = status, note, who, when
                if untrusted:
                    reason = (
                        "it was made while a long-details file was held for the check that was kept before "
                        "files were tied to one check, so whose file it is was never recorded, and the "
                        "decision has to be made again"
                    )
                elif old.boundary_doubt or new.boundary_doubt or old.list_doubt or new.list_doubt:
                    reason = (
                        "the row was not read with certainty and its file changed, so nothing says it is the "
                        "same check with the same evidence, and the decision has to be made again"
                    )
                else:
                    reason = (
                        "what the script wrote for this check changed, or was stored before its whole text was "
                        "kept track of, so the decision has to be made again"
                    )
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
        # A comparison stays with the same bytes read the same way, and
        # only one that covers what a comparison covers now and was about
        # exactly these rows, the ones set aside included. An earlier
        # kind of record is not carried on to a new file.
        if (
            read_alike
            and record_stands(previous)
            and previous.reconciled_digest
            and previous.reconciled_digest == _rows_digest(_identity_row(check) for check in checks)
        ):
            stored.reconciled_note = previous.reconciled_note
            stored.reconciled_by = previous.reconciled_by
            stored.reconciled_at = previous.reconciled_at
            stored.reconciled_rows = previous.reconciled_rows
            stored.reconciled_contract = previous.reconciled_contract
            stored.reconciled_digest = previous.reconciled_digest
        _check_event_room(project, len(events) + len(withdrawn) + (1 if stored.corrected_from else 0))
        added = sum(check_bytes(check) for check in checks)
        _check_text_room(project, match.platform, match.run, added, without_file=previous)
        if previous is not None:
            previous.delete()
        stored.save()
        BenchmarkCheck.objects.bulk_create(checks, batch_size=500)
        _retire_coverage(withdrawn, by)
        if fresh_runs:
            # Counts left under this name by results that are gone say nothing of these.
            BenchmarkCoverageRevision.objects.filter(project=project, platform=match.platform, run=match.run).delete()
        # The benchmark's files are not what a page loaded before this showed.
        _count_coverage_change(project, match.platform, match.run, match.benchmark)
        if stored.corrected_from:
            _log(
                stored,
                None,
                EVENT_CORRECTION,
                before="",
                after="",
                note=(
                    f"A result file written by a person was stored as a correction of the file with sha256 "
                    f"{stored.corrected_from}, in the place of the stored file with sha256 {previous_sha} "
                    f"that it was written from: {len(checks)} record(s); sha256 {sha256}; said to be written "
                    f"by: {stored.producer or 'not said'}."
                ),
                by=by,
            )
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


EMPTY_DETAILS_MESSAGE = (
    "The file holds nothing that can be read. A long-details file has to hold the details the script wrote."
)


def text_digest(text: Any) -> str:
    return hashlib.sha256(str(text or "").encode("utf-8", errors="replace")).hexdigest()


def _token(*parts: Any) -> str:
    digest = hashlib.sha256()
    for part in parts:
        data = str("" if part is None else part).encode("utf-8", errors="replace")
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
    return digest.hexdigest()[:32]


def check_token(check: Any, external_chars: Optional[int] = None) -> str:
    """What a check's evidence and the decision on it are right now, as one short value.

    The review list hands it out with each check and every change to a
    check has to hand it back: a decision, and taking one off. It names
    the stored file (``generation``), the row, and the row's ``revision``,
    which goes up with every change to the row and never comes down. So a
    value handed out once is never the row's value again after a change:
    not after the decision is set and taken off again, and not after the
    same file is uploaded again. A change made on a page that was loaded
    before the evidence changed, or before someone else decided the check
    or reopened it, is refused, not saved over what its author never saw.

    The digests of the row and of its long-details file are in it as well:
    it also changes with the evidence, whatever wrote the change.
    """

    stored = check.result_file
    if external_chars is None:
        external_chars = len(check.external_details or "")
    return _token(
        "check",
        stored.generation,
        check.pk,
        check.revision,
        stored.sha256,
        check.position,
        check.evidence_sha256,
        check.external_sha256,
        int(external_chars or 0),
    )


def file_token(stored: Any) -> str:
    """What a stored file's rows and the record about it are right now, as one short value.

    It changes with every change to a row of the file and to the record
    that the file was compared with the script's. A comparison is recorded,
    or taken back, only by a request that hands back the value its page showed.
    """

    return _token("file", stored.generation, stored.revision)


def coverage_revisions(project: Any, platform: str, run: str) -> Dict[Tuple[str, str], int]:
    """How often what is held about each area and benchmark of a tenant or account has changed.

    Keyed by (benchmark, area), the area empty for the benchmark itself.
    See :class:`BenchmarkCoverageRevision`: the counts only go up.
    """

    rows = BenchmarkCoverageRevision.objects.filter(project=project, platform=platform, run=run)
    counted = rows.values_list("benchmark", "area", "revision")
    return {(benchmark, area): revision for benchmark, area, revision in counted}


def _count_coverage_change(project: Any, platform: str, run: str, benchmark: str, area: str = "") -> None:
    """Count one change to what is held about an area or benchmark. Called with the change, in its transaction."""

    row, _created = BenchmarkCoverageRevision.objects.select_for_update().get_or_create(
        project=project, platform=platform, run=run, benchmark=benchmark, area=area
    )
    BenchmarkCoverageRevision.objects.filter(pk=row.pk).update(revision=F("revision") + 1)


def coverage_token(
    files: Iterable[Any],
    benchmark: str,
    area: str,
    record: Any = None,
    revisions: Optional[Mapping[Tuple[str, str], int]] = None,
) -> str:
    """What is held about one area or benchmark with no result file, as one short value.

    ``files`` are the result files of the tenant or account. The value
    names the results they are (``run_generation``: new whenever results
    are uploaded after all were removed, the same name or not), the stored
    files of the benchmark, the record held with how often it was written,
    and ``revisions`` (:func:`coverage_revisions`): how often the area's
    record and the benchmark's files have changed. A record is made,
    changed or taken back only by a request that hands back the value its
    page showed: one sent from a page that was loaded for results since
    removed, or before someone else wrote the record, is refused.

    The counts are what makes a value unusable for good. A record taken
    back is deleted and a file removed is gone, so without them the area
    would look as it did before the record or the file: a request drafted
    back then would be taken for one made on what is held now.
    """

    files = list(files)
    results_held = next((stored.run_generation for stored in files), "")
    own = ",".join(sorted(str(stored.generation) for stored in files if stored.benchmark == benchmark))
    state = f"{record.pk}:{record.revision}" if record is not None else ""
    revisions = revisions or {}
    changes = f"{revisions.get((benchmark, area), 0)}:{revisions.get((benchmark, ''), 0)}"
    return _token("coverage", results_held, benchmark, area, own, state, changes)


def run_token(files: Iterable[Any]) -> str:
    """The result files a tenant or account holds right now, as one short value.

    Removing all of a tenant's or account's results is asked for by name.
    The name alone does not say which results the person asking saw: these
    may have been removed and others uploaded under it since. The request
    hands this back, and is refused when it is not the value now.
    """

    files = list(files)
    results_held = next((stored.run_generation for stored in files), "")
    return _token("run", results_held, ",".join(sorted(str(stored.generation) for stored in files)))


def record_token(record: Any) -> str:
    """One stored coverage record as it stands, whatever results it was made for."""

    return _token("record", record.pk, record.revision, record.run_generation)


STALE_PAGE_MESSAGE = (
    "This changed after the page was loaded: result files were uploaded or removed, or someone else recorded "
    "something. Nothing was saved. Load the page again and record it on what is held now."
)


def _details_names(item: Any) -> Tuple[str, ...]:
    """The names a long-details file of this check can have: its title, or the title's last part."""

    title = _name_key(item)
    # A title with a slash in it leaves only its last part as the file's name.
    tail = _name_key(str(item).replace("\\", "/").rsplit("/", 1)[-1])
    return (title,) if tail == title else (title, tail)


def unverified_details(checks: Any) -> List[int]:
    """The checks whose long-details file cannot be said to be theirs.

    A file kept before files were tied to one check has no digest, and it
    was matched to its check on its name alone. Whether another check of
    the same name existed when it was kept is not something the rows held
    today can say: the other one may have been removed since. So every such
    file is unverified, and stays so until it is attached to its check
    again. An empty digest on a usable file is what records that, and only
    attaching the file writes one. ``checks`` is the set of checks to look in.
    """

    legacy = checks.filter(details=EXTERNAL_MARKER, external_usable=True, external_sha256="")
    return list(legacy.values_list("pk", flat=True))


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
    attaches it to the check itself (``check_id``). A file with nothing a
    person can read in it is not evidence and is refused; what the check
    holds stays as it was.

    A decision made on the check rests on the evidence it had then. When
    the file's text is not what the check held (a first file, or another
    one), the decision is taken off the check and kept beside it as an
    earlier decision, and the history says so with both digests: only a
    decision made again on the new text is the check's status. The same
    text again, under any name, changes nothing about the decision.

    A file kept before files were tied to one check (it has no digest) is
    never "the same text again": nothing says it was this check's file, so
    a decision made while it was held is made again once the file is
    attached, whatever the new file's text.

    The returned check has ``external_cut`` (the text was longer than is
    kept), ``details_same`` (it is the text already held) and
    ``decision_invalidated`` (the status the check lost, or ``""``).
    """

    text = clean_external_text(text)
    if not has_readable_text(text):
        raise ResultFileError(EMPTY_DETAILS_MESSAGE)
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
        matches = [check for check in checks if wanted in _details_names(check.item)]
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
    # The digest is of the whole text, before it is cut to what is kept.
    digest = text_digest(text)
    text, cut_short = _cut(text, MAX_EXTERNAL_CHARS)
    by = user_label(user)
    with transaction.atomic():
        check = (
            BenchmarkCheck.objects.select_for_update(of=("self",))
            .select_related("result_file")
            .get(pk=matches[0].pk)
        )
        stored = check.result_file
        held = bool(check.external_usable)
        # A file kept before digests were is of unknown attribution: it is
        # not the same evidence as anything, equal text included.
        same = held and bool(check.external_sha256) and check.external_sha256 == digest
        unattributed = held and not check.external_sha256
        old_digest = check.external_sha256
        size_before = check_bytes(check)
        invalidated = ""
        old_note = ""
        fields = ["external_file_name", "external_details", "external_sha256", "external_usable", "revision"]
        check.external_file_name = clean_name(file_name) or "details.txt"
        check.external_sha256 = digest
        check.external_usable = True
        # The row is not what a page loaded before this showed.
        check.revision += 1
        if not same:
            check.external_details = text
            if check.review_status:
                invalidated, old_note = check.review_status, check.review_note
                check.prior_status, check.prior_note = check.review_status, check.review_note
                check.prior_by, check.prior_at = check.reviewed_by, check.reviewed_at
                check.review_status, check.review_note, check.reviewed_by, check.reviewed_at = "", "", "", None
                check.review_without_details = False
                fields += [
                    "prior_status",
                    "prior_note",
                    "prior_by",
                    "prior_at",
                    "review_status",
                    "review_note",
                    "reviewed_by",
                    "reviewed_at",
                    "review_without_details",
                ]
        _check_event_room(project, 2 if invalidated else 1)
        _check_text_room(project, platform, stored.run, check_bytes(check) - size_before)
        check.save(update_fields=fields)
        BenchmarkResultFile.objects.filter(pk=stored.pk).update(revision=F("revision") + 1)
        if same:
            what = "kept again with the same contents"
        else:
            what = "replaced" if held else "kept"
        _log(
            stored,
            check,
            EVENT_DETAILS,
            before="",
            after="",
            note=(
                f"Long-details file {what}: {check.external_file_name} "
                f"({len(text)} characters{', cut' if cut_short else ''}; sha256 {digest})"
            ),
            by=by,
        )
        if invalidated:
            _log(
                stored,
                check,
                EVENT_INVALIDATED,
                before=invalidated,
                after=check.script_status,
                note=(
                    f"{old_note}\n[No longer the check's status: its long-details file was "
                    f"{'attached to it again' if unattributed else 'replaced' if held else 'supplied'} "
                    f"after the decision (sha256 {old_digest or 'not kept'} -> {digest}). "
                    "The decision has to be made again.]"
                ),
                by=by,
            )
    check.external_cut = cut_short
    check.details_same = same
    check.decision_invalidated = invalidated
    return check


def remove_result_files(
    project: Any,
    platform: str,
    *,
    file_id: Any = None,
    run: Optional[str] = None,
    token: Any = None,
    require_token: bool = False,
    user: Any = None,
) -> int:
    """Remove one result file, or every file of a run. Returns how many were removed.

    All of them or none: a history with no room for what the removal has
    to record refuses the whole removal, and nothing is deleted.

    A file is named by its id, which is that stored file's and no other's.
    A run is named by what it is called, so with ``require_token`` its
    removal also hands back ``token``, the value the page showed for the
    files it held (:func:`run_token`): results uploaded under the same
    name since the page was loaded are not removed by it (409).

    A record that an area or a benchmark was not assessed is about the
    files a tenant or account holds. Once the last of them is removed, or
    the last of the record's benchmark, the record is retired with them:
    results uploaded later under the same name start with no record, and
    whoever uploads them says again what was not assessed.
    """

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
        targets = list(files)
        if file_id is None and targets:
            if (token is None and require_token) or (token is not None and token != run_token(targets)):
                raise ResultFileError(STALE_PAGE_MESSAGE, status=409)
        decided = {
            stored.pk: list(stored.checks.exclude(review_status="").defer("details", "external_details"))
            for stored in targets
        }
        gone = {(stored.run, stored.benchmark, stored.area) for stored in targets}
        retired = _stale_coverage(project, platform, _held_keys(project, platform) - gone) if targets else []
        # Checked for the whole removal before anything is deleted.
        _check_event_room(
            project, sum(len(checks) for checks in decided.values()) + len(retired), removing=True
        )
        for stored in targets:
            for check in decided[stored.pk]:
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
        _retire_coverage(retired, by)
        # A benchmark whose files changed is not what a page loaded before this showed. A tenant or
        # account left with no file has no results: what was counted for it goes with them.
        left = {run for run, _benchmark, _area in _held_keys(project, platform)}
        for run_name, benchmark_key in sorted({(stored.run, stored.benchmark) for stored in targets}):
            if run_name in left:
                _count_coverage_change(project, platform, run_name, benchmark_key)
        if targets:
            BenchmarkCoverageRevision.objects.filter(project=project, platform=platform).exclude(
                run__in=left
            ).delete()
    return removed


def clean_note_text(value: Any) -> Optional[str]:
    """A note as it is kept, ``""`` for one with nothing to read in it, ``None`` for what is not text."""

    if not isinstance(value, str):
        return None
    # Control and format characters are not evidence: a note of nothing else is empty.
    text = "".join(
        char for char in value if char in "\n\t" or unicodedata.category(char) not in ("Cc", "Cf", "Cs", "Co", "Cn")
    ).strip()
    return text if has_readable_text(text) else ""


COVERAGE_NOT_ASSESSED = "not assessed"
FILE_RECONCILED = "reconciled"
# What the history says of a decision made without the check's long-details file.
WITHOUT_DETAILS_NOTE = "[Decided without the check's long-details file.]"
# What the history says a row of a file in the scripts' layout was set aside as.
ASIDE_SEPARATE_NOTE = "[Set aside as a row of its own in the script's file: no other check's text is in it.]"
ASIDE_TEXT_NOTE = (
    "[Set aside as text of another check's Details or CIS Controls. That check is kept without it until a "
    "corrected file takes this file's place.]"
)


def _record_note(value: Any) -> str:
    text = clean_note_text(value)
    if not text:
        raise ResultFileError("Say what the record rests on. Nothing was saved.")
    if len(text) > MAX_NOTE_CHARS:
        raise ResultFileError(f"The note is longer than {MAX_NOTE_CHARS} characters.")
    return text


def kept_rows(stored: Any) -> int:
    """How many rows of a stored file are kept as checks: all of them, less the ones set aside."""

    return stored.checks.exclude(review_status=STATUS_SET_ASIDE).count()


def rows_identity(stored: Any) -> str:
    """Which rows a stored file holds, and which of them are set aside, as one digest.

    Each row's place, CIS number, the digest of its whole text and the
    status it carried. A record that the file was compared with the
    script's is about exactly these rows: the file keeps this with the
    record, and so does the history.
    """

    rows = stored.checks.order_by("position").values_list(
        "position",
        "item_number",
        "evidence_sha256",
        "status_as_read",
        "script_status",
        "review_status",
        "aside_separate",
    )
    return _rows_digest(rows.iterator(chunk_size=500))


def _identity_row(check: Any) -> Tuple[Any, ...]:
    return (
        check.position,
        check.item_number,
        check.evidence_sha256,
        check.status_as_read,
        check.script_status,
        check.review_status,
        check.aside_separate,
    )


def _rows_digest(rows: Iterable[Tuple[Any, ...]]) -> str:
    """One digest of rows given as :func:`_identity_row` gives them, in the file's order.

    ``evidence_sha256`` is the digest of a row's whole text (title, status,
    Details and CIS Controls), so this stands for everything a comparison
    covers, and for which rows are set aside and as what.
    """

    digest = hashlib.sha256()
    for position, number, evidence, as_read, script_status, review_status, separate in rows:
        kept = "kept"
        if review_status == STATUS_SET_ASIDE:
            kept = "aside, a row of its own" if separate else "aside, text of another check"
        for part in (position, number, evidence, as_read or script_status, kept):
            data = str(part).encode("utf-8", errors="replace")
            digest.update(len(data).to_bytes(8, "big"))
            digest.update(data)
    return digest.hexdigest()


def misplaced_text_rows(stored: Any) -> int:
    """How many rows of a file in the scripts' layout are set aside as text of another check.

    Such a row is no check, and the check its text belongs to is kept here
    without it. Setting the row aside mends the count and nothing else:
    the file is put right with a corrected file (:func:`records_text`).
    """

    if stored.source_format == FORMAT_RECORDS:
        return 0
    return stored.checks.filter(review_status=STATUS_SET_ASIDE, aside_separate=False).count()


_RECORD_FIELDS: Tuple[str, ...] = (
    "reconciled_note",
    "reconciled_by",
    "reconciled_at",
    "reconciled_rows",
    "reconciled_contract",
    "reconciled_digest",
)


def _clear_record(stored: Any) -> None:
    stored.reconciled_note, stored.reconciled_by, stored.reconciled_at, stored.reconciled_rows = "", "", None, None
    stored.reconciled_contract, stored.reconciled_digest = 0, ""


def _take_back_record(stored: Any, by: str, reason: str) -> None:
    """Take a file's comparison record back because what it was about has changed. Logged."""

    text = f"{stored.reconciled_note}\n[The record was taken back: {reason}.]"
    _clear_record(stored)
    stored.save(update_fields=list(_RECORD_FIELDS))
    _log(stored, None, EVENT_RECONCILED, before=FILE_RECONCILED, after="", note=text, by=by)


def reconcile_file(
    project: Any,
    platform: str,
    file_id: Any,
    note: Any = None,
    *,
    rows: Any = None,
    compared: Any = None,
    contract: Any = None,
    token: Any = None,
    require_token: bool = False,
    reset: bool = False,
    user: Any = None,
) -> BenchmarkResultFile:
    """Record that a result file was compared with the file the script wrote, or take the record back.

    Every file that cannot be relied on as it was read has this to record
    (:func:`needs_record`): every file in the scripts' own layout, however
    it read. The record is not a note that clears a warning. It is refused:

    * for a file stored before rows were checked against a list: that file
      is uploaded again, and read as files are read now;
    * while a row that is not a check of the script's list is neither
      decided nor set aside: a row known to be in doubt is settled first;
    * unless ``rows``, the number of checks the analyst counted in the
      script's file, is the number of rows kept here as checks. Where the
      two differ the reading is wrong somewhere, and no record says otherwise;
    * while a row is set aside as text of another check
      (:func:`misplaced_text_rows`): the check that text belongs to is
      kept here without it, in Details or CIS Controls that no comparison
      can find equal to the script's. The file is corrected first;
    * unless ``compared`` is ``True`` and ``contract`` is
      ``RECONCILE_CONTRACT``: the analyst says each row kept here was
      compared with the script's file in everything a check has, its
      number, title and status and the whole of its Details and CIS
      Controls. ``contract`` says which statement the page put to them: a
      page that asked for less (an earlier version of it, still open) is
      told so. A count that agrees does not say which rows they are, and
      rows that agree in number and status can still hold the wrong text.

    ``token`` is what the page showed for the file (:func:`file_token`).
    With ``require_token`` a request without it, or with one that is not
    the file's now (a row was decided or set aside, or the record was
    written, after the page was loaded), is refused with 409 and nothing
    is changed.

    What the reader noted stays with the file and goes on being shown: the
    record says it was looked into, by whom, when, and what was found. The
    file keeps what the comparison covered (``reconciled_contract``) and a
    digest of the rows it was about (``reconciled_digest``,
    :func:`rows_identity`), and the history has both. A later change to a
    row in doubt, or to what is set aside, takes the record back. So does
    time: a record that covered less than a comparison covers now is not
    relied on (:func:`record_stands`).
    """

    by = user_label(user)
    with transaction.atomic():
        stored = (
            BenchmarkResultFile.objects.select_for_update()
            .filter(project=project, platform=platform, pk=file_id)
            .first()
        )
        if stored is None:
            raise ResultFileError("That file is no longer held. Load the page again.", status=404)
        if (token is None and require_token) or (token is not None and token != file_token(stored)):
            raise ResultFileError(STALE_PAGE_MESSAGE, status=409)
        if reset:
            if not stored.reconciled_at:
                return stored
            before, after, text = FILE_RECONCILED, "", f"{stored.reconciled_note}\n[The record was taken back.]"
            _clear_record(stored)
        else:
            if not needs_record(stored):
                raise ResultFileError(
                    "This file is counted records a script wrote, every row a check of the benchmark's list, "
                    "so there is nothing to record."
                )
            if stored.list_state == LIST_UNCHECKED:
                raise ResultFileError(LIST_STATE_LINES[LIST_UNCHECKED])
            text = _record_note(note)
            if isinstance(rows, bool) or not isinstance(rows, int) or not 0 <= rows <= MAX_CHECKS_PER_FILE:
                raise ResultFileError(
                    "Say how many checks the script's file holds, as a whole number. Nothing was saved."
                )
            if compared is not True:
                raise ResultFileError(
                    "Confirm that each row kept here was compared with the script's file: its number, title "
                    "and status, and the whole of its Details and CIS Controls. A count that agrees does not "
                    "say which rows they are. Nothing was saved."
                )
            if isinstance(contract, bool) or contract != RECONCILE_CONTRACT:
                raise ResultFileError(
                    "The page this was sent from asks for less than a comparison covers now: each row's "
                    "Details and CIS Controls are compared as well as its number, title and status. Load "
                    "the page again and record the comparison there. Nothing was saved."
                )
            open_rows = stored.checks.exclude(list_doubt="").filter(review_status="").count()
            if open_rows:
                raise ResultFileError(
                    f"{open_rows} row(s) of this file are not checks of the benchmark's list and have neither "
                    "been decided nor set aside. Settle each in the list of checks first. Nothing was saved."
                )
            misplaced = misplaced_text_rows(stored)
            if misplaced:
                raise ResultFileError(
                    f"{misplaced} row(s) of this file are set aside as text of another check. That check is "
                    "kept here without it, so its Details or CIS Controls are not what the script wrote, and "
                    "setting the row aside does not put them back. Download the rows as counted records, "
                    "put the text back where it belongs, and upload that file in this one's place. A row "
                    "that the script's file holds as a row of its own is set aside as that. Nothing was saved."
                )
            kept = kept_rows(stored)
            if rows != kept:
                raise ResultFileError(
                    f"The script's file is said to hold {rows} check(s), and {kept} row(s) are kept here as "
                    "checks. The two have to agree before the comparison is recorded: set aside a row that "
                    "is not a check, or upload a corrected file in its place. Nothing was saved."
                )
            _check_text_room(
                project, platform, stored.run, _text_bytes(text) - _text_bytes(stored.reconciled_note)
            )
            before, after = (FILE_RECONCILED if stored.reconciled_at else ""), FILE_RECONCILED
            stored.reconciled_note, stored.reconciled_by, stored.reconciled_at = text, by, timezone.now()
            stored.reconciled_rows = rows
            stored.reconciled_contract = RECONCILE_CONTRACT
            stored.reconciled_digest = rows_identity(stored)
            aside = stored.row_count - kept
            text = (
                f"{text}\n[{rows} check(s) counted in the script's file; {kept} row(s) kept here as checks, "
                f"{aside} set aside as rows of their own; each kept row said to be compared in its number, "
                f"title, status, Details and CIS Controls (comparison rule {RECONCILE_CONTRACT}); rows "
                f"sha256 {stored.reconciled_digest}.]"
            )
        _check_event_room(project, 1)
        stored.revision += 1
        stored.save(update_fields=list(_RECORD_FIELDS) + ["revision"])
        _log(stored, None, EVENT_RECONCILED, before=before, after=after, note=text, by=by)
    return stored


def record_coverage(
    project: Any,
    platform_key: str,
    run: Any,
    benchmark_key: Any,
    area_key: Any = "",
    note: Any = None,
    *,
    reset: bool = False,
    token: Any = None,
    require_token: bool = False,
    user: Any = None,
) -> Optional[BenchmarkCoverageNote]:
    """Record that an area or a whole benchmark with no result file was not part of a run's assessment.

    The result files cannot say why one is missing. This is the analyst
    saying so, with what it rests on, and it can be taken back. It is
    recorded only for something that has no result file: an area of a
    benchmark the run has files for, or a benchmark it has none for.

    The record is about the results the tenant or account holds when it is
    made (``run_generation``), not about the name they go by: it lasts as
    long as those results say the same (:func:`_stale_coverage`), and is
    read for no others. Its note counts against the text the project keeps.

    ``token`` is what the page showed for the area or benchmark
    (:func:`coverage_token`). With ``require_token`` a request without it,
    or with one that is not the value now, is refused with 409 and nothing
    is changed: the results were removed and others uploaded under the
    same name since the page was loaded, the benchmark's files changed, or
    someone else wrote or took back the record. Every record written and
    every record taken back is counted (:func:`coverage_revisions`), so
    the value an area had before a record was made is not its value after
    the record is taken back.

    A record left by results that are gone is not this one: writing a new
    record retires it, with an entry in the history. To remove such a
    record without writing one, see :func:`remove_coverage_record`.
    """

    platform = catalog.get_platform(platform_key)
    benchmark = platform.benchmark(str(benchmark_key or "")) if platform else None
    area_key = str(area_key or "")
    if benchmark is None or (area_key and benchmark.area(area_key) is None):
        raise ResultFileError("That is not an area or a benchmark of this platform.", status=404)
    run = str(run or "")
    files = BenchmarkResultFile.objects.filter(project=project, platform=platform.key, run=run)
    by = user_label(user)
    with transaction.atomic():
        own = list(files.select_for_update())
        held = files.filter(benchmark=benchmark.key)
        existing = (
            BenchmarkCoverageNote.objects.select_for_update()
            .filter(project=project, platform=platform.key, run=run, benchmark=benchmark.key, area=area_key)
            .first()
        )
        results_held = own[0].run_generation if own else None
        # The record for the results held now. One left by other results is not it.
        current = existing if existing is not None and existing.run_generation == results_held and own else None
        revisions = coverage_revisions(project, platform.key, run)
        if (token is None and require_token) or (
            token is not None and token != coverage_token(own, benchmark.key, area_key, current, revisions)
        ):
            raise ResultFileError(STALE_PAGE_MESSAGE, status=409)
        if not own:
            raise ResultFileError("No result file is held for that tenant or account.", status=404)
        if reset:
            if current is None:
                return None
            _check_event_room(project, 1)
            _log(
                current,
                None,
                EVENT_COVERAGE,
                before=COVERAGE_NOT_ASSESSED,
                after="",
                note=f"{current.note}\n[The record was taken back.]",
                by=by,
                current=False,
            )
            current.delete()
            # The area has no record again, and is still not what it was before it had one.
            _count_coverage_change(project, platform.key, run, benchmark.key, area_key)
            return None
        if area_key and held.filter(area=area_key).exists():
            raise ResultFileError("A result file is held for that area, so it was assessed.")
        if area_key and not held.exists():
            raise ResultFileError("No result file is held for that benchmark. Record it for the whole benchmark.")
        if not area_key and held.exists():
            raise ResultFileError(
                "Result files are held for that benchmark. Record the areas it has none for, one by one."
            )
        text = _record_note(note)
        leftover = existing if existing is not None and current is None else None
        _check_event_room(project, 2 if leftover is not None else 1)
        replaced = current.note if current is not None else leftover.note if leftover is not None else ""
        _check_text_room(project, platform.key, run, _text_bytes(text) - _text_bytes(replaced))
        if leftover is not None:
            _retire_coverage([(leftover, "it was recorded for results that were removed")], by)
        before = COVERAGE_NOT_ASSESSED if current is not None else ""
        if current is None:
            current = BenchmarkCoverageNote(
                project=project, platform=platform.key, run=run, benchmark=benchmark.key, area=area_key
            )
        # Who last wrote the record, and when: the history keeps every version before it.
        current.note, current.by, current.at = text, by, timezone.now()
        current.run_generation = results_held
        current.revision = (current.revision or 0) + 1
        current.save()
        _count_coverage_change(project, platform.key, run, benchmark.key, area_key)
        _log(
            current, None, EVENT_COVERAGE, before=before, after=COVERAGE_NOT_ASSESSED, note=text, by=by, current=False
        )
    return current


def leftover_coverage(project: Any, platform: str) -> List[BenchmarkCoverageNote]:
    """The coverage records of a platform that are read for nothing.

    A record made for results that are no longer the ones its tenant or
    account holds, or for a tenant or account that holds none. Versions
    that removed result files without retiring their records left such
    records behind. They are in no summary, no preview and no workbook.
    """

    generations = run_generations(project, platform)
    records = BenchmarkCoverageNote.objects.filter(project=project, platform=platform)
    return [
        record
        for record in records
        if record.run not in generations or record.run_generation != generations[record.run]
    ]


def remove_coverage_record(
    project: Any, platform: str, record_id: Any, *, token: Any = None, user: Any = None
) -> bool:
    """Remove one coverage record that is read for nothing (:func:`leftover_coverage`), with a history entry.

    Only that record, named by its id, and only as the page showed it
    (:func:`record_token`): anything else is refused with 409. A record in
    effect is not removed here; it is taken back with :func:`record_coverage`.
    """

    by = user_label(user)
    with transaction.atomic():
        record = (
            BenchmarkCoverageNote.objects.select_for_update()
            .filter(project=project, platform=platform, pk=record_id)
            .first()
        )
        if record is None or token != record_token(record):
            raise ResultFileError(STALE_PAGE_MESSAGE, status=409)
        if record.run_generation is not None and run_generations(project, platform).get(record.run) == (
            record.run_generation
        ):
            raise ResultFileError("That record is in effect. Take it back in Preview report.")
        _check_event_room(project, 1, removing=True)
        _retire_coverage([(record, "it was recorded for results that are no longer held, and was removed")], by)
    return True


def _clean_note(value: Any, check: BenchmarkCheck) -> str:
    text = clean_note_text(value)
    if text is None:
        raise ReviewError("The note must be text.", check=check.pk)
    if not text:
        raise ReviewError(
            "Give the evidence or the reason for the status. Nothing was saved.", check=check.pk
        )
    if len(text) > MAX_NOTE_CHARS:
        raise ReviewError(f"The note is longer than {MAX_NOTE_CHARS} characters.", check=check.pk)
    return text


def apply_reviews(
    project: Any, platform: str, entries: Any, user: Any = None, *, require_evidence: bool = False
) -> int:
    """Save the analyst's decisions on checks. All of them, or none. Returns how many changed.

    With ``require_evidence`` each decision has to name the evidence it was
    made on (:func:`evidence_token`), as a page does that was loaded some
    time before it is saved.
    """

    with transaction.atomic():
        return _apply_reviews(project, platform, entries, user, require_evidence)


def _apply_reviews(project: Any, platform: str, entries: Any, user: Any, require_evidence: bool = False) -> int:
    """Check every entry, then save them.

    Each entry is ``{"check": id, "status": ..., "note": ...}`` or
    ``{"check": id, "reset": true}``. Only a check the script left Unknown or
    Manual can be decided, the status is one of the three final ones, and a
    note is required. Who and when are stamped here.

    A row that is not a check of the script's list (:func:`can_set_aside`)
    can instead be set aside with ``STATUS_SET_ASIDE`` and a note: the
    analyst says it is no check. It then is on no tab and in no count.
    In a file of the scripts' own layout the entry also says what the row
    is, with ``"separate"``: ``true`` when the script's file holds it as a
    row of its own (the same check written twice), anything else when its
    text is part of another check's Details or CIS Controls. That check is
    then kept here without it, and its file cannot be recorded as compared
    until a corrected file takes its place (:func:`misplaced_text_rows`).

    Every entry, a reset included, can carry ``"evidence"``, the value the
    review list gave for the check (:func:`check_token`). Where it is not
    the check's value now, the entry was made on something else (another
    file, or before someone else decided the check or reopened it) and
    nothing is saved. Every change saved here moves the row's ``revision``
    on, so no value handed out before it is the row's value again.

    A change to a row in doubt takes back the record that its file was
    compared with the script's: that record was about the rows as they stood.

    A check whose details are in a file of their own, with no such file
    held (or one that cannot be said to be its own), is decided only with
    ``"without_details": true``: the analyst says the decision rests on
    other evidence, and the history records that it was made without the
    file. The check keeps that too (``review_without_details``): it is what
    lets the decision stand while a file of unknown attribution is held.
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
        for check in BenchmarkCheck.objects.select_for_update(of=("self",))
        .filter(pk__in=ids, result_file__project=project, result_file__platform=platform)
        .select_related("result_file")
    }
    unverified = set(
        unverified_details(BenchmarkCheck.objects.filter(result_file__project=project, result_file__platform=platform))
    )
    by = user_label(user)
    now = timezone.now()
    planned: List[Tuple[BenchmarkCheck, str, str, str, str, bool, bool]] = []
    for entry, check_id in zip(entries, ids):
        check = checks.get(check_id)
        if check is None:
            raise ReviewError(
                "A check is no longer part of these results. Load the list again.", check=check_id, status=409
            )
        # Before anything else: what the page showed for this check has to be what is held now.
        token = entry.get("evidence")
        if token is None and require_evidence:
            raise ReviewError(
                "The request does not say which evidence and decision it was made on. Load the list again.",
                check=check_id,
                status=409,
            )
        if token is not None and token != check_token(check):
            raise ReviewError(
                "This check changed after the page was loaded: its result file or its long-details file was "
                "replaced, or someone else changed its decision. Load the list again and decide it on what "
                "is held now.",
                check=check_id,
                status=409,
            )
        set_aside = check.review_status == STATUS_SET_ASIDE
        not_reviewable = ReviewError(
            f"The script reported this check as {check.script_status}. Only a check it left Unknown or "
            "Manual can be given a status.",
            check=check_id,
        )
        if entry.get("reset") is True:
            if not check.reviewable and not set_aside:
                raise not_reviewable
            if check.review_status:
                planned.append((check, EVENT_RESET, "", "", "", False, False))
            continue
        status = entry.get("status")
        if status == STATUS_SET_ASIDE:
            if not can_set_aside(check):
                raise ReviewError(
                    "Only a row that is not a check of the benchmark's list can be set aside as not being a "
                    "check. This row carries the title of one.",
                    check=check_id,
                )
        elif not check.reviewable:
            raise not_reviewable
        elif status not in FINAL_STATUSES:
            raise ReviewError(
                f"Choose {', '.join(FINAL_STATUSES[:-1])} or {FINAL_STATUSES[-1]}.", check=check_id
            )
        note = _clean_note(entry.get("note"), check)
        logged = note
        without = False
        separate = False
        if status == STATUS_SET_ASIDE:
            said = entry.get("separate")
            if said not in (None, True, False):
                raise ReviewError("The request is not in the form the page sends.", check=check_id)
            if check.result_file.source_format == FORMAT_RECORDS:
                # A record is a row of its own: nothing of another check is in it.
                separate = True
            else:
                separate = said is True
                logged = f"{note}\n{ASIDE_SEPARATE_NOTE if separate else ASIDE_TEXT_NOTE}"
        elif check.details == EXTERNAL_MARKER and (not check.external_usable or check.pk in unverified):
            if entry.get("without_details") is not True:
                raise ReviewError(
                    "This check's details are in a file of their own, and that file is not held for it. Attach "
                    "the file, or confirm that the decision rests on other evidence.",
                    check=check_id,
                )
            without = True
            logged = f"{note}\n{WITHOUT_DETAILS_NOTE}"
        if (
            status == check.review_status
            and note == check.review_note
            and without == bool(check.review_without_details)
            and separate == bool(check.aside_separate)
        ):
            # Nothing would change: the row keeps its revision.
            continue
        planned.append(
            (check, EVENT_CHANGED if check.review_status else EVENT_SET, status, note, logged, without, separate)
        )
    # A file's comparison with the script's was about its rows as they stood.
    # A change to a row in doubt, or to what is set aside, takes it back.
    reopened: Dict[int, Any] = {}
    for check, _action, status, _note, _logged, _without, _separate in planned:
        stored = check.result_file
        touched = check.list_doubt or STATUS_SET_ASIDE in (status, check.review_status)
        if touched and stored.reconciled_at:
            reopened[stored.pk] = stored
    _check_event_room(project, len(planned) + len(reopened), error=ReviewError)
    # What the whole request adds, tenant or account by tenant or account:
    # the new note, less the note it replaces and the earlier decision's
    # note it clears. Checked once for all of it, before anything is saved.
    grown: Dict[str, int] = {}
    for check, _action, status, note, _logged, _without, _separate in planned:
        run = check.result_file.run
        change = _text_bytes(note) - _text_bytes(check.review_note)
        if status and check.prior_status:
            change -= _text_bytes(check.prior_note)
        grown[run] = grown.get(run, 0) + change
    _check_text_growth(project, platform, grown, error=ReviewError)
    for check, action, status, note, logged, without, separate in planned:
        before = check.review_status or check.script_status
        check.review_status = status
        check.review_note = note
        check.reviewed_by = by if status else ""
        check.reviewed_at = now if status else None
        check.review_without_details = without
        check.aside_separate = separate
        # Counted on, under the row's lock: what a page was shown before this is not the row any more.
        check.revision += 1
        fields = [
            "review_status",
            "review_note",
            "reviewed_by",
            "reviewed_at",
            "review_without_details",
            "aside_separate",
            "revision",
        ]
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
            note=logged,
            by=by,
        )
    for stored in reopened.values():
        _take_back_record(stored, by, "a row of the file that was in doubt was decided, set aside or reopened")
    # A file's rows are not what a page loaded before this showed for the file.
    touched = {check.result_file_id for check, *_rest in planned}
    if touched:
        BenchmarkResultFile.objects.filter(pk__in=touched).update(revision=F("revision") + 1)
    return len(planned)


# --- counts -------------------------------------------------------------------


def empty_counts() -> Dict[str, int]:
    return {key: 0 for key in COUNT_KEYS}


def final_status(script_status: str, review_status: str) -> str:
    if review_status == STATUS_SET_ASIDE:
        # Not a check: it has no status of a check, and is in no count.
        return STATUS_SET_ASIDE
    if script_status in REVIEWABLE_STATUSES and review_status in FINAL_STATUSES:
        return review_status
    return script_status


def trusted_reviews(checks: Any) -> Any:
    """Annotate checks with ``trusted_review``: the decision that counts as the check's status, or ``""``.

    A decision made while a long-details file of unknown attribution stood
    for the check's details is not the check's status
    (``BenchmarkCheck.decision_untrusted``): no count, no tab and no score
    reads it as one. Every count is worked out from this, not from
    ``review_status``.
    """

    untrusted = Q(
        review_status__in=FINAL_STATUSES,
        details=EXTERNAL_MARKER,
        external_usable=True,
        external_sha256="",
        review_without_details=False,
    )
    return checks.annotate(
        trusted_review=Case(When(untrusted, then=Value("")), default=F("review_status"), output_field=CharField())
    )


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
    checks = trusted_reviews(BenchmarkCheck.objects.filter(result_file__in=[stored.pk for stored in files]))
    grouped = checks.values("result_file_id", "script_status", "trusted_review").annotate(total=Count("id"))
    for row in grouped:
        key = _COUNT_KEY_BY_STATUS.get(final_status(row["script_status"], row["trusted_review"]))
        if key:
            per_file[row["result_file_id"]][key] += row["total"]
    # The item numbers not met. A platform with several benchmarks numbers
    # each from 1, so there the benchmark is named with the number.
    failed: Dict[str, Dict[Tuple[int, str], str]] = {}
    for platform, benchmark_key, number, script_status, review_status in checks.exclude(
        item_number=""
    ).values_list("result_file__platform", "result_file__benchmark", "item_number", "script_status", "trusted_review"):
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
    kept = checks.exclude(review_status=STATUS_SET_ASIDE)
    for row in kept.filter(level="L2").values("result_file__platform").annotate(total=Count("id")):
        level2[row["result_file__platform"]] = row["total"]
    external_missing: Dict[str, int] = {}
    # A long-details file counts once text a person can read is held for it.
    # A name with no text, or text of spaces and characters that do not show, is not one.
    waiting = kept.filter(details=EXTERNAL_MARKER, external_usable=False)
    for row in waiting.values("result_file__platform").annotate(total=Count("id")):
        external_missing[row["result_file__platform"]] = row["total"]
    # Files kept before they were tied to one check: whose they are is not known.
    external_unverified: Dict[str, int] = {}
    unverified = unverified_details(kept)
    if unverified:
        for row in checks.filter(pk__in=unverified).values("result_file__platform").annotate(total=Count("id")):
            external_unverified[row["result_file__platform"]] = row["total"]
    # Only records made for the results a tenant or account holds now: nothing else is read.
    held_results = {(stored.platform, stored.run): stored.run_generation for stored in files}
    not_assessed = {
        (record.platform, record.run, record.benchmark, record.area)
        for record in BenchmarkCoverageNote.objects.filter(
            project=project, platform__in={f.platform for f in files}, run__in={f.run for f in files}
        )
        if record.run_generation is not None
        and record.run_generation == held_results.get((record.platform, record.run))
    }
    # Checks not read with certainty that nobody has decided yet.
    doubtful: Dict[str, int] = {}
    undecided_doubt = checks.filter(boundary_doubt=True).exclude(review_status__in=DECISION_STATUSES)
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
            run_entry: Dict[str, Any] = dict(
                empty_counts(), run=run, benchmarks=[], benchmarks_without_files=[], benchmarks_not_assessed=[]
            )
            # The files held for it now. Removing them all by the run's name hands this back.
            run_entry["token"] = run_token(stored for stored in own if stored.run == run)
            for benchmark in platform.benchmarks:
                held = {
                    stored.area: stored
                    for stored in own
                    if stored.run == run and stored.benchmark == benchmark.key
                }
                if not held:
                    if (key, run, benchmark.key, "") in not_assessed:
                        # An analyst recorded that it was not part of the assessment.
                        run_entry["benchmarks_not_assessed"].append(benchmark.short)
                    else:
                        # Not assessed, or not uploaded: the files cannot say which.
                        run_entry["benchmarks_without_files"].append(benchmark.short)
                    continue
                without = [area for area in benchmark.areas if area.key not in held]
                benchmark_entry: Dict[str, Any] = dict(
                    empty_counts(),
                    key=benchmark.key,
                    name=benchmark.name,
                    version=benchmark.version,
                    short=benchmark.short,
                    areas=[],
                    # With no result file and no record of why.
                    missing_areas=[
                        area.label for area in without if (key, run, benchmark.key, area.key) not in not_assessed
                    ],
                    areas_not_assessed=[
                        area.label for area in without if (key, run, benchmark.key, area.key) in not_assessed
                    ],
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
                            reconciled=record_stands(stored),
                            list_state=stored.list_state,
                            # Counted records, or the scripts' own layout.
                            records=stored.source_format == FORMAT_RECORDS,
                            # Whether its rows can be relied on: until then its counts are provisional.
                            verified=file_settled(stored),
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
        entry["external_unverified"] = external_unverified.get(key, 0)
        # Files that cannot be relied on as read, and that nobody has compared with the script's.
        entry["unreconciled_files"] = sum(1 for stored in own if not file_settled(stored))
        # The counts above include those files' rows as they were read: they are not final.
        entry["provisional"] = bool(entry["unreconciled_files"])
        # Of those, the ones stored before rows were checked against a list: to be uploaded again.
        entry["unchecked_files"] = sum(1 for stored in own if stored.list_state == LIST_UNCHECKED)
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
        entry["missing_benchmarks"] = sum(len(run_entry["benchmarks_without_files"]) for run_entry in entry["runs"])
        out[key] = entry
    return out


# --- the counts a project keeps ------------------------------------------------

# Where the rebuild keeps which rows the counts it stored were worked out from.
STAMP_KEY = "cloud_benchmark_stamp"
# Goes up whenever the same rows would be counted differently: a change to
# which decisions, comparisons or coverage records are relied on.
PROJECTION_SCHEMA = 2


def projection_stamp(project: Any) -> str:
    """Everything the counts a project keeps of its results depend on, as one short value.

    The rebuild works the counts out from the rows and stores them in
    ``Project.data_artifacts`` and ``Project.workbook_data``, where the
    cards, the scores, the report and the AI review read them. It stores
    this beside them. Whatever changes a row afterwards without a rebuild
    (a migration, a new rule for what is relied on, a change made by hand)
    leaves a stored value that is not this one, and the counts are then
    not used as they stand (:func:`refresh_projection`).
    """

    files = BenchmarkResultFile.objects.filter(project=project).order_by("id")
    held = list(files.values_list("id", "generation", "revision", "list_state", "reconciled_contract"))
    checks = BenchmarkCheck.objects.filter(result_file__project=project)
    rows = checks.aggregate(rows=Count("id"), changes=Sum("revision"))
    records = BenchmarkCoverageNote.objects.filter(project=project).order_by("id")
    recorded = list(records.values_list("id", "revision", "run_generation"))
    return _token(
        "projection",
        PROJECTION_SCHEMA,
        RECONCILE_CONTRACT,
        repr(held),
        rows["rows"] or 0,
        rows["changes"] or 0,
        repr(recorded),
    )


def projection_current(project: Any) -> bool:
    """Whether the counts the project keeps were worked out from the rows as they are now."""

    if not getattr(project, "is_ca_model", False) or not getattr(project, "pk", None):
        return True
    artifacts = project.data_artifacts if isinstance(project.data_artifacts, Mapping) else {}
    stored = artifacts.get(STAMP_KEY)
    if stored is None and not artifacts.get(SUMMARY_KEY):
        # Nothing was ever counted. Nothing has to be, unless results are held.
        if not BenchmarkResultFile.objects.filter(project=project).exists():
            return True
    return isinstance(stored, str) and stored == projection_stamp(project)


def held_platforms(project: Any) -> List[str]:
    """The platforms in the project's scope that hold result files, read from the files themselves."""

    from ghostwriter.rolodex.scoring.benchmarks import platforms_of_project

    if not getattr(project, "is_ca_model", False) or not getattr(project, "pk", None):
        return []
    held = set(BenchmarkResultFile.objects.filter(project=project).order_by().values_list("platform", flat=True))
    return [platform for platform in platforms_of_project(project) if platform in held]


def withheld_projection(project: Any, workbook: Any = None, artifacts: Any = None) -> Tuple[Any, Any]:
    """Return the project's workbook data and artifacts as they may be read when the counts are not current.

    For a request on which :func:`refresh_projection` failed. Both are
    copies, and nothing stored is changed. In the workbook data, the counts
    of every platform that holds result files are left out and the platform
    is marked provisional (``scoring.benchmarks.withhold_file_counts``). In
    the artifacts, the stored summary and its mark are taken out, and each
    platform that holds files gets an entry saying only that: which
    platforms hold files is read from the files, not from what was stored,
    so a platform whose summary an upgrade took out is not taken for one
    with no file, and one whose summary is old is not read for its counts.

    ``workbook`` and ``artifacts`` default to the project's own. Give them
    when the caller has already put them in another form.
    """

    from ghostwriter.rolodex.scoring.benchmarks import withhold_file_counts

    workbook = getattr(project, "workbook_data", None) if workbook is None else workbook
    artifacts = getattr(project, "data_artifacts", None) if artifacts is None else artifacts
    held = held_platforms(project)
    if isinstance(workbook, Mapping) and isinstance(workbook.get("cloud_config"), Mapping):
        workbook = dict(workbook)
        workbook["cloud_config"] = withhold_file_counts(workbook["cloud_config"], held)
    if isinstance(artifacts, Mapping):
        artifacts = {key: value for key, value in artifacts.items() if key not in (SUMMARY_KEY, STAMP_KEY)}
        if held:
            artifacts[SUMMARY_KEY] = {platform: {catalog.UNAVAILABLE_KEY: True} for platform in held}
    return workbook, artifacts


class ProjectionStatus(NamedTuple):
    """Whether each of a project's stored projections is current, as :func:`refresh_projections` left it."""

    benchmark: bool
    attack_paths: bool

    @property
    def current(self) -> bool:
        return self.benchmark and self.attack_paths


# The fields the rebuild writes: what a failed refresh may have left on the project unsaved.
_REBUILT_FIELDS = ("data_artifacts", "data_responses", "cap", "workbook_data")


def _projection_status(project: Any) -> ProjectionStatus:
    from ghostwriter.rolodex.ad_attack_paths_scoring import attack_paths_projection_current

    return ProjectionStatus(projection_current(project), attack_paths_projection_current(project))


def projection_status(project: Any) -> ProjectionStatus:
    """Whether each of the project's projections is current, as the project holds them now. Nothing is changed."""

    return _projection_status(project)


def refresh_projections(project: Any) -> ProjectionStatus:
    """Work the project's stored projections out again where they are not current, and say whether each now is.

    Two projections are kept with a project and read by the project page,
    the report's data, the AI review and the list of missing evidence: the
    counts of the cloud benchmark results (current while the rows have not
    moved on) and the attack-path values (current while they were worked out
    by the rules of now, ``ad_attack_paths_scoring.AAP_PROJECTION_VERSION``).
    Where both are current this is three small queries. Where either is not,
    the project's data lock is taken and the same rebuild every change to the
    evidence runs works both out again; ``project`` holds them afterwards.
    Nothing an analyst typed or decided is changed by that.

    Each status says whether that projection is current *as stored*. When
    the lock is not free in time or the rebuild fails, nothing it worked out
    was stored: the project's data is read back as it is stored, so values
    the failed rebuild left on it are not taken for current ones, and the
    next read tries again. The caller then leaves what is not current out
    and says so (``withheld_projection``, ``withheld_attack_paths``).
    """

    return _refresh(project, take_lock=True)


def refresh_projections_held(project: Any) -> ProjectionStatus:
    """:func:`refresh_projections` for a request that holds the project's data lock already.

    A request that changes the project's data takes the lock before it reads
    anything; the projections are worked out again under that lock, in a
    savepoint of the request's transaction, so a failed rebuild leaves the
    request free to go on, its lock held, with the project read back as it
    is stored.
    """

    return _refresh(project, take_lock=False)


def _refresh(project: Any, *, take_lock: bool) -> ProjectionStatus:
    before = _projection_status(project)
    if before.current:
        return before
    try:
        with transaction.atomic():
            if take_lock:
                project.lock_for_data_update()
            if not _projection_status(project).current:
                project.rebuild_data_artifacts(changed_file_ids=set())
    except Exception as exc:  # pylint: disable=broad-except
        # Named by its kind only: an error's text can hold a row's text.
        logger.error("Stored projections of project %s could not be refreshed: %s", project.pk, type(exc).__name__)
        # A workbook the failed rebuild wrote again is deleted once the transaction is over, and
        # the file the stored row names is kept: the rollback restored the row, not storage.
        artifact_storage.settle_when_done()
        try:
            project.refresh_from_db(fields=list(_REBUILT_FIELDS))
        except Exception as reload_exc:  # pylint: disable=broad-except
            logger.error("Project %s could not be read back: %s", project.pk, type(reload_exc).__name__)
            return ProjectionStatus(False, False)
        return _projection_status(project)
    return _projection_status(project)


def refresh_projection(project: Any) -> bool:
    """Bring the project's stored projections up to date; return whether its benchmark counts are current.

    See :func:`refresh_projections`.

    ``False`` means the counts could not be brought up to date (the lock
    was not free in time, or the rebuild failed). The caller then leaves
    them out and says so (``scope_cloud_config(..., stale=True)``): a count
    worked out before the rows changed is not shown as the count. A reader
    of the attack-path values calls :func:`refresh_projections` for its
    status as well.
    """

    return refresh_projections(project).benchmark


def withheld_attack_paths(project: Any, workbook: Any = None, responses: Any = None, cap: Any = None) -> Tuple:
    """Return copies of the workbook data, report responses and CAP without the attack-path values of earlier rules.

    For a request on which :func:`refresh_projections` says the attack-path
    projection is not current. ``ad_attack_paths_scoring.withhold_stale_attack_paths``
    says what is left out; here the report card grades the analyst set by
    hand are found, for a workbook saved before it recorded them, so those
    are kept. Each argument defaults to the project's own. Nothing stored is
    changed.
    """

    from ghostwriter.reporting.models import RiskScoreRangeMapping
    from ghostwriter.rolodex.ad_attack_paths_scoring import withhold_stale_attack_paths
    from ghostwriter.rolodex.models import normalize_project_scoping
    from ghostwriter.rolodex.report_card_grades import REPORT_CARD_MANUAL_KEY, has_provenance
    from ghostwriter.rolodex.workbook_entry import _normalize_score_map, manual_report_card_grades

    workbook = getattr(project, "workbook_data", None) if workbook is None else workbook
    responses = getattr(project, "data_responses", None) if responses is None else responses
    cap = getattr(project, "cap", None) if cap is None else cap
    manual = None
    if isinstance(workbook, Mapping):
        if has_provenance(workbook):
            manual = set(workbook[REPORT_CARD_MANUAL_KEY])
        else:
            try:
                risk_score_map = _normalize_score_map(RiskScoreRangeMapping.get_risk_score_map())
                scoping = normalize_project_scoping(getattr(project, "scoping", {}))
                manual = manual_report_card_grades(workbook, risk_score_map, [scoping])[0]
            except Exception as exc:  # pylint: disable=broad-except
                # Whether a grade was set by hand cannot be told. In a copy that is only read,
                # a grade shown as not available is the lesser harm than a stale one shown as
                # current: nothing stored is changed either way.
                logger.error(
                    "Report card grades of project %s could not be judged: %s", project.pk, type(exc).__name__
                )
                manual = set()
    return withhold_stale_attack_paths(workbook, responses, cap, manual_grades=manual)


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


_FILE_NAME_UNSAFE = frozenset('\\/:*?"<>|')
# Names a Windows file system keeps for itself, whatever follows their first dot.
_RESERVED_NAMES = frozenset(
    ["con", "prn", "aux", "nul"]
    + [f"com{number}" for number in range(1, 10)]
    + [f"lpt{number}" for number in range(1, 10)]
)
# Room kept in a cell for the lines this module adds to a check's Details.
_CELL_MARGIN_CHARS = 600


def _fit_bytes(text: str, limit: int) -> str:
    """``text``, or as much of its start as fits in ``limit`` bytes of UTF-8, never half a character."""

    data = text.encode("utf-8", errors="replace")
    if len(data) <= limit:
        return text
    return data[: max(limit, 0)].decode("utf-8", errors="ignore")


def clean_file_part(text: Any, limit: int = 120) -> str:
    """Text as part of a file name: nothing a file system refuses, single spaces, bounded.

    A path separator, a drive's colon, a control character, a character
    that changes the direction text is shown in or does not show at all,
    and the characters Windows refuses each become a space. The text is put
    in one composed form, so that a name typed two ways is one name. It is
    bounded in characters and in bytes.
    """

    text = unicodedata.normalize("NFC", str(text or ""))
    cleaned = "".join(
        " "
        if char in _FILE_NAME_UNSAFE or unicodedata.category(char) in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp")
        else char
        for char in text
    )
    return _fit_bytes(" ".join(cleaned.split())[:limit], limit).strip()


def name_key(name: Any) -> str:
    """What two file names are the same by, on the file systems a bundle is unpacked on.

    Without regard to case, and without regard to whether an accented
    letter is one character or a letter and a mark.
    """

    return unicodedata.normalize("NFC", unicodedata.normalize("NFC", str(name or "")).casefold())


def _name_parts(name: str) -> Tuple[str, str]:
    stem, dot, extension = name.rpartition(".")
    if not dot or not stem or not extension.isalnum() or len(extension) > 8:
        return name, ""
    return stem, extension


def safe_member_name(name: Any) -> str:
    """A file's name as a bundle may hold it: one flat, bounded, portable name.

    No folder, no drive, no control character, no trailing dot or space, not
    a name Windows keeps for itself, and no longer than
    :data:`MAX_BUNDLE_NAME_BYTES`. A name that is already all of that comes
    back as it is, so applying this to a settled name changes nothing.
    """

    stem, extension = _name_parts(str(name or ""))
    extension = re.sub(r"[^A-Za-z0-9]", "", extension)[:8]
    tail = f".{extension}" if extension else ""
    stem = clean_file_part(stem, MAX_BUNDLE_NAME_BYTES).strip(" .")
    stem = _fit_bytes(stem, MAX_BUNDLE_NAME_BYTES - len(tail)).strip(" .")
    if not stem:
        stem = "file"
    if stem.split(".", 1)[0].strip().lower() in _RESERVED_NAMES:
        stem = _fit_bytes(f"_{stem}", MAX_BUNDLE_NAME_BYTES - len(tail))
    return f"{stem}{tail}"


def is_safe_member_name(name: Any) -> bool:
    return isinstance(name, str) and bool(name) and safe_member_name(name) == name


def unique_name(name: str, taken: set) -> str:
    """``name`` made safe, with a number before its extension when the bundle holds it already.

    Names are compared as the file systems a bundle is unpacked on compare
    them (:func:`name_key`). The number is counted in the name's length, so
    the result is never longer than a name may be. ``taken`` is added to.
    """

    name = safe_member_name(name)
    stem, extension = _name_parts(name)
    tail = f".{extension}" if extension else ""
    candidate = name
    number = 1
    while name_key(candidate) in taken:
        number += 1
        suffix = f" ({number})"
        room = MAX_BUNDLE_NAME_BYTES - len(tail) - len(suffix)
        candidate = f"{_fit_bytes(stem, room).rstrip(' .')}{suffix}{tail}"
    taken.add(name_key(candidate))
    return candidate


def taken_names(names: Iterable[Any]) -> set:
    """The names a bundle already holds, as :func:`unique_name` compares them."""

    return {name_key(name) for name in names}


def companion_name(stem: str, local: str, extension: str, taken: set) -> str:
    """The name of a file delivered beside a workbook, settled before the workbook is written.

    ``stem`` is the workbook's name without its extension, ``local`` says
    which check the file is for (the tab and the row of the workbook, then
    the check's title or the uploaded file's name). The name is unique in
    the bundle and no longer than :data:`MAX_BUNDLE_NAME_BYTES`; it is the
    name the workbook's cell quotes, so the two cannot differ.
    """

    extension = re.sub(r"[^A-Za-z0-9]", "", str(extension or ""))[:8] or "txt"
    prefix = f"{clean_file_part(stem, 90)} - " if stem else ""
    # Room is left for the number ``unique_name`` may add.
    room = MAX_BUNDLE_NAME_BYTES - len(prefix.encode("utf-8")) - len(extension) - 1 - 8
    base = clean_file_part(local, max(room, 24)).strip(" .") or "details"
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
    # A row set aside as not being a check is on no tab.
    query = (
        trusted_reviews(BenchmarkCheck.objects.filter(result_file=stored))
        .exclude(review_status=STATUS_SET_ASIDE)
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
        "external_usable",
        "details_chars",
        "external_chars",
        "trusted_review",
    ]
    if full:
        values = query.values(*fields, "details", "external_details")
    else:
        values = query.annotate(details_part=Substr("details", 1, preview_chars + 1)).values(*fields, "details_part")
    if max_rows is not None:
        values = values[:max_rows]
    rows: List[Dict[str, Any]] = []
    for row in values.iterator(chunk_size=200):
        # A decision that is not the check's status is not written as one, and neither is its note.
        status = final_status(row["script_status"], row["trusted_review"])
        reviewed = status != row["script_status"]
        note = f"Assessor note: {row['review_note']}" if reviewed and row["review_note"] else ""
        details = (row["details"] if full else row["details_part"]) or ""
        # The row of the tab this check is written on: the header is row 1,
        # and a row set aside takes none.
        where = f"{area.tab} row {len(rows) + 2}"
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
            if row["external_usable"] and row["id"] in model["unverified_ids"]:
                details = (
                    f"{EXTERNAL_MARKER}\n[A file was kept for this check before files were tied to one check, "
                    "so whose file it is was never recorded. It is not delivered.]"
                )
            elif row["external_usable"] and row["external_chars"]:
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
    workbook can say what it does not cover. One an analyst recorded as not
    part of the assessment is in ``not_assessed`` instead.

    ``stem`` is the workbook's file name without its extension and ``taken``
    the names the bundle already holds. Every file delivered beside the
    workbook is named here, before a cell is written, and ``external`` lists
    them (``name``, ``text``, ``check``, ``kind``): the name in a check's
    Details and the name of its file are the same string.

    With ``preview_chars`` the model is for showing on a page: only that
    much of each check's Details is read, at most ``max_rows`` rows of each
    area, and no file's text (``text`` is ``None``). The counts are worked
    out by the database either way, so they cover every check.

    What the workbook is worth is said four ways, never as one figure
    (``states``): whether every check is decided, whether what it covers is
    known, whether every long-details file is held, and whether the result
    files were read with certainty or compared with the scripts' own.
    ``complete`` is all four together.
    """

    platform = catalog.get_platform(platform_key)
    if platform is None:
        return None
    files = list(BenchmarkResultFile.objects.filter(project=project, platform=platform.key, run=run))
    if not files:
        return None
    taken = taken if taken is not None else set()
    by_area = {(stored.benchmark, stored.area): stored for stored in files}
    every_row = trusted_reviews(BenchmarkCheck.objects.filter(result_file__in=[stored.pk for stored in files]))
    # The rows kept as checks. One set aside as not being a check is in nothing below.
    checks = every_row.exclude(review_status=STATUS_SET_ASIDE)
    counts_by_file: Dict[int, Dict[str, int]] = {stored.pk: empty_counts() for stored in files}
    for row in checks.values("result_file_id", "script_status", "trusted_review").annotate(total=Count("id")):
        key = _COUNT_KEY_BY_STATUS.get(final_status(row["script_status"], row["trusted_review"]))
        if key:
            counts_by_file[row["result_file_id"]][key] += row["total"]
    set_aside_by_file: Dict[int, int] = {}
    aside = every_row.filter(review_status=STATUS_SET_ASIDE)
    for row in aside.values("result_file_id").annotate(total=Count("id")):
        set_aside_by_file[row["result_file_id"]] = row["total"]
    # Only a record made for the results held now is read. One left by other results is not.
    results_held = files[0].run_generation
    revisions = coverage_revisions(project, platform.key, run)
    recorded = {
        (record.benchmark, record.area): record
        for record in BenchmarkCoverageNote.objects.filter(project=project, platform=platform.key, run=run)
        if record.run_generation is not None and record.run_generation == results_held
    }
    model: Dict[str, Any] = {
        "platform": platform,
        "run": run,
        "benchmarks": [],
        "external": [],
        "missing_benchmarks": [],
        "missing_areas": [],
        # What has no result file and no record of why, for the page to ask about.
        "coverage_gaps": [],
        "not_assessed": [],
        "files": [],
        # Rows an analyst set aside as not being checks, by tab.
        "set_aside": [],
        "unverified_ids": set(unverified_details(checks)),
    }

    def gap(benchmark: Any, area: Any, label: str) -> None:
        record = recorded.get((benchmark.key, area.key if area else ""))
        entry = {
            "benchmark": benchmark.key,
            "area": area.key if area else "",
            "label": label,
            # What is held about it now. A record is made or taken back only with this.
            "token": coverage_token(files, benchmark.key, area.key if area else "", record, revisions),
        }
        if record is None:
            model["coverage_gaps"].append(entry)
            (model["missing_areas"] if area else model["missing_benchmarks"]).append(label)
            return
        model["not_assessed"].append(
            dict(entry, note=record.note, by=record.by, at=record.at.isoformat() if record.at else None)
        )

    totals = empty_counts()
    notes: Dict[str, int] = {}
    open_notes: Dict[str, int] = {}
    several = len(platform.benchmarks) > 1
    for benchmark in platform.benchmarks:
        benchmark_counts = empty_counts()
        areas = []
        missing: List[Any] = []
        for area in benchmark.areas:
            stored = by_area.get((benchmark.key, area.key))
            if stored is None:
                missing.append(area)
                continue
            counts = counts_by_file[stored.pk]
            rows = _area_rows(
                stored, area, model, stem=stem, taken=taken, preview_chars=preview_chars, max_rows=max_rows
            )
            file_notes = clean_parse_notes(stored.parse_notes)
            # Only a comparison that says what one says now. A file stored before rows were
            # checked against a list is never settled by a record.
            reconciled = record_stands(stored)
            for note, value in file_notes.items():
                notes[note] = notes.get(note, 0) + value
                if not reconciled:
                    open_notes[note] = open_notes.get(note, 0) + value
            set_aside = set_aside_by_file.get(stored.pk, 0)
            if set_aside:
                model["set_aside"].append({"tab": area.tab, "rows": set_aside})
            if needs_record(stored):
                model["files"].append(
                    {
                        "id": stored.pk,
                        "tab": area.tab,
                        "file_name": stored.file_name,
                        "notes": file_note_lines(stored),
                        "list_state": stored.list_state,
                        "records": stored.source_format == FORMAT_RECORDS,
                        "correction": bool(stored.corrected_from),
                        # Whether a comparison can be recorded for it, or it has to be uploaded again.
                        "can_reconcile": stored.list_state != LIST_UNCHECKED,
                        "reconciled": reconciled,
                        "reconciled_by": stored.reconciled_by if reconciled else "",
                        "reconciled_at": (
                            stored.reconciled_at.isoformat() if reconciled and stored.reconciled_at else None
                        ),
                        "reconciled_note": stored.reconciled_note if reconciled else "",
                        "reconciled_rows": stored.reconciled_rows if reconciled else None,
                    }
                )
            areas.append(
                {
                    "area": area,
                    "counts": counts,
                    "rows": rows,
                    "rows_total": stored.row_count - set_aside,
                    "file_name": stored.file_name,
                    "parse_notes": file_notes,
                }
            )
            _add(benchmark_counts, counts)
        if not areas:
            gap(benchmark, None, benchmark.short)
            continue
        unexplained = []
        for area in missing:
            label = f"{benchmark.short}: {area.label}" if several else area.label
            before = len(model["missing_areas"])
            gap(benchmark, area, label)
            if len(model["missing_areas"]) > before:
                unexplained.append(area.label)
        model["benchmarks"].append(
            {"benchmark": benchmark, "counts": benchmark_counts, "areas": areas, "missing_areas": unexplained}
        )
        _add(totals, benchmark_counts)
    model["counts"] = totals
    model["total"] = sum(totals.values())
    model["decided"] = totals["compliant"] + totals["not_compliant"] + totals["na"]
    model["unresolved"] = totals["unknown"] + totals["manual"]
    model["doubtful"] = checks.filter(boundary_doubt=True).exclude(review_status__in=DECISION_STATUSES).count()
    model["external_missing"] = checks.filter(details=EXTERNAL_MARKER, external_usable=False).count()
    model["external_unverified"] = len(model["unverified_ids"])
    model["external_wanted"] = checks.filter(details=EXTERNAL_MARKER).count()
    model["parse_notes"] = notes
    model["open_parse_notes"] = open_notes
    model["unreconciled_files"] = [entry for entry in model["files"] if not entry["reconciled"]]
    # The counts include the rows of files nobody has compared: they are not final.
    model["provisional"] = bool(model["unreconciled_files"])
    model["states"] = report_states(model)
    model["complete"] = all(state["ok"] for state in model["states"].values())
    model["coverage"] = coverage_lines(model)
    model["remarks"] = remark_lines(model)
    return model


STATE_KEYS: Tuple[str, ...] = ("checks", "coverage", "evidence", "source")


def report_states(model: Mapping[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Say, one question at a time, what a run's workbook can be relied on for.

    * ``checks``: every check of the result files has a final status.
    * ``coverage``: what the workbook covers is known. Every area and
      benchmark of the platform has its result file, or an analyst recorded
      that it was not part of the assessment. With neither, the files
      cannot say whether it was assessed, and coverage is not verified.
    * ``evidence``: every check that says its details are in a file of their
      own has that file, tied to it.
    * ``source``: every result file is counted records a script wrote,
      each row a check the benchmark's script writes, or was compared with
      the script's own file by an analyst. A file in the scripts' own
      layout is never verified as read, however cleanly it read. A file
      stored before rows were checked against a list is not verified until
      it is uploaded again, whatever was recorded about it.

    Each has ``ok``, a ``value`` for code and ``text`` for the workbook.
    """

    unresolved = int(model.get("unresolved") or 0)
    total = int(model.get("total") or 0)
    gaps = len(model.get("coverage_gaps") or [])
    recorded = len(model.get("not_assessed") or [])
    missing = int(model.get("external_missing") or 0)
    unverified = int(model.get("external_unverified") or 0)
    files = list(model.get("files") or [])
    waiting = [entry for entry in files if not entry.get("reconciled")]
    states: Dict[str, Dict[str, Any]] = {}
    states["checks"] = {
        "label": "Checks decided",
        "ok": not unresolved,
        "value": "undecided" if unresolved else "decided",
        "text": f"No: {unresolved} of {total} have no final status" if unresolved else f"Yes: all {total}",
    }
    if gaps:
        coverage = ("unverified", f"Not verified: {gaps} area(s) or benchmark(s) with no result file and no record")
    elif recorded:
        coverage = ("recorded", f"As recorded: {recorded} area(s) or benchmark(s) not part of this assessment")
    else:
        coverage = ("complete", "Every area has its result file")
    states["coverage"] = {"label": "Coverage", "ok": not gaps, "value": coverage[0], "text": coverage[1]}
    if missing or unverified:
        evidence = ("missing", f"No: {missing + unverified} long-details file(s) not held for their check")
    elif int(model.get("external_wanted") or 0):
        evidence = ("complete", "Yes: every long-details file is held")
    else:
        evidence = ("complete", "None is needed")
    states["evidence"] = {
        "label": "Long-details files",
        "ok": not (missing or unverified),
        "value": evidence[0],
        "text": evidence[1],
    }
    stale = [entry for entry in waiting if entry.get("list_state") == LIST_UNCHECKED]
    if stale:
        source = (
            "unverified",
            f"Not verified: {len(stale)} result file(s) read before rows were checked against the benchmark's "
            "list of checks, to be uploaded again",
        )
    elif waiting:
        source = (
            "unreconciled",
            f"Not verified: {len(waiting)} result file(s) not compared with the script's file; their counts are "
            "provisional",
        )
    elif files:
        source = (
            "reconciled",
            f"{len(files)} result file(s) compared with the script's file by an assessor, row by row",
        )
    else:
        source = ("clean", "Every result file is counted records, each row a check the benchmark's script writes")
    states["source"] = {"label": "Result files", "ok": not waiting, "value": source[0], "text": source[1]}
    return states


def coverage_lines(model: Mapping[str, Any]) -> List[str]:
    """Say what a run's workbook does not settle or does not cover, in sentences a client can read.

    Empty when every check has a final status, what the workbook covers is
    known, every long-details file is held and no result file is left that
    was read with doubt and not compared with the script's. The workbook's
    summary, the preview and the card all show these lines.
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
            "of this workbook or of its counts, and whether they were assessed is not recorded."
        )
    without = [str(name) for name in model.get("missing_benchmarks") or []]
    if without:
        lines.append(
            f"This workbook holds no results for: {', '.join(without)}. Whether those benchmarks were part of "
            "the assessment is not recorded."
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
    unverified = int(model.get("external_unverified") or 0)
    if unverified:
        lines.append(
            f"{unverified} long-details file(s) were kept before files were tied to one check, so whose file "
            "each is was never recorded. They are not delivered until each is attached to its check again."
        )
    waiting = list(model.get("unreconciled_files") or [])
    stale = [entry for entry in waiting if entry.get("list_state") == LIST_UNCHECKED]
    if stale:
        tabs = ", ".join(str(entry.get("tab")) for entry in stale)
        lines.append(
            f"{len(stale)} result file(s) were read before rows were checked against the list of checks the "
            f"benchmark's script writes ({tabs}). Whether each of their rows is a check is not known until "
            "they are uploaded again."
        )
    waiting = [entry for entry in waiting if entry.get("list_state") != LIST_UNCHECKED]
    if waiting:
        tabs = ", ".join(str(entry.get("tab")) for entry in waiting)
        lines.append(
            f"PROVISIONAL: {len(waiting)} result file(s) have not been compared with the file the script wrote "
            f"({tabs}). They are in a layout that does not mark where a check ends, or were read with doubt, "
            "so the checks and counts of those tabs may not be what the script reported."
        )
        unlisted = [entry for entry in waiting if entry.get("list_state") == LIST_NONE]
        if unlisted:
            lines.append(
                f"No list is held of the checks this benchmark's script writes, so the rows of {len(unlisted)} "
                "result file(s) could not be checked against one."
            )
        lines.extend(parse_note_lines(model.get("open_parse_notes")))
    return lines


def remark_lines(model: Mapping[str, Any]) -> List[str]:
    """What the workbook's summary also says, that is not a gap: what was recorded about it.

    An area recorded as not assessed, and what the reader was unsure of in
    a file that has since been compared with the script's. The reader's
    notes are kept in view after the comparison, not dropped.
    """

    lines: List[str] = []
    recorded = [str(entry.get("label")) for entry in model.get("not_assessed") or []]
    if recorded:
        lines.append(f"Recorded by the assessor as not part of this assessment: {'; '.join(recorded)}.")
    aside = list(model.get("set_aside") or [])
    if aside:
        tabs = ", ".join(str(entry.get("tab")) for entry in aside)
        lines.append(
            f"{sum(int(entry.get('rows') or 0) for entry in aside)} row(s) of the result files were set aside "
            f"by the assessor as not being checks ({tabs}). They are on no tab and in no count."
        )
    compared = [entry for entry in model.get("files") or [] if entry.get("reconciled")]
    if compared:
        tabs = ", ".join(str(entry.get("tab")) for entry in compared)
        notes: Dict[str, int] = {}
        open_notes = model.get("open_parse_notes") or {}
        for key, value in (model.get("parse_notes") or {}).items():
            closed = int(value or 0) - int(open_notes.get(key) or 0)
            if closed > 0:
                notes[key] = closed
        noted = parse_note_lines(notes)
        unlisted = [entry for entry in compared if entry.get("list_state") == LIST_NONE]
        lines.append(
            f"{len(compared)} result file(s) were compared with the file the script wrote by the assessor, row "
            f"by row ({tabs})." + (" What the reader had noted:" if noted or unlisted else "")
        )
        if unlisted:
            lines.append(
                f"No list is held of the checks this benchmark's script writes, so the rows of {len(unlisted)} "
                "result file(s) could not be checked against one."
            )
        lines.extend(noted)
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
