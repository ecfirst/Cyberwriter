"""One upload path for the files behind a scoping option's card.

Each file a card accepts is described by an
:class:`~ghostwriter.rolodex.scoring.types.UploadSpec`. This module reads the
file to the columns the spec names, keeps the rows in
``Project.data_artifacts`` and records what was uploaded, by whom and when.
Working the rows into workbook values and a score happens on the rebuild
that follows (see :mod:`ghostwriter.rolodex.scoring.apply`).
"""

from __future__ import annotations

import codecs
import csv
import math
import re
import uuid
from datetime import date, datetime
from typing import Any, Dict, FrozenSet, Iterator, List, Mapping, MutableMapping, Optional, Sequence, Tuple

from django.conf import settings
from django.utils import timezone

from ghostwriter.rolodex.scoring.overrides import user_label
from ghostwriter.rolodex.scoring.types import CellRule, UploadSpec

# What the page is told about each uploaded file. The rows themselves are
# never sent to the page.
OPTION_UPLOAD_FILES_KEY = "option_upload_files"

# ---------------------------------------------------------------------------
# Limits
# ---------------------------------------------------------------------------
# An option upload is read inside the web request and its rows are kept in the
# project's ``data_artifacts``, so every size is bounded on the server. The
# files these limits are set against are small: a share inventory or an access
# report holds one row per share or host (thousands), the audit files tens of
# rows, a findings list one row per file per rule. Each limit can be changed
# with ``CA_OPTION_UPLOAD_LIMITS`` in the Django settings.

_DEFAULT_LIMITS: Dict[str, int] = {
    # One file.
    "MAX_UPLOAD_BYTES": 16 * 1024 * 1024,
    "MAX_UPLOAD_ROWS": 100000,
    "MAX_CELL_CHARS": 8000,
    "MAX_HEADER_CHARS": 65536,
    "MAX_COLUMNS": 500,
    "MAX_TEXT_CHARS": 200000,
    # One project: everything its option cards and its Active Directory
    # Attack Paths card hold, counted when a file is stored (a file that
    # replaces another is not counted twice).
    "MAX_PROJECT_ROWS": 400000,
    "MAX_PROJECT_CHARS": 48 * 1024 * 1024,
    "MAX_SCOPES_PER_UPLOAD": 50,
    # How many domains the Attack Paths card keeps files for.
    "MAX_ATTACK_PATH_DOMAINS": 50,
    # Files read by the older upload paths that share this parser. These
    # were not bounded before; the limits are set well above any export seen.
    "MAX_LEGACY_ROWS": 1000000,
    "MAX_LEGACY_BYTES": 64 * 1024 * 1024,
}


def _limit(name: str) -> int:
    configured = getattr(settings, "CA_OPTION_UPLOAD_LIMITS", None)
    if isinstance(configured, Mapping):
        value = configured.get(name)
        if isinstance(value, int) and not isinstance(value, bool) and value > 0:
            return value
    return _DEFAULT_LIMITS[name]


MAX_UPLOAD_BYTES = _limit("MAX_UPLOAD_BYTES")
MAX_UPLOAD_ROWS = _limit("MAX_UPLOAD_ROWS")
MAX_CELL_CHARS = _limit("MAX_CELL_CHARS")
MAX_HEADER_CHARS = _limit("MAX_HEADER_CHARS")
MAX_COLUMNS = _limit("MAX_COLUMNS")
MAX_TEXT_CHARS = _limit("MAX_TEXT_CHARS")
MAX_PROJECT_ROWS = _limit("MAX_PROJECT_ROWS")
MAX_PROJECT_CHARS = _limit("MAX_PROJECT_CHARS")
MAX_SCOPES_PER_UPLOAD = _limit("MAX_SCOPES_PER_UPLOAD")
MAX_ATTACK_PATH_DOMAINS = _limit("MAX_ATTACK_PATH_DOMAINS")
MAX_LEGACY_ROWS = _limit("MAX_LEGACY_ROWS")
MAX_LEGACY_BYTES = _limit("MAX_LEGACY_BYTES")
MAX_SCOPE_CHARS = 120
# A DNS name is at most 253 characters, each of its labels at most 63.
MAX_DOMAIN_CHARS = 253
# Where the Active Directory Attack Paths card keeps its files:
# data_artifacts["ad_attack_paths"][<domain>][<metric>] is a list of rows.
ATTACK_PATHS_ARTIFACT_KEY = "ad_attack_paths"
# How many cell problems a refusal names before it stops reading.
MAX_REPORTED_PROBLEMS = 5
# What one stored row costs beyond its text, for the project's budget.
_ROW_OVERHEAD_CHARS = 16

_CANDIDATE_DELIMITERS = ["\t", ",", ";", "|"]
_SCOPE_RE = re.compile(r"[^A-Za-z0-9 ._\-]")
_DOMAIN_LABEL_RE = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")
_COUNT_RE = re.compile(r"\d{1,15}")


class UploadError(ValueError):
    """The file cannot be accepted. The message is safe to show the analyst.

    It names lines and columns, never what a cell holds. ``status`` is the
    HTTP status the refusal is answered with: 413 when a size limit was
    passed, 400 otherwise.
    """

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def _too_large(message: str) -> UploadError:
    return UploadError(message, status=413)


def decode_upload_bytes(raw_bytes: bytes) -> Optional[str]:
    """Decode an uploaded text file: UTF-8 or UTF-16, with or without a byte order mark."""

    if raw_bytes.startswith(codecs.BOM_UTF8):
        return raw_bytes.decode("utf-8-sig", errors="replace")
    if raw_bytes.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return raw_bytes.decode("utf-16", errors="replace")
    for encoding in ("utf-8-sig", "utf-16", "utf-16le", "utf-16be"):
        try:
            return raw_bytes.decode(encoding)
        except UnicodeDecodeError:
            continue
    try:
        return raw_bytes.decode("utf-8", errors="replace")
    except Exception:  # pragma: no cover - defensive
        return None


_NOT_TEXT_MESSAGE = (
    "The file is not complete UTF-8 or UTF-16 text, so what it holds cannot be read reliably. "
    "Export it again and upload the new copy."
)


def decode_upload_text(raw_bytes: bytes) -> str:
    """Decode a file for an option card: UTF-8 or UTF-16, with or without a byte order mark.

    Stricter than :func:`decode_upload_bytes`, which the older upload paths
    keep. UTF-16 is read two bytes at a time, so a file cut short or with a
    byte missing turns everything after the damage into other characters,
    line ends included, and the rows there are lost without a trace. Such a
    file is refused. So is one that holds NUL characters once decoded: no
    export writes them, and taking them out would change what a cell says.

    A stray byte in a UTF-8 file cannot hide a row (the separators, quotes
    and line ends are single bytes that are never part of another
    character), so it is replaced and the file is read: a deciding cell
    that held it then fails its column's rule, and free text keeps a mark
    where it was.
    """

    try:
        if raw_bytes.startswith(codecs.BOM_UTF8):
            text = raw_bytes[len(codecs.BOM_UTF8) :].decode("utf-8", errors="replace")
        elif raw_bytes.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
            text = raw_bytes.decode("utf-16")
        elif b"\x00" in raw_bytes:
            # UTF-16 with no mark: plain text has its NUL bytes on one side
            # of each pair, which says which way round the pairs are.
            sample = raw_bytes[:4096]
            encoding = "utf-16-le" if sample[1::2].count(0) >= sample[0::2].count(0) else "utf-16-be"
            text = raw_bytes.decode(encoding)
        else:
            text = raw_bytes.decode("utf-8", errors="replace")
    except UnicodeDecodeError:
        raise UploadError(_NOT_TEXT_MESSAGE)
    if "\x00" in text:
        raise UploadError(_NOT_TEXT_MESSAGE)
    return text.lstrip("\ufeff")


def read_bounded(upload: Any, limit: Optional[int] = None) -> bytes:
    """Read at most ``limit`` bytes of ``upload``; a longer file is refused.

    The size the browser declared is not relied on: the read itself stops one
    byte past the limit.
    """

    limit = MAX_UPLOAD_BYTES if limit is None else limit
    megabytes = max(1, limit // (1024 * 1024))
    message = f"The file is too large. The limit is {megabytes} MB."
    size = getattr(upload, "size", None)
    if isinstance(size, int) and not isinstance(size, bool) and size > limit:
        raise _too_large(message)
    chunks: List[bytes] = []
    total = 0
    while total <= limit:
        chunk = upload.read(min(1024 * 1024, limit + 1 - total))
        if not chunk:
            break
        if isinstance(chunk, str):
            chunk = chunk.encode("utf-8")
        chunks.append(chunk)
        total += len(chunk)
    if total > limit:
        raise _too_large(message)
    return b"".join(chunks)


def _normalise_header(header: Any) -> str:
    return str(header or "").lstrip("\ufeff").lower().strip()


def _header_map(headers: Sequence[str]) -> Dict[str, str]:
    return {header.lower().strip(): header for header in headers}


def _iter_lines(content: str) -> Iterator[str]:
    """Yield the lines of ``content`` one at a time, without copying it."""

    start = 0
    length = len(content)
    while start < length:
        end = content.find("\n", start)
        if end == -1:
            yield content[start:]
            return
        yield content[start : end + 1]
        start = end + 1


class _LineFeed:
    """Hands a csv reader one line at a time and remembers the lines of the record being read.

    A quoted cell may run over several lines, so one record is not always
    one line. Knowing which lines a record took is what lets a record that
    has swallowed other rows be told from a cell that really holds several
    lines (see :func:`_swallowed_rows`).
    """

    def __init__(self, content: str):
        self._lines = _iter_lines(content)
        self.taken: List[str] = []
        self.read = 0

    def __iter__(self) -> "_LineFeed":
        return self

    def __next__(self) -> str:
        line = next(self._lines)
        self.taken.append(line)
        self.read += 1
        return line

    def begin(self) -> int:
        """Start a new record. Returns the number of the line it will start on."""

        self.taken = []
        return self.read + 1


def _swallowed_rows(
    lines: Sequence[str],
    delimiter: str,
    expected_cells: int,
    choice_columns: Sequence[Tuple[int, FrozenSet[str]]] = (),
) -> bool:
    """Say whether a record read from several lines has taken in other rows of the file.

    A quote that is opened and not closed where it should be makes the
    reader carry on to the next quote, however many lines away, and hand
    back everything in between as one cell. The record can still have the
    right number of cells, so nothing else notices that the rows in between
    are gone. Those rows are still there to see. A line inside the record
    is one of them when, taken alone, it reads as a row of the file: it has
    the file's column count, or it holds, in each column whose values come
    from a fixed list (``choice_columns``: position and allowed words), one
    of that column's words. Text that really belongs to one cell does
    neither.
    """

    for line in lines[1:]:
        if not line.strip():
            continue
        try:
            cells = next(csv.reader([line], delimiter=delimiter), [])
        except csv.Error:
            continue
        if len(cells) == expected_cells:
            return True
        if choice_columns and all(
            position < len(cells) and _norm(cells[position]) in allowed for position, allowed in choice_columns
        ):
            return True
    return False


def _choice_columns(
    spec: Optional[UploadSpec], columns: Sequence[Tuple[str, int]]
) -> List[Tuple[int, FrozenSet[str]]]:
    """Return ``(position, allowed words)`` for the columns of ``spec`` that must hold one of a list of words."""

    if spec is None:
        return []
    rules = {key.lower().strip(): rule for key, rule in dict(spec.cell_rules).items()}
    always_there = {header.lower().strip() for header in spec.required_headers}
    found: List[Tuple[int, FrozenSet[str]]] = []
    for label, position in columns:
        key = label.lower().strip()
        rule = rules.get(key)
        if key in always_there and rule is not None and rule.kind == "choice" and rule.choices:
            found.append((position, frozenset(_norm(choice) for choice in rule.choices) - {""}))
    return found


def _quoting_broken_message(start: int, end: int) -> str:
    where = f"line {start}" if end <= start else f"lines {start} to {end}"
    return (
        f"The quoting on {where} is broken: a quoted cell is not closed where it should be, or text "
        "follows its closing quote. Rows after it cannot be read reliably, so the file was not accepted."
    )


def _swallowed_rows_message(start: int, end: int) -> str:
    return (
        f"A quoted cell that opens on line {start} runs on to line {end} and takes in text that reads "
        "as further rows of the file. Its quoting is broken and those rows would be lost, so the file "
        "was not accepted."
    )


def _first_line(content: str) -> str:
    end = content.find("\n")
    line = content if end == -1 else content[: end + 1]
    if len(line) > MAX_HEADER_CHARS:
        raise _too_large("The file's first line is too long to be a header row.")
    return line


def _header_cells(line: str, delimiter: str) -> List[str]:
    try:
        return next(csv.reader([line], delimiter=delimiter), [])
    except csv.Error:
        return []


def _detect_delimiter(content: str, required_headers: Mapping[str, str]) -> str:
    """Return the delimiter under which the header row holds the most required columns."""

    header_line = _first_line(content)
    delimiter = ","
    best_match_count = -1
    for candidate in _CANDIDATE_DELIMITERS:
        found = {_normalise_header(cell) for cell in _header_cells(header_line, candidate)}
        match_count = sum(1 for key in required_headers if key in found)
        if match_count == len(required_headers):
            return candidate
        if match_count > best_match_count:
            best_match_count = match_count
            delimiter = candidate
    try:
        sniffed = csv.Sniffer().sniff(content[:2048], delimiters="".join(_CANDIDATE_DELIMITERS))
    except csv.Error:
        return delimiter
    found = {_normalise_header(cell) for cell in _header_cells(header_line, sniffed.delimiter)}
    if sum(1 for key in required_headers if key in found) > best_match_count:
        delimiter = sniffed.delimiter
    return delimiter


# ---------------------------------------------------------------------------
# Cell rules
# ---------------------------------------------------------------------------


def _norm(value: str) -> str:
    return "".join(value.split()).lower()


def _is_date(value: str) -> bool:
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    for parser in (datetime.fromisoformat, date.fromisoformat):
        try:
            parser(text)
            return True
        except ValueError:
            continue
    return False


def cell_allowed(rule: CellRule, value: str, choices: Optional[FrozenSet[str]] = None) -> bool:
    """Return ``True`` when ``value`` (already trimmed) is something ``rule`` lets a cell hold."""

    if value == "":
        return not rule.required
    if rule.kind == "choice":
        allowed = choices if choices is not None else frozenset(_norm(choice) for choice in rule.choices)
        return _norm(value) in allowed
    if rule.kind == "count":
        return bool(_COUNT_RE.fullmatch(value))
    if rule.kind == "number":
        try:
            number = float(value)
        except ValueError:
            return False
        return math.isfinite(number) and number >= 0
    if rule.kind == "date":
        return _is_date(value)
    return True


class _RowChecker:
    """Checks each kept cell of a row against the upload's limits and rules.

    Problems are collected by line and column name; what the cell holds is
    never repeated. Reading stops once enough have been found to tell the
    analyst what is wrong.
    """

    def __init__(self, spec: Optional[UploadSpec]):
        rules = dict(spec.cell_rules) if spec is not None else {}
        lookup = {key.lower().strip(): rule for key, rule in rules.items()}
        self.rules: Dict[str, CellRule] = {}
        self.choices: Dict[str, FrozenSet[str]] = {}
        if spec is not None:
            for header in tuple(spec.required_headers) + tuple(spec.optional_headers):
                rule = lookup.get(header.lower().strip())
                if rule is not None:
                    self.rules[header] = rule
                    self.choices[header] = frozenset(_norm(choice) for choice in rule.choices)
        self.free_text = (
            {header.lower().strip() for header in spec.free_text_headers} if spec is not None else set()
        )
        self.exact = (
            {header.lower().strip() for header in getattr(spec, "exact_headers", ())} if spec is not None else set()
        )
        self.problems: List[str] = []
        self.chars = 0

    def cell(self, label: str, value: str, line: int, *, apply_rules: bool = True) -> str:
        if label.lower().strip() not in self.exact:
            value = value.strip()
        if len(value) > MAX_CELL_CHARS:
            if label.lower().strip() in self.free_text:
                value = value[:MAX_CELL_CHARS]
            else:
                self._problem(f"line {line}: {label} is longer than {MAX_CELL_CHARS} characters")
                return ""
        rule = self.rules.get(label)
        if rule is not None and apply_rules and not cell_allowed(rule, value, self.choices.get(label)):
            if value == "":
                self._problem(f"line {line}: {label} is blank")
            else:
                self._problem(f"line {line}: {label} holds a value this file does not use")
        self.chars += len(label) + len(value)
        return value

    def row(self, spec: Optional[UploadSpec], row: Mapping[str, str], line: int, problems_before: int) -> None:
        """Hold a row whose cells passed their own rules to the upload's ``row_rule``."""

        rule = getattr(spec, "row_rule", None)
        if rule is None or len(self.problems) > problems_before:
            return
        problem = rule(row)
        if problem:
            self._problem(f"line {line}: {problem}")

    def _problem(self, text: str) -> None:
        self.problems.append(text)
        if len(self.problems) >= MAX_REPORTED_PROBLEMS:
            self.finish(more=True)

    def finish(self, more: bool = False) -> None:
        if not self.problems:
            return
        listed = "; ".join(self.problems)
        tail = " (reading stopped there)" if more else ""
        raise UploadError(f"The file was not accepted: {listed}{tail}. Nothing was changed.")


def _positions(header_row: Sequence[str], wanted: Mapping[str, str]) -> Dict[str, List[int]]:
    positions: Dict[str, List[int]] = {}
    for index, header in enumerate(header_row):
        key = _normalise_header(header)
        if key in wanted:
            positions.setdefault(key, []).append(index)
    return positions


def _read_delimited(
    content: str,
    required_headers: Mapping[str, str],
    optional_headers: Mapping[str, str],
    *,
    strict: bool,
    max_rows: int,
    spec: Optional[UploadSpec] = None,
) -> Tuple[List[Dict[str, str]], int]:
    """Read delimited text to rows holding only the named columns. Returns ``(rows, chars)``.

    The row limit is applied as the rows are read, so a file past the limit
    is refused without the rest being read. ``strict`` refuses a file that
    names a wanted column twice, has a row with more or fewer cells than
    the header, or has broken quoting: a quote that is never closed, text
    after a closing quote, or a quoted cell that has taken in other rows
    (see :func:`_swallowed_rows`). A quoted cell that really holds several
    lines is read. Without ``strict`` (the older upload paths, unchanged) a
    short row reads as blanks, the last of two same-named columns is used
    and quoting is read as leniently as it always was.
    """

    delimiter = _detect_delimiter(content, required_headers)
    feed = _LineFeed(content)
    # ``strict`` here is the csv module's own: without it a quote that is
    # never closed quietly swallows the rest of the file into one cell.
    reader = csv.reader(feed, delimiter=delimiter, strict=strict)
    try:
        header_row = next(reader)
    except StopIteration:
        header_row = []
    except csv.Error:
        raise UploadError("The file's header row could not be read.")
    if strict and len(feed.taken) > 1:
        raise UploadError(
            "The file's header row could not be read: a quoted column name is not closed on the first line."
        )
    if len(header_row) > MAX_COLUMNS:
        raise _too_large(f"The file has more than {MAX_COLUMNS} columns.")

    wanted: Dict[str, str] = dict(optional_headers)
    wanted.update(required_headers)
    positions = _positions(header_row, wanted)
    missing = [label for key, label in required_headers.items() if key not in positions]
    if missing:
        raise UploadError(f"Missing required headers: {', '.join(missing)}")
    if strict:
        repeated = [wanted[key] for key, found in positions.items() if len(found) > 1]
        if repeated:
            raise UploadError(
                f"The file names a column more than once: {', '.join(repeated)}. "
                "Each column may appear once, so that no value is read in place of another."
            )

    # Required columns first, then the optional ones present, as the spec
    # lists them. The older paths keep reading the last of two same-named
    # columns, as they always have.
    pick = 0 if strict else -1
    columns = [(label, positions[key][pick]) for key, label in required_headers.items()]
    columns += [
        (label, positions[key][pick])
        for key, label in optional_headers.items()
        if key in positions and key not in required_headers
    ]
    expected_cells = len(header_row)
    choice_columns = _choice_columns(spec, columns) if strict else []
    checker = _RowChecker(spec)
    rows: List[Dict[str, str]] = []
    while True:
        start = feed.begin()
        try:
            cells = next(reader)
        except StopIteration:
            break
        except csv.Error:
            if strict:
                raise UploadError(_quoting_broken_message(start, feed.read))
            raise UploadError(
                f"The file could not be read near line {reader.line_num}: "
                "a cell is too long or its quoting is broken."
            )
        if not cells or (strict and not any(cell.strip() for cell in cells)):
            continue
        line = reader.line_num
        if (
            strict
            and len(feed.taken) > 1
            and _swallowed_rows(feed.taken, delimiter, expected_cells, choice_columns)
        ):
            raise UploadError(_swallowed_rows_message(start, feed.read))
        if strict and len(cells) != expected_cells:
            raise UploadError(
                f"Line {line} has {len(cells)} cells where the header row has {expected_cells}. "
                "A row with missing or extra cells cannot be read reliably, so the file was not accepted."
            )
        if len(rows) >= max_rows:
            raise _too_large(f"The file has more than {max_rows} rows.")
        row: Dict[str, str] = {}
        problems_before = len(checker.problems)
        for label, position in columns:
            raw = cells[position] if position < len(cells) else ""
            row[label] = checker.cell(label, raw, line) if spec is not None else raw.strip()
        if spec is not None:
            checker.row(spec, row, line, problems_before)
        rows.append(row)
    checker.finish()
    return rows, checker.chars + len(rows) * _ROW_OVERHEAD_CHARS


def parse_delimited_text(
    content: str,
    required_headers: Mapping[str, str],
    optional_headers: Optional[Mapping[str, str]] = None,
    *,
    strict: bool = False,
) -> Tuple[Optional[List[Dict[str, str]]], Optional[str]]:
    """Read delimited text to rows holding only the named columns.

    ``required_headers`` and ``optional_headers`` map a lower-cased column
    name to the name the rows are keyed by. The delimiter (tab, comma,
    semicolon or pipe) is the one under which the most required columns are
    found. Returns ``(rows, None)`` or ``(None, error)``.

    ``strict`` is for the files added with the option cards: see
    :func:`_read_delimited`.
    """

    try:
        rows, _chars = _read_delimited(
            content,
            required_headers,
            optional_headers or {},
            strict=strict,
            max_rows=MAX_UPLOAD_ROWS if strict else MAX_LEGACY_ROWS,
        )
    except UploadError as exc:
        return None, str(exc)
    return rows, None


def _strip_banner_lines(content: str, prefixes: Sequence[str]) -> str:
    if not prefixes:
        return content
    position = 0
    length = len(content)
    while position < length:
        end = content.find("\n", position)
        end = length if end == -1 else end + 1
        stripped = content[position:end].strip()
        if stripped and not any(stripped.startswith(prefix) for prefix in prefixes):
            break
        position = end
    return content[position:]


def _quoting_sound(lines: Sequence[str], delimiter: str) -> bool:
    """Say whether the text of one record reads without a quoting error under the strict rules."""

    if not any('"' in line for line in lines):
        return True
    try:
        for _cells in csv.reader(lines, delimiter=delimiter, quotechar='"', strict=True):
            pass
    except csv.Error:
        return False
    return True


def parse_quoted_tsv(
    content: str, spec: UploadSpec
) -> Tuple[List[Dict[str, str]], int]:
    """Read a tab-separated file whose quoted cells may run over several lines.

    Returns the rows and the number that could not be read whole. A row that
    cannot be read whole keeps the cells that were read (its ID and status
    come first in these files) and is marked ``_unparsed``; its cells are
    not held to the column rules, because they may be cut short. The scorer
    must not read such a row as a clean result.

    The script that writes these files wraps its free text in quotes
    without doubling a quote inside it, so a row whose quoting does not
    read cleanly is expected now and then and is tolerated: it is kept and
    marked ``_unparsed`` whatever its width. What is not tolerated is a
    record that has taken in other rows of the file (see
    :func:`_swallowed_rows`): a quote left open reads on to the next quote,
    and the rows in between vanish into one cell. Where that has happened
    the rows cannot be recovered, and the file is refused.
    """

    rows, unparsed, _chars = _read_quoted_tsv(content, spec)
    return rows, unparsed


def _read_quoted_tsv(content: str, spec: UploadSpec) -> Tuple[List[Dict[str, str]], int, int]:
    required = _header_map(spec.required_headers)
    optional = _header_map(spec.optional_headers)
    _first_line(content)
    feed = _LineFeed(content)
    # Read leniently, so that a row with a stray quote keeps its ID and
    # status; each record's own text is then checked strictly below.
    reader = csv.reader(feed, delimiter="\t", quotechar='"', strict=False)
    try:
        header_row = next(reader)
    except StopIteration:
        raise UploadError("The file is empty.")
    except csv.Error:
        raise UploadError("The file's first line could not be read.")
    if len(feed.taken) > 1 or not _quoting_sound(feed.taken, "\t"):
        raise UploadError("The file's first line could not be read: the quoting of a column name is broken.")
    if len(header_row) > MAX_COLUMNS:
        raise _too_large(f"The file has more than {MAX_COLUMNS} columns.")
    wanted: Dict[str, str] = dict(optional)
    wanted.update(required)
    positions = _positions(header_row, wanted)
    missing = [label for key, label in required.items() if key not in positions]
    if missing:
        raise UploadError(f"Missing required headers: {', '.join(missing)}")
    repeated = [wanted[key] for key, found in positions.items() if len(found) > 1]
    if repeated:
        raise UploadError(
            f"The file names a column more than once: {', '.join(repeated)}. "
            "Each column may appear once, so that no value is read in place of another."
        )

    columns = [(label, positions[key][0]) for key, label in required.items()]
    columns += [(label, positions[key][0]) for key, label in optional.items() if key in positions]
    expected_cells = len(header_row)
    choice_columns = _choice_columns(spec, columns)
    checker = _RowChecker(spec)
    rows: List[Dict[str, str]] = []
    unparsed = 0
    while True:
        start = feed.begin()
        try:
            cells = next(reader)
        except StopIteration:
            break
        except csv.Error:
            if len(feed.taken) > 1:
                # The reader gave up part-way through several lines: the
                # rows on them cannot be recovered.
                raise UploadError(_quoting_broken_message(start, feed.read))
            unparsed += 1
            if unparsed > MAX_UPLOAD_ROWS:
                raise _too_large(f"The file has more than {MAX_UPLOAD_ROWS} rows.")
            continue
        if not cells or not any((cell or "").strip() for cell in cells):
            continue
        if len(rows) >= MAX_UPLOAD_ROWS:
            raise _too_large(f"The file has more than {MAX_UPLOAD_ROWS} rows.")
        if len(feed.taken) > 1 and _swallowed_rows(feed.taken, "\t", expected_cells, choice_columns):
            raise UploadError(_swallowed_rows_message(start, feed.read))
        # A row whose own text does not read cleanly is not judged by what
        # was read of it, even when it has the right number of cells.
        whole = len(cells) == expected_cells and _quoting_sound(feed.taken, "\t")
        row: Dict[str, str] = {}
        problems_before = len(checker.problems)
        for label, position in columns:
            raw = cells[position] if position < len(cells) else ""
            if whole:
                row[label] = checker.cell(label, raw, reader.line_num)
            else:
                # Cut short: keep what was read, bounded, and judge nothing by it.
                row[label] = raw.strip()[:MAX_CELL_CHARS]
                checker.chars += len(label) + len(row[label])
        if whole:
            checker.row(spec, row, reader.line_num, problems_before)
        if not whole:
            row["_unparsed"] = "1"
            unparsed += 1
        rows.append(row)
    checker.finish()
    return rows, unparsed, checker.chars + len(rows) * _ROW_OVERHEAD_CHARS


def read_upload(upload: Any, spec: UploadSpec) -> Dict[str, Any]:
    """Read ``upload`` as ``spec`` describes.

    Returns ``{"rows"|"text", "unparsed", "chars"}``; ``chars`` is what the
    file costs against the project's budget. Raises :class:`UploadError` for
    anything that cannot be accepted, and never anything else for a file
    that is merely malformed.
    """

    raw_bytes = read_bounded(upload)
    content = decode_upload_text(raw_bytes)
    del raw_bytes

    try:
        if spec.fmt == "text":
            if len(content) > MAX_TEXT_CHARS:
                raise _too_large(f"The file is longer than {MAX_TEXT_CHARS} characters.")
            return {"text": content, "unparsed": 0, "chars": len(content)}

        content = _strip_banner_lines(content, spec.skip_line_prefixes)
        if spec.fmt == "quoted-tsv":
            rows, unparsed, chars = _read_quoted_tsv(content, spec)
            return {"rows": rows, "unparsed": unparsed, "chars": chars}

        rows, chars = _read_delimited(
            content,
            _header_map(spec.required_headers),
            _header_map(spec.optional_headers),
            strict=True,
            max_rows=MAX_UPLOAD_ROWS,
            spec=spec,
        )
        return {"rows": rows, "unparsed": 0, "chars": chars}
    except csv.Error:
        # Every reader above turns its own csv errors into UploadError; this
        # is the last guard, so a malformed file is never a server error.
        raise UploadError("The file could not be read as delimited text.")


def clean_scope(value: Any) -> str:
    """Return a site, tenant or domain name safe to use as a storage key."""

    text = _SCOPE_RE.sub("", str(value or "")).strip()
    return text[:MAX_SCOPE_CHARS]


def _container(artifacts: MutableMapping[str, Any], spec: UploadSpec, create: bool) -> Tuple[Any, Any]:
    """Return ``(parent, key)`` such that ``parent[key]`` is where ``spec``'s rows live."""

    if spec.artifact_subkey is None:
        return artifacts, spec.artifact_key
    section = artifacts.get(spec.artifact_key)
    if not isinstance(section, dict):
        if not create:
            return None, None
        section = {}
    else:
        section = dict(section)
    artifacts[spec.artifact_key] = section
    return section, spec.artifact_subkey


def stored_upload(artifacts: Any, spec: UploadSpec, scope: Optional[str] = None) -> Any:
    """Return what is stored for ``spec``: rows, text, or (scoped, no ``scope``) a map of them."""

    if not isinstance(artifacts, Mapping):
        return None
    value = artifacts.get(spec.artifact_key)
    if spec.artifact_subkey is not None:
        value = value.get(spec.artifact_subkey) if isinstance(value, Mapping) else None
    if spec.scope:
        if not isinstance(value, Mapping):
            return {} if scope is None else None
        return value if scope is None else value.get(scope)
    return value


def upload_rows(artifacts: Any, spec: UploadSpec) -> List[Dict[str, Any]]:
    """Return every stored row for ``spec``; rows of a scoped file carry ``_scope``."""

    stored = stored_upload(artifacts, spec)
    if spec.scope:
        rows: List[Dict[str, Any]] = []
        if isinstance(stored, Mapping):
            for scope_value, scope_rows in stored.items():
                if not isinstance(scope_rows, list):
                    continue
                for row in scope_rows:
                    if isinstance(row, Mapping):
                        tagged = dict(row)
                        tagged["_scope"] = scope_value
                        rows.append(tagged)
        return rows
    return [row for row in stored if isinstance(row, Mapping)] if isinstance(stored, list) else []


def upload_present(artifacts: Any, spec: UploadSpec) -> bool:
    """Return ``True`` when a file has been uploaded for ``spec`` (even an empty one)."""

    stored = stored_upload(artifacts, spec)
    if spec.scope:
        return isinstance(stored, Mapping) and bool(stored)
    return stored is not None


def _files_entry(artifacts: MutableMapping[str, Any], option_id: str) -> Dict[str, Any]:
    files = artifacts.get(OPTION_UPLOAD_FILES_KEY)
    files = dict(files) if isinstance(files, dict) else {}
    entry = files.get(option_id)
    entry = dict(entry) if isinstance(entry, dict) else {}
    files[option_id] = entry
    artifacts[OPTION_UPLOAD_FILES_KEY] = files
    return entry


def _measure(value: Any) -> Tuple[int, int]:
    """Return ``(rows, chars)`` for a stored file: what it costs against the project's budget."""

    if isinstance(value, str):
        return 0, len(value)
    if not isinstance(value, list):
        return 0, 0
    chars = 0
    for row in value:
        if isinstance(row, Mapping):
            chars += _ROW_OVERHEAD_CHARS + sum(len(str(key)) + len(str(cell or "")) for key, cell in row.items())
    return len(value), chars


def _record_cost(
    meta: Any, artifacts: Mapping[str, Any], option_id: str, key: str, scope: Optional[str]
) -> Tuple[int, int]:
    """Return ``(rows, chars)`` of one stored file from its record.

    A record written before the budget existed has no ``chars``: the stored
    rows are measured instead.
    """

    if not isinstance(meta, Mapping):
        return 0, 0
    rows = meta.get("rows")
    chars = meta.get("chars")
    if isinstance(chars, int) and not isinstance(chars, bool):
        return (rows if isinstance(rows, int) and not isinstance(rows, bool) else 0), chars
    from ghostwriter.rolodex.scoring import registry  # pylint: disable=import-outside-toplevel

    definition = registry.definition_by_id(option_id)
    spec = registry.upload_spec(definition, key) if definition is not None else None
    if spec is None:
        return (rows if isinstance(rows, int) and not isinstance(rows, bool) else 0), 0
    return _measure(stored_upload(artifacts, spec, scope) if spec.scope else stored_upload(artifacts, spec))


def clean_domain_name(value: Any) -> str:
    """Return a domain name in the form its evidence is kept under, or ``""`` when it is not one.

    Lower-cased, with no trailing dot: a DNS name (labels of letters,
    digits, hyphens and underscores, 63 characters at most each, 253 in
    all) or a single label such as a NetBIOS name.
    """

    text = str(value or "").strip().rstrip(".").lower()
    if not text or len(text) > MAX_DOMAIN_CHARS:
        return ""
    if any(not _DOMAIN_LABEL_RE.fullmatch(label) for label in text.split(".")):
        return ""
    return text


def attack_paths_domain_key(artifacts: Any, domain: Any) -> str:
    """Return the key a domain's Attack Paths files are kept under, or ``""`` for a name that cannot be used.

    A domain the project already holds files for keeps its key, however it
    was written when the files were stored, so its files can always be
    replaced and removed. A new domain must be a valid name.
    """

    section = artifacts.get(ATTACK_PATHS_ARTIFACT_KEY) if isinstance(artifacts, Mapping) else None
    section = section if isinstance(section, Mapping) else {}
    typed = str(domain or "").strip().lower()
    if typed and typed in section:
        return typed
    return clean_domain_name(domain)


def attack_paths_totals(artifacts: Any, *, skip: Optional[Tuple[str, str]] = None) -> Tuple[int, int]:
    """Return ``(rows, chars)`` of every Active Directory Attack Paths file the project holds.

    Measured from the stored rows themselves, so files stored before the
    budget covered them count like any other. ``skip`` names one slot,
    ``(domain key, metric)``, to leave out: the file about to be replaced.
    """

    section = artifacts.get(ATTACK_PATHS_ARTIFACT_KEY) if isinstance(artifacts, Mapping) else None
    if not isinstance(section, Mapping):
        return 0, 0
    total_rows = 0
    total_chars = 0
    for domain_key, entry in section.items():
        if not isinstance(entry, Mapping):
            continue
        for key, value in entry.items():
            if skip == (domain_key, key):
                continue
            rows, chars = _measure(value)
            total_rows += rows
            total_chars += chars
    return total_rows, total_chars


def evidence_totals(
    artifacts: Any,
    *,
    skip: Optional[Tuple[str, str, Optional[str]]] = None,
    skip_attack_paths: Optional[Tuple[str, str]] = None,
) -> Tuple[int, int]:
    """Return ``(rows, chars)`` of the uploaded evidence the project holds.

    That is every option-card file and every Active Directory Attack Paths
    file. ``skip`` names one option-card slot, ``(option id, upload key,
    scope)``, to leave out, and ``skip_attack_paths`` one Attack Paths slot,
    ``(domain key, metric)``: the file about to be replaced.
    """

    total_rows, total_chars = attack_paths_totals(artifacts, skip=skip_attack_paths)
    files = artifacts.get(OPTION_UPLOAD_FILES_KEY) if isinstance(artifacts, Mapping) else None
    if not isinstance(files, Mapping):
        return total_rows, total_chars
    for option_id, entry in files.items():
        if not isinstance(entry, Mapping):
            continue
        for key, meta in entry.items():
            if not isinstance(meta, Mapping):
                continue
            # A scoped file's record is a map of scope name to record.
            scoped = bool(meta) and all(isinstance(record, Mapping) for record in meta.values())
            for scope, record in (meta.items() if scoped else [(None, meta)]):
                if skip == (option_id, key, scope):
                    continue
                rows, chars = _record_cost(record, artifacts, str(option_id), str(key), scope)
                total_rows += rows
                total_chars += chars
    return total_rows, total_chars


def check_budget(
    artifacts: Mapping[str, Any],
    option_id: str,
    spec: UploadSpec,
    parsed: Mapping[str, Any],
    scope: Optional[str] = None,
) -> None:
    """Refuse a file that would take the project past what its option cards may hold.

    Counted against what the project holds now, with the file being replaced
    left out, so a replacement is never counted twice.
    """

    if spec.scope:
        scoped = stored_upload(artifacts, spec)
        if isinstance(scoped, Mapping) and scope not in scoped and len(scoped) >= MAX_SCOPES_PER_UPLOAD:
            raise _too_large(
                f"This file is already held for {MAX_SCOPES_PER_UPLOAD} {spec.scope}s, the most a project keeps. "
                "Remove one before adding another."
            )
    # Measured here from what would be stored, the same way the files the
    # project already holds are measured, not taken from the parser's count.
    new_rows, new_chars = _measure(parsed.get("text") if spec.fmt == "text" else parsed.get("rows") or [])
    slot = (option_id, spec.key, scope if spec.scope else None)
    held_rows, held_chars = evidence_totals(artifacts, skip=slot)
    stored = stored_upload(artifacts, spec, scope) if spec.scope else stored_upload(artifacts, spec)
    old_rows, old_chars = _measure(stored)
    _check_project_total(held_rows, held_chars, new_rows, new_chars, old_rows, old_chars)


def _check_project_total(
    held_rows: int, held_chars: int, new_rows: int, new_chars: int, old_rows: int, old_chars: int
) -> None:
    """Refuse a file that would take the project's uploaded evidence past its budget.

    ``held`` is everything but the slot being written, ``new`` what would be
    stored there and ``old`` what is there now. A file that leaves the
    project holding no more than it does now is never refused: a project
    that is already over (it may hold files stored before they were
    counted) can always replace a file with a smaller one.
    """

    over = held_rows + new_rows > MAX_PROJECT_ROWS or held_chars + new_chars > MAX_PROJECT_CHARS
    if over and (new_rows > old_rows or new_chars > old_chars):
        megabytes = max(1, MAX_PROJECT_CHARS // (1024 * 1024))
        raise _too_large(
            "This file would take the project past the amount of uploaded evidence it may hold "
            f"({MAX_PROJECT_ROWS} rows or {megabytes} MB of text across its option cards and its Active "
            "Directory Attack Paths files). Remove a file that is no longer needed first."
        )


def check_attack_paths_budget(
    artifacts: Mapping[str, Any], domain_key: str, metric: str, rows: Sequence[Any]
) -> None:
    """Refuse an Attack Paths file that would take the project past what it may hold.

    Checked before anything is changed, against the same budget as the
    option cards' files. Also bounds how many domains the project keeps
    files for: a file that names no domain could otherwise be stored again
    under any number of names.
    """

    section = artifacts.get(ATTACK_PATHS_ARTIFACT_KEY) if isinstance(artifacts, Mapping) else None
    section = section if isinstance(section, Mapping) else {}
    if domain_key not in section and len(section) >= MAX_ATTACK_PATH_DOMAINS:
        raise _too_large(
            f"Attack Paths files are already held for {MAX_ATTACK_PATH_DOMAINS} domains, the most a project "
            "keeps. Remove a domain's files before adding another."
        )
    entry = section.get(domain_key)
    old_rows, old_chars = _measure(entry.get(metric) if isinstance(entry, Mapping) else None)
    new_rows, new_chars = _measure(list(rows))
    held_rows, held_chars = evidence_totals(artifacts, skip_attack_paths=(domain_key, metric))
    _check_project_total(held_rows, held_chars, new_rows, new_chars, old_rows, old_chars)


def store_upload(
    artifacts: MutableMapping[str, Any],
    option_id: str,
    spec: UploadSpec,
    parsed: Mapping[str, Any],
    *,
    file_name: str,
    scope: Optional[str] = None,
    user: Any = None,
) -> None:
    """Keep a parsed file in ``artifacts`` and record what was uploaded.

    Raises :class:`UploadError`, changing nothing, when the file would take
    the project past its budget. Each stored file gets a fresh ``upload_id``,
    so anything that attests to a file can tell when it was replaced.
    """

    check_budget(artifacts, option_id, spec, parsed, scope)
    value = parsed.get("text") if spec.fmt == "text" else list(parsed.get("rows") or [])
    parent, key = _container(artifacts, spec, create=True)
    if spec.scope:
        scoped = parent.get(key)
        scoped = dict(scoped) if isinstance(scoped, dict) else {}
        scoped[scope] = value
        parent[key] = scoped
    else:
        parent[key] = value

    _rows, chars = _measure(value)
    meta = {
        "file_name": str(file_name or "")[:255],
        "rows": None if spec.fmt == "text" else len(value),
        "chars": chars,
        "unparsed": int(parsed.get("unparsed") or 0),
        "uploaded_by": user_label(user) or None,
        "uploaded_at": timezone.now().isoformat(timespec="seconds"),
        "upload_id": uuid.uuid4().hex,
    }
    entry = _files_entry(artifacts, option_id)
    if spec.scope:
        scoped_meta = entry.get(spec.key)
        scoped_meta = dict(scoped_meta) if isinstance(scoped_meta, dict) else {}
        scoped_meta[scope] = meta
        entry[spec.key] = scoped_meta
    else:
        entry[spec.key] = meta


def remove_upload(
    artifacts: MutableMapping[str, Any],
    option_id: str,
    spec: UploadSpec,
    *,
    scope: Optional[str] = None,
) -> bool:
    """Drop a stored file. Returns ``False`` when there was nothing to drop."""

    removed = False
    parent, key = _container(artifacts, spec, create=False)
    if parent is not None and key in parent:
        if spec.scope and scope is not None:
            scoped = parent.get(key)
            if isinstance(scoped, dict) and scope in scoped:
                scoped = dict(scoped)
                scoped.pop(scope, None)
                removed = True
                if scoped:
                    parent[key] = scoped
                else:
                    parent.pop(key, None)
        else:
            parent.pop(key, None)
            removed = True
        if spec.artifact_subkey is not None and not parent:
            artifacts.pop(spec.artifact_key, None)

    files = artifacts.get(OPTION_UPLOAD_FILES_KEY)
    if isinstance(files, dict) and isinstance(files.get(option_id), dict):
        files = dict(files)
        entry = dict(files[option_id])
        if spec.scope and scope is not None and isinstance(entry.get(spec.key), dict):
            scoped_meta = dict(entry[spec.key])
            removed = scoped_meta.pop(scope, None) is not None or removed
            if scoped_meta:
                entry[spec.key] = scoped_meta
            else:
                entry.pop(spec.key, None)
        else:
            removed = entry.pop(spec.key, None) is not None or removed
        if entry:
            files[option_id] = entry
        else:
            files.pop(option_id, None)
        if files:
            artifacts[OPTION_UPLOAD_FILES_KEY] = files
        else:
            artifacts.pop(OPTION_UPLOAD_FILES_KEY, None)
    return removed
