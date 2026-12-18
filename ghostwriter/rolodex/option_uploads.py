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
    # One project: everything its option cards hold, counted when a file is
    # stored (a file that replaces another is not counted twice).
    "MAX_PROJECT_ROWS": 400000,
    "MAX_PROJECT_CHARS": 48 * 1024 * 1024,
    "MAX_SCOPES_PER_UPLOAD": 50,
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
MAX_LEGACY_ROWS = _limit("MAX_LEGACY_ROWS")
MAX_LEGACY_BYTES = _limit("MAX_LEGACY_BYTES")
MAX_SCOPE_CHARS = 120
# How many cell problems a refusal names before it stops reading.
MAX_REPORTED_PROBLEMS = 5
# What one stored row costs beyond its text, for the project's budget.
_ROW_OVERHEAD_CHARS = 16

_CANDIDATE_DELIMITERS = ["\t", ",", ";", "|"]
_SCOPE_RE = re.compile(r"[^A-Za-z0-9 ._\-]")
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
        self.problems: List[str] = []
        self.chars = 0

    def cell(self, label: str, value: str, line: int, *, apply_rules: bool = True) -> str:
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
    names a wanted column twice or has a row with more or fewer cells than
    the header; without it (the older upload paths) a short row reads as
    blanks and the first of two same-named columns is used.
    """

    delimiter = _detect_delimiter(content, required_headers)
    reader = csv.reader(_iter_lines(content), delimiter=delimiter)
    try:
        header_row = next(reader)
    except StopIteration:
        header_row = []
    except csv.Error:
        raise UploadError("The file's header row could not be read.")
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
    checker = _RowChecker(spec)
    rows: List[Dict[str, str]] = []
    while True:
        try:
            cells = next(reader)
        except StopIteration:
            break
        except csv.Error:
            raise UploadError(
                f"The file could not be read near line {reader.line_num}: "
                "a cell is too long or its quoting is broken."
            )
        if not cells or (strict and not any(cell.strip() for cell in cells)):
            continue
        line = reader.line_num
        if strict and len(cells) != expected_cells:
            raise UploadError(
                f"Line {line} has {len(cells)} cells where the header row has {expected_cells}. "
                "A row with missing or extra cells cannot be read reliably, so the file was not accepted."
            )
        if len(rows) >= max_rows:
            raise _too_large(f"The file has more than {max_rows} rows.")
        row: Dict[str, str] = {}
        for label, position in columns:
            raw = cells[position] if position < len(cells) else ""
            row[label] = checker.cell(label, raw, line) if spec is not None else raw.strip()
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


def parse_quoted_tsv(
    content: str, spec: UploadSpec
) -> Tuple[List[Dict[str, str]], int]:
    """Read a tab-separated file whose quoted cells may run over several lines.

    Returns the rows and the number that could not be read whole. A row that
    cannot be read whole keeps the cells that were read (its ID and status
    come first in these files) and is marked ``_unparsed``; its cells are
    not held to the column rules, because they may be cut short. The scorer
    must not read such a row as a clean result.
    """

    rows, unparsed, _chars = _read_quoted_tsv(content, spec)
    return rows, unparsed


def _read_quoted_tsv(content: str, spec: UploadSpec) -> Tuple[List[Dict[str, str]], int, int]:
    required = _header_map(spec.required_headers)
    optional = _header_map(spec.optional_headers)
    _first_line(content)
    reader = csv.reader(_iter_lines(content), delimiter="\t", quotechar='"', strict=False)
    try:
        header_row = next(reader)
    except StopIteration:
        raise UploadError("The file is empty.")
    except csv.Error:
        raise UploadError("The file's first line could not be read.")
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
    checker = _RowChecker(spec)
    rows: List[Dict[str, str]] = []
    unparsed = 0
    while True:
        try:
            cells = next(reader)
        except StopIteration:
            break
        except csv.Error:
            unparsed += 1
            if unparsed > MAX_UPLOAD_ROWS:
                raise _too_large(f"The file has more than {MAX_UPLOAD_ROWS} rows.")
            continue
        if not cells or not any((cell or "").strip() for cell in cells):
            continue
        if len(rows) >= MAX_UPLOAD_ROWS:
            raise _too_large(f"The file has more than {MAX_UPLOAD_ROWS} rows.")
        whole = len(cells) == expected_cells
        row: Dict[str, str] = {}
        for label, position in columns:
            raw = cells[position] if position < len(cells) else ""
            if whole:
                row[label] = checker.cell(label, raw, reader.line_num)
            else:
                # Cut short: keep what was read, bounded, and judge nothing by it.
                row[label] = raw.strip()[:MAX_CELL_CHARS]
                checker.chars += len(label) + len(row[label])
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
    content = decode_upload_bytes(raw_bytes)
    del raw_bytes
    if content is None:
        raise UploadError("Unable to read the uploaded file.")
    if "\x00" in content:
        content = content.replace("\x00", "")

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


def evidence_totals(
    artifacts: Any, *, skip: Optional[Tuple[str, str, Optional[str]]] = None
) -> Tuple[int, int]:
    """Return ``(rows, chars)`` of every option-card file the project holds.

    ``skip`` names one slot, ``(option id, upload key, scope)``, to leave
    out: the file about to be replaced.
    """

    files = artifacts.get(OPTION_UPLOAD_FILES_KEY) if isinstance(artifacts, Mapping) else None
    if not isinstance(files, Mapping):
        return 0, 0
    total_rows = 0
    total_chars = 0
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
    held_rows, held_chars = evidence_totals(artifacts, skip=(option_id, spec.key, scope if spec.scope else None))
    if held_rows + new_rows > MAX_PROJECT_ROWS or held_chars + new_chars > MAX_PROJECT_CHARS:
        raise _too_large(
            "This file would take the project past the amount of uploaded evidence it may hold "
            f"({MAX_PROJECT_ROWS} rows across all option cards). Remove a file that is no longer needed first."
        )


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
