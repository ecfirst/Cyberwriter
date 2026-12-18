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
import io
import re
from typing import Any, Dict, List, Mapping, MutableMapping, Optional, Sequence, Tuple

from django.utils import timezone

from ghostwriter.rolodex.scoring.overrides import user_label
from ghostwriter.rolodex.scoring.types import UploadSpec

# What the page is told about each uploaded file. The rows themselves are
# never sent to the page.
OPTION_UPLOAD_FILES_KEY = "option_upload_files"

MAX_UPLOAD_BYTES = 64 * 1024 * 1024
MAX_UPLOAD_ROWS = 250000
MAX_CELL_CHARS = 8000
MAX_TEXT_CHARS = 200000
MAX_SCOPE_CHARS = 120

_CANDIDATE_DELIMITERS = ["\t", ",", ";", "|"]
_SCOPE_RE = re.compile(r"[^A-Za-z0-9 ._\-]")


class UploadError(ValueError):
    """The file cannot be accepted. The message is safe to show the analyst."""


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


def _header_lookup(fieldnames: Optional[Sequence[str]]) -> Dict[str, str]:
    return {(header or "").lower().strip(): header for header in (fieldnames or [])}


def parse_delimited_text(
    content: str,
    required_headers: Mapping[str, str],
    optional_headers: Optional[Mapping[str, str]] = None,
) -> Tuple[Optional[List[Dict[str, str]]], Optional[str]]:
    """Read delimited text to rows holding only the named columns.

    ``required_headers`` and ``optional_headers`` map a lower-cased column
    name to the name the rows are keyed by. The delimiter (tab, comma,
    semicolon or pipe) is the one under which the most required columns are
    found. Returns ``(rows, None)`` or ``(None, error)``.
    """

    optional_headers = optional_headers or {}
    sample = content[:2048]
    delimiter = ","
    best_match_count = -1

    for candidate in _CANDIDATE_DELIMITERS:
        reader = csv.DictReader(io.StringIO(content), delimiter=candidate)
        header_lookup = _header_lookup(reader.fieldnames)
        match_count = sum(1 for key in required_headers if key in header_lookup)
        if match_count == len(required_headers):
            delimiter = candidate
            best_match_count = match_count
            break
        if match_count > best_match_count:
            best_match_count = match_count
            delimiter = candidate

    try:
        sniffed = csv.Sniffer().sniff(sample, delimiters="".join(_CANDIDATE_DELIMITERS))
        reader = csv.DictReader(io.StringIO(content), delimiter=sniffed.delimiter)
        sniff_header_lookup = _header_lookup(reader.fieldnames)
        sniff_match_count = sum(1 for key in required_headers if key in sniff_header_lookup)
        if sniff_match_count > best_match_count:
            delimiter = sniffed.delimiter
    except csv.Error:
        pass

    reader = csv.DictReader(io.StringIO(content), delimiter=delimiter)
    header_lookup = _header_lookup(reader.fieldnames)
    missing_headers = [label for key, label in required_headers.items() if key not in header_lookup]
    if missing_headers:
        return None, f"Missing required headers: {', '.join(missing_headers)}"

    rows: List[Dict[str, str]] = []
    for row in reader:
        normalized_row: Dict[str, str] = {}
        for key, label in required_headers.items():
            source_header = header_lookup.get(key) or label
            normalized_row[label] = (row.get(source_header) or "").strip()
        for key, label in optional_headers.items():
            source_header = header_lookup.get(key)
            if source_header is not None:
                normalized_row[label] = (row.get(source_header) or "").strip()
        rows.append(normalized_row)

    return rows, None


def _header_map(headers: Sequence[str]) -> Dict[str, str]:
    return {header.lower().strip(): header for header in headers}


def _strip_banner_lines(content: str, prefixes: Sequence[str]) -> str:
    if not prefixes:
        return content
    lines = content.splitlines(keepends=True)
    index = 0
    while index < len(lines):
        stripped = lines[index].strip()
        if stripped and not any(stripped.startswith(prefix) for prefix in prefixes):
            break
        index += 1
    return "".join(lines[index:])


def parse_quoted_tsv(
    content: str, spec: UploadSpec
) -> Tuple[List[Dict[str, str]], int]:
    """Read a tab-separated file whose quoted cells may run over several lines.

    Returns the rows and the number that could not be read whole. A row that
    cannot be read whole keeps the cells that were read (its ID and status
    come first in these files) and is marked ``_unparsed``.
    """

    required = _header_map(spec.required_headers)
    optional = _header_map(spec.optional_headers)
    reader = csv.reader(io.StringIO(content), delimiter="\t", quotechar='"', strict=False)
    try:
        header_row = next(reader)
    except StopIteration:
        raise UploadError("The file is empty.")
    except csv.Error:
        raise UploadError("The file's first line could not be read.")
    positions: Dict[str, int] = {}
    for index, header in enumerate(header_row):
        positions.setdefault((header or "").lower().strip().lstrip("\ufeff"), index)
    missing = [label for key, label in required.items() if key not in positions]
    if missing:
        raise UploadError(f"Missing required headers: {', '.join(missing)}")

    wanted = dict(required)
    wanted.update({key: label for key, label in optional.items() if key in positions})
    expected_cells = len(header_row)
    rows: List[Dict[str, str]] = []
    unparsed = 0
    while True:
        try:
            cells = next(reader)
        except StopIteration:
            break
        except csv.Error:
            unparsed += 1
            continue
        if not cells or not any((cell or "").strip() for cell in cells):
            continue
        row: Dict[str, str] = {}
        for key, label in wanted.items():
            position = positions[key]
            row[label] = (cells[position] if position < len(cells) else "").strip()[:MAX_CELL_CHARS]
        if len(cells) != expected_cells:
            row["_unparsed"] = "1"
            unparsed += 1
        rows.append(row)
        if len(rows) > MAX_UPLOAD_ROWS:
            raise UploadError(f"The file has more than {MAX_UPLOAD_ROWS} rows.")
    return rows, unparsed


def read_upload(upload: Any, spec: UploadSpec) -> Dict[str, Any]:
    """Read ``upload`` as ``spec`` describes. Returns ``{"rows"|"text", "unparsed"}``."""

    size = getattr(upload, "size", None)
    if isinstance(size, int) and size > MAX_UPLOAD_BYTES:
        raise UploadError("The file is too large.")
    raw_bytes = upload.read()
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise UploadError("The file is too large.")
    content = decode_upload_bytes(raw_bytes)
    if content is None:
        raise UploadError("Unable to read the uploaded file.")
    content = content.replace("\x00", "")

    if spec.fmt == "text":
        return {"text": content[:MAX_TEXT_CHARS], "unparsed": 0}

    content = _strip_banner_lines(content, spec.skip_line_prefixes)
    if spec.fmt == "quoted-tsv":
        rows, unparsed = parse_quoted_tsv(content, spec)
        return {"rows": rows, "unparsed": unparsed}

    rows, error = parse_delimited_text(
        content, _header_map(spec.required_headers), _header_map(spec.optional_headers)
    )
    if error:
        raise UploadError(error)
    rows = rows or []
    if len(rows) > MAX_UPLOAD_ROWS:
        raise UploadError(f"The file has more than {MAX_UPLOAD_ROWS} rows.")
    for row in rows:
        for key, value in row.items():
            if len(value) > MAX_CELL_CHARS:
                row[key] = value[:MAX_CELL_CHARS]
    return {"rows": rows, "unparsed": 0}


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
    """Keep a parsed file in ``artifacts`` and record what was uploaded."""

    value = parsed.get("text") if spec.fmt == "text" else list(parsed.get("rows") or [])
    parent, key = _container(artifacts, spec, create=True)
    if spec.scope:
        scoped = parent.get(key)
        scoped = dict(scoped) if isinstance(scoped, dict) else {}
        scoped[scope] = value
        parent[key] = scoped
    else:
        parent[key] = value

    meta = {
        "file_name": str(file_name or "")[:255],
        "rows": None if spec.fmt == "text" else len(value),
        "unparsed": int(parsed.get("unparsed") or 0),
        "uploaded_by": user_label(user) or None,
        "uploaded_at": timezone.now().isoformat(timespec="seconds"),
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
