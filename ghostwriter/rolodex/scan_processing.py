"""Ephemeral "Scan Processing" workspace.

Runs the same Nexpose XML and Burp XML processing a project workbook does, but without
a project: results live in the Django cache (Redis in production and local dev) under a
per-browser-session token with a TTL, and nothing is written to the database. The only
disk write is the raw XML upload parked on the shared media volume while the Django-Q
worker parses it (see ``process_scan_processing_upload`` in ``rolodex/tasks.py``), which
the worker deletes when it finishes.

Concurrency model (every step uses ``cache.add``/``get``/``set``/``delete`` only, which
are atomic on both the Redis and the local-memory backend):

* A slot (one scanner in one workspace) has a *lock* key taken with ``cache.add``. Its
  value names the job that owns it, and it expires on its own if a worker dies.
* A slot has a *pointer* key naming the one job whose output the slot shows. Only the
  lock holder changes the pointer.
* Each job writes its result, workbook, and error under keys that contain its own job
  id, so two jobs can never overwrite each other and a result can never be served with
  another job's workbook. A job that finds it is no longer the pointer's job (the
  workspace was cleared, the slot was removed, or a newer job took over) deletes what
  it wrote.
* Admission slots (per user and global) are numbered ``cache.add`` keys with a TTL.

Everything here reuses the pure parser/metric builders in ``data_parsers`` and the
workbook derivation in ``workbook_metrics``; nothing in ``build_project_artifacts`` or
``Project.rebuild_data_artifacts`` is touched.
"""

from __future__ import annotations

# Standard Libraries
import base64
import copy
import datetime
import logging
import os
import secrets
import uuid
from typing import Any, Dict, List, Mapping, Optional, Tuple

# Django Imports
from django.conf import settings
from django.core.cache import cache
from django.core.files.storage import default_storage
from django.utils import timezone

# Ghostwriter Libraries
from ghostwriter.rolodex.data_parsers import (
    ElementTree,
    _build_nexpose_metrics_payload,
    _build_web_metrics_payload,
    load_vulnerability_matrix,
    load_web_issue_matrix,
    parse_burp_xml_report,
    parse_nexpose_xml_report,
)
from ghostwriter.rolodex.workbook_defaults import WORKBOOK_DEFAULTS
from ghostwriter.rolodex.workbook_metrics import (
    derive_nexpose_workbook_section,
    derive_web_workbook_section,
    safe_int,
)

logger = logging.getLogger(__name__)

SCAN_PROCESSING_TTL = 60 * 60 * 24
SESSION_TOKEN_KEY = "scan_processing_token"
CACHE_PREFIX = "scan_processing"

SLOT_NEXPOSE = "nexpose"
SLOT_WEB = "web"
SLOTS = (SLOT_NEXPOSE, SLOT_WEB)

UPLOAD_FIELD_NEXPOSE = "nexpose_xml"
UPLOAD_FIELD_BURP = "burp_xml"
UPLOAD_FIELD_SLOTS = {UPLOAD_FIELD_NEXPOSE: SLOT_NEXPOSE, UPLOAD_FIELD_BURP: SLOT_WEB}
SLOT_UPLOAD_FIELDS = {slot: field for field, slot in UPLOAD_FIELD_SLOTS.items()}

# Mirrors the project's data_artifacts keys so ``summarize_nexpose_matrix_gaps`` and
# ``summarize_web_issue_matrix_gaps`` (data_parsers.py) work on the assembled view.
NEXPOSE_ARTIFACT_KEY = "external_nexpose_findings"
NEXPOSE_METRICS_KEY = "external_nexpose_metrics"
NEXPOSE_FILE_NAME_KEY = "external_nexpose_file_name"
WEB_METRICS_KEY = "web_metrics"
WEB_FILE_NAME_KEY = "burp_xml_file_name"

NEXPOSE_DEFAULT_XLSX_FILENAME = "nexpose_data.xlsx"
WEB_DEFAULT_XLSX_FILENAME = "burp_data.xlsx"

TEMP_UPLOAD_DIR = "scan_processing"
STALE_UPLOAD_MAX_AGE = datetime.timedelta(hours=6)

# Root element each supported export must have. The file extension alone is not trusted.
EXPECTED_XML_ROOTS = {UPLOAD_FIELD_NEXPOSE: "NexposeReport", UPLOAD_FIELD_BURP: "issues"}
UPLOAD_FIELD_LABELS = {UPLOAD_FIELD_NEXPOSE: "Nexpose XML", UPLOAD_FIELD_BURP: "Burp XML"}

# Allowance for multipart framing when a request is refused on Content-Length alone.
_REQUEST_OVERHEAD_BYTES = 64 * 1024
# Lifetime of the short lock a "remove" request holds while it deletes a slot.
_REMOVE_LOCK_TTL = 30
# Extra lifetime for locks and admission slots beyond the queue and run time limits, so
# a worker that is killed at its time limit has always lost them before they expire.
_LOCK_GRACE_SECONDS = 300

INTERRUPTED_MESSAGE = (
    "Processing of {filename} did not finish, or its results are no longer available. "
    "Upload the file again."
)


class InvalidScanXML(ValueError):
    """The upload is not a well-formed XML export of the expected scanner."""


# ---------------------------------------------------------------------------
# Limits (settings, with conservative fallbacks)
# ---------------------------------------------------------------------------


def _positive_setting(name: str, default: int) -> int:
    try:
        value = int(getattr(settings, name, default))
    except (TypeError, ValueError):
        return default
    return value if value > 0 else default


def max_upload_bytes(upload_field: str) -> int:
    """Return the largest accepted file size, in bytes, for ``upload_field``."""
    if upload_field == UPLOAD_FIELD_NEXPOSE:
        return _positive_setting("SCAN_PROCESSING_NEXPOSE_MAX_UPLOAD_BYTES", 200 * 1024 * 1024)
    return _positive_setting("SCAN_PROCESSING_BURP_MAX_UPLOAD_BYTES", 100 * 1024 * 1024)


def max_request_bytes() -> int:
    """Largest request body any Scan Processing upload could legitimately have."""
    return max(max_upload_bytes(field) for field in UPLOAD_FIELD_SLOTS) + _REQUEST_OVERHEAD_BYTES


def job_timeout() -> int:
    """Seconds a worker may spend on one upload before Django-Q stops it."""
    return _positive_setting("SCAN_PROCESSING_JOB_TIMEOUT", 60 * 60)


def queue_timeout() -> int:
    """Seconds an upload may wait in the queue before a worker refuses to start it."""
    return _positive_setting("SCAN_PROCESSING_QUEUE_TIMEOUT", 15 * 60)


def job_lock_ttl() -> int:
    return queue_timeout() + job_timeout() + _LOCK_GRACE_SECONDS


def max_jobs_per_user() -> int:
    return _positive_setting("SCAN_PROCESSING_MAX_ACTIVE_JOBS_PER_USER", 2)


def max_jobs_global() -> int:
    return _positive_setting("SCAN_PROCESSING_MAX_ACTIVE_JOBS_GLOBAL", 4)


def format_bytes(size: int) -> str:
    megabytes = size / (1024 * 1024)
    return f"{megabytes:.0f} MB" if megabytes >= 1 else f"{max(size // 1024, 1)} KB"

# Copy of ``_DROP_DUPLICATE_ISSUE_LISTS`` in Project.rebuild_data_artifacts (models.py):
# the per-finding lists duplicate ``unique_issues`` and only bloat storage.
_TRIMMED_METRICS_KEYS = (
    "all_issues",
    "high_issues",
    "med_issues",
    "low_issues",
    "majority_unique",
    "majority_subset",
)

_NEXPOSE_MISSING_COLUMNS = (
    "Vulnerability",
    "Action Required",
    "Remediation Impact",
    "Vulnerability Threat",
    "Category",
    "CVE",
)


# ---------------------------------------------------------------------------
# Cache keys and session token
# ---------------------------------------------------------------------------


def _meta_key(token: str) -> str:
    return f"{CACHE_PREFIX}:{token}"


def _pointer_key(token: str, slot: str) -> str:
    return f"{CACHE_PREFIX}:{token}:{slot}:current"


def _lock_key(token: str, slot: str) -> str:
    return f"{CACHE_PREFIX}:{token}:{slot}:processing"


def _result_key(token: str, slot: str, job_id: str) -> str:
    return f"{CACHE_PREFIX}:{token}:{slot}:job:{job_id}"


def _xlsx_key(token: str, slot: str, job_id: str) -> str:
    return f"{CACHE_PREFIX}:{token}:{slot}:job:{job_id}:xlsx"


def _error_key(token: str, slot: str, job_id: str) -> str:
    return f"{CACHE_PREFIX}:{token}:{slot}:job:{job_id}:error"


def _user_admission_key(user_id: Any, index: int) -> str:
    return f"{CACHE_PREFIX}:admission:user:{user_id}:{index}"


def _global_admission_key(index: int) -> str:
    return f"{CACHE_PREFIX}:admission:global:{index}"


def new_token(request) -> str:
    """Create a fresh workspace token for ``request.user`` and store it in the session."""
    token = secrets.token_urlsafe(24)
    cache.set(
        _meta_key(token),
        {
            "owner_id": request.user.pk,
            "owner_username": request.user.get_username(),
            "created_at": timezone.now().isoformat(),
        },
        SCAN_PROCESSING_TTL,
    )
    request.session[SESSION_TOKEN_KEY] = token
    return token


def get_or_create_token(request) -> str:
    """Return the caller's workspace token, rotating it when it is missing or foreign."""
    token = request.session.get(SESSION_TOKEN_KEY)
    if token:
        meta = cache.get(_meta_key(token))
        if isinstance(meta, dict) and meta.get("owner_id") == request.user.pk:
            return token
    return new_token(request)


def clear_workspace(request) -> str:
    """Delete every cached value for the current workspace and start a new one."""
    old_token = request.session.get(SESSION_TOKEN_KEY)
    if old_token:
        delete_all(old_token)
    return new_token(request)


def workspace_exists(token: str) -> bool:
    return isinstance(cache.get(_meta_key(token)), dict)


def touch_meta(token: str) -> None:
    """Extend the workspace TTL so the meta record outlives its slot results."""
    cache.touch(_meta_key(token), SCAN_PROCESSING_TTL)


# ---------------------------------------------------------------------------
# Admission control (per user and global)
# ---------------------------------------------------------------------------


def _take_numbered_slot(keys: List[str], job_id: str, ttl: int) -> Optional[str]:
    for key in keys:
        if cache.add(key, job_id, ttl):
            return key
    return None


def _release_owned(key: str, job_id: str) -> None:
    """Delete ``key`` only while it still belongs to ``job_id``."""
    if cache.get(key) == job_id:
        cache.delete(key)


def acquire_admission(user_id: Any, job_id: str) -> Tuple[Optional[List[str]], str]:
    """Reserve one per-user and one global processing slot for ``job_id``.

    Returns ``(keys, "")`` on success, or ``(None, reason)`` where ``reason`` is
    ``"user"`` or ``"global"``. Each slot is a numbered key taken with ``cache.add``
    (atomic), keyed by account rather than session, and expires by itself if the job
    never releases it. A cache that is down makes every ``add`` fail, so this fails
    closed.
    """
    ttl = job_lock_ttl()
    user_key = _take_numbered_slot(
        [_user_admission_key(user_id, index) for index in range(max_jobs_per_user())], job_id, ttl
    )
    if user_key is None:
        return None, "user"
    global_key = _take_numbered_slot(
        [_global_admission_key(index) for index in range(max_jobs_global())], job_id, ttl
    )
    if global_key is None:
        _release_owned(user_key, job_id)
        return None, "global"
    return [user_key, global_key], ""


def release_admission(keys: Optional[List[str]], job_id: str) -> None:
    for key in keys or []:
        _release_owned(key, job_id)


# ---------------------------------------------------------------------------
# Slot lock, job generations, and results
# ---------------------------------------------------------------------------


def new_job_id() -> str:
    return uuid.uuid4().hex


def acquire_slot(token: str, slot: str, job_id: str, *, filename: str) -> bool:
    """Atomically take the slot's processing lock for ``job_id``.

    Returns ``False`` when another job (or a remove request) holds it.
    """
    marker = {
        "kind": "job",
        "job_id": job_id,
        "filename": filename,
        "started": timezone.now().isoformat(),
    }
    return bool(cache.add(_lock_key(token, slot), marker, job_lock_ttl()))


def release_slot(token: str, slot: str, job_id: str) -> None:
    """Release the slot lock if ``job_id`` still owns it (never a newer job's lock)."""
    marker = cache.get(_lock_key(token, slot))
    if isinstance(marker, dict) and marker.get("job_id") == job_id:
        cache.delete(_lock_key(token, slot))


def _current_job_id(token: str, slot: str) -> Optional[str]:
    pointer = cache.get(_pointer_key(token, slot))
    if isinstance(pointer, dict) and pointer.get("job_id"):
        return str(pointer["job_id"])
    return None


def _delete_job_data(token: str, slot: str, job_id: Optional[str]) -> None:
    if not job_id:
        return
    cache.delete_many(
        [
            _result_key(token, slot, job_id),
            _xlsx_key(token, slot, job_id),
            _error_key(token, slot, job_id),
        ]
    )


def begin_job(token: str, slot: str, job_id: str, *, filename: str) -> bool:
    """Make ``job_id`` the slot's current generation. Call only while holding the lock.

    The previous generation's data is deleted. Returns ``False`` (and undoes the
    change) when the workspace was cleared in the meantime.
    """
    previous = _current_job_id(token, slot)
    cache.set(
        _pointer_key(token, slot),
        {"job_id": job_id, "filename": filename},
        SCAN_PROCESSING_TTL,
    )
    if previous != job_id:
        _delete_job_data(token, slot, previous)
    if not workspace_exists(token) or _current_job_id(token, slot) != job_id:
        abort_job(token, slot, job_id)
        return False
    touch_meta(token)
    return True


def abort_job(token: str, slot: str, job_id: str) -> None:
    """Forget a job that never ran: drop its data, its pointer, and its lock."""
    _delete_job_data(token, slot, job_id)
    if _current_job_id(token, slot) == job_id:
        cache.delete(_pointer_key(token, slot))
    release_slot(token, slot, job_id)


def job_is_current(token: str, slot: str, job_id: str) -> bool:
    """Whether ``job_id`` is still the generation its (still existing) workspace shows."""
    return bool(job_id) and workspace_exists(token) and _current_job_id(token, slot) == job_id


def job_may_start(token: str, slot: str, job_id: str) -> bool:
    """Whether a worker may start ``job_id``: current, lock still owned, not queued too long."""
    if not job_is_current(token, slot, job_id):
        return False
    marker = cache.get(_lock_key(token, slot))
    if not isinstance(marker, dict) or marker.get("job_id") != job_id:
        return False
    try:
        started = datetime.datetime.fromisoformat(str(marker.get("started")))
    except ValueError:
        return False
    return (timezone.now() - started).total_seconds() <= queue_timeout()


def get_processing_uploads(token: str) -> Dict[str, Dict[str, Any]]:
    """Return active processing markers keyed by upload field (project-shaped)."""
    processing: Dict[str, Dict[str, Any]] = {}
    for slot in SLOTS:
        marker = cache.get(_lock_key(token, slot))
        if not isinstance(marker, dict) or marker.get("kind") != "job":
            continue
        # A job that has just published holds its lock for a moment longer.
        job_id = str(marker.get("job_id") or "")
        if job_id and cache.get(_result_key(token, slot, job_id)) is not None:
            continue
        processing[SLOT_UPLOAD_FIELDS[slot]] = marker
    return processing


def slot_is_locked(token: str, slot: str) -> bool:
    return cache.get(_lock_key(token, slot)) is not None


def publish_error(token: str, slot: str, job_id: str, message: str) -> bool:
    """Record ``job_id``'s failure. A stale job's error is discarded (returns ``False``)."""
    if not job_is_current(token, slot, job_id):
        return False
    cache.set(_error_key(token, slot, job_id), {"message": message}, SCAN_PROCESSING_TTL)
    if not job_is_current(token, slot, job_id):
        _delete_job_data(token, slot, job_id)
        return False
    return True


def get_errors(token: str) -> Dict[str, str]:
    """Return the last error message per upload field.

    A slot whose current job has no result, no recorded error, and no live lock was
    interrupted (worker killed at its time limit, or the cache dropped the result);
    that is reported as an error instead of showing "processing" forever.
    """
    errors: Dict[str, str] = {}
    for slot in SLOTS:
        pointer = cache.get(_pointer_key(token, slot))
        if not isinstance(pointer, dict) or not pointer.get("job_id"):
            continue
        job_id = str(pointer["job_id"])
        payload = cache.get(_error_key(token, slot, job_id))
        if isinstance(payload, dict) and payload.get("message"):
            errors[SLOT_UPLOAD_FIELDS[slot]] = str(payload["message"])
            continue
        if cache.get(_result_key(token, slot, job_id)) is not None:
            continue
        marker = cache.get(_lock_key(token, slot))
        if isinstance(marker, dict) and marker.get("job_id") == job_id:
            continue
        # Re-check: the job may have published between the reads above.
        if cache.get(_result_key(token, slot, job_id)) is None and not cache.get(
            _error_key(token, slot, job_id)
        ):
            errors[SLOT_UPLOAD_FIELDS[slot]] = INTERRUPTED_MESSAGE.format(
                filename=pointer.get("filename") or "the upload"
            )
    return errors


PUBLISHED = "published"
PUBLISH_STALE = "stale"
PUBLISH_FAILED = "failed"


def publish_result(
    token: str, slot: str, job_id: str, payload: Mapping[str, Any], xlsx_bytes: Optional[bytes]
) -> str:
    """Store ``job_id``'s result and workbook, if it is still the slot's current job.

    Returns :data:`PUBLISHED`, :data:`PUBLISH_STALE` (the workspace was cleared, the
    slot removed, or a newer job took over: nothing is left behind), or
    :data:`PUBLISH_FAILED` (the cache did not keep both values, which is how a silently
    failed ``set`` under production's ``IGNORE_EXCEPTIONS`` Redis option surfaces:
    nothing is left behind and the caller must report an error).

    The values live under keys that contain ``job_id``, so this never overwrites
    another job's output. Validity is checked again *after* the write: a clear/remove
    that lands before that check makes this job delete what it wrote, and one that
    lands after it deletes the data itself.
    """
    if not job_is_current(token, slot, job_id):
        return PUBLISH_STALE
    # Workbook first, so a readable result always has its workbook.
    if xlsx_bytes:
        cache.set(_xlsx_key(token, slot, job_id), bytes(xlsx_bytes), SCAN_PROCESSING_TTL)
    cache.set(_result_key(token, slot, job_id), dict(payload), SCAN_PROCESSING_TTL)
    cache.delete(_error_key(token, slot, job_id))

    stored = cache.get(_result_key(token, slot, job_id)) is not None and (
        not xlsx_bytes or cache.has_key(_xlsx_key(token, slot, job_id))
    )
    if not job_is_current(token, slot, job_id):
        _delete_job_data(token, slot, job_id)
        return PUBLISH_STALE
    if not stored:
        _delete_job_data(token, slot, job_id)
        return PUBLISH_FAILED
    touch_meta(token)
    return PUBLISHED


def read_slot(token: str, slot: str) -> Tuple[Optional[Dict[str, Any]], Optional[bytes]]:
    """Return ``(result, workbook bytes)`` of the slot's current job, read as a pair."""
    job_id = _current_job_id(token, slot)
    if not job_id:
        return None, None
    payload = cache.get(_result_key(token, slot, job_id))
    if not isinstance(payload, dict):
        return None, None
    workbook = cache.get(_xlsx_key(token, slot, job_id))
    return payload, workbook if isinstance(workbook, (bytes, bytearray)) else None


def read_result(token: str, slot: str) -> Optional[Dict[str, Any]]:
    job_id = _current_job_id(token, slot)
    if not job_id:
        return None
    payload = cache.get(_result_key(token, slot, job_id))
    return payload if isinstance(payload, dict) else None


def read_xlsx(token: str, slot: str) -> Optional[bytes]:
    return read_slot(token, slot)[1]


def delete_result(token: str, slot: str) -> None:
    """Drop the slot's pointer, lock, and current job data.

    The pointer goes first: from that moment a still-running job for this slot is
    stale and discards whatever it produces.
    """
    job_id = _current_job_id(token, slot)
    cache.delete(_pointer_key(token, slot))
    cache.delete(_lock_key(token, slot))
    _delete_job_data(token, slot, job_id)


def remove_result(token: str, slot: str) -> bool:
    """Remove a slot's result unless an upload is being processed (returns ``False``).

    Takes the slot lock itself for the duration, so it cannot interleave with an
    upload being admitted for the same slot.
    """
    owner = new_job_id()
    if not cache.add(_lock_key(token, slot), {"kind": "remove", "job_id": owner}, _REMOVE_LOCK_TTL):
        return False
    try:
        job_id = _current_job_id(token, slot)
        cache.delete(_pointer_key(token, slot))
        _delete_job_data(token, slot, job_id)
    finally:
        release_slot(token, slot, owner)
    return True


def delete_all(token: str) -> None:
    # Meta first: it invalidates the workspace for every job still running.
    cache.delete(_meta_key(token))
    for slot in SLOTS:
        delete_result(token, slot)


# ---------------------------------------------------------------------------
# Temporary upload files (shared media volume, worker-side cleanup)
# ---------------------------------------------------------------------------


def save_temp_upload(upload) -> str:
    """Stream an uploaded file to the shared media volume and return its storage path."""
    requested = f"{TEMP_UPLOAD_DIR}/{uuid.uuid4().hex}.xml"
    return default_storage.save(requested, upload)


def delete_temp_upload(storage_path: Optional[str]) -> None:
    if not storage_path:
        return
    try:
        default_storage.delete(storage_path)
    except OSError:  # pragma: no cover - defensive, nothing useful to do
        logger.warning("Could not delete Scan Processing upload %s", storage_path, exc_info=True)


def stale_upload_max_age() -> datetime.timedelta:
    """Age after which a parked upload cannot belong to a live job any more."""
    return min(STALE_UPLOAD_MAX_AGE, datetime.timedelta(seconds=job_lock_ttl()))


def cleanup_stale_uploads(max_age: Optional[datetime.timedelta] = None) -> int:
    """Delete parked uploads older than ``max_age`` (a worker that crashed or was killed
    at its time limit never deletes its file). Returns the number removed."""
    if max_age is None:
        max_age = stale_upload_max_age()
    try:
        _directories, files = default_storage.listdir(TEMP_UPLOAD_DIR)
    except (FileNotFoundError, NotADirectoryError, OSError):
        return 0
    cutoff = timezone.now() - max_age
    removed = 0
    for name in files:
        path = f"{TEMP_UPLOAD_DIR}/{name}"
        try:
            modified = default_storage.get_modified_time(path)
        except (OSError, NotImplementedError):
            continue
        if timezone.is_naive(modified):
            modified = timezone.make_aware(modified)
        if modified < cutoff:
            delete_temp_upload(path)
            removed += 1
    return removed


# ---------------------------------------------------------------------------
# XML validation
# ---------------------------------------------------------------------------


def _local_name(tag: Any) -> str:
    return str(tag).rsplit("}", 1)[-1]


def validate_scan_xml(file_obj, upload_field: str, *, full: bool = False) -> None:
    """Check that ``file_obj`` is an XML export of the scanner ``upload_field`` names.

    Uses the same hardened (defusedxml) parser as the report parsers, incrementally.
    By default only the document up to its root start tag is read, which is cheap
    enough for the request thread. With ``full=True`` (worker only) the whole
    document is streamed through the parser, in constant memory, so a truncated or
    otherwise malformed file is rejected before it is loaded as a tree.

    Raises :class:`InvalidScanXML`. The file position is rewound afterwards.
    """
    label = UPLOAD_FIELD_LABELS.get(upload_field, "XML")
    expected_root = EXPECTED_XML_ROOTS.get(upload_field)
    try:
        if hasattr(file_obj, "seek"):
            file_obj.seek(0)
        root = None
        open_elements: List[Any] = []
        for event, element in ElementTree.iterparse(file_obj, events=("start", "end")):
            if root is None:
                root = element
                if expected_root and _local_name(root.tag) != expected_root:
                    raise InvalidScanXML(f"The file is not a {label} export.")
                if not full:
                    break
            if event == "start":
                open_elements.append(element)
            else:
                # Keep memory flat: detach every element as soon as it is complete.
                open_elements.pop()
                element.clear()
                if open_elements:
                    open_elements[-1].remove(element)
        if root is None:
            raise InvalidScanXML("The file is not valid XML.")
    except InvalidScanXML:
        raise
    except ElementTree.ParseError as exc:
        raise InvalidScanXML("The file is not valid XML.") from exc
    except ValueError as exc:
        # defusedxml raises ValueError subclasses for entity/DTD tricks.
        raise InvalidScanXML("The file uses XML features that are not allowed.") from exc
    finally:
        if hasattr(file_obj, "seek"):
            try:
                file_obj.seek(0)
            except (OSError, ValueError):  # pragma: no cover - closed handle
                pass


# ---------------------------------------------------------------------------
# Processing pipeline
# ---------------------------------------------------------------------------


def _finalize_metrics(
    metrics: Dict[str, Any], xlsx_bytes: Optional[bytes], default_filename: str
) -> None:
    """Trim bloat (after the workbook section has been derived) and record the XLSX ref."""
    for key in _TRIMMED_METRICS_KEYS:
        metrics.pop(key, None)
    metrics.pop("_xlsx_temp_path", None)
    metrics.pop("xlsx_base64", None)
    if xlsx_bytes:
        metrics["xlsx"] = {
            "filename": metrics.get("xlsx_filename") or default_filename,
            "byte_size": len(xlsx_bytes),
            "generated_at": timezone.now().isoformat(),
        }


def _consume_nexpose_workbook(metrics: Dict[str, Any]) -> Optional[bytes]:
    """Read and remove the temp XLSX ``_build_nexpose_metrics_payload`` hands off."""
    temp_path = metrics.pop("_xlsx_temp_path", None)
    if not temp_path:
        return None
    try:
        with open(temp_path, "rb") as handle:
            return handle.read()
    except OSError:
        logger.warning("Generated Nexpose workbook %s could not be read", temp_path, exc_info=True)
        return None
    finally:
        try:
            os.unlink(temp_path)
        except OSError:
            pass


def _normalize_nexpose_missing_entries(rows: Any) -> List[Dict[str, str]]:
    """Dedupe and order missing matrix rows exactly like ``build_project_artifacts``."""
    tracker: Dict[str, Dict[str, str]] = {}
    if isinstance(rows, list):
        for row in rows:
            if not isinstance(row, dict):
                continue
            title = (row.get("Vulnerability") or "").strip()
            if not title:
                continue
            entry = {column: row.get(column, "") for column in _NEXPOSE_MISSING_COLUMNS}
            entry["Vulnerability"] = title
            tracker[title.lower()] = entry
    return sorted(tracker.values(), key=lambda row: (row.get("Vulnerability") or "").lower())


def _normalize_web_missing_entries(rows: Any) -> List[Dict[str, str]]:
    entries: List[Dict[str, str]] = []
    if isinstance(rows, list):
        for row in rows:
            if not isinstance(row, dict):
                continue
            issue = (row.get("issue") or "").strip()
            if not issue:
                continue
            entries.append(
                {"issue": issue, "impact": row.get("impact", ""), "fix": row.get("fix", "")}
            )
    return entries


def _summary_total(metrics: Mapping[str, Any]) -> int:
    summary = metrics.get("summary")
    if not isinstance(summary, dict):
        return 0
    return safe_int(summary.get("total"))


def process_nexpose_upload(
    file_obj, *, vulnerability_matrix: Optional[Dict[str, Dict[str, str]]] = None
) -> Tuple[Dict[str, Any], Optional[bytes]]:
    """Parse a Nexpose XML file and return ``(slot payload, xlsx bytes)``."""
    matrix = vulnerability_matrix if vulnerability_matrix is not None else load_vulnerability_matrix()
    parsed = parse_nexpose_xml_report(file_obj, vulnerability_matrix=matrix)
    parsed = parsed if isinstance(parsed, dict) else {}
    findings = parsed.get("findings")
    findings = findings if isinstance(findings, list) else []
    missing = _normalize_nexpose_missing_entries(parsed.get("missing_matrix_entries"))

    metrics = _build_nexpose_metrics_payload(findings)
    xlsx_bytes = _consume_nexpose_workbook(metrics)
    workbook = derive_nexpose_workbook_section(
        metrics, copy.deepcopy(WORKBOOK_DEFAULTS["external_nexpose"])
    )
    _finalize_metrics(metrics, xlsx_bytes, NEXPOSE_DEFAULT_XLSX_FILENAME)

    payload = {
        "metrics": metrics,
        "missing_matrix_entries": missing,
        "workbook": workbook,
        "total_findings": _summary_total(metrics),
    }
    return payload, xlsx_bytes


def process_burp_upload(
    file_obj, *, web_issue_matrix: Optional[Dict[str, Dict[str, str]]] = None
) -> Tuple[Dict[str, Any], Optional[bytes]]:
    """Parse a Burp XML file and return ``(slot payload, xlsx bytes)``.

    ``parse_burp_xml_report`` loads the whole document (raw bytes, decoded text, and
    the element tree), so peak memory is a small multiple of the file size. That is
    bounded by ``SCAN_PROCESSING_BURP_MAX_UPLOAD_BYTES`` and by the admission limits,
    and it now happens in the Django-Q worker, not in a web worker.

    Deliberately skips ``_build_web_summary_from_findings`` (the project's OpenAI
    call-site) and the CAP builder: the page shows metrics, the workbook, and the
    missing-matrix list only.
    """
    matrix = web_issue_matrix if web_issue_matrix is not None else load_web_issue_matrix()
    parsed = parse_burp_xml_report(file_obj, matrix)
    # parse_burp_xml_report returns [] (not a dict) on malformed XML.
    parsed = parsed if isinstance(parsed, dict) else {}
    findings = parsed.get("findings")
    findings = findings if isinstance(findings, list) else []
    missing = _normalize_web_missing_entries(parsed.get("missing_matrix_entries"))

    metrics = _build_web_metrics_payload(findings)
    metrics = metrics if isinstance(metrics, dict) else {}
    xlsx_bytes: Optional[bytes] = None
    encoded = metrics.pop("xlsx_base64", None)
    if isinstance(encoded, str) and encoded:
        try:
            xlsx_bytes = base64.b64decode(encoded)
        except (ValueError, TypeError):  # pragma: no cover - builder output is trusted
            xlsx_bytes = None
    workbook = derive_web_workbook_section(metrics, copy.deepcopy(WORKBOOK_DEFAULTS["web"]))
    _finalize_metrics(metrics, xlsx_bytes, WEB_DEFAULT_XLSX_FILENAME)

    payload = {
        "metrics": metrics,
        "missing_matrix_entries": missing,
        "workbook": workbook,
        "total_findings": _summary_total(metrics),
    }
    return payload, xlsx_bytes


# ---------------------------------------------------------------------------
# Assembled view for templates and JSON endpoints
# ---------------------------------------------------------------------------


def build_artifacts_view(token: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Return project-shaped ``(data_artifacts, workbook_data)`` dicts for ``token``.

    Neither contains workbook bytes; the XLSX files are read separately with
    :func:`read_xlsx`.
    """
    artifacts: Dict[str, Any] = {}
    workbook: Dict[str, Any] = {
        "external_nexpose": copy.deepcopy(WORKBOOK_DEFAULTS["external_nexpose"]),
        "web": copy.deepcopy(WORKBOOK_DEFAULTS["web"]),
    }

    nexpose = read_result(token, SLOT_NEXPOSE)
    if nexpose:
        artifacts[NEXPOSE_FILE_NAME_KEY] = nexpose.get("file_name") or ""
        metrics = nexpose.get("metrics")
        artifacts[NEXPOSE_METRICS_KEY] = metrics if isinstance(metrics, dict) else {}
        missing = nexpose.get("missing_matrix_entries")
        if isinstance(missing, list) and missing:
            artifacts["nexpose_matrix_gaps"] = {
                "missing_by_artifact": {NEXPOSE_ARTIFACT_KEY: {"entries": missing}}
            }
        if isinstance(nexpose.get("workbook"), dict):
            workbook["external_nexpose"].update(nexpose["workbook"])

    web = read_result(token, SLOT_WEB)
    if web:
        artifacts[WEB_FILE_NAME_KEY] = web.get("file_name") or ""
        metrics = web.get("metrics")
        artifacts[WEB_METRICS_KEY] = metrics if isinstance(metrics, dict) else {}
        missing = web.get("missing_matrix_entries")
        if isinstance(missing, list) and missing:
            artifacts["web_issue_matrix_gaps"] = {"entries": missing}
        if isinstance(web.get("workbook"), dict):
            workbook["web"].update(web["workbook"])

    processing = get_processing_uploads(token)
    if processing:
        artifacts["processing_uploads"] = processing
    errors = get_errors(token)
    if errors:
        artifacts["scan_processing_errors"] = errors

    return artifacts, workbook
