"""Ephemeral "Scan Processing" workspace.

Runs the same Nexpose XML and Burp XML processing a project workbook does, but without
a project: results live in the Django cache (Redis in production and local dev) under a
per-browser-session token with a TTL, and nothing is written to the database. The only
disk write is the raw XML upload parked on the shared media volume while the Django-Q
worker parses it (see ``process_scan_processing_upload`` in ``rolodex/tasks.py``), which
the worker deletes when it finishes and :func:`run_housekeeping` reclaims if it cannot.

Concurrency model. Every ownership-checked change goes through
``scan_processing_cache.transact``: one atomic compare-and-apply (a Lua script on Redis,
see that module for the fallback used by the test cache). Nothing here does a
``cache.get`` followed by a ``cache.delete`` to decide ownership.

* A slot (one scanner in one workspace) has a *lock* key created with an atomic
  ``add``. Its value names the job that owns it, and it expires on its own if a worker
  dies. It is released only by a compare-and-delete against that owner.
* A slot has a *pointer* key naming the one job whose output the slot shows. The
  pointer is swapped only in a transaction that also verifies the caller still owns the
  lock and the workspace still exists.
* Each job's result, workbook, and error live under keys that contain its own job id.
  They are written in one transaction that verifies the job is still the pointer's job,
  so a stale job (workspace cleared, slot removed, newer job) writes nothing at all,
  and a result is never stored without its workbook.
* Clearing or removing a slot deletes the pointer, the lock, and the job's data in one
  transaction, so no interrupted process can leave a retained result behind.
* Admission reservations (uploading and processing, per user and global) are numbered
  ``add`` keys with a TTL, released by compare-and-delete.
* Retained results are accounted in one *ledger* key (entry per published job: owner,
  bytes, expiry). The ledger is updated in the same transaction that writes or deletes
  the data, which is what makes the per-account and global quotas exact under
  concurrency. Expired entries are ignored and pruned on the next write.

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
import pickle
import secrets
import shutil
import tempfile
import time
import uuid
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

# Django Imports
from django.conf import settings
from django.core.cache import cache
from django.core.files.storage import default_storage
from django.utils import timezone

# Ghostwriter Libraries
from ghostwriter.rolodex import scan_processing_cache as atomic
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
# Historical fixed cleanup age. The effective age is ``stale_upload_max_age()``, which
# follows the configured queue and job time limits instead of this constant.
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


class OutputTooLarge(RuntimeError):
    """The workbook generated from an upload exceeds ``SCAN_PROCESSING_MAX_RESULT_BYTES``."""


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


def max_uploading_per_user() -> int:
    """Requests one account may have in the upload/pre-validation stage at once."""
    return _positive_setting("SCAN_PROCESSING_MAX_UPLOADING_PER_USER", 2)


def max_uploading_global() -> int:
    """Requests in the upload/pre-validation stage at once, across all accounts."""
    return _positive_setting("SCAN_PROCESSING_MAX_UPLOADING_GLOBAL", 4)


def upload_stage_timeout() -> int:
    """Seconds an upload-stage reservation lives if its request never finishes."""
    return _positive_setting("SCAN_PROCESSING_UPLOAD_STAGE_TIMEOUT", 10 * 60)


def root_sniff_bytes() -> int:
    """Bytes of an upload within which its XML root element must start."""
    return _positive_setting("SCAN_PROCESSING_ROOT_SNIFF_BYTES", 64 * 1024)


def max_result_bytes() -> int:
    """Largest result (generated workbook plus metrics) one upload may produce."""
    return _positive_setting("SCAN_PROCESSING_MAX_RESULT_BYTES", 128 * 1024 * 1024)


def max_retained_results_per_user() -> int:
    return _positive_setting("SCAN_PROCESSING_MAX_RETAINED_RESULTS_PER_USER", 8)


def max_retained_bytes_per_user() -> int:
    return _positive_setting("SCAN_PROCESSING_MAX_RETAINED_BYTES_PER_USER", 256 * 1024 * 1024)


def max_retained_results_global() -> int:
    return _positive_setting("SCAN_PROCESSING_MAX_RETAINED_RESULTS_GLOBAL", 32)


def max_retained_bytes_global() -> int:
    return _positive_setting("SCAN_PROCESSING_MAX_RETAINED_BYTES_GLOBAL", 1024 * 1024 * 1024)


def max_parked_bytes() -> int:
    """Cap on the total size of uploads parked for workers.

    Unset (0) means "what the admitted jobs can need": the global job limit times the
    largest accepted upload.
    """
    derived = max_jobs_global() * max(max_upload_bytes(field) for field in UPLOAD_FIELD_SLOTS)
    return _positive_setting("SCAN_PROCESSING_MAX_PARKED_BYTES", derived)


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


def _user_uploading_key(user_id: Any, index: int) -> str:
    return f"{CACHE_PREFIX}:uploading:user:{user_id}:{index}"


def _global_uploading_key(index: int) -> str:
    return f"{CACHE_PREFIX}:uploading:global:{index}"


# One key for all retained results: per-account and global quotas are decided together.
_LEDGER_KEY = f"{CACHE_PREFIX}:retained"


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


def _take_numbered_slot(keys: List[str], owner: str, ttl: int) -> Optional[str]:
    for key in keys:
        if atomic.add(key, owner, ttl):
            return key
    return None


def _release_owned(key: str, owner: str) -> bool:
    """Delete ``key`` only while it still belongs to ``owner`` (atomic compare-and-delete).

    Returns whether the key was deleted. A reservation that expired and was taken by
    someone else is left alone, and so is everything when the cache is unreachable.
    """

    def plan(values):
        return atomic.Plan(deletes=[key]) if values[key] == owner else atomic.Abort("not_owner")

    return atomic.transact([key], plan, SCAN_PROCESSING_TTL).applied


def _acquire_pair(
    user_keys: List[str], global_keys: List[str], owner: str, ttl: int
) -> Tuple[Optional[List[str]], str]:
    user_key = _take_numbered_slot(user_keys, owner, ttl)
    if user_key is None:
        return None, "user"
    global_key = _take_numbered_slot(global_keys, owner, ttl)
    if global_key is None:
        _release_owned(user_key, owner)
        return None, "global"
    return [user_key, global_key], ""


def acquire_admission(user_id: Any, job_id: str) -> Tuple[Optional[List[str]], str]:
    """Reserve one per-user and one global processing slot for ``job_id``.

    Returns ``(keys, "")`` on success, or ``(None, reason)`` where ``reason`` is
    ``"user"`` or ``"global"``. Each slot is a numbered key taken with an atomic
    ``add``, keyed by account rather than session, and expires by itself if the job
    never releases it (worker killed at its time limit). A cache that is down makes
    every ``add`` fail, so this fails closed.
    """
    return _acquire_pair(
        [_user_admission_key(user_id, index) for index in range(max_jobs_per_user())],
        [_global_admission_key(index) for index in range(max_jobs_global())],
        job_id,
        job_lock_ttl(),
    )


def release_admission(keys: Optional[List[str]], job_id: str) -> None:
    for key in keys or []:
        _release_owned(key, job_id)


def acquire_upload_stage(user_id: Any, request_id: str) -> Tuple[Optional[List[str]], str]:
    """Reserve a place among the requests currently uploading or being pre-validated.

    Taken before the request body is parsed, so it bounds multipart parsing, temporary
    upload files, and the cheap XML check across sessions and accounts, independently
    of the processing admission above. Expires by itself after
    :func:`upload_stage_timeout` if the request dies.
    """
    return _acquire_pair(
        [_user_uploading_key(user_id, index) for index in range(max_uploading_per_user())],
        [_global_uploading_key(index) for index in range(max_uploading_global())],
        request_id,
        upload_stage_timeout(),
    )


def release_upload_stage(keys: Optional[List[str]], request_id: str) -> None:
    for key in keys or []:
        _release_owned(key, request_id)


# ---------------------------------------------------------------------------
# Retention ledger (per-account and global quotas on stored results)
# ---------------------------------------------------------------------------


def _ledger_entry_id(token: str, slot: str, job_id: str) -> str:
    return f"{token}:{slot}:{job_id}"


def _live_ledger(raw: Any, now: Optional[float] = None) -> Dict[str, Dict[str, Any]]:
    """Return the well-formed, unexpired entries of a stored ledger value."""
    now = time.time() if now is None else now
    live: Dict[str, Dict[str, Any]] = {}
    if not isinstance(raw, dict):
        return live
    for entry_id, entry in raw.items():
        if not isinstance(entry, dict):
            continue
        try:
            expires = float(entry.get("e", 0))
            size = int(entry.get("b", 0))
        except (TypeError, ValueError):
            continue
        if expires > now:
            live[str(entry_id)] = {"u": entry.get("u"), "b": max(size, 0), "e": expires}
    return live


def _ledger_update(raw: Any, drop: Callable[[str], bool]) -> Tuple[Dict[str, Dict[str, Any]], bool]:
    """Return ``(ledger without the entries ``drop`` selects, whether a write is needed)``.

    Expired entries alone never force a write; they are dropped the next time
    something else changes.
    """
    ledger = _live_ledger(raw)
    kept = {entry_id: entry for entry_id, entry in ledger.items() if not drop(entry_id)}
    return kept, len(kept) != len(ledger)


def _slot_entry_filter(token: str, slot: str) -> Callable[[str], bool]:
    prefix = f"{token}:{slot}:"
    return lambda entry_id: entry_id.startswith(prefix)


def _ledger_totals(
    ledger: Mapping[str, Mapping[str, Any]], user_id: Any
) -> Tuple[int, int, int, int]:
    """Return ``(user count, user bytes, global count, global bytes)``."""
    user_count = user_bytes = total_bytes = 0
    for entry in ledger.values():
        total_bytes += entry["b"]
        if entry.get("u") == user_id:
            user_count += 1
            user_bytes += entry["b"]
    return user_count, user_bytes, len(ledger), total_bytes


def _quota_exceeded(ledger: Mapping[str, Mapping[str, Any]], user_id: Any, size: int) -> str:
    """Return which quota storing ``size`` more bytes for ``user_id`` would break."""
    user_count, user_bytes, total_count, total_bytes = _ledger_totals(ledger, user_id)
    if user_count + 1 > max_retained_results_per_user():
        return "user"
    if user_bytes + size > max_retained_bytes_per_user():
        return "user"
    if total_count + 1 > max_retained_results_global():
        return "global"
    if total_bytes + size > max_retained_bytes_global():
        return "global"
    return ""


def retention_usage(user_id: Any) -> Dict[str, int]:
    """Current retained-result usage (advisory read; enforcement is in ``publish_result``)."""
    user_count, user_bytes, total_count, total_bytes = _ledger_totals(
        _live_ledger(cache.get(_LEDGER_KEY)), user_id
    )
    return {
        "user_count": user_count,
        "user_bytes": user_bytes,
        "global_count": total_count,
        "global_bytes": total_bytes,
    }


RETENTION_MESSAGES = {
    "user": (
        "Your stored Scan Processing results have reached the storage limit. Clear or "
        "remove results you no longer need (including in other browser sessions), or "
        "wait for them to expire."
    ),
    "global": (
        "The server's storage for Scan Processing results is full. Try again later."
    ),
}


def retention_refusal(user_id: Any, token: str, slot: str) -> str:
    """Return ``"user"``/``"global"`` when a new result for this slot could not be kept.

    Cheap advisory check for the upload view, so a file is not accepted and parsed
    only to be refused at the end. The slot's own retained result does not count: a
    new upload replaces it. ``""`` means there is room for at least a minimal result.
    """
    drop = _slot_entry_filter(token, slot)
    ledger = {
        entry_id: entry
        for entry_id, entry in _live_ledger(cache.get(_LEDGER_KEY)).items()
        if not drop(entry_id)
    }
    return _quota_exceeded(ledger, user_id, 1)


def reconcile_retention() -> int:
    """Drop ledger entries whose result is gone (evicted or lost). Returns the count.

    Publication writes a result and its ledger entry in one transaction, so an entry
    without a result is never "in flight". Skipped when the cache is unreachable: a
    quiet ``None`` from a failed read must not be mistaken for a missing result.
    """
    if not atomic.healthy():
        return 0
    ledger = _live_ledger(cache.get(_LEDGER_KEY))
    orphaned = set()
    for entry_id in ledger:
        parts = entry_id.split(":")
        if len(parts) != 3 or cache.get(_result_key(*parts)) is None:
            orphaned.add(entry_id)
    if not orphaned or not atomic.healthy():
        return 0

    def plan(values):
        kept, changed = _ledger_update(values[_LEDGER_KEY], lambda entry_id: entry_id in orphaned)
        return atomic.Plan(sets={_LEDGER_KEY: kept}) if changed else atomic.Abort("unchanged")

    outcome = atomic.transact([_LEDGER_KEY], plan, SCAN_PROCESSING_TTL)
    return len(orphaned) if outcome.applied else 0


# ---------------------------------------------------------------------------
# Slot lock, job generations, and results
# ---------------------------------------------------------------------------


def new_job_id() -> str:
    return uuid.uuid4().hex


def _marker_job_id(marker: Any) -> str:
    if isinstance(marker, dict) and marker.get("job_id"):
        return str(marker["job_id"])
    return ""


def _job_data_keys(token: str, slot: str, job_id: Optional[str]) -> List[str]:
    if not job_id:
        return []
    return [
        _result_key(token, slot, job_id),
        _xlsx_key(token, slot, job_id),
        _error_key(token, slot, job_id),
    ]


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
    return atomic.add(_lock_key(token, slot), marker, job_lock_ttl())


def release_slot(token: str, slot: str, job_id: str) -> bool:
    """Release the slot lock if ``job_id`` still owns it (never a newer job's lock).

    One atomic compare-and-delete: a lock that expired and was re-acquired between
    the ownership check and the delete is not touched.
    """
    lock_key = _lock_key(token, slot)

    def plan(values):
        if _marker_job_id(values[lock_key]) != job_id:
            return atomic.Abort("not_owner")
        return atomic.Plan(deletes=[lock_key])

    return atomic.transact([lock_key], plan, SCAN_PROCESSING_TTL).applied


def _current_job_id(token: str, slot: str) -> Optional[str]:
    return _marker_job_id(cache.get(_pointer_key(token, slot))) or None


def _delete_job_data(token: str, slot: str, job_id: Optional[str]) -> None:
    """Delete everything ``job_id`` stored, and its retention ledger entry, together."""
    if not job_id:
        return
    data_keys = _job_data_keys(token, slot, job_id)
    entry_id = _ledger_entry_id(token, slot, job_id)

    def plan(values):
        kept, changed = _ledger_update(values[_LEDGER_KEY], lambda candidate: candidate == entry_id)
        return atomic.Plan(sets={_LEDGER_KEY: kept} if changed else {}, deletes=data_keys)

    if not atomic.transact([_LEDGER_KEY], plan, SCAN_PROCESSING_TTL).applied:
        # Cache trouble. The keys are job-specific, so a plain delete cannot hurt
        # another job; the ledger entry (if any) is reconciled or expires.
        cache.delete_many(data_keys)


def begin_job(token: str, slot: str, job_id: str, *, filename: str) -> bool:
    """Make ``job_id`` the slot's current generation.

    One transaction: it verifies that ``job_id`` *still* owns the slot lock (not merely
    that it acquired it earlier) and that the workspace still exists, swaps the
    pointer, and deletes the previous generation's data and ledger entry. Returns
    ``False`` and releases the lock (if still owned) when any of that does not hold;
    the pointer is then untouched.
    """
    lock_key = _lock_key(token, slot)
    meta_key = _meta_key(token)
    pointer_key = _pointer_key(token, slot)
    slot_entries = _slot_entry_filter(token, slot)

    def plan(values):
        if _marker_job_id(values[lock_key]) != job_id:
            return atomic.Abort("lock_lost")
        if not isinstance(values[meta_key], dict):
            return atomic.Abort("cleared")
        previous = _marker_job_id(values[pointer_key])
        sets: Dict[str, Any] = {pointer_key: {"job_id": job_id, "filename": filename}}
        kept, changed = _ledger_update(values[_LEDGER_KEY], slot_entries)
        if changed:
            sets[_LEDGER_KEY] = kept
        deletes = _job_data_keys(token, slot, previous) if previous != job_id else []
        return atomic.Plan(sets=sets, deletes=deletes)

    outcome = atomic.transact(
        [lock_key, meta_key, pointer_key, _LEDGER_KEY], plan, SCAN_PROCESSING_TTL
    )
    if not outcome.applied:
        release_slot(token, slot, job_id)
        return False
    touch_meta(token)
    return True


def abort_job(token: str, slot: str, job_id: str) -> None:
    """Forget a job that never ran: drop its data, its pointer, and its lock.

    One transaction; the pointer and the lock are deleted only if they still name
    ``job_id``, so a stale abort cannot remove a newer generation or unlock newer work.
    """
    lock_key = _lock_key(token, slot)
    pointer_key = _pointer_key(token, slot)
    entry_id = _ledger_entry_id(token, slot, job_id)

    def plan(values):
        deletes = _job_data_keys(token, slot, job_id)
        if _marker_job_id(values[pointer_key]) == job_id:
            deletes.append(pointer_key)
        if _marker_job_id(values[lock_key]) == job_id:
            deletes.append(lock_key)
        kept, changed = _ledger_update(values[_LEDGER_KEY], lambda candidate: candidate == entry_id)
        return atomic.Plan(sets={_LEDGER_KEY: kept} if changed else {}, deletes=deletes)

    atomic.transact([lock_key, pointer_key, _LEDGER_KEY], plan, SCAN_PROCESSING_TTL)


def job_is_current(token: str, slot: str, job_id: str) -> bool:
    """Whether ``job_id`` is still the generation its (still existing) workspace shows.

    A read for deciding whether work is worth starting; every write re-verifies this
    inside its own transaction.
    """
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


def _current_generation_plan(token: str, slot: str, job_id: str):
    """Return ``(guard keys, check)``; ``check(values)`` is the owner's meta or ``None``."""
    meta_key = _meta_key(token)
    pointer_key = _pointer_key(token, slot)

    def check(values) -> Optional[Dict[str, Any]]:
        meta = values[meta_key]
        if not job_id or not isinstance(meta, dict):
            return None
        if _marker_job_id(values[pointer_key]) != job_id:
            return None
        return meta

    return [meta_key, pointer_key], check


def publish_error(token: str, slot: str, job_id: str, message: str) -> bool:
    """Record ``job_id``'s failure. A stale job's error is discarded (returns ``False``).

    The error is written only in a transaction that verifies the job is still current.
    """
    guard_keys, check = _current_generation_plan(token, slot, job_id)
    error_key = _error_key(token, slot, job_id)

    def plan(values):
        if check(values) is None:
            return atomic.Abort(PUBLISH_STALE)
        return atomic.Plan(sets={error_key: {"message": message}})

    return atomic.transact(guard_keys, plan, SCAN_PROCESSING_TTL).applied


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
PUBLISH_QUOTA_USER = "quota_user"
PUBLISH_QUOTA_GLOBAL = "quota_global"
PUBLISH_TOO_LARGE = "too_large"


def result_size(payload: Mapping[str, Any], xlsx_bytes: Optional[bytes]) -> int:
    """Bytes a result occupies in the cache: the pickled payload plus the workbook."""
    return len(pickle.dumps(dict(payload), pickle.HIGHEST_PROTOCOL)) + len(xlsx_bytes or b"")


def publish_result(
    token: str, slot: str, job_id: str, payload: Mapping[str, Any], xlsx_bytes: Optional[bytes]
) -> str:
    """Store ``job_id``'s result and workbook, if it is still the slot's current job.

    Returns :data:`PUBLISHED`, or, having stored nothing:

    * :data:`PUBLISH_STALE`: the workspace was cleared, the slot removed, or a newer job
      took over;
    * :data:`PUBLISH_TOO_LARGE`: the result exceeds ``SCAN_PROCESSING_MAX_RESULT_BYTES``;
    * :data:`PUBLISH_QUOTA_USER` / :data:`PUBLISH_QUOTA_GLOBAL`: keeping it would exceed
      the account's or the server's retained-result quota;
    * :data:`PUBLISH_FAILED`: the cache did not complete the write (the caller must
      report an error).

    The workbook, the result, and the retention ledger entry are written by a single
    transaction guarded on the workspace, the slot's pointer, and the ledger. A
    clear/remove or a newer job that lands first makes it write nothing; one that lands
    afterwards deletes the data and the ledger entry in its own transaction. There is
    no moment at which a result exists without its workbook or outside the quota, and
    nothing for an interrupted worker to leave behind.
    """
    size = result_size(payload, xlsx_bytes)
    if size > max_result_bytes():
        return PUBLISH_TOO_LARGE

    guard_keys, check = _current_generation_plan(token, slot, job_id)
    result_key = _result_key(token, slot, job_id)
    xlsx_key = _xlsx_key(token, slot, job_id)
    entry_id = _ledger_entry_id(token, slot, job_id)
    slot_entries = _slot_entry_filter(token, slot)

    def plan(values):
        meta = check(values)
        if meta is None:
            return atomic.Abort(PUBLISH_STALE)
        owner_id = meta.get("owner_id")
        ledger, _changed = _ledger_update(values[_LEDGER_KEY], slot_entries)
        exceeded = _quota_exceeded(ledger, owner_id, size)
        if exceeded:
            return atomic.Abort(PUBLISH_QUOTA_USER if exceeded == "user" else PUBLISH_QUOTA_GLOBAL)
        ledger[entry_id] = {"u": owner_id, "b": size, "e": time.time() + SCAN_PROCESSING_TTL}
        # On Redis these are one atomic script. The order only matters for the
        # non-atomic test backend: the ledger first, so an interrupted write is
        # over-counted (and reconciled) rather than stored outside the quota, then the
        # workbook, so a readable result always has its workbook.
        sets: Dict[str, Any] = {_LEDGER_KEY: ledger}
        if xlsx_bytes:
            sets[xlsx_key] = bytes(xlsx_bytes)
        sets[result_key] = dict(payload)
        return atomic.Plan(sets=sets, deletes=[_error_key(token, slot, job_id)])

    keys = guard_keys + [_LEDGER_KEY]
    outcome = atomic.transact(keys, plan, SCAN_PROCESSING_TTL)
    if outcome.reason in (PUBLISH_QUOTA_USER, PUBLISH_QUOTA_GLOBAL) and reconcile_retention():
        # Entries for results the cache no longer holds were counted; try once more.
        outcome = atomic.transact(keys, plan, SCAN_PROCESSING_TTL)

    if outcome.applied:
        stored = cache.has_key(result_key) and (not xlsx_bytes or cache.has_key(xlsx_key))
        if stored:
            touch_meta(token)
            return PUBLISHED
        if not job_is_current(token, slot, job_id):
            # Cleared or replaced right after the write; that transaction deleted it.
            return PUBLISH_STALE
        _delete_job_data(token, slot, job_id)
        return PUBLISH_FAILED
    if outcome.failed:
        # Unknown whether anything was written (e.g. a lost reply): remove it all.
        _delete_job_data(token, slot, job_id)
        return PUBLISH_FAILED
    return outcome.reason or PUBLISH_STALE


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
    """Drop the slot's pointer, lock, current job data, and ledger entries, together.

    One transaction, so a still-running job for this slot is stale from the same
    instant its data disappears, and nothing it does afterwards can be stored.
    """
    pointer_key = _pointer_key(token, slot)
    lock_key = _lock_key(token, slot)
    slot_entries = _slot_entry_filter(token, slot)

    def plan(values):
        deletes = [pointer_key, lock_key]
        deletes.extend(_job_data_keys(token, slot, _marker_job_id(values[pointer_key])))
        kept, changed = _ledger_update(values[_LEDGER_KEY], slot_entries)
        return atomic.Plan(sets={_LEDGER_KEY: kept} if changed else {}, deletes=deletes)

    if not atomic.transact([pointer_key, _LEDGER_KEY], plan, SCAN_PROCESSING_TTL).applied:
        # Cache trouble: still try the plain deletes, pointer first (it is what makes
        # a running job stale). Whatever survives expires by TTL.
        job_id = _current_job_id(token, slot)
        cache.delete(pointer_key)
        cache.delete(lock_key)
        cache.delete_many(_job_data_keys(token, slot, job_id))


def remove_result(token: str, slot: str) -> bool:
    """Remove a slot's result unless an upload is being processed (returns ``False``).

    Takes the slot lock itself, then deletes the pointer, the data, the ledger entry,
    and its own lock in one transaction that verifies it still holds that lock, so it
    cannot interleave with an upload being admitted for the same slot.
    """
    owner = new_job_id()
    lock_key = _lock_key(token, slot)
    pointer_key = _pointer_key(token, slot)
    slot_entries = _slot_entry_filter(token, slot)
    if not atomic.add(lock_key, {"kind": "remove", "job_id": owner}, _REMOVE_LOCK_TTL):
        return False

    def plan(values):
        if _marker_job_id(values[lock_key]) != owner:
            return atomic.Abort("lock_lost")
        deletes = [pointer_key, lock_key]
        deletes.extend(_job_data_keys(token, slot, _marker_job_id(values[pointer_key])))
        kept, changed = _ledger_update(values[_LEDGER_KEY], slot_entries)
        return atomic.Plan(sets={_LEDGER_KEY: kept} if changed else {}, deletes=deletes)

    outcome = atomic.transact([lock_key, pointer_key, _LEDGER_KEY], plan, SCAN_PROCESSING_TTL)
    if not outcome.applied:
        release_slot(token, slot, owner)
        return False
    return True


def delete_all(token: str) -> None:
    # Meta first: it invalidates the workspace for every job still running (their
    # transactions are guarded on it).
    cache.delete(_meta_key(token))
    for slot in SLOTS:
        delete_result(token, slot)


# ---------------------------------------------------------------------------
# Temporary upload files (shared media volume, worker-side cleanup)
# ---------------------------------------------------------------------------


class ParkedStorageFull(RuntimeError):
    """The parked-upload directory is at ``SCAN_PROCESSING_MAX_PARKED_BYTES``."""


def _upload_marker_key(storage_path: str) -> str:
    return f"{CACHE_PREFIX}:upload:{os.path.basename(str(storage_path))}"


def parked_upload_bytes() -> int:
    """Total size of the files currently parked for workers."""
    try:
        _directories, files = default_storage.listdir(TEMP_UPLOAD_DIR)
    except (FileNotFoundError, NotADirectoryError, OSError):
        return 0
    total = 0
    for name in files:
        try:
            total += default_storage.size(f"{TEMP_UPLOAD_DIR}/{name}")
        except (OSError, NotImplementedError):
            continue
    return total


def save_temp_upload(upload, *, job_id: str = "") -> str:
    """Move an uploaded file to the shared media volume and return its storage path.

    Refuses with :class:`ParkedStorageFull` when the directory would grow past
    :func:`max_parked_bytes` even after reclaiming stale files. A marker naming the
    file is written to the cache first and lives as long as the job's lock could; the
    housekeeping never deletes a file whose marker is still there.
    """
    size = int(getattr(upload, "size", 0) or 0)
    if parked_upload_bytes() + size > max_parked_bytes():
        cleanup_stale_uploads()
        if parked_upload_bytes() + size > max_parked_bytes():
            raise ParkedStorageFull("Scan Processing upload storage is full")

    requested = f"{TEMP_UPLOAD_DIR}/{uuid.uuid4().hex}.xml"
    marker = {"job_id": job_id, "parked": timezone.now().isoformat()}
    cache.set(_upload_marker_key(requested), marker, job_lock_ttl())
    saved = default_storage.save(requested, upload)
    if saved != requested:
        cache.set(_upload_marker_key(saved), marker, job_lock_ttl())
        cache.delete(_upload_marker_key(requested))
    return saved


def delete_temp_upload(storage_path: Optional[str]) -> None:
    if not storage_path:
        return
    try:
        default_storage.delete(storage_path)
    except OSError:  # pragma: no cover - defensive, nothing useful to do
        logger.warning("Could not delete Scan Processing upload %s", storage_path, exc_info=True)
        return
    cache.delete(_upload_marker_key(storage_path))


def stale_upload_max_age() -> datetime.timedelta:
    """Age after which a parked upload cannot belong to a live job any more.

    Derived from the configured queue and job time limits (plus the lock grace), with
    no fixed cap: a file is needed for at most ``queue_timeout`` (a worker refuses to
    start it later) plus ``job_timeout`` (Django-Q stops the worker), so raising those
    settings raises this age with them.
    """
    return datetime.timedelta(seconds=job_lock_ttl())


def cleanup_stale_uploads(max_age: Optional[datetime.timedelta] = None) -> int:
    """Delete parked uploads no live job can still need. Returns the number removed.

    A worker that crashed or was killed at its time limit never deletes its file. A
    file is removed only when it is older than ``max_age`` (default
    :func:`stale_upload_max_age`) *and* its cache marker is gone; either condition
    alone keeps it. With the cache unreachable the marker reads as absent, which
    leaves the age rule, and that rule alone already outlasts every live job.
    """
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
        if modified >= cutoff:
            continue
        if cache.get(_upload_marker_key(path)) is not None:
            continue
        delete_temp_upload(path)
        removed += 1
    return removed


# What data_parsers.py puts in the system temp directory while rendering a workbook:
# the ``.xlsx`` itself and a private directory of XlsxWriter row files. A worker killed
# mid-render leaves them behind.
_TEMP_WORKBOOK_PREFIXES = ("nexpose_metrics_", "firewall_metrics_")
_TEMP_ROW_DIR_PREFIXES = ("nexpose_metrics_rows_", "firewall_metrics_rows_")


def cleanup_stale_temp_workbooks(max_age: Optional[datetime.timedelta] = None) -> int:
    """Delete rendered-workbook temp files that outlived every possible task.

    These files are shared with project uploads, which run under the cluster-wide
    Django-Q time limit, so the default age is the longer of that limit and the Scan
    Processing lock lifetime. Only has an effect in the process (container) whose
    temp directory holds them, i.e. when run by the Django-Q worker.
    """
    if max_age is None:
        cluster_timeout = 0
        try:
            cluster_timeout = int((getattr(settings, "Q_CLUSTER", {}) or {}).get("timeout") or 0)
        except (TypeError, ValueError):
            cluster_timeout = 0
        max_age = datetime.timedelta(seconds=max(cluster_timeout, job_lock_ttl()) + _LOCK_GRACE_SECONDS)
    cutoff = time.time() - max_age.total_seconds()
    removed = 0
    try:
        directory = tempfile.gettempdir()
        names = os.listdir(directory)
    except OSError:
        return 0
    for name in names:
        path = os.path.join(directory, name)
        try:
            if os.path.islink(path) or os.path.getmtime(path) >= cutoff:
                continue
            if name.startswith(_TEMP_ROW_DIR_PREFIXES) and os.path.isdir(path):
                shutil.rmtree(path, ignore_errors=True)
                removed += 1
            elif name.endswith(".xlsx") and name.startswith(_TEMP_WORKBOOK_PREFIXES) and os.path.isfile(path):
                os.unlink(path)
                removed += 1
        except OSError:
            continue
    return removed


def run_housekeeping() -> Dict[str, int]:
    """Reclaim what dead jobs left behind. Safe to run at any time, from any process.

    Called by the scheduled ``scan_processing_housekeeping`` task and management
    command; it does not depend on anyone uploading again.
    """
    return {
        "uploads_removed": cleanup_stale_uploads(),
        "temp_workbooks_removed": cleanup_stale_temp_workbooks(),
        "ledger_entries_removed": reconcile_retention(),
    }


# ---------------------------------------------------------------------------
# XML validation
# ---------------------------------------------------------------------------


def _local_name(tag: Any) -> str:
    return str(tag).rsplit("}", 1)[-1]


class _RootTarget:
    """Parser target that only remembers the first element's tag."""

    def __init__(self) -> None:
        self.root: Optional[str] = None

    def start(self, tag, attrib):  # noqa: D401 - expat target protocol
        if self.root is None:
            self.root = str(tag)

    def end(self, tag):
        return None

    def data(self, data):
        return None

    def close(self):
        return None


def sniff_xml_root(prefix: bytes) -> Optional[str]:
    """Return the root element's local name if it starts within ``prefix``, else ``None``.

    Feeds only ``prefix`` to the hardened (defusedxml) parser, so the cost is bounded
    by ``len(prefix)`` no matter how large the document is. Raises
    :class:`InvalidScanXML` when the prefix is already not XML or uses forbidden
    features (entities, external references).
    """
    target = _RootTarget()
    try:
        parser = ElementTree.XMLParser(target=target)
        parser.feed(prefix)
    except ElementTree.ParseError as exc:
        if target.root is None:
            raise InvalidScanXML("The file is not valid XML.") from exc
    except ValueError as exc:
        # defusedxml raises ValueError subclasses for entity/DTD tricks.
        raise InvalidScanXML("The file uses XML features that are not allowed.") from exc
    return _local_name(target.root) if target.root is not None else None


def check_xml_prefix(prefix: bytes, upload_field: str, *, complete: bool) -> None:
    """Bounded root-element check on the first bytes of an upload.

    ``complete`` says whether ``prefix`` is the whole file. Raises
    :class:`InvalidScanXML` when the root element is not the one ``upload_field``
    expects, or when no root element starts within the first
    :func:`root_sniff_bytes` bytes (for example a huge leading comment, whitespace
    run, or DOCTYPE): real exports open their root element almost immediately.
    """
    label = UPLOAD_FIELD_LABELS.get(upload_field, "XML")
    expected_root = EXPECTED_XML_ROOTS.get(upload_field)
    root = sniff_xml_root(prefix)
    if root is None:
        if complete:
            raise InvalidScanXML("The file is not valid XML.")
        raise InvalidScanXML(f"The file is not a {label} export.")
    if expected_root and root != expected_root:
        raise InvalidScanXML(f"The file is not a {label} export.")


def validate_scan_xml(file_obj, upload_field: str, *, full: bool = False) -> None:
    """Check that ``file_obj`` is an XML export of the scanner ``upload_field`` names.

    Uses the same hardened (defusedxml) parser as the report parsers. By default only
    the first :func:`root_sniff_bytes` bytes are read and parsed (see
    :func:`check_xml_prefix`), a fixed small cost that is safe for the request thread
    whatever the file contains. With ``full=True`` (worker only) that bounded check
    runs first and then the whole document is streamed through the parser, so a
    truncated or otherwise malformed file is rejected before it is loaded as a tree.

    Raises :class:`InvalidScanXML`. The file position is rewound afterwards.
    """
    try:
        if hasattr(file_obj, "seek"):
            file_obj.seek(0)
        limit = root_sniff_bytes()
        prefix = file_obj.read(limit + 1)
        check_xml_prefix(prefix[:limit], upload_field, complete=len(prefix) <= limit)
        if not full:
            return
        file_obj.seek(0)
        open_elements: List[Any] = []
        for event, element in ElementTree.iterparse(file_obj, events=("start", "end")):
            if event == "start":
                open_elements.append(element)
            else:
                # Keep memory flat: detach every element as soon as it is complete.
                open_elements.pop()
                element.clear()
                if open_elements:
                    open_elements[-1].remove(element)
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
        # Checked on disk, before the workbook is read into memory.
        if os.path.getsize(temp_path) > max_result_bytes():
            raise OutputTooLarge("The generated Nexpose workbook is too large")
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
        if len(encoded) * 3 // 4 > max_result_bytes():
            raise OutputTooLarge("The generated Burp workbook is too large")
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
