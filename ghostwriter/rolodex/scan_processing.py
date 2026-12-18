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
* Retained results are accounted in one *ledger* key (entry per job that has data:
  owner, bytes, expiry). The ledger is updated in the same transaction that writes or
  deletes the data, which is what makes the per-account and global quotas exact under
  concurrency. Expired entries are ignored and pruned on the next write.
* The ledger is also the index deletion works from. Clearing, removing, and replacing
  delete every job the ledger names for the slot as well as the one the pointer
  names, so data whose pointer expired or was evicted is still found; a ledger entry
  is only ever dropped together with the keys it stands for.
* Lifetime: a job's result and workbook (or its error), the slot's pointer, and the
  workspace record are written by one transaction with one TTL and so expire
  together, ``SCAN_PROCESSING_TTL`` after the data was stored.
* A delete the cache cannot confirm is reported as not done (never as "cleared"), and
  :func:`run_housekeeping` finishes it: it removes data nobody can reach any more,
  jobs that are only partly left, and data no ledger entry accounts for.
* Uploads parked on disk are bounded by parked-byte *reservations* taken, in a
  transaction, before the file is written (see "Temporary upload files").

Supported cache: one Redis server through django-redis (see ``scan_processing_cache``).
With no ``maxmemory`` limit, or a ``noeviction`` policy, keys only disappear by TTL or
by the transactions here. Under an evicting policy any key can vanish on its own;
that never yields a false success, and the next housekeeping run (every 15 minutes
by default) deletes whatever became unreachable or unaccounted. Until then such data
stays in the cache, at most for its TTL.

Everything here reuses the pure parser/metric builders in ``data_parsers`` and the
workbook derivation in ``workbook_metrics``; nothing in ``build_project_artifacts`` or
``Project.rebuild_data_artifacts`` is touched.
"""

from __future__ import annotations

# Standard Libraries
import base64
import contextlib
import copy
import datetime
import logging
import os
import pickle
import re
import secrets
import shutil
import sys
import tempfile
import threading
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
    WorkbookBudgetExceeded,
    _build_nexpose_metrics_payload,
    _build_web_metrics_payload,
    load_vulnerability_matrix,
    load_web_issue_matrix,
    parse_burp_xml_report,
    parse_nexpose_xml_report,
    workbook_output_budget,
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

# Default ratio of workbook text to SCAN_PROCESSING_MAX_RESULT_BYTES; see
# ``max_workbook_cell_bytes``. Measured on synthetic Nexpose exports of poorly
# compressible text: 8-12 x the stored result. Real text compresses better, so the
# default leaves headroom; it is a backstop against runaway generation, and the result
# limit itself is still checked on the finished workbook.
_WORKBOOK_TEXT_PER_RESULT_BYTE = 32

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


def max_workbook_cell_bytes() -> int:
    """Text (characters, plus a fixed allowance per cell) one generated workbook may hold.

    Enforced while the workbook is being written (see ``_bounded_workbook``). Unset (0)
    derives it from :func:`max_result_bytes`: XLSX is compressed, so a workbook that
    fits the result limit can hold several times that much text.
    """
    derived = _WORKBOOK_TEXT_PER_RESULT_BYTE * max_result_bytes()
    return _positive_setting("SCAN_PROCESSING_MAX_WORKBOOK_CELL_BYTES", derived)


def upload_receive_timeout() -> int:
    """Seconds the ASGI server may spend receiving the body of one upload request."""
    return _positive_setting("SCAN_PROCESSING_UPLOAD_RECEIVE_TIMEOUT", 30 * 60)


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


def clear_workspace(request) -> Tuple[str, str]:
    """Delete every cached value for the current workspace and start a new one.

    Returns ``(token, status)``, where ``token`` is the workspace the session now uses
    and ``status`` is what :func:`delete_workspace` reported for the old one:

    * :data:`CLEARED`: everything is confirmed deleted; ``token`` is a new workspace.
    * :data:`CLEAR_PENDING`: the old workspace was closed (nothing can read it or write
      to it any more) and ``token`` is a new one, but the deletion of its stored data
      is not confirmed. Housekeeping deletes what is left.
    * :data:`CLEAR_FAILED`: the cache did not confirm anything. The session stays on
      the old workspace, which may be fully intact, so it can be cleared again.
    """
    old_token = request.session.get(SESSION_TOKEN_KEY)
    status = delete_workspace(old_token) if old_token else CLEARED
    if status == CLEAR_FAILED:
        return old_token, status
    return new_token(request), status


def workspace_exists(token: str) -> bool:
    return isinstance(cache.get(_meta_key(token)), dict)


def touch_meta(token: str) -> None:
    """Extend the workspace TTL so the meta record outlives its slot results.

    ``begin_job``, ``publish_result``, and ``publish_error`` renew the record inside
    their own transactions; this is only for callers outside those.
    """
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
# Retention ledger (generation index, and quotas on stored results)
# ---------------------------------------------------------------------------
#
# One cache key holds an entry per job that has data in the cache: a published result
# (with its workbook) or a recorded error. The entry is written by the same transaction
# that writes the data and removed by the same transaction that deletes it, so the
# ledger is both the quota account and the index deletion works from. Nothing here
# trusts the slot's pointer to be the only way to find a job's keys.
#
# Entry: ``{"u": owner id, "b": bytes, "e": expiry (epoch seconds)}`` plus ``"x": 1``
# when a workbook was stored with the result, or ``"k": "e"`` for an error (which holds
# no quota). Entries written by the previous release have neither and are read as
# results whose workbook is not checked.

_ENTRY_ERROR = "e"
# Errors one account may have recorded at once, across all of its workspaces. The
# oldest is dropped (with its key) when another is recorded, which keeps the ledger
# small no matter how many failing uploads an account sends.
_MAX_ERROR_ENTRIES_PER_USER = 32


def _ledger_entry_id(token: str, slot: str, job_id: str) -> str:
    return f"{token}:{slot}:{job_id}"


def _split_entry_id(entry_id: Any) -> Optional[Tuple[str, str, str]]:
    """Return ``(token, slot, job id)`` for a well-formed ledger entry id."""
    parts = str(entry_id).split(":")
    if len(parts) != 3 or not all(parts) or parts[1] not in SLOTS:
        return None
    return parts[0], parts[1], parts[2]


def _is_error_entry(entry: Mapping[str, Any]) -> bool:
    return entry.get("k") == _ENTRY_ERROR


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
            record = {"u": entry.get("u"), "b": max(size, 0), "e": expires}
            if _is_error_entry(entry):
                record["k"] = _ENTRY_ERROR
            if entry.get("x"):
                record["x"] = 1
            live[str(entry_id)] = record
    return live


def _ledger_update(raw: Any, drop: Callable[[str], bool]) -> Tuple[Dict[str, Dict[str, Any]], bool]:
    """Return ``(ledger without the entries ``drop`` selects, whether a write is needed)``.

    Expired entries alone never force a write; they are dropped the next time
    something else changes. Their data carries the same lifetime and is gone with
    them; :func:`reconcile_retention` deletes it explicitly in case it is not.
    """
    ledger = _live_ledger(raw)
    kept = {entry_id: entry for entry_id, entry in ledger.items() if not drop(entry_id)}
    return kept, len(kept) != len(ledger)


def _slot_entry_filter(token: str, slot: str) -> Callable[[str], bool]:
    prefix = f"{token}:{slot}:"
    return lambda entry_id: entry_id.startswith(prefix)


def _indexed_generations(raw: Any, token: str, slots) -> List[Tuple[str, str]]:
    """Return ``(slot, job id)`` for every job the stored ledger names for ``slots``.

    Reads the stored value as it is, expired and malformed entries included: this is
    for finding keys to delete, where one key too many costs nothing.
    """
    found: List[Tuple[str, str]] = []
    if isinstance(raw, dict):
        for entry_id in raw:
            parts = _split_entry_id(entry_id)
            if parts and parts[0] == token and parts[1] in slots:
                found.append((parts[1], parts[2]))
    return found


def _ledger_totals(
    ledger: Mapping[str, Mapping[str, Any]], user_id: Any
) -> Tuple[int, int, int, int]:
    """Return ``(user count, user bytes, global count, global bytes)`` of stored results."""
    user_count = user_bytes = total_count = total_bytes = 0
    for entry in ledger.values():
        if _is_error_entry(entry):
            continue
        total_count += 1
        total_bytes += entry["b"]
        if entry.get("u") == user_id:
            user_count += 1
            user_bytes += entry["b"]
    return user_count, user_bytes, total_count, total_bytes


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


def _reconcile_entry(entry_id: str, entry: Any, now: float) -> bool:
    """Delete one ledger entry and its data if the job is no longer whole or reachable.

    A job's data is removed, together with its entry, when any of these holds:

    * the entry is malformed or has expired (its keys carry the same lifetime and
      should be gone already; deleting them again costs nothing);
    * the workspace record is gone, or the slot's pointer names another job or none:
      nobody can reach the data any more (an expired or evicted pointer, or a clear
      whose delete could not be confirmed);
    * part of it is missing: a result without its workbook, a workbook or error whose
      result was evicted, an error entry without its error.

    The decision is made inside the transaction, from the guard snapshot, so a quiet
    ``None`` from an unreachable cache is never read as "missing": the raw read fails
    and nothing is deleted. Keys believed missing are guards too, which makes the
    transaction refuse if one of them appears after all.
    """
    parts = _split_entry_id(entry_id)
    if parts is None:

        def drop_malformed(values):
            raw = values[_LEDGER_KEY]
            if not isinstance(raw, dict) or entry_id not in raw:
                return atomic.Abort("gone")
            kept = {key: value for key, value in _live_ledger(raw).items() if key != entry_id}
            return atomic.Plan(sets={_LEDGER_KEY: kept})

        return atomic.transact([_LEDGER_KEY], drop_malformed, SCAN_PROCESSING_TTL).applied

    token, slot, job_id = parts
    meta_key = _meta_key(token)
    pointer_key = _pointer_key(token, slot)
    result_key = _result_key(token, slot, job_id)
    xlsx_key = _xlsx_key(token, slot, job_id)
    error_key = _error_key(token, slot, job_id)
    record = entry if isinstance(entry, dict) else {}

    if _is_error_entry(record):
        required = [error_key]
    else:
        required = [result_key] + ([xlsx_key] if record.get("x") else [])
    # Only keys that look missing become guards: a guard is read in full, and a
    # present result can be very large.
    missing = [key for key in required if not cache.has_key(key)]

    def plan(values):
        raw = values[_LEDGER_KEY]
        if not isinstance(raw, dict) or entry_id not in raw:
            return atomic.Abort("gone")
        reachable = (
            isinstance(values[meta_key], dict)
            and _marker_job_id(values[pointer_key]) == job_id
        )
        whole = all(values[key] is not None for key in missing)
        if reachable and whole and entry_id in _live_ledger(raw, now):
            return atomic.Abort("live")
        deletes = _job_data_keys(token, slot, job_id)
        if _marker_job_id(values[pointer_key]) == job_id and not isinstance(values[meta_key], dict):
            # The workspace is gone; its pointer would only keep naming deleted data.
            deletes.append(pointer_key)
        kept = {key: value for key, value in _live_ledger(raw).items() if key != entry_id}
        return atomic.Plan(sets={_LEDGER_KEY: kept}, deletes=deletes)

    guards = [_LEDGER_KEY, meta_key, pointer_key] + missing
    return atomic.transact(guards, plan, SCAN_PROCESSING_TTL).applied


def reconcile_retention() -> int:
    """Bring the ledger and the stored job data back in line. Returns entries removed.

    For every ledger entry (see :func:`_reconcile_entry`) the job's remaining data and
    the entry are deleted together when the job is unreachable, expired, or partly
    lost. An entry is never dropped while any of its job's keys is left behind, so the
    account cannot fall below what is actually stored. Skipped when the cache is
    unreachable.
    """
    if not atomic.healthy():
        return 0
    raw = cache.get(_LEDGER_KEY)
    if not isinstance(raw, dict) or not raw:
        return 0
    now = time.time()
    removed = 0
    for entry_id, entry in list(raw.items()):
        if _reconcile_entry(str(entry_id), entry, now):
            removed += 1
    return removed


_JOB_KEY_PATTERN = f"{CACHE_PREFIX}:*:job:*"


def _parse_job_key(key: str) -> Optional[Tuple[str, str, str]]:
    """Return ``(token, slot, job id)`` for a result, workbook, or error key."""
    parts = str(key).split(":")
    if len(parts) not in (5, 6) or parts[0] != CACHE_PREFIX or parts[3] != "job":
        return None
    if len(parts) == 6 and parts[5] not in ("xlsx", "error"):
        return None
    if parts[2] not in SLOTS or not parts[1] or not parts[4]:
        return None
    return parts[1], parts[2], parts[4]


def sweep_unindexed_job_data() -> int:
    """Delete job data the ledger does not account for. Returns the keys removed.

    The reverse of :func:`reconcile_retention`: that one walks the ledger, this one
    walks the cache. Results, workbooks, and errors are only ever written together
    with a ledger entry, so a key without one is unaccounted (the ledger key was
    evicted or lost, or the data was stored by a release that kept no entries for it)
    and is deleted rather than left outside the quotas. The keys are listed *before*
    the ledger is read, so data published in between is never mistaken for an orphan,
    and the delete is a transaction on the ledger that re-checks every job against
    the snapshot it deletes under.

    Does nothing when the cache is unreachable or cannot list its keys.
    """
    if not atomic.healthy():
        return 0
    keys = atomic.list_keys(_JOB_KEY_PATTERN)
    if not keys:
        return 0
    candidates: Dict[str, List[str]] = {}
    for key in keys:
        parts = _parse_job_key(key)
        if parts is not None:
            candidates.setdefault(_ledger_entry_id(*parts), []).append(key)
    if not candidates or not atomic.healthy():
        return 0

    chosen: List[str] = []

    def plan(values):
        raw = values[_LEDGER_KEY]
        indexed = {str(entry_id) for entry_id in raw} if isinstance(raw, dict) else set()
        chosen.clear()
        for entry_id, job_keys in candidates.items():
            if entry_id not in indexed:
                chosen.extend(job_keys)
        return atomic.Plan(deletes=list(chosen)) if chosen else atomic.Abort("unchanged")

    outcome = atomic.transact([_LEDGER_KEY], plan, SCAN_PROCESSING_TTL)
    return len(chosen) if outcome.applied else 0


# ---------------------------------------------------------------------------
# Slot lock, job generations, and results
# ---------------------------------------------------------------------------
#
# Lifetime. A job's result, workbook (or its error), the slot's pointer, and the
# workspace record are written by one transaction with one TTL, so they expire
# together: the data can never be kept longer than SCAN_PROCESSING_TTL after it was
# stored, and the pointer that makes it reachable (and deletable) never expires before
# it. A pointer that disappears anyway (eviction) leaves data that the ledger still
# names; every delete below works from the ledger as well as the pointer, and
# housekeeping removes what nobody can reach.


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


def _purge_generations(
    token: str, slots, values: Mapping[str, Any], *, keep: Tuple[str, str] = ("", "")
) -> Tuple[List[str], Dict[str, Any]]:
    """Plan the removal of every job ``slots`` hold: ``(keys to delete, ledger write)``.

    For use inside a transaction that guards the ledger and each slot's pointer. The
    jobs are taken from the pointer *and* from the ledger, so data whose pointer has
    expired or been evicted is found and deleted too, and a ledger entry is dropped
    only together with the keys it stands for. ``keep`` names one ``(slot, job id)``
    to leave alone.
    """
    generations = set(_indexed_generations(values[_LEDGER_KEY], token, slots))
    for slot in slots:
        current = _marker_job_id(values[_pointer_key(token, slot)])
        if current:
            generations.add((slot, current))
    generations.discard(keep)
    deletes: List[str] = []
    for slot, job_id in sorted(generations):
        deletes.extend(_job_data_keys(token, slot, job_id))
    dropped = {_ledger_entry_id(token, slot, job_id) for slot, job_id in generations}
    kept, changed = _ledger_update(values[_LEDGER_KEY], lambda entry_id: entry_id in dropped)
    return deletes, ({_LEDGER_KEY: kept} if changed else {})


# A workspace token as ``new_token`` makes it: no key separator, and nothing a key
# pattern would read as a wildcard.
_PLAIN_TOKEN = re.compile(r"[A-Za-z0-9_-]+")
# Passes :func:`_purge_residue` makes: list, delete, list again to confirm.
_RESIDUE_PASSES = 3


def _stored_generations(token: str, slots) -> Optional[Dict[Tuple[str, str], List[str]]]:
    """Return the job data the cache holds for ``slots``: ``{(slot, job id): keys}``.

    Read from the cache itself, by listing this workspace's own job keys (an
    incremental scan limited to its prefix), not from the pointers or the ledger: it
    is what still finds a result after both of those are gone. Each key is parsed and
    has to carry exactly this token, so another workspace's data is never returned.

    ``None`` means the cache could not say. That is never "nothing is stored".
    """
    token = str(token)
    if not _PLAIN_TOKEN.fullmatch(token):
        return None
    keys = atomic.list_keys(f"{CACHE_PREFIX}:{token}:*:job:*")
    if keys is None:
        return None
    found: Dict[Tuple[str, str], List[str]] = {}
    for key in keys:
        parts = _parse_job_key(key)
        if parts is not None and parts[0] == token and parts[1] in slots:
            found.setdefault((parts[1], parts[2]), []).append(key)
    return found


def _purge_residue(token: str, slots) -> bool:
    """Delete the job data of ``slots`` that no index led to. Returns whether none is left.

    :func:`_purge_generations` finds jobs through the slot's pointer and the ledger.
    When both have been lost for a job (each evicted on its own, or cache state
    partly lost) its result and workbook are still stored and nothing names them.
    This looks at what is actually stored instead, and is what lets a clear or a
    remove say that the data is gone rather than that the indexes are.

    The delete is a transaction guarded on the workspace record, the pointers, and
    the ledger. The one generation left alone is a slot's current job in a workspace
    that still exists: a result published since. Everything else stored for the
    slots goes, together with any ledger entry it still has, so the account never
    drops below what is stored. Publishing is guarded on the same keys, so a result
    cannot appear between the decision and the delete.

    ``True`` only after a listing that shows nothing left to delete. ``False`` when
    the keys could not be listed or the delete could not be confirmed: the data may
    still be there, and :func:`sweep_unindexed_job_data` removes it later.
    """
    slots = tuple(slots)
    meta_key = _meta_key(token)
    pointer_keys = {slot: _pointer_key(token, slot) for slot in slots}
    guards = [meta_key] + list(pointer_keys.values()) + [_LEDGER_KEY]
    for _attempt in range(_RESIDUE_PASSES):
        stored = _stored_generations(token, slots)
        if stored is None:
            return False

        def plan(values, stored=stored):
            exists = isinstance(values[meta_key], dict)
            stale = sorted(
                (slot, job_id)
                for slot, job_id in stored
                if not (exists and _marker_job_id(values[pointer_keys[slot]]) == job_id)
            )
            if not stale:
                return atomic.Abort("clean")
            deletes: List[str] = []
            for slot, job_id in stale:
                deletes.extend(_job_data_keys(token, slot, job_id))
            dropped = {_ledger_entry_id(token, slot, job_id) for slot, job_id in stale}
            kept, changed = _ledger_update(values[_LEDGER_KEY], lambda entry_id: entry_id in dropped)
            return atomic.Plan(sets={_LEDGER_KEY: kept} if changed else {}, deletes=deletes)

        outcome = atomic.transact(guards, plan, SCAN_PROCESSING_TTL)
        if outcome.reason == "clean" and not outcome.failed:
            return True
        if not outcome.applied:
            return False
    return False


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
        # another job. The ledger entry is deliberately left: if the delete did not
        # happen either, the data is still accounted for, and housekeeping removes
        # whatever is left of the job together with the entry.
        cache.delete_many(data_keys)


def begin_job(token: str, slot: str, job_id: str, *, filename: str) -> bool:
    """Make ``job_id`` the slot's current generation.

    One transaction: it verifies that ``job_id`` *still* owns the slot lock (not merely
    that it acquired it earlier) and that the workspace still exists, swaps the
    pointer, and deletes the data and ledger entry of every earlier generation of the
    slot, whether the old pointer still names it or only the ledger does. Returns
    ``False`` and releases the lock (if still owned) when any of that does not hold;
    the pointer and the earlier data are then untouched.
    """
    lock_key = _lock_key(token, slot)
    meta_key = _meta_key(token)
    pointer_key = _pointer_key(token, slot)

    def plan(values):
        if _marker_job_id(values[lock_key]) != job_id:
            return atomic.Abort("lock_lost")
        if not isinstance(values[meta_key], dict):
            return atomic.Abort("cleared")
        deletes, sets = _purge_generations(token, [slot], values, keep=(slot, job_id))
        sets[pointer_key] = {"job_id": job_id, "filename": filename}
        # The workspace record must outlive everything it owns.
        sets[meta_key] = values[meta_key]
        return atomic.Plan(sets=sets, deletes=deletes)

    outcome = atomic.transact(
        [lock_key, meta_key, pointer_key, _LEDGER_KEY], plan, SCAN_PROCESSING_TTL
    )
    if not outcome.applied:
        release_slot(token, slot, job_id)
        return False
    # An earlier generation that neither the pointer nor the ledger named any more
    # is replaced too. Not confirmed is not a reason to refuse the upload:
    # housekeeping removes what is left.
    if not _purge_residue(token, [slot]):
        logger.info("Earlier Scan Processing data for a replaced upload is left to housekeeping")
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


def _renew_reachability(token: str, slot: str, values: Mapping[str, Any]) -> Dict[str, Any]:
    """Sets that give the slot's pointer and the workspace record the data's lifetime.

    Returned for the *end* of a plan's sets: on the non-atomic test backend the keys
    written last expire last, so the data is never left behind by its pointer.
    """
    pointer_key = _pointer_key(token, slot)
    meta_key = _meta_key(token)
    return {pointer_key: values[pointer_key], meta_key: values[meta_key]}


def publish_error(token: str, slot: str, job_id: str, message: str) -> bool:
    """Record ``job_id``'s failure. A stale job's error is discarded (returns ``False``).

    One transaction, which verifies the job is still current, writes the error and its
    ledger entry, removes any result the job may have left (a publish whose outcome
    was uncertain), and renews the pointer and the workspace record so the error
    cannot outlive the means of finding and deleting it.
    """
    guard_keys, check = _current_generation_plan(token, slot, job_id)
    error_key = _error_key(token, slot, job_id)
    entry_id = _ledger_entry_id(token, slot, job_id)

    def plan(values):
        meta = check(values)
        if meta is None:
            return atomic.Abort(PUBLISH_STALE)
        owner_id = meta.get("owner_id")
        deletes, _sets = _purge_generations(token, [slot], values, keep=(slot, job_id))
        deletes.extend([_result_key(token, slot, job_id), _xlsx_key(token, slot, job_id)])
        ledger, _changed = _ledger_update(values[_LEDGER_KEY], _slot_entry_filter(token, slot))
        recorded = sorted(
            (entry["e"], candidate)
            for candidate, entry in ledger.items()
            if _is_error_entry(entry) and entry.get("u") == owner_id
        )
        while len(recorded) >= _MAX_ERROR_ENTRIES_PER_USER:
            _expires, oldest = recorded.pop(0)
            parts = _split_entry_id(oldest)
            if parts is not None:
                deletes.extend(_job_data_keys(*parts))
            del ledger[oldest]
        ledger[entry_id] = {
            "u": owner_id,
            "b": 0,
            "e": time.time() + SCAN_PROCESSING_TTL,
            "k": _ENTRY_ERROR,
        }
        sets: Dict[str, Any] = {_LEDGER_KEY: ledger, error_key: {"message": message}}
        sets.update(_renew_reachability(token, slot, values))
        return atomic.Plan(sets=sets, deletes=deletes)

    return atomic.transact(guard_keys + [_LEDGER_KEY], plan, SCAN_PROCESSING_TTL).applied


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

    The same transaction rewrites the slot's pointer and the workspace record, so all
    of them share one expiry: SCAN_PROCESSING_TTL from this publication, never later.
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
        # Any other generation the ledger still names for this slot goes with its data.
        deletes, _sets = _purge_generations(token, [slot], values, keep=(slot, job_id))
        deletes.append(_error_key(token, slot, job_id))
        entry = {"u": owner_id, "b": size, "e": time.time() + SCAN_PROCESSING_TTL}
        if xlsx_bytes:
            entry["x"] = 1
        ledger[entry_id] = entry
        # On Redis these are one atomic script. The order only matters for the
        # non-atomic test backend: the ledger first, so an interrupted write is
        # over-counted (and reconciled) rather than stored outside the quota, then the
        # workbook, so a readable result always has its workbook, and the pointer and
        # workspace record last, so they expire last.
        sets: Dict[str, Any] = {_LEDGER_KEY: ledger}
        if xlsx_bytes:
            sets[xlsx_key] = bytes(xlsx_bytes)
        sets[result_key] = dict(payload)
        sets.update(_renew_reachability(token, slot, values))
        return atomic.Plan(sets=sets, deletes=deletes)

    keys = guard_keys + [_LEDGER_KEY]
    outcome = atomic.transact(keys, plan, SCAN_PROCESSING_TTL)
    if outcome.reason in (PUBLISH_QUOTA_USER, PUBLISH_QUOTA_GLOBAL) and reconcile_retention():
        # Entries for results the cache no longer holds were counted; try once more.
        outcome = atomic.transact(keys, plan, SCAN_PROCESSING_TTL)

    if outcome.applied:
        stored = cache.has_key(result_key) and (not xlsx_bytes or cache.has_key(xlsx_key))
        if stored:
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


def delete_result(token: str, slot: str) -> bool:
    """Drop the slot's pointer, lock, every job's data, and their ledger entries, together.

    One transaction, so a still-running job for this slot is stale from the same
    instant its data disappears, and nothing it does afterwards can be stored. The
    jobs come from the pointer and from the ledger, so data whose pointer is already
    gone is deleted as well.

    Returns whether the delete is confirmed: the transaction was applied, and a
    listing of the slot's stored keys then shows no job data left
    (:func:`_purge_residue`). On ``False`` nothing may be assumed deleted. When the
    transaction itself was not completed nothing is deleted piecemeal either, so
    whatever survives is still accounted for and still reachable.
    """
    pointer_key = _pointer_key(token, slot)
    lock_key = _lock_key(token, slot)

    def plan(values):
        deletes, sets = _purge_generations(token, [slot], values)
        return atomic.Plan(sets=sets, deletes=[pointer_key, lock_key] + deletes)

    if not atomic.transact([pointer_key, _LEDGER_KEY], plan, SCAN_PROCESSING_TTL).applied:
        return False
    return _purge_residue(token, [slot])


REMOVED = "removed"
REMOVE_BUSY = "busy"
REMOVE_FAILED = "failed"


def remove_slot(token: str, slot: str) -> str:
    """Remove a slot's result. Returns :data:`REMOVED`, :data:`REMOVE_BUSY`, or :data:`REMOVE_FAILED`.

    Takes the slot lock itself, then deletes the pointer, the data, the ledger
    entries, and its own lock in one transaction that verifies it still holds that
    lock, so it cannot interleave with an upload being admitted for the same slot.

    :data:`REMOVED` is returned only once a listing of the slot's stored keys shows no
    job data left: the transaction deletes what the pointer and the ledger name, and
    :func:`_purge_residue` deletes a result that neither of them named any more.

    :data:`REMOVE_BUSY` means an upload is being processed and nothing was touched.
    :data:`REMOVE_FAILED` means the cache did not confirm the delete: the result may
    or may not still be there, and the caller must not report it as removed. That
    includes a slot whose pointer and ledger entries are gone but whose stored keys
    could not be listed afterwards; removing it again, or housekeeping, finishes it.
    """
    owner = new_job_id()
    lock_key = _lock_key(token, slot)
    pointer_key = _pointer_key(token, slot)
    if not atomic.add(lock_key, {"kind": "remove", "job_id": owner}, _REMOVE_LOCK_TTL):
        # ``add`` also fails when the cache is down; that is not "busy".
        return REMOVE_BUSY if atomic.healthy() else REMOVE_FAILED

    def plan(values):
        if _marker_job_id(values[lock_key]) != owner:
            return atomic.Abort("lock_lost")
        deletes, sets = _purge_generations(token, [slot], values)
        return atomic.Plan(sets=sets, deletes=[pointer_key, lock_key] + deletes)

    outcome = atomic.transact([lock_key, pointer_key, _LEDGER_KEY], plan, SCAN_PROCESSING_TTL)
    if outcome.applied:
        if _purge_residue(token, [slot]):
            return REMOVED
        logger.warning(
            "A Scan Processing result could not be confirmed removed; housekeeping will retry"
        )
        return REMOVE_FAILED
    release_slot(token, slot, owner)
    return REMOVE_FAILED if outcome.failed else REMOVE_BUSY


def remove_result(token: str, slot: str) -> bool:
    """Whether :func:`remove_slot` removed the slot's result."""
    return remove_slot(token, slot) == REMOVED


def _invalidate_workspace(token: str) -> bool:
    """Delete only the workspace record. Returns whether that is confirmed."""
    meta_key = _meta_key(token)
    return atomic.transact(
        [meta_key], lambda values: atomic.Plan(deletes=[meta_key]), SCAN_PROCESSING_TTL
    ).applied


CLEARED = "cleared"
CLEAR_PENDING = "pending"
CLEAR_FAILED = "failed"


def delete_workspace(token: str) -> str:
    """Delete a workspace: its record, pointers, locks, every job's data, ledger entries.

    One transaction. Deleting the workspace record in it is what makes every job
    still running for the workspace stale (their writes are guarded on it). The jobs
    are taken from the ledger as well as from the pointers.

    The pointers and the ledger are indexes, and a job that both have lost is not in
    that transaction. So once it is applied the workspace's stored keys are listed
    and whatever job data is left is deleted (:func:`_purge_residue`). Returns
    :data:`CLEARED` only when that listing shows nothing left: the claim is about the
    data, not about the indexes.

    :data:`CLEAR_PENDING` means the workspace is closed (nothing can read it or write
    to it, and every running job is stale) but the deletion of its data is not
    confirmed: either the transaction was not completed and only the workspace record
    was deleted, in a second, smaller transaction, or the stored keys could not be
    listed or deleted afterwards. Housekeeping deletes the rest:
    :func:`reconcile_retention` what the ledger still names,
    :func:`sweep_unindexed_job_data` what it does not. :data:`CLEAR_FAILED` says that
    not even closing it is confirmed, so the workspace may be untouched. Neither is
    ever reported as cleared.
    """
    meta_key = _meta_key(token)
    pointer_keys = [_pointer_key(token, slot) for slot in SLOTS]
    lock_keys = [_lock_key(token, slot) for slot in SLOTS]

    def plan(values):
        deletes, sets = _purge_generations(token, SLOTS, values)
        return atomic.Plan(sets=sets, deletes=[meta_key] + pointer_keys + lock_keys + deletes)

    if atomic.transact([meta_key] + pointer_keys + [_LEDGER_KEY], plan, SCAN_PROCESSING_TTL).applied:
        if _purge_residue(token, SLOTS):
            return CLEARED
        logger.warning(
            "A cleared Scan Processing workspace may still have stored data; housekeeping will retry"
        )
        return CLEAR_PENDING
    logger.warning(
        "A Scan Processing workspace could not be confirmed cleared; housekeeping will retry"
    )
    return CLEAR_PENDING if _invalidate_workspace(token) else CLEAR_FAILED


def delete_all(token: str) -> bool:
    """Whether :func:`delete_workspace` confirmed the workspace cleared."""
    return delete_workspace(token) == CLEARED


# ---------------------------------------------------------------------------
# Temporary upload files (shared media volume, worker-side cleanup)
# ---------------------------------------------------------------------------
#
# Parked-byte accounting. ``SCAN_PROCESSING_MAX_PARKED_BYTES`` caps the uploads parked
# for workers. Listing the directory and then saving a file are two steps, so the cap
# is enforced by a *reservation* taken before the write, in one transaction on a single
# cache key (``_PARKED_KEY``: one entry per job with its bytes, path, time, and expiry):
#
#   usage = bytes of every live reservation
#         + size of every stored file that no live reservation names
#
# A file is therefore counted from the moment its job reserves it (before a byte is
# written) until it is confirmed deleted: while its reservation lives it is counted
# through the reservation, and if the reservation expires or is lost first (dead
# worker, evicted key) it is counted through the storage listing, which is also how
# files parked by an earlier release are counted. A reservation is released only by
# its own job, only after its file is confirmed gone; one that cannot be released is
# left to expire and to :func:`reconcile_parked_storage`.
#
# The storage is assumed to be the shared media volume (``FileSystemStorage``), which
# can list the directory and report file sizes. If either fails, nothing is admitted.


class ParkedStorageFull(RuntimeError):
    """The parked-upload directory is at ``SCAN_PROCESSING_MAX_PARKED_BYTES``."""


class ParkedStorageUnavailable(ParkedStorageFull):
    """Parked-upload usage cannot be established (storage or cache), so nothing is stored."""


_PARKED_KEY = f"{CACHE_PREFIX}:parked"


def _upload_marker_key(storage_path: str) -> str:
    return f"{CACHE_PREFIX}:upload:{os.path.basename(str(storage_path))}"


def _parked_write_grace() -> int:
    """Seconds after which a reservation whose file never appeared is abandoned."""
    return max(upload_stage_timeout(), 2 * 60)


def _live_reservations(raw: Any, now: Optional[float] = None) -> Dict[str, Dict[str, Any]]:
    """Return the well-formed, unexpired parked-byte reservations, keyed by job id."""
    now = time.time() if now is None else now
    live: Dict[str, Dict[str, Any]] = {}
    if not isinstance(raw, dict):
        return live
    for job_id, entry in raw.items():
        if not isinstance(entry, dict):
            continue
        try:
            size = int(entry.get("b", 0))
            expires = float(entry.get("e", 0))
            taken = float(entry.get("t", 0))
        except (TypeError, ValueError):
            continue
        if expires > now:
            live[str(job_id)] = {
                "b": max(size, 0),
                "e": expires,
                "t": taken,
                "p": str(entry.get("p") or ""),
            }
    return live


def _list_parked_files() -> Dict[str, int]:
    """Return ``{storage path: size}`` of the parked uploads.

    Raises :class:`ParkedStorageUnavailable` when the directory cannot be listed or a
    file's size cannot be read: an unknown size is not treated as zero.
    """
    try:
        _directories, names = default_storage.listdir(TEMP_UPLOAD_DIR)
    except FileNotFoundError:
        return {}  # nothing has been parked yet
    except (OSError, NotImplementedError) as exc:
        raise ParkedStorageUnavailable("Scan Processing upload storage cannot be listed") from exc
    files: Dict[str, int] = {}
    for name in names:
        path = f"{TEMP_UPLOAD_DIR}/{name}"
        try:
            files[path] = int(default_storage.size(path))
        except FileNotFoundError:
            continue  # deleted since the listing
        except (OSError, NotImplementedError, TypeError, ValueError) as exc:
            raise ParkedStorageUnavailable(
                "Scan Processing upload storage cannot report file sizes"
            ) from exc
    return files


def _parked_usage(reservations: Mapping[str, Mapping[str, Any]], files: Mapping[str, int]) -> int:
    reserved_paths = {entry["p"] for entry in reservations.values() if entry.get("p")}
    unreserved = sum(size for path, size in files.items() if path not in reserved_paths)
    return sum(entry["b"] for entry in reservations.values()) + unreserved


def parked_upload_bytes() -> int:
    """Bytes counted against the parked-upload cap: reservations plus unreserved files.

    Raises :class:`ParkedStorageUnavailable` if the storage cannot be measured.
    """
    return _parked_usage(_live_reservations(cache.get(_PARKED_KEY)), _list_parked_files())


def reserve_parked_bytes(job_id: str, size: int, storage_path: str) -> None:
    """Reserve ``size`` parked bytes for ``job_id``'s file at ``storage_path``.

    Atomic across processes: of several uploads reserving at once, only those that fit
    under :func:`max_parked_bytes` together succeed. Raises :class:`ParkedStorageFull`
    when it does not fit and :class:`ParkedStorageUnavailable` when the storage or the
    cache could not answer; nothing is reserved in either case.
    """
    if not job_id or size < 0:
        raise ParkedStorageUnavailable("A parked upload needs a job and a size")
    files = _list_parked_files()
    cap = max_parked_bytes()
    lifetime = job_lock_ttl()

    def plan(values):
        now = time.time()
        live = _live_reservations(values[_PARKED_KEY], now)
        if job_id in live:
            return atomic.Abort("duplicate")
        if _parked_usage(live, files) + size > cap:
            return atomic.Abort("full")
        live[job_id] = {"b": size, "e": now + lifetime, "t": now, "p": storage_path}
        return atomic.Plan(sets={_PARKED_KEY: live})

    outcome = atomic.transact([_PARKED_KEY], plan, lifetime + _LOCK_GRACE_SECONDS)
    if outcome.applied:
        return
    if outcome.failed:
        # The reservation may or may not exist. It names no stored file, so
        # reconcile_parked_storage() drops it after the write grace period.
        raise ParkedStorageUnavailable("Scan Processing upload storage could not be reserved")
    raise ParkedStorageFull("Scan Processing upload storage is full")


def _release_parked_bytes(job_id: str = "", storage_path: str = "") -> bool:
    """Drop the reservation matching ``job_id`` and/or ``storage_path`` (all given must match)."""
    if not job_id and not storage_path:
        return False

    def plan(values):
        live = _live_reservations(values[_PARKED_KEY])
        kept = {
            owner: entry
            for owner, entry in live.items()
            if (job_id and owner != job_id) or (storage_path and entry["p"] != storage_path)
        }
        if len(kept) == len(live):
            return atomic.Abort("absent")
        return atomic.Plan(sets={_PARKED_KEY: kept})

    return atomic.transact([_PARKED_KEY], plan, job_lock_ttl() + _LOCK_GRACE_SECONDS).applied


def _rebind_parked_path(job_id: str, storage_path: str) -> bool:
    """Point ``job_id``'s reservation at the path the storage actually used."""

    def plan(values):
        live = _live_reservations(values[_PARKED_KEY])
        if job_id not in live:
            return atomic.Abort("absent")
        live[job_id]["p"] = storage_path
        return atomic.Plan(sets={_PARKED_KEY: live})

    return atomic.transact([_PARKED_KEY], plan, job_lock_ttl() + _LOCK_GRACE_SECONDS).applied


def _remove_parked_file(storage_path: str) -> bool:
    """Delete a parked file. ``True`` only when the storage confirms it is gone."""
    try:
        default_storage.delete(storage_path)
        return not default_storage.exists(storage_path)
    except (OSError, NotImplementedError):
        logger.warning("Could not delete Scan Processing upload %s", storage_path, exc_info=True)
        return False


def save_temp_upload(upload, *, job_id: str = "") -> str:
    """Move an uploaded file to the shared media volume and return its storage path.

    The file's bytes are reserved against :func:`max_parked_bytes` first (see
    :func:`reserve_parked_bytes`); :class:`ParkedStorageFull` is raised when they do
    not fit even after reclaiming what dead jobs left behind, and
    :class:`ParkedStorageUnavailable` when usage cannot be established. A marker
    naming the file is written to the cache as well and lives as long as the job's
    lock could; the housekeeping never deletes a file whose marker or reservation is
    still there.

    If the write fails, is cut short, or is cancelled, the partial file is deleted and
    the reservation released, in that order. If the partial file cannot be deleted
    the reservation is kept: the bytes are still on disk and still count.
    """
    try:
        size = int(upload.size)
    except (AttributeError, TypeError, ValueError) as exc:
        raise ParkedStorageUnavailable("The size of the upload is not known") from exc
    owner = job_id or new_job_id()
    requested = f"{TEMP_UPLOAD_DIR}/{uuid.uuid4().hex}.xml"
    try:
        try:
            reserve_parked_bytes(owner, size, requested)
        except ParkedStorageUnavailable:
            raise
        except ParkedStorageFull:
            cleanup_stale_uploads()
            reconcile_parked_storage()
            reserve_parked_bytes(owner, size, requested)
    except ParkedStorageUnavailable:
        # An unconfirmed reservation may exist; it stands for no file.
        _release_parked_bytes(job_id=owner)
        raise

    marker = {"job_id": job_id, "parked": timezone.now().isoformat()}
    saved = requested
    try:
        cache.set(_upload_marker_key(requested), marker, job_lock_ttl())
        saved = default_storage.save(requested, upload)
        if saved != requested:
            cache.set(_upload_marker_key(saved), marker, job_lock_ttl())
            cache.delete(_upload_marker_key(requested))
            if not _rebind_parked_path(owner, saved):
                raise ParkedStorageUnavailable("The parked upload could not be accounted for")
        if int(default_storage.size(saved)) > size:
            raise ParkedStorageUnavailable("The parked upload is larger than its reservation")
    except BaseException:
        # Failed, partial, or cancelled write. BaseException: a cancelled request
        # must not leave unaccounted bytes behind either.
        removed = all([_remove_parked_file(path) for path in {requested, saved}])
        if removed:
            cache.delete_many([_upload_marker_key(requested), _upload_marker_key(saved)])
            _release_parked_bytes(job_id=owner)
        raise
    return saved


def delete_temp_upload(storage_path: Optional[str], *, job_id: str = "") -> bool:
    """Delete a parked upload, then its marker and its parked-byte reservation.

    Returns whether the file is confirmed gone. The reservation is released only
    then; if the storage fails, the file's bytes stay reserved (and, once the
    reservation expires, counted from the storage listing) until housekeeping manages
    to delete the file. With ``job_id``, a file reserved by a *different* job is left
    alone, so a stale worker cannot delete or un-count a newer job's upload.
    """
    if not storage_path:
        return True
    if job_id:
        for owner, entry in _live_reservations(cache.get(_PARKED_KEY)).items():
            if entry["p"] == storage_path and owner != job_id:
                logger.warning(
                    "Refused to delete Scan Processing upload %s: reserved by another job", storage_path
                )
                return False
    if not _remove_parked_file(storage_path):
        return False
    cache.delete(_upload_marker_key(storage_path))
    _release_parked_bytes(job_id=job_id, storage_path=storage_path)
    return True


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
    :func:`stale_upload_max_age`) *and* its cache marker is gone *and* no live
    parked-byte reservation names it; any one of those keeps it. With the cache
    unreachable the marker and the reservation read as absent, which leaves the age
    rule, and that rule alone already outlasts every live job.
    """
    if max_age is None:
        max_age = stale_upload_max_age()
    try:
        _directories, files = default_storage.listdir(TEMP_UPLOAD_DIR)
    except (FileNotFoundError, NotADirectoryError, OSError):
        return 0
    cutoff = timezone.now() - max_age
    reserved = {entry["p"] for entry in _live_reservations(cache.get(_PARKED_KEY)).values()}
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
        if path in reserved or cache.get(_upload_marker_key(path)) is not None:
            continue
        if delete_temp_upload(path):
            removed += 1
    return removed


def reconcile_parked_storage() -> int:
    """Drop parked-byte reservations that no longer stand for anything. Returns the count.

    Two kinds: reservations past their expiry (their files, if any, are counted from
    the storage listing from then on and deleted by :func:`cleanup_stale_uploads` once
    old enough), and reservations whose file does not exist although the write should
    long have started (the request died between reserving and writing, or the file
    was deleted but the release was lost). A reservation whose file exists is never
    dropped here, and neither is a young one: both may belong to a live job.

    Does nothing when the cache or the storage cannot be read.
    """
    if not atomic.healthy():
        return 0
    raw = cache.get(_PARKED_KEY)
    if not isinstance(raw, dict) or not raw:
        return 0
    try:
        files = _list_parked_files()
    except ParkedStorageUnavailable:
        return 0
    now = time.time()
    grace = _parked_write_grace()
    observed = _live_reservations(raw, now)
    abandoned = {
        owner: entry
        for owner, entry in observed.items()
        if entry["p"] not in files and now - entry["t"] > grace
    }
    if not abandoned and len(observed) == len(raw):
        return 0

    state = {"released": 0}

    def plan(values):
        stored = values[_PARKED_KEY]
        live = _live_reservations(stored)
        total = len(stored) if isinstance(stored, dict) else 0
        for owner, entry in abandoned.items():
            # Only the reservation that was examined: same job, same file, same time.
            if live.get(owner) == entry:
                del live[owner]
        state["released"] = total - len(live)
        if not state["released"]:
            return atomic.Abort("unchanged")
        return atomic.Plan(sets={_PARKED_KEY: live})

    outcome = atomic.transact([_PARKED_KEY], plan, job_lock_ttl() + _LOCK_GRACE_SECONDS)
    return state["released"] if outcome.applied else 0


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
    command; it does not depend on anyone uploading again. Besides the files, this is
    where parked-byte reservations are reconciled with the storage, and the retention
    ledger with the cache, in both directions: entries whose job is unreachable or
    incomplete are removed with the job's remaining data, and data no entry accounts
    for is deleted. A clear or remove that could not be confirmed is finished here.
    """
    return {
        "uploads_removed": cleanup_stale_uploads(),
        "parked_reservations_released": reconcile_parked_storage(),
        "temp_workbooks_removed": cleanup_stale_temp_workbooks(),
        "ledger_entries_removed": reconcile_retention(),
        "unindexed_keys_removed": sweep_unindexed_job_data(),
    }


# ---------------------------------------------------------------------------
# Worker resource bounds
# ---------------------------------------------------------------------------


def job_memory_limit_bytes() -> int:
    """Configured address-space allowance for one job, or 0 when the limit is off."""
    try:
        value = int(getattr(settings, "SCAN_PROCESSING_JOB_MEMORY_LIMIT_BYTES", 0) or 0)
    except (TypeError, ValueError):
        return 0
    return max(value, 0)


def _address_space_bytes() -> Optional[int]:
    """Size of this process's address space (Linux ``/proc``), or ``None`` if unknown."""
    try:
        with open("/proc/self/statm", "rb") as handle:
            pages = int(handle.read().split()[0])
        return pages * os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError, IndexError, AttributeError):
        return None


def in_dedicated_worker() -> bool:
    """Whether this code runs as a queued task in a Django-Q worker process.

    False when Django-Q runs tasks inline (``Q_CLUSTER["sync"]``, as in tests) or the
    caller is not the process's main thread, i.e. whenever the process may also be
    serving web requests. Process-wide limits must not be set there.
    """
    if (getattr(settings, "Q_CLUSTER", {}) or {}).get("sync"):
        return False
    return threading.current_thread() is threading.main_thread()


@contextlib.contextmanager
def job_memory_limit(limit_bytes: Optional[int] = None, *, force: bool = False):
    """Cap how much address space this process may add while one job runs.

    An *enforced* limit, unlike the measured estimates in the settings comments: for
    the duration of the block the soft ``RLIMIT_AS`` of the process is set to its
    current address-space size plus ``limit_bytes`` (default
    ``SCAN_PROCESSING_JOB_MEMORY_LIMIT_BYTES``; 0 disables it), and restored
    afterwards. An allocation beyond it fails with :class:`MemoryError` in this
    process instead of growing until the host or the container's memory limit kills
    something. Yields the limit that was set, or ``None`` when none was.

    Limitations, all deliberate:

    * Linux only. macOS accepts ``RLIMIT_AS`` but does not enforce it, and without
      ``/proc`` the current size is unknown; nothing is set there.
    * It bounds address space, not resident memory. Memory the allocator already
      holds from earlier tasks is not counted, so this is "at most ``limit_bytes``
      more than the worker had when the job started", not a cap on the process. The
      cap on the process is the container memory limit (see ``production.yml``).
    * The limit is process-wide while set, so it is applied only in a dedicated
      Django-Q worker (:func:`in_dedicated_worker`), never in a process that serves
      web requests. ``force`` is for tests.
    * Only the soft limit is changed and the hard limit is never raised; if the
      process already runs under a lower limit, that one stays.
    """
    limit = job_memory_limit_bytes() if limit_bytes is None else max(int(limit_bytes), 0)
    if not limit or not sys.platform.startswith("linux") or not (force or in_dedicated_worker()):
        yield None
        return
    try:
        # Standard Libraries
        import resource

        current = _address_space_bytes()
        soft, hard = resource.getrlimit(resource.RLIMIT_AS)
        if current is None:
            raise OSError("the address-space size of the process is not known")
        wanted = current + limit
        if hard != resource.RLIM_INFINITY:
            wanted = min(wanted, hard)
        if soft != resource.RLIM_INFINITY and soft <= wanted:
            wanted = None  # already under a limit at least as strict
        else:
            resource.setrlimit(resource.RLIMIT_AS, (wanted, hard))
    except (ImportError, OSError, ValueError):
        logger.warning("The Scan Processing job memory limit could not be applied", exc_info=True)
        yield None
        return
    try:
        yield wanted
    finally:
        if wanted is not None:
            try:
                resource.setrlimit(resource.RLIMIT_AS, (soft, hard))
            except (OSError, ValueError):  # pragma: no cover - lowering succeeded, so this does too
                logger.warning("The Scan Processing job memory limit could not be lifted", exc_info=True)


@contextlib.contextmanager
def _bounded_workbook(label: str):
    """Abort workbook generation once it has written more text than a result may hold.

    The check on the finished file (``SCAN_PROCESSING_MAX_RESULT_BYTES``) only runs
    after everything was generated. This bounds the generation itself: the writers in
    ``data_parsers`` count the text of every cell they write and stop at
    :func:`max_workbook_cell_bytes`, which bounds the row files in the temp directory
    (and, for the in-memory Burp workbook, the worker's RAM) before the output exists.
    """
    try:
        with workbook_output_budget(max_workbook_cell_bytes()):
            yield
    except WorkbookBudgetExceeded as exc:
        raise OutputTooLarge(f"The generated {label} workbook is too large") from exc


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

    with _bounded_workbook("Nexpose"):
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

    with _bounded_workbook("Burp"):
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
