"""Views for the project-less Scan Processing page.

State lives in the cache under a per-session token (see ``rolodex/scan_processing.py``);
no view here touches the database beyond the matrix lookups the parsers make.
"""

# Standard Libraries
import logging
from typing import Any, Dict, List, Optional

# Django Imports
from django.conf import settings
from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin
from django.core.files import uploadhandler
from django.http import HttpResponse, HttpResponseRedirect, JsonResponse
from django.shortcuts import render
from django.urls import reverse
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_exempt, csrf_protect
from django.views.generic import View

# 3rd Party Libraries
from django_q.tasks import async_task

# Ghostwriter Libraries
from ghostwriter.modules.shared import add_content_disposition_header
from ghostwriter.rolodex import scan_processing as store
from ghostwriter.rolodex import scan_processing_ingress as ingress
from ghostwriter.rolodex.data_parsers import (
    summarize_nexpose_matrix_gaps,
    summarize_web_issue_matrix_gaps,
)
from ghostwriter.rolodex.forms_workbook import ScanProcessingUploadForm
from ghostwriter.rolodex.views import render_nexpose_missing_csv, render_web_issue_missing_csv

logger = logging.getLogger(__name__)

XLSX_CONTENT_TYPE = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"

# Read-only workbook fields shown on the Nexpose card, with the labels the project
# workbook modal uses (project_detail.html, areaSubsectionConfig.external_nexpose). The
# analyst-only "Sub-Count" fields are never derived from a scan, so they are omitted.
NEXPOSE_FIELDS = (
    ("total", "Total Count"),
    ("total_high", "Total High"),
    ("total_med", "Total Medium"),
    ("total_low", "Total Low"),
    ("unique", "Unique Count"),
    ("unique_high_med", "Unique High/Medium"),
    ("majority_type", "Majority Vulnerability Type"),
    ("unique_majority", "Unique Majority Vulnerability Count"),
    ("minority_type", "Second-majority Vulnerability Type"),
    ("unique_minority", "Second-majority Vulnerability Count"),
)

WEB_COMBINED_FIELDS = (
    ("combined_unique", "Unique Combined Total"),
    ("combined_unique_high", "Unique Combined High"),
    ("combined_unique_med", "Unique Combined Medium"),
    ("combined_unique_low", "Unique Combined Low"),
)


def _build_state(token: str) -> Dict[str, Any]:
    artifacts, workbook = store.build_artifacts_view(token)
    return {"workbook_data": workbook, "data_artifacts": artifacts, "token": token}


def _field_rows(section: Dict[str, Any], fields) -> List[Dict[str, Any]]:
    return [
        {"key": key, "label": label, "value": section.get(key)} for key, label in fields
    ]


def _summary_of(metrics: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(metrics, dict):
        return None
    summary = metrics.get("summary")
    return summary if isinstance(summary, dict) else None


def build_page_context(token: str) -> Dict[str, Any]:
    """Build the template context for the page (no workbook bytes)."""
    artifacts, workbook = store.build_artifacts_view(token)
    processing = artifacts.get("processing_uploads") or {}
    errors = artifacts.get("scan_processing_errors") or {}

    nexpose_metrics = artifacts.get(store.NEXPOSE_METRICS_KEY)
    nexpose_processing = processing.get(store.UPLOAD_FIELD_NEXPOSE)
    nexpose = {
        "slot": store.SLOT_NEXPOSE,
        "upload_field": store.UPLOAD_FIELD_NEXPOSE,
        "has_result": isinstance(nexpose_metrics, dict),
        "file_name": artifacts.get(store.NEXPOSE_FILE_NAME_KEY) or "",
        "processing": bool(nexpose_processing),
        "processing_filename": (nexpose_processing or {}).get("filename") or "",
        "error": errors.get(store.UPLOAD_FIELD_NEXPOSE) or "",
        "fields": _field_rows(workbook.get("external_nexpose") or {}, NEXPOSE_FIELDS),
        "summary": _summary_of(nexpose_metrics),
        "has_file": bool(isinstance(nexpose_metrics, dict) and nexpose_metrics.get("xlsx")),
        "missing_entries": summarize_nexpose_matrix_gaps(artifacts).get(
            store.NEXPOSE_ARTIFACT_KEY, []
        ),
    }

    web_metrics = artifacts.get(store.WEB_METRICS_KEY)
    web_section = workbook.get("web") or {}
    web_processing = processing.get(store.UPLOAD_FIELD_BURP)
    web = {
        "slot": store.SLOT_WEB,
        "upload_field": store.UPLOAD_FIELD_BURP,
        "has_result": isinstance(web_metrics, dict),
        "file_name": artifacts.get(store.WEB_FILE_NAME_KEY) or "",
        "processing": bool(web_processing),
        "processing_filename": (web_processing or {}).get("filename") or "",
        "error": errors.get(store.UPLOAD_FIELD_BURP) or "",
        "sites": web_section.get("sites") or [],
        "combined": _field_rows(web_section, WEB_COMBINED_FIELDS),
        "summary": _summary_of(web_metrics),
        "has_file": bool(isinstance(web_metrics, dict) and web_metrics.get("xlsx")),
        "missing_entries": summarize_web_issue_matrix_gaps(artifacts),
    }

    urls = {
        "page": reverse("rolodex:scan_processing"),
        "upload": reverse("rolodex:ajax_upload_scan_processing_file"),
        "state": reverse("rolodex:ajax_scan_processing_state"),
        "clear": reverse("rolodex:ajax_clear_scan_processing"),
        "remove_nexpose": reverse(
            "rolodex:ajax_remove_scan_processing_result", kwargs={"slot": store.SLOT_NEXPOSE}
        ),
        "remove_web": reverse(
            "rolodex:ajax_remove_scan_processing_result", kwargs={"slot": store.SLOT_WEB}
        ),
        "nexpose_download": reverse("rolodex:scan_processing_nexpose_data_download"),
        "web_download": reverse("rolodex:scan_processing_web_data_download"),
        "nexpose_missing_download": reverse(
            "rolodex:scan_processing_nexpose_missing_download"
        ),
        "web_missing_download": reverse("rolodex:scan_processing_web_issue_missing_download"),
    }

    return {
        "scan_processing": {
            "token": token,
            "nexpose": nexpose,
            "web": web,
            "any_processing": nexpose["processing"] or web["processing"],
        },
        "scan_processing_urls": urls,
    }


def _first_form_error(form: ScanProcessingUploadForm) -> str:
    for errors in form.errors.values():
        for error in errors:
            return str(error)
    return "The upload could not be processed."


class ScanProcessingPage(LoginRequiredMixin, View):
    """Render the Scan Processing page from the caller's cached workspace."""

    def get(self, request, *args, **kwargs):
        token = store.get_or_create_token(request)
        return render(request, "rolodex/scan_processing.html", build_page_context(token))


class ScanProcessingState(LoginRequiredMixin, View):
    """Return the current workspace state as JSON (used by the page's polling fallback)."""

    def get(self, request, *args, **kwargs):
        token = store.get_or_create_token(request)
        return JsonResponse(_build_state(token))


def _busy_response(message: str, status: int = 429) -> JsonResponse:
    response = JsonResponse({"error": message}, status=status)
    response["Retry-After"] = "60"
    return response


# ``csrf_exempt`` only moves the CSRF check, it does not remove it: the middleware's
# own check reads ``request.POST``, which would parse (and spool to disk) the whole
# multipart body with Django's default, unbounded upload handlers before this view
# could install its own. The view therefore installs the bounded handler first and
# then runs the same check through ``csrf_protect`` on ``_receive``. This is the
# pattern Django documents for changing upload handlers on a CSRF-protected view.
@method_decorator(csrf_exempt, name="dispatch")
class ScanProcessingUpload(LoginRequiredMixin, View):
    """Accept a Nexpose or Burp XML upload and queue it for background processing.

    Order of work, cheapest first, nothing expensive before a limit has been applied:
    login (``LoginRequiredMixin``, no body read), declared ``Content-Length``, an
    upload-stage reservation (per account and global, across sessions), then the
    multipart parse through :class:`~ghostwriter.rolodex.scan_processing_ingress.ScanUploadHandler`
    (which counts the bytes actually received), the CSRF check, form validation with
    a bounded XML pre-read, and only then the processing admission and the queue.
    """

    http_method_names = ["post"]

    def post(self, request, *args, **kwargs):
        # Refuse a body no supported upload could have before reading any of it.
        try:
            content_length = int(request.META.get("CONTENT_LENGTH") or 0)
        except (TypeError, ValueError):
            content_length = 0
        if content_length > store.max_request_bytes():
            return JsonResponse({"error": ingress.TOO_LARGE_MESSAGE}, status=413)

        request_id = store.new_job_id()
        stage_keys, refused = store.acquire_upload_stage(request.user.pk, request_id)
        if stage_keys is None:
            if refused == "user":
                return _busy_response(
                    "You already have the maximum number of uploads in progress. "
                    "Wait for one to finish."
                )
            return _busy_response(ingress.BUSY_MESSAGE)

        try:
            handler = ingress.ScanUploadHandler(
                request,
                max_file_bytes=max(store.max_upload_bytes(field) for field in store.UPLOAD_FIELD_SLOTS),
                sniff_bytes=store.root_sniff_bytes(),
            )
            request.upload_handlers = [handler] + [
                uploadhandler.load_handler(path, request) for path in settings.FILE_UPLOAD_HANDLERS
            ]
            return self._receive(request, handler)
        finally:
            store.release_upload_stage(stage_keys, request_id)

    @method_decorator(csrf_protect)
    def _receive(self, request, handler) -> JsonResponse:
        """Runs after the CSRF check, which is what parsed the body."""
        token = store.get_or_create_token(request)
        upload_field = request.POST.get("upload_field")

        if handler.refused == ingress.REFUSED_TOO_LARGE:
            return JsonResponse({"error": handler.message}, status=413)
        if handler.refused == ingress.REFUSED_INVALID:
            label = store.UPLOAD_FIELD_LABELS.get(upload_field)
            message = f"The file is not a {label} export." if label else handler.message
            return JsonResponse({"error": message}, status=400)
        if handler.refused:
            return JsonResponse({"error": handler.message}, status=400)

        form = ScanProcessingUploadForm(request.POST, request.FILES)
        if not form.is_valid():
            status = 413 if form.has_error("file", code="too_large") else 400
            return JsonResponse({"error": _first_form_error(form)}, status=status)

        return self._queue(
            request, token, form.cleaned_data["upload_field"], form.cleaned_data["file"]
        )

    def _queue(self, request, token: str, upload_field: str, upload) -> JsonResponse:
        slot = store.UPLOAD_FIELD_SLOTS[upload_field]
        label = store.UPLOAD_FIELD_LABELS[upload_field]
        job_id = store.new_job_id()

        # Do not accept (and parse) a file whose result could not be kept anyway.
        full = store.retention_refusal(request.user.pk, token, slot)
        if full:
            return _busy_response(store.RETENTION_MESSAGES[full])

        # Atomic: at most one of several simultaneous requests for a slot gets past here.
        if not store.acquire_slot(token, slot, job_id, filename=upload.name):
            return JsonResponse(
                {"error": f"A {label} is already being processed. Wait for it to finish."},
                status=409,
            )

        admission_keys, refused = store.acquire_admission(request.user.pk, job_id)
        if admission_keys is None:
            store.release_slot(token, slot, job_id)
            if refused == "user":
                message = (
                    "You already have the maximum number of uploads being processed. "
                    "Wait for one to finish."
                )
            else:
                message = "The server is busy processing other uploads. Try again in a few minutes."
            response = JsonResponse({"error": message}, status=429)
            response["Retry-After"] = "60"
            return response

        storage_path = None
        try:
            store.cleanup_stale_uploads()
            storage_path = store.save_temp_upload(upload, job_id=job_id)
            # Make this job the slot's current generation *before* queueing: the worker
            # can start (and finish, in sync mode) before async_task returns.
            if not store.begin_job(token, slot, job_id, filename=upload.name):
                # The workspace was cleared, or the slot lock was lost while the file
                # was being stored; begin_job changed nothing and released the lock.
                store.delete_temp_upload(storage_path, job_id=job_id)
                store.release_admission(admission_keys, job_id)
                return JsonResponse(
                    {"error": "The session was cleared. Reload the page and try again."},
                    status=409,
                )
            task_id = async_task(
                "ghostwriter.rolodex.tasks.process_scan_processing_upload",
                token=token,
                username=request.user.get_clean_username(),
                upload_field=upload_field,
                storage_path=storage_path,
                original_filename=upload.name,
                job_id=job_id,
                admission_keys=admission_keys,
                group="Scan Processing",
                timeout=store.job_timeout(),
            )
        except store.ParkedStorageFull as exc:
            # Nothing was stored: the parked-byte reservation is taken before the write.
            store.abort_job(token, slot, job_id)
            store.release_admission(admission_keys, job_id)
            if isinstance(exc, store.ParkedStorageUnavailable):
                # Usage could not be established, so the upload is refused rather than
                # stored unaccounted.
                logger.error("Scan Processing upload storage could not be checked: %s", exc)
                return _busy_response(
                    "The server could not check its storage for uploads waiting to be "
                    "processed. Try again in a few minutes.",
                    status=503,
                )
            logger.warning("Scan Processing upload storage is full; refused %s", upload.name)
            return _busy_response(
                "The server is out of space for uploads waiting to be processed. "
                "Try again in a few minutes.",
                status=503,
            )
        except Exception:
            logger.exception("Failed to queue Scan Processing upload %s", upload.name)
            store.delete_temp_upload(storage_path, job_id=job_id)
            store.abort_job(token, slot, job_id)
            store.release_admission(admission_keys, job_id)
            return JsonResponse(
                {"error": "The upload could not be queued for processing. Try again."},
                status=503,
            )

        return JsonResponse(
            {
                "queued": True,
                "task_id": task_id,
                "upload_field": upload_field,
                "message": "Upload received. Processing in the background…",
            },
            status=202,
        )


class ScanProcessingRemove(LoginRequiredMixin, View):
    """Discard one slot's cached result and workbook."""

    http_method_names = ["post"]

    def post(self, request, slot: str, *args, **kwargs):
        if slot not in store.SLOTS:
            return JsonResponse({"error": "Unknown data type."}, status=400)
        token = store.get_or_create_token(request)
        outcome = store.remove_slot(token, slot)
        if outcome == store.REMOVE_BUSY:
            return JsonResponse(
                {"error": "That upload is still being processed. Wait for it to finish."},
                status=409,
            )
        if outcome != store.REMOVED:
            # The cache did not confirm the delete. Say so; never report it as removed.
            return _busy_response(
                "The server could not confirm that the data was removed. Try again.",
                status=503,
            )
        return JsonResponse(_build_state(token))


class ScanProcessingClear(LoginRequiredMixin, View):
    """Discard everything in the workspace and start a fresh one."""

    http_method_names = ["post"]

    def post(self, request, *args, **kwargs):
        token, outcome = store.clear_workspace(request)
        if outcome == store.CLEARED:
            return JsonResponse(_build_state(token))
        # Not confirmed deleted: an honest error, not an empty "cleared" state.
        if outcome == store.CLEAR_PENDING:
            # The session now names a fresh workspace. Django does not save sessions
            # on 5xx responses, so store that here.
            request.session.save()
            message = (
                "This session was closed and its results can no longer be opened, but the "
                "server could not confirm that they were deleted. They will be removed "
                "automatically within a few minutes."
            )
        else:
            message = (
                "The session could not be cleared because the server's cache did not "
                "respond. Nothing is confirmed deleted. Try again."
            )
        return _busy_response(message, status=503)


class _ScanProcessingDownload(LoginRequiredMixin, View):
    """Shared plumbing for the XLSX and CSV downloads."""

    def redirect_with_error(self, request, message: str) -> HttpResponseRedirect:
        messages.error(request, message)
        return HttpResponseRedirect(reverse("rolodex:scan_processing"))


class ScanProcessingNexposeDataDownload(_ScanProcessingDownload):
    def get(self, request, *args, **kwargs):
        token = store.get_or_create_token(request)
        # One read of the slot's current job: the workbook always matches the result.
        result, workbook_bytes = store.read_slot(token, store.SLOT_NEXPOSE)
        if not result or not workbook_bytes:
            return self.redirect_with_error(request, "No Nexpose data file is available.")
        metrics = result.get("metrics") if isinstance(result.get("metrics"), dict) else {}
        filename = metrics.get("xlsx_filename") or store.NEXPOSE_DEFAULT_XLSX_FILENAME
        response = HttpResponse(workbook_bytes, content_type=XLSX_CONTENT_TYPE)
        add_content_disposition_header(response, filename)
        return response


class ScanProcessingWebDataDownload(_ScanProcessingDownload):
    def get(self, request, *args, **kwargs):
        token = store.get_or_create_token(request)
        # One read of the slot's current job: the workbook always matches the result.
        result, workbook_bytes = store.read_slot(token, store.SLOT_WEB)
        if not result or not workbook_bytes:
            return self.redirect_with_error(request, "No Web data file is available.")
        metrics = result.get("metrics") if isinstance(result.get("metrics"), dict) else {}
        filename = metrics.get("xlsx_filename") or store.WEB_DEFAULT_XLSX_FILENAME
        response = HttpResponse(workbook_bytes, content_type=XLSX_CONTENT_TYPE)
        add_content_disposition_header(response, filename)
        return response


class ScanProcessingNexposeMissingDownload(_ScanProcessingDownload):
    def get(self, request, *args, **kwargs):
        token = store.get_or_create_token(request)
        artifacts, _workbook = store.build_artifacts_view(token)
        entries = summarize_nexpose_matrix_gaps(artifacts).get(store.NEXPOSE_ARTIFACT_KEY)
        if not entries:
            return self.redirect_with_error(
                request, "No missing Nexpose matrix entries are available for download."
            )
        response = HttpResponse(render_nexpose_missing_csv(entries), content_type="text/csv")
        add_content_disposition_header(response, "nexpose-missing.csv")
        return response


class ScanProcessingWebIssueMissingDownload(_ScanProcessingDownload):
    def get(self, request, *args, **kwargs):
        token = store.get_or_create_token(request)
        artifacts, _workbook = store.build_artifacts_view(token)
        entries = summarize_web_issue_matrix_gaps(artifacts)
        if not entries:
            return self.redirect_with_error(
                request, "No missing Web issues are available for download."
            )
        response = HttpResponse(render_web_issue_missing_csv(entries), content_type="text/csv")
        add_content_disposition_header(response, "burp-missing.csv")
        return response
