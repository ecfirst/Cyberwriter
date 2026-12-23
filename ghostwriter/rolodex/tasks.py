"""This contains tasks to be run using Django Q and Redis."""

# Standard Libraries
import datetime
import logging
from datetime import date
from typing import Any, Dict, List, Optional

# Django Imports
from django.core.files.storage import default_storage
from django.db import transaction
from django.utils import timezone

# 3rd Party Libraries
from asgiref.sync import async_to_sync
from channels.layers import get_channel_layer

# Ghostwriter Libraries
from ghostwriter.modules.notifications_slack import SlackNotification
from ghostwriter.rolodex import artifact_storage, scan_processing
from ghostwriter.rolodex.constants import FIREWALL_PARSE_ERROR_KEY
from ghostwriter.rolodex.models import Project, ProjectDataFile

# Using __name__ resolves to ghostwriter.rolodex.tasks
logger = logging.getLogger(__name__)

# A background rebuild may wait longer than a web request for the project's
# data lock: nobody is waiting on its answer.
TASK_DATA_LOCK_WAIT_SECONDS = 300

channel_layer = get_channel_layer()

# Every upload field process_project_data_upload (below) can be handed --
# each of ProjectWorkbookDataUpdate.post's async_upload_fields, rolodex/views.py
# -- mapped to the notification label, the data_artifacts key holding its
# metrics/summary once processed, and a human-readable name for the
# "doesn't look like a valid X" warning message. Kept here rather than
# reusing data_parsers.py's Nexpose-specific NEXPOSE_METRICS_KEY_MAP/
# NEXPOSE_XML_ARTIFACT_MAP chain (which only ever covered the three Nexpose
# fields, and silently resolved to a useless empty label/metrics_key for
# any other upload_field) since a flat, direct mapping covers every field
# this task handles, Nexpose or not, with no string-munging indirection.
_UPLOAD_FIELD_METADATA: Dict[str, Dict[str, str]] = {
    "external_nexpose_xml": {
        "label": "External Nexpose",
        "metrics_key": "external_nexpose_metrics",
        "file_type": "Nexpose XML",
    },
    "internal_nexpose_xml": {
        "label": "Internal Nexpose",
        "metrics_key": "internal_nexpose_metrics",
        "file_type": "Nexpose XML",
    },
    "iot_nexpose_xml": {
        "label": "IoT/IoMT Nexpose",
        "metrics_key": "iot_iomt_nexpose_metrics",
        "file_type": "Nexpose XML",
    },
    "firewall_xml": {
        "label": "Firewall Data",
        "metrics_key": "firewall_metrics",
        "file_type": "Nipper XML",
    },
}


def check_project_freshness():
    """Checks all entries in :model:`rolodex.Project` for incomplete projects that are overdue."""
    slack = SlackNotification()
    project_queryset = Project.objects.filter(complete=False)
    for project in project_queryset:
        nag_date = project.end_date + datetime.timedelta(1)
        # Check if date is before or is the end date
        if date.today() >= nag_date:
            message = "{} : This project should now be complete but is not marked as such in CyberWriter. Extend the end date or mark the project and check that all reports have been marked as completed and delivered.".format(
                project
            )
            if slack.enabled:
                if project.slack_channel:
                    err = slack.send_msg(message, project.slack_channel)
                else:
                    err = slack.send_msg(message)
                if err:
                    logger.warning(
                        "Attempt to send a Slack notification returned an error: %s",
                        err,
                    )


def _notify_user(username: str, *, title: str, message: str, level: str, **extra) -> None:
    """Push a toast to every one of ``username``'s open tabs over WebSockets.

    ``username`` must be the hex-encoded form (``User.get_clean_username()``)
    -- that's what ``UserConsumer.connect()`` (home/consumers.py) groups on,
    and what ``base_generic.html`` subscribes to as ``ws_user``. Any keys in
    ``extra`` ride along in the message payload; the generic toast handler
    in base templates reads only message/level/title and ignores the rest,
    so project_detail.html can key off e.g. "event"/"project_id" without
    touching that shared handler.
    """
    async_to_sync(channel_layer.group_send)(
        "notify_{}".format(username),
        {
            "type": "message",
            "message": {"message": message, "level": level, "title": title, **extra},
        },
    )


def process_project_data_upload(
    project_id: int,
    data_file_id: int,
    upload_field: str,
    area_key: str,
    username: str,
) -> Dict[str, Any]:
    """Parse an uploaded project data file and rebuild the project's derived artifacts.

    Runs off the request/response cycle (queued via ``async_task`` from
    ``ProjectWorkbookDataUpdate.post``, rolodex/views.py) for upload fields
    whose files can run large enough that parsing them synchronously risks
    nginx's ``proxy_read_timeout`` and uvicorn's worker healthcheck killing
    the request mid-response: originally just the three Nexpose XML fields
    (see NEXPOSE_AGGREGATE_SCHEMA_VERSION in data_parsers.py for the storage
    side of that same problem), now also firewall_xml (a Nipper XML export,
    confirmed an 8-second parse for a 69MB file). Named generically, not
    "nexpose"-specific, since burp XML uploads share the same risk profile
    and could reuse this task later too.

    Always ends by notifying ``username`` over WebSockets (success, empty
    result, or failure) -- there's no synchronous HTTP response left to
    report any of that through.
    """

    metadata = _UPLOAD_FIELD_METADATA.get(upload_field, {})
    label = metadata.get("label") or upload_field.replace("_", " ").title()

    try:
        project = Project.objects.get(pk=project_id)
    except Project.DoesNotExist:
        logger.error("Project ID=%s no longer exists; dropping queued upload for %s", project_id, upload_field)
        return {"status": "error", "reason": "project_missing"}

    try:
        data_file = ProjectDataFile.objects.get(pk=data_file_id, project=project)
    except ProjectDataFile.DoesNotExist:
        logger.error(
            "ProjectDataFile ID=%s no longer exists for project ID=%s; dropping queued upload for %s",
            data_file_id,
            project_id,
            upload_field,
        )
        _notify_user(
            username,
            title=f"{label} Upload Failed",
            message="The uploaded file could not be found. Please try uploading it again.",
            level="error",
            event="workbook_upload_complete",
            project_id=project_id,
            upload_field=upload_field,
            area_key=area_key,
            status="error",
        )
        return {"status": "error", "reason": "data_file_missing"}

    try:
        # The project was fetched when this task started, which for a large
        # scan can be a while before we get here. The rebuild reads the
        # project's stored data, works on it and saves it back whole, so it
        # runs under the project's data lock (Project.lock_for_data_update):
        # the lock reloads the project as stored now, and a change made
        # through the web UI either lands before the rebuild starts or waits
        # for it to finish. Neither undoes the other.
        with transaction.atomic():
            project.lock_for_data_update(wait_seconds=TASK_DATA_LOCK_WAIT_SECONDS)
            project.rebuild_data_artifacts(changed_file_ids={data_file.pk})
        project.refresh_from_db(fields=["workbook_data", "data_artifacts"])
    except Exception:
        logger.exception(
            "Failed to process uploaded data file for project ID=%s, upload_field=%s",
            project_id,
            upload_field,
        )
        # The rebuild rolled back: a workbook it wrote is deleted, the stored one kept.
        artifact_storage.settle()
        _notify_user(
            username,
            title=f"{label} Upload Failed",
            message=f"Something went wrong while processing {data_file.filename}. Check the server logs for details.",
            level="error",
            event="workbook_upload_complete",
            project_id=project_id,
            upload_field=upload_field,
            area_key=area_key,
            status="error",
        )
        return {"status": "error", "reason": "processing_failed"}
    finally:
        # Clear the "Processing..." marker regardless of outcome, so a
        # failure doesn't leave the upload card stuck.
        try:
            with transaction.atomic():
                project.lock_for_data_update(wait_seconds=TASK_DATA_LOCK_WAIT_SECONDS)
                artifacts = project.data_artifacts if isinstance(project.data_artifacts, dict) else {}
                processing = artifacts.get("processing_uploads")
                if isinstance(processing, dict) and upload_field in processing:
                    artifacts = dict(artifacts)
                    processing = dict(processing)
                    processing.pop(upload_field, None)
                    if processing:
                        artifacts["processing_uploads"] = processing
                    else:
                        artifacts.pop("processing_uploads", None)
                    project.data_artifacts = artifacts
                    project.save(update_fields=["data_artifacts"])
        except Exception:  # pylint: disable=broad-except
            logger.exception(
                "Could not clear the processing marker for project ID=%s, upload_field=%s",
                project_id,
                upload_field,
            )

    metrics_key = metadata.get("metrics_key")
    artifacts = project.data_artifacts if isinstance(project.data_artifacts, dict) else {}

    firewall_error = artifacts.get(FIREWALL_PARSE_ERROR_KEY) if upload_field == "firewall_xml" else None
    if isinstance(firewall_error, dict):
        # The firewall report is read strictly: one that could not be read is
        # a failure, not a report with nothing in it. The upload is kept, the
        # results stay marked out of date, and nothing is reported as found.
        logger.warning(
            "Firewall upload for project ID=%s could not be read: %s", project_id, firewall_error.get("message")
        )
        _notify_user(
            username,
            title=f"{label} Upload Failed",
            message=(
                f"{data_file.filename} could not be read as a {metadata.get('file_type', 'file')} export, "
                "so no firewall results were taken from it. Upload the report again."
            ),
            level="error",
            event="workbook_upload_complete",
            project_id=project_id,
            upload_field=upload_field,
            area_key=area_key,
            status="error",
        )
        return {"status": "error", "reason": "parse_failed"}

    metrics_payload = artifacts.get(metrics_key) if metrics_key else None
    total_findings = 0
    if isinstance(metrics_payload, dict):
        summary = metrics_payload.get("summary")
        if isinstance(summary, dict):
            total_findings = summary.get("total") or 0

    if upload_field == "firewall_xml" and not total_findings:
        # Read in full, with nothing to report: a result, not a doubt.
        _notify_user(
            username,
            title=f"{label} Processed",
            message=f"{data_file.filename} processed successfully (no findings).",
            level="success",
            event="workbook_upload_complete",
            project_id=project_id,
            upload_field=upload_field,
            area_key=area_key,
            status="success",
        )
    elif total_findings:
        _notify_user(
            username,
            title=f"{label} Processed",
            message=f"{data_file.filename} processed successfully ({total_findings} findings).",
            level="success",
            event="workbook_upload_complete",
            project_id=project_id,
            upload_field=upload_field,
            area_key=area_key,
            status="success",
        )
    else:
        # The parsers (parse_nexpose_xml_report / parse_nipper_firewall_report,
        # data_parsers.py) swallow malformed XML and simply return no
        # findings -- this is the only place that can surface that to the
        # user, since there's no synchronous response left to return a 400
        # through.
        file_type = metadata.get("file_type", "file")
        _notify_user(
            username,
            title=f"{label} Upload Complete",
            message=(
                f"No findings could be read from {data_file.filename}. "
                f"It may not be a valid {file_type} export."
            ),
            level="warning",
            event="workbook_upload_complete",
            project_id=project_id,
            upload_field=upload_field,
            area_key=area_key,
            status="success",
        )

    return {"status": "success", "total_findings": total_findings}


_SCAN_PROCESSING_FIELD_METADATA: Dict[str, Dict[str, str]] = {
    scan_processing.UPLOAD_FIELD_NEXPOSE: {"label": "Nexpose", "file_type": "Nexpose XML"},
    scan_processing.UPLOAD_FIELD_BURP: {"label": "Web", "file_type": "Burp XML"},
}


def process_scan_processing_upload(
    token: str,
    username: str,
    upload_field: str,
    storage_path: str,
    original_filename: str,
    job_id: str = "",
    admission_keys: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Parse a Scan Processing upload parked on the shared media volume.

    The ephemeral counterpart of ``process_project_data_upload``: there is no
    project row, so the result goes into the cache under ``token`` (see
    ``rolodex/scan_processing.py``) and the parked upload is deleted here no
    matter what happens. Ends by notifying ``username`` over WebSockets with
    ``event="scan_processing_complete"`` so the page can refresh.

    ``job_id`` is the generation the upload view assigned. A job that is no
    longer the slot's current generation (the workspace was cleared, the slot
    removed, a newer upload took over, or it waited in the queue too long)
    publishes nothing, records no error, and sends no notification; it only
    cleans up after itself.
    """

    metadata = _SCAN_PROCESSING_FIELD_METADATA.get(upload_field, {})
    label = metadata.get("label") or upload_field.replace("_", " ").title()
    file_type = metadata.get("file_type", "file")
    slot = scan_processing.UPLOAD_FIELD_SLOTS.get(upload_field, scan_processing.SLOT_NEXPOSE)
    processor = (
        scan_processing.process_burp_upload
        if upload_field == scan_processing.UPLOAD_FIELD_BURP
        else scan_processing.process_nexpose_upload
    )

    status = "error"
    total_findings = 0
    error_message = ""
    try:
        if not scan_processing.job_may_start(token, slot, job_id):
            status = "discarded"
        else:
            # Enforced (not estimated) bound on the memory this job may add to the
            # worker; off unless SCAN_PROCESSING_JOB_MEMORY_LIMIT_BYTES is set, and
            # never applied when the task runs inline in a web process.
            with scan_processing.job_memory_limit():
                with default_storage.open(storage_path, "rb") as handle:
                    # Stream the whole document through the hardened parser first, so
                    # a malformed file is refused before it is loaded as a tree.
                    scan_processing.validate_scan_xml(handle, upload_field, full=True)
                    payload, xlsx_bytes = processor(handle)
                payload["file_name"] = original_filename
                payload["processed_at"] = timezone.now().isoformat()
                outcome = scan_processing.publish_result(token, slot, job_id, payload, xlsx_bytes)
            if outcome == scan_processing.PUBLISH_STALE:
                status = "discarded"
            elif outcome == scan_processing.PUBLISH_TOO_LARGE:
                raise scan_processing.OutputTooLarge("Scan Processing result is too large to keep")
            elif outcome in (
                scan_processing.PUBLISH_QUOTA_USER,
                scan_processing.PUBLISH_QUOTA_GLOBAL,
            ):
                scope = "user" if outcome == scan_processing.PUBLISH_QUOTA_USER else "global"
                logger.warning(
                    "Scan Processing result for %s not kept: %s retention quota reached",
                    original_filename,
                    scope,
                )
                error_message = (
                    f"{original_filename} was processed, but its results could not be kept. "
                    f"{scan_processing.RETENTION_MESSAGES[scope]}"
                )
            elif outcome != scan_processing.PUBLISHED:
                raise RuntimeError("Scan Processing results could not be stored in the cache")
            else:
                total_findings = payload.get("total_findings") or 0
                status = "success" if total_findings else "warning"
    except scan_processing.InvalidScanXML as exc:
        logger.warning(
            "Rejected Scan Processing upload %s (field=%s): %s", original_filename, upload_field, exc
        )
        error_message = f"{original_filename} could not be processed. {exc}"
    except scan_processing.OutputTooLarge as exc:
        logger.warning(
            "Scan Processing upload %s (field=%s) produced too much output: %s",
            original_filename,
            upload_field,
            exc,
        )
        error_message = (
            f"{original_filename} produced results larger than this server keeps "
            f"({scan_processing.format_bytes(scan_processing.max_result_bytes())}). "
            "Split the scan export and upload the parts separately."
        )
    except MemoryError:
        # The job memory limit (or the host) refused an allocation. No traceback:
        # logging one would keep the frames, and the memory, alive.
        logger.error(
            "Scan Processing upload %s (field=%s) needed more memory than a job may use",
            original_filename,
            upload_field,
        )
        error_message = (
            f"{original_filename} needs more memory to process than this server allows "
            "for one upload. Split the scan export and upload the parts separately."
        )
    except Exception:
        logger.exception(
            "Failed to process Scan Processing upload %s (field=%s)",
            original_filename,
            upload_field,
        )
        error_message = (
            f"Something went wrong while processing {original_filename}. "
            "Check the server logs for details."
        )
    finally:
        scan_processing.delete_temp_upload(storage_path, job_id=job_id)
        if status == "error" and not scan_processing.publish_error(
            token, slot, job_id, error_message
        ):
            status = "discarded"
        scan_processing.release_slot(token, slot, job_id)
        scan_processing.release_admission(admission_keys, job_id)

    if status == "discarded":
        logger.info(
            "Discarded stale Scan Processing job for %s (field=%s)", original_filename, upload_field
        )
        return {"status": status, "total_findings": 0}

    if status == "success":
        title = f"{label} Processed"
        message = f"{original_filename} processed successfully ({total_findings} findings)."
        level = "success"
    elif status == "warning":
        # The parsers swallow malformed XML and return no findings; this is the
        # only place that can surface that to the user.
        title = f"{label} Upload Complete"
        message = (
            f"No findings could be read from {original_filename}. "
            f"It may not be a valid {file_type} export."
        )
        level = "warning"
    else:
        title = f"{label} Upload Failed"
        message = error_message
        level = "error"

    _notify_user(
        username,
        title=title,
        message=message,
        level=level,
        event="scan_processing_complete",
        token=token,
        upload_field=upload_field,
        status=status,
    )
    return {"status": status, "total_findings": total_findings}


def scan_processing_housekeeping() -> Dict[str, int]:
    """Reclaim what dead Scan Processing jobs left behind.

    Runs on a Django-Q schedule (registered by ``ensure_scan_processing_schedule`` in
    ``rolodex/signals.py`` after ``migrate``) and from the
    ``scan_processing_housekeeping`` management command. It does not depend on any
    further upload: parked files of workers that crashed or were killed at their time
    limit, parked-byte reservations that no longer stand for a file, orphaned rendered
    workbooks, and cached results that are unreachable, incomplete, or unaccounted
    (including what a clear or remove could not confirm deleted) are all removed here.
    """
    summary = scan_processing.run_housekeeping()
    if any(summary.values()):
        logger.info("Scan Processing housekeeping: %s", summary)
    return summary
