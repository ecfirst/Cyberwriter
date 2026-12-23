"""The cloud benchmark results of a project: upload the scripts' files, review checks, preview, download.

Every view works on one platform of one project (``cloud.<platform>``), and
only while that option is in the project's scope. A view that changes
anything needs edit access and takes the project's data lock, checking the
access and the scope again once it holds it, as every other change to a
project's data does. Files are read and checked before the lock is taken.

The lock keeps two changes from running into each other. It does not say
what the person who sent a change was looking at. So every change hands
back the value the page showed for what it changes (a check's, a file's, a
coverage record's), and one that was made on something else is refused
with 409 and changes nothing.
"""

# Standard Libraries
import io
import json
import logging
import zipfile

# Django Imports
from django.db.models.functions import Length, Substr
from django.http import HttpResponse, JsonResponse
from django.utils.http import content_disposition_header
from django.views.generic import View
from django.views.generic.detail import SingleObjectMixin

# Ghostwriter Libraries
from ghostwriter.api.utils import ForbiddenJsonResponse, RoleBasedAccessControlMixin
from ghostwriter.rolodex import benchmark_catalog as catalog
from ghostwriter.rolodex import benchmark_results as results
from ghostwriter.rolodex.models import Project
from ghostwriter.rolodex.models_benchmarks import (
    DECISION_STATUSES,
    FINAL_STATUSES,
    RECONCILE_CONTRACT,
    REVIEWABLE_STATUSES,
    STATUS_SET_ASIDE,
    BenchmarkCheck,
    BenchmarkResultFile,
)
from ghostwriter.rolodex.option_cards import build_option_cards
from ghostwriter.rolodex.option_uploads import UploadError, read_bounded
from ghostwriter.rolodex.scoring import registry as option_registry
from ghostwriter.rolodex.scoring.apply import definitions_in_scope
from ghostwriter.rolodex.views import (
    LOCK_BUSY,
    LOCK_DENIED,
    PROJECT_BUSY_MESSAGE,
    _lock_project_for_user,
    _workbook_answer,
    _strip_large_unused_artifacts,
)

logger = logging.getLogger(__name__)

NOT_IN_SCOPE_MESSAGE = "This benchmark is not part of the project's scope."
MAX_JSON_BYTES = 2 * 1024 * 1024
# What the files of one upload may come to together. A full run of the largest benchmark is a few megabytes.
MAX_REQUEST_BYTES = 64 * 1024 * 1024
PAGE_SIZE = 50
MAX_PAGE_SIZE = 200
# How much of one check's text a page is sent. The workbook, or a file beside it, holds all of it.
SHOWN_DETAIL_CHARS = 20000
PREVIEW_ROWS_PER_AREA = 1000
# How many rows of one file the review list names for a comparison with the script's file.
MAX_FILE_ROWS_SHOWN = 400
XLSX_CONTENT_TYPE = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
ZIP_CONTENT_TYPE = "application/zip"


def platform_definition(project, platform_key):
    """Return the platform and its option when the project's scope includes it, else ``(None, None)``."""

    platform = catalog.get_platform(platform_key)
    if platform is None:
        return None, None
    definition = option_registry.definition_by_id(f"cloud.{platform.key}")
    if definition is None or definition not in definitions_in_scope(project):
        return None, None
    return platform, definition


def _shown(text):
    text = text or ""
    if len(text) <= SHOWN_DETAIL_CHARS:
        return text, False
    return text[:SHOWN_DETAIL_CHARS], True


def checks_for_list(checks):
    """Checks for the review list, read without their long text.

    Only the start of each check's Details and of its long-details file is
    read from the database: a page shows that much and no more.
    """

    return checks.defer("details", "external_details").annotate(
        details_part=Substr("details", 1, SHOWN_DETAIL_CHARS + 1),
        external_part=Substr("external_details", 1, SHOWN_DETAIL_CHARS + 1),
        external_chars=Length("external_details"),
    )


def refusal(name, exc):
    """One refused file of an upload. ``conflict`` marks one refused for what is held now, not for what it is."""

    entry = {"file": name, "reason": str(exc)}
    if getattr(exc, "status", 400) == 409:
        # A correction written from a stored file that has since been replaced.
        entry["conflict"] = True
    return entry


def none_used(refused, skipped):
    """The answer to an upload nothing of which was kept: 409 where a file was refused as out of date."""

    status = 409 if any(entry.get("conflict") for entry in refused) else 400
    return JsonResponse(
        {"error": "None of the files could be used.", "refused": refused, "skipped": skipped}, status=status
    )


def check_payload(check, platform, unverified=frozenset()):
    """One check as the review list shows it. ``check`` comes from :func:`checks_for_list`.

    ``unverified`` holds the checks whose long-details file cannot be said to be theirs.
    """

    stored = check.result_file
    held = bool(check.external_usable and check.external_chars)
    benchmark = platform.benchmark(stored.benchmark)
    area = benchmark.area(stored.area) if benchmark else None
    details, details_cut = _shown(check.details_part)
    external, external_cut = _shown(check.external_part)
    wants_file = details == results.EXTERNAL_MARKER
    return {
        "id": check.pk,
        "run": stored.run,
        "benchmark": benchmark.short if benchmark else stored.benchmark,
        "area": area.label if area else stored.area,
        "item": check.item,
        "item_number": check.item_number,
        "level": check.level,
        "script_status": check.script_status,
        "final_status": check.final_status,
        "reviewable": check.reviewable,
        # The row could not be read with certainty: its status is held as
        # Unknown, and this is what the row itself said.
        "boundary_doubt": check.boundary_doubt,
        "status_as_read": check.status_as_read,
        # Why the row is not taken as a check of the script's list, and
        # whether it may be recorded as not being a check at all.
        "list_doubt": check.list_doubt,
        "can_set_aside": results.can_set_aside(check),
        # In a file of the scripts' own layout, setting a row aside says what
        # the row is: a row of its own in the script's file, or text of
        # another check. What was said for a row already set aside.
        "aside_asks_kind": stored.source_format != results.FORMAT_RECORDS,
        "aside_separate": bool(check.aside_separate),
        "details": details,
        "details_cut": details_cut,
        "text_cut": check.text_cut,
        "wants_details_file": wants_file,
        "has_details_file": held,
        # Kept before files were tied to one check, so whose file it is was
        # never recorded: to be attached again.
        "details_unverified": wants_file and check.pk in unverified,
        "external_file_name": check.external_file_name if held else "",
        "external_details": external if held else "",
        "external_cut": external_cut,
        # What this check's evidence and decision are now. Every change to
        # the check hands it back, and is refused when either has changed
        # since the list was loaded.
        "evidence": results.check_token(check, check.external_chars),
        "cis_controls": results.controls_for_display(check.cis_controls),
        "review_status": check.review_status,
        # Made while a file of unknown attribution stood for the check's
        # details: held, and not the check's status.
        "decision_untrusted": check.decision_untrusted,
        "review_note": check.review_note,
        "reviewed_by": check.reviewed_by,
        "reviewed_at": check.reviewed_at.isoformat() if check.reviewed_at else None,
        # A decision made on this check before its file was replaced with
        # one that says something else about it. Offered, never applied.
        "prior_status": check.prior_status,
        "prior_note": check.prior_note,
        "prior_by": check.prior_by,
        "prior_at": check.prior_at.isoformat() if check.prior_at else None,
    }


class BenchmarkView(RoleBasedAccessControlMixin, SingleObjectMixin, View):
    """Shared by the benchmark views: the project, who may use the view, and the platform."""

    model = Project
    changes_data = True

    def test_func(self):
        project = self.get_object()
        if self.changes_data:
            return project.user_can_edit(self.request.user)
        return project.user_can_view(self.request.user)

    def handle_no_permission(self):
        return ForbiddenJsonResponse()

    def platform_or_error(self, project):
        platform, definition = platform_definition(project, self.kwargs.get("platform"))
        if platform is None:
            return None, None, JsonResponse({"error": NOT_IN_SCOPE_MESSAGE}, status=404)
        return platform, definition, None

    def lock(self, project):
        """Take the project's data lock. Returns an error response, or ``None`` once it is held."""

        locked = _lock_project_for_user(project, self.request.user)
        if locked == LOCK_BUSY:
            return JsonResponse({"error": PROJECT_BUSY_MESSAGE}, status=409)
        if locked == LOCK_DENIED:
            return JsonResponse({"error": "You do not have permission to modify that project."}, status=403)
        # The scope may have changed while the request waited.
        if platform_definition(project, self.kwargs.get("platform"))[0] is None:
            return JsonResponse({"error": NOT_IN_SCOPE_MESSAGE}, status=404)
        return None

    def json_body(self):
        raw = self.request.body or b""
        if len(raw) > MAX_JSON_BYTES:
            return None
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        return payload if isinstance(payload, dict) else None

    @staticmethod
    def changed_response(project, **extra):
        """Rebuild the project's data and return what the page needs to draw the card again."""

        project.rebuild_data_artifacts(changed_file_ids=set())
        project.refresh_from_db(fields=["workbook_data", "data_artifacts", "data_responses", "cap"])
        payload = {
            "workbook_data": project.workbook_data,
            "data_artifacts": _strip_large_unused_artifacts(project.data_artifacts, strip_xlsx_base64=False),
            "option_cards": build_option_cards(project),
        }
        payload.update(extra)
        # The page draws its workbook state from this answer: held to the project page's
        # read contract like every other (review CW-AD-02, round 5).
        return JsonResponse(_workbook_answer(project, payload, results.projection_status(project)))


class BenchmarkFilesUpload(BenchmarkView):
    """Take the result files of a benchmark script, several at once.

    Each file is accepted or refused on its own, and the answer names both.
    A ``.txt`` file is a check's long details: it is matched after the
    result files of the same request are stored, so the two can be sent together.
    """

    def post(self, request, *args, **kwargs):
        project = self.get_object()
        platform, _definition, error = self.platform_or_error(project)
        if error:
            return error
        uploads = request.FILES.getlist("files")
        if not uploads:
            return JsonResponse({"error": "No file provided."}, status=400)
        if len(uploads) > results.MAX_FILES_PER_UPLOAD:
            return JsonResponse(
                {"error": f"Upload at most {results.MAX_FILES_PER_UPLOAD} files at a time."}, status=413
            )
        run = results.clean_run(request.POST.get("run"))
        # A long-details file sent for one check: the analyst says which.
        check_id = None
        if request.POST.get("check") not in (None, ""):
            try:
                check_id = int(request.POST.get("check"))
            except (TypeError, ValueError):
                check_id = 0
            if not 0 < check_id < 2**62 or len(uploads) != 1:
                return JsonResponse({"error": "Send one long-details file for the check."}, status=400)
        # Every file is read before the project is locked, so what one request may carry is bounded first.
        if sum(int(getattr(upload, "size", 0) or 0) for upload in uploads) > MAX_REQUEST_BYTES:
            megabytes = MAX_REQUEST_BYTES // (1024 * 1024)
            return JsonResponse(
                {"error": f"Those files are more than {megabytes} MB together. Upload them in smaller groups."},
                status=413,
            )

        refused = []
        skipped = []
        parsed_files = []
        external_files = []
        held_checks = 0
        for upload in uploads:
            name = results.clean_name(upload.name)
            try:
                raw = read_bounded(upload, results.MAX_FILE_BYTES)
                if catalog.is_ignored_file(platform, name):
                    skipped.append({"file": name, "reason": "It holds no check, so it is not kept."})
                    continue
                _stem, extension = catalog.split_extension(name)
                if extension == catalog.EXTERNAL_EXTENSION:
                    text = results.clean_external_text(results.decode_result_bytes(raw))
                    if not results.has_readable_text(text):
                        raise results.ResultFileError(results.EMPTY_DETAILS_MESSAGE)
                    external_files.append((name, text))
                    continue
                if check_id is not None:
                    raise results.ResultFileError("A check's long details are a .txt file.")
                match = catalog.match_file(platform, name)
                parsed = results.parse_upload(raw, name, match)
                held_checks += len(parsed.checks)
                if held_checks > results.MAX_PROJECT_CHECKS:
                    raise results.ResultFileError(
                        f"These files hold more than {results.MAX_PROJECT_CHECKS} checks together.", status=413
                    )
                parsed_files.append((name, match, parsed, results.file_digest(raw)))
            except catalog.UnknownResultFile as exc:
                refused.append({"file": name, "reason": str(exc)})
            except (results.ResultFileError, UploadError) as exc:
                refused.append(refusal(name, exc))
        # The same results sent in both layouts: the counted records are the ones kept.
        as_records = {match for _name, match, parsed, _digest in parsed_files if parsed.source_format}
        for entry in list(parsed_files):
            name, match, parsed, _digest = entry
            if not parsed.source_format and match in as_records:
                parsed_files.remove(entry)
                skipped.append(
                    {"file": name, "reason": "The same results were sent as counted records, which are the ones kept."}
                )
        if not parsed_files and not external_files:
            return none_used(refused, skipped)

        error = self.lock(project)
        if error:
            return error
        accepted = []
        for name, match, parsed, digest in parsed_files:
            try:
                stored = results.store_result_file(
                    project, match, parsed, file_name=name, sha256=digest, user=request.user
                )
            except results.ResultFileError as exc:
                refused.append(refusal(name, exc))
                continue
            accepted.append(
                {
                    "file": name,
                    "run": match.run,
                    "checks": len(parsed.checks),
                    # What cannot be relied on is kept with the file as well:
                    # the card and the review show it after this answer is gone.
                    "notes": results.file_note_lines(stored) + results.carry_notes(getattr(stored, "carry", {})),
                }
            )
        # A long-details file sent with the results of one tenant or account is that one's.
        sent_runs = {match.run for _name, match, _parsed, _digest in parsed_files}
        if run is None and len(sent_runs) == 1:
            run = next(iter(sent_runs))
        for name, text in external_files:
            try:
                kept = results.attach_external_details(
                    project, platform.key, name, text, run=run, check_id=check_id, user=request.user
                )
            except results.ResultFileError as exc:
                refused.append({"file": name, "reason": str(exc)})
                continue
            notes = []
            if getattr(kept, "details_same", False):
                notes.append("The check already held this text. Nothing about its decision changed.")
            if getattr(kept, "decision_invalidated", ""):
                notes.append(
                    f"The check had been decided as {kept.decision_invalidated} before this file was kept. That "
                    "decision is no longer its status: decide the check again on this file in Review checks."
                )
            if getattr(kept, "external_cut", False):
                notes.append(
                    f"The file is longer than the {results.MAX_EXTERNAL_CHARS} characters kept for one check. "
                    "It was cut, and what is delivered says so at the cut."
                )
            accepted.append({"file": name, "run": kept.result_file.run, "checks": 0, "notes": notes})
        if not accepted:
            return none_used(refused, skipped)
        logger.info(
            "Benchmark results uploaded for project %s (%s): %s accepted, %s refused",
            project.pk,
            platform.key,
            len(accepted),
            len(refused),
        )
        return self.changed_response(project, accepted=accepted, refused=refused, skipped=skipped)


class BenchmarkFilesRemove(BenchmarkView):
    """Remove one result file (``{"file": id}``), or every file of a run (``{"run": ..., "token": ...}``).

    ``token`` is the value the card showed for the run's files. Without
    it, or with one that is not the value now, nothing is removed (409).
    """

    def post(self, request, *args, **kwargs):
        project = self.get_object()
        platform, _definition, error = self.platform_or_error(project)
        if error:
            return error
        payload = self.json_body()
        if payload is None:
            return JsonResponse({"error": "The request is not in the form the page sends."}, status=400)
        file_id = payload.get("file")
        run = results.clean_run(payload.get("run")) if isinstance(payload.get("run"), str) else None
        token = payload.get("token")
        if token is not None and not isinstance(token, str):
            return JsonResponse({"error": "The request is not in the form the page sends."}, status=400)
        if file_id is not None and (isinstance(file_id, bool) or not isinstance(file_id, int)):
            return JsonResponse({"error": "The request is not in the form the page sends."}, status=400)
        if file_id is not None and not 0 < file_id < 2**62:
            return JsonResponse({"error": "That file is no longer held. Load the page again."}, status=404)
        if file_id is None and not run:
            return JsonResponse({"error": "Say which file or which run to remove."}, status=400)
        error = self.lock(project)
        if error:
            return error
        try:
            removed = results.remove_result_files(
                project,
                platform.key,
                file_id=file_id,
                run=None if file_id is not None else run,
                token=token,
                require_token=True,
                user=request.user,
            )
        except results.ResultFileError as exc:
            # The history has no room for what the removal has to record, or the
            # run is not what the page showed. Nothing was removed.
            return JsonResponse({"error": str(exc)}, status=exc.status)
        if not removed:
            return JsonResponse({"error": "That file is no longer held. Load the page again."}, status=404)
        return self.changed_response(project, removed=removed)


class BenchmarkChecks(BenchmarkView):
    """List the checks of a platform's results, a page at a time."""

    changes_data = False

    def get(self, request, *args, **kwargs):
        project = self.get_object()
        platform, _definition, error = self.platform_or_error(project)
        if error:
            return error
        checks = results.trusted_reviews(
            BenchmarkCheck.objects.filter(result_file__project=project, result_file__platform=platform.key)
        ).select_related("result_file")
        run = results.clean_run(request.GET.get("run"))
        if run:
            checks = checks.filter(result_file__run=run)
        benchmark = results.clean_run(request.GET.get("benchmark"))
        if benchmark:
            checks = checks.filter(result_file__benchmark=benchmark)
        area = results.clean_run(request.GET.get("area"))
        if area:
            checks = checks.filter(result_file__area=area)
        # To decide: what the script left open and nobody has decided or set
        # aside. Decided here: everything an analyst recorded something against.
        # A decision that is held and is not the check's status is still to decide.
        open_checks = checks.filter(script_status__in=REVIEWABLE_STATUSES).exclude(
            trusted_review__in=DECISION_STATUSES
        )
        recorded = checks.filter(trusted_review__in=DECISION_STATUSES)
        counts = {
            "all": checks.count(),
            "unresolved": open_checks.count(),
            "resolved": recorded.count(),
        }
        state = request.GET.get("state") or "unresolved"
        if state == "unresolved":
            checks = open_checks
        elif state == "resolved":
            checks = recorded
        elif state != "all":
            return JsonResponse({"error": "Unknown list."}, status=400)
        try:
            page = max(1, int(request.GET.get("page") or 1))
            size = min(MAX_PAGE_SIZE, max(1, int(request.GET.get("page_size") or PAGE_SIZE)))
        except ValueError:
            return JsonResponse({"error": "Unknown page."}, status=400)
        total = counts[state]
        pages = max(1, (total + size - 1) // size)
        # A list gets shorter as checks are decided: the last page is the furthest one can be on.
        page = min(page, pages)
        checks = checks.order_by("result_file__run", "result_file_id", "position")
        unverified = frozenset(
            results.unverified_details(
                BenchmarkCheck.objects.filter(result_file__project=project, result_file__platform=platform.key)
            )
        )
        rows = [
            check_payload(check, platform, unverified)
            for check in checks_for_list(checks)[(page - 1) * size : page * size]
        ]
        # What cannot be relied on as read, file by file, for the tenant or account shown.
        files = BenchmarkResultFile.objects.filter(project=project, platform=platform.key)
        if run:
            files = files.filter(run=run)
        reading_notes = {}
        read_with_doubt = []
        unsettled = [stored for stored in files if results.needs_record(stored)]
        rows_by_file = file_rows(unsettled)
        for stored in unsettled:
            for key, value in results.clean_parse_notes(stored.parse_notes).items():
                reading_notes[key] = reading_notes.get(key, 0) + value
            read_with_doubt.append(file_payload(stored, rows_by_file.get(stored.pk)))
        return JsonResponse(
            {
                "checks": rows,
                "state": state,
                "page": page,
                "page_size": size,
                "total": total,
                "pages": pages,
                "counts": counts,
                "runs": results.runs_of(project, platform.key),
                "reading_notes": results.parse_note_lines(reading_notes),
                # Each file that cannot be relied on as read, and whether someone compared it with the script's.
                "files": read_with_doubt,
                # Coverage records left by results that are gone. They are read for nothing.
                "leftover_records": [
                    {
                        "id": record.pk,
                        "run": record.run,
                        "benchmark": record.benchmark,
                        "area": record.area,
                        "note": record.note,
                        "by": record.by,
                        "at": record.at.isoformat() if record.at else None,
                        "token": results.record_token(record),
                    }
                    for record in results.leftover_coverage(project, platform.key)
                ],
                # What a comparison of a file with the script's covers: sent back with one.
                "comparison_contract": RECONCILE_CONTRACT,
                "final_statuses": list(FINAL_STATUSES),
                # What a row that is no check is recorded as, where a row allows it.
                "set_aside_status": STATUS_SET_ASIDE,
                "can_edit": project.user_can_edit(request.user),
            }
        )


class BenchmarkReviews(BenchmarkView):
    """Save the final status and note an analyst gives to checks the script left Unknown or Manual."""

    def post(self, request, *args, **kwargs):
        project = self.get_object()
        platform, _definition, error = self.platform_or_error(project)
        if error:
            return error
        payload = self.json_body()
        if payload is None:
            return JsonResponse({"error": "The request is not in the form the page sends."}, status=400)
        error = self.lock(project)
        if error:
            return error
        try:
            # A page is loaded some time before it is saved: each decision
            # names the evidence it was made on, and one made on evidence
            # that has since been replaced is refused.
            saved = results.apply_reviews(
                project, platform.key, payload.get("reviews"), request.user, require_evidence=True
            )
        except results.ReviewError as exc:
            return JsonResponse({"error": str(exc), "check": exc.check}, status=exc.status)
        if not saved:
            return JsonResponse({"saved": 0})
        return self.changed_response(project, saved=saved)


def file_rows(files):
    """The rows of each given file, in the file's order: number, status as read, and whether set aside and as what."""

    rows = {}
    listed = (
        BenchmarkCheck.objects.filter(result_file__in=[stored.pk for stored in files])
        .order_by("result_file_id", "position")
        .values_list(
            "result_file_id", "item_number", "script_status", "status_as_read", "review_status", "aside_separate"
        )
    )
    for file_id, number, script_status, as_read, review_status, separate in listed.iterator(chunk_size=1000):
        aside = review_status == STATUS_SET_ASIDE
        rows.setdefault(file_id, []).append(
            {
                "number": number,
                "status": as_read or script_status,
                "set_aside": aside,
                # Set aside as a row of its own in the script's file. Otherwise as text of another check.
                "separate": aside and bool(separate),
            }
        )
    return rows


def file_payload(stored, rows=None):
    """A result file that cannot be relied on as read: why, and who compared it with the script's file."""

    unchecked = stored.list_state == results.LIST_UNCHECKED
    rows = rows or []
    stands = results.record_stands(stored)
    text_layout = stored.source_format != results.FORMAT_RECORDS
    return {
        "id": stored.pk,
        "run": stored.run,
        "file_name": stored.file_name,
        # Which file this is, for the analyst to tell that the script's file they hold is the one uploaded.
        "sha256": stored.sha256,
        # Rows set aside as text of another check: that check is kept without it, and no
        # comparison is recorded until a corrected file takes this file's place.
        "misplaced": sum(1 for row in rows if text_layout and row["set_aside"] and not row["separate"]),
        "notes": results.file_note_lines(stored),
        "list_state": stored.list_state,
        "records": stored.source_format == results.FORMAT_RECORDS,
        "correction": bool(stored.corrected_from),
        # A file stored before rows were checked against a list is uploaded again, not compared.
        "can_reconcile": not unchecked,
        # Only a comparison that covers what one covers now (``results.record_stands``).
        "reconciled": stands,
        "reconciled_by": stored.reconciled_by if stands else "",
        "reconciled_at": stored.reconciled_at.isoformat() if stands and stored.reconciled_at else None,
        "reconciled_note": stored.reconciled_note if stands else "",
        "reconciled_rows": stored.reconciled_rows if stands else None,
        # What the file's rows and its record are now. A comparison is recorded or taken back only with this.
        "token": results.file_token(stored),
        # The rows as they were read, for the analyst to hold against the script's file.
        "rows": rows[:MAX_FILE_ROWS_SHOWN],
        "rows_total": len(rows),
    }


class BenchmarkRecords(BenchmarkView):
    """Record what the result files cannot say for themselves, or take a record back.

    ``{"reconcile": {"file": id, "note": ..., "rows": n, "compared": true, "contract": c, "token": ...}}``:
    a file that cannot be relied on as read was compared, row by row and
    in every field of a check, with the file the script wrote, which holds
    ``n`` checks. ``contract`` is which statement the page put to the
    analyst (``RECONCILE_CONTRACT``).
    ``{"coverage": {"run": ..., "benchmark": ..., "area": ..., "note": ..., "token": ...}}``:
    an area or a benchmark with no result file was not part of the
    assessment. Either with ``"reset": true`` takes the record back.
    ``{"coverage": {"record": id, "token": ..., "reset": true}}`` removes a
    coverage record left by results that are gone.

    ``token`` is the value the page showed for the file, the area or the
    record. A request without it, or with one that is not the value now,
    changes nothing and is answered 409.
    """

    def post(self, request, *args, **kwargs):
        project = self.get_object()
        platform, _definition, error = self.platform_or_error(project)
        if error:
            return error
        payload = self.json_body()
        bad_form = JsonResponse({"error": "The request is not in the form the page sends."}, status=400)
        if payload is None:
            return bad_form
        reconcile, coverage = payload.get("reconcile"), payload.get("coverage")
        if isinstance(reconcile, dict) == isinstance(coverage, dict):
            return bad_form
        entry = reconcile if isinstance(reconcile, dict) else coverage
        if entry.get("reset") not in (None, True, False):
            return bad_form
        token = entry.get("token")
        if token is not None and not isinstance(token, str):
            return bad_form
        record_id = None
        if isinstance(reconcile, dict):
            file_id = reconcile.get("file")
            if isinstance(file_id, bool) or not isinstance(file_id, int) or not 0 < file_id < 2**62:
                return bad_form
        elif "record" in coverage:
            record_id = coverage.get("record")
            if isinstance(record_id, bool) or not isinstance(record_id, int) or not 0 < record_id < 2**62:
                return bad_form
            if coverage.get("reset") is not True:
                return bad_form
        else:
            for key in ("run", "benchmark"):
                if not isinstance(coverage.get(key), str) or not coverage.get(key):
                    return bad_form
            if not isinstance(coverage.get("area") or "", str):
                return bad_form
        error = self.lock(project)
        if error:
            return error
        try:
            if isinstance(reconcile, dict):
                results.reconcile_file(
                    project,
                    platform.key,
                    reconcile["file"],
                    reconcile.get("note"),
                    rows=reconcile.get("rows"),
                    compared=reconcile.get("compared"),
                    contract=reconcile.get("contract"),
                    token=token,
                    require_token=True,
                    reset=reconcile.get("reset") is True,
                    user=request.user,
                )
            elif record_id is not None:
                results.remove_coverage_record(project, platform.key, record_id, token=token, user=request.user)
            else:
                results.record_coverage(
                    project,
                    platform.key,
                    results.clean_run(coverage["run"]) or "",
                    results.clean_run(coverage["benchmark"]) or "",
                    results.clean_run(coverage.get("area")) or "",
                    coverage.get("note"),
                    reset=coverage.get("reset") is True,
                    token=token,
                    require_token=True,
                    user=request.user,
                )
        except results.ResultFileError as exc:
            return JsonResponse({"error": str(exc)}, status=exc.status)
        return self.changed_response(project, recorded=True)


class BenchmarkFileRows(BenchmarkView):
    """One stored result file's rows in full, for comparing them with the file the script wrote.

    Every row with its number, title, status, and the whole of its Details
    and CIS Controls as they are kept, which rows are set aside and as
    what, and the file's SHA-256, so the analyst can tell that the script's
    file in front of them is the one that was uploaded. The comparison is
    then recorded with the ``token`` given here: a row that changes in
    between makes that record a refused one.
    """

    changes_data = False

    def get(self, request, *args, **kwargs):
        project = self.get_object()
        platform, _definition, error = self.platform_or_error(project)
        if error:
            return error
        try:
            file_id = int(request.GET.get("file") or 0)
        except (TypeError, ValueError):
            file_id = 0
        stored = None
        if 0 < file_id < 2**62:
            stored = BenchmarkResultFile.objects.filter(project=project, platform=platform.key, pk=file_id).first()
        if stored is None:
            return JsonResponse({"error": "That file is no longer held. Load the page again."}, status=404)
        rows = []
        for check in stored.checks.order_by("position").iterator(chunk_size=500):
            aside = check.review_status == STATUS_SET_ASIDE
            rows.append(
                {
                    "position": check.position,
                    "number": check.item_number,
                    "title": check.item,
                    "status": check.status_as_read or check.script_status,
                    "details": check.details,
                    "cis_controls": check.cis_controls,
                    # Longer in the script's file than is kept here: cut where the text says so.
                    "cut": check.text_cut,
                    "set_aside": aside,
                    "separate": aside and bool(check.aside_separate),
                }
            )
        payload = file_payload(stored, file_rows([stored]).get(stored.pk))
        payload.pop("rows", None)
        return JsonResponse({"file": payload, "rows": rows, "comparison_contract": RECONCILE_CONTRACT})


class BenchmarkFileRecords(BenchmarkView):
    """Download one stored result file's rows as counted records, to be corrected by hand and uploaded back.

    For a file in the scripts' layout whose rows are not the script's
    checks. The download says it is a correction of the stored file, so
    uploading it is recorded as one. It holds the checks' text, so it is
    given only to someone who may change the project's data.
    """

    def get(self, request, *args, **kwargs):
        project = self.get_object()
        platform, _definition, error = self.platform_or_error(project)
        if error:
            return error
        try:
            file_id = int(request.GET.get("file") or 0)
        except (TypeError, ValueError):
            file_id = 0
        stored = None
        if 0 < file_id < 2**62:
            stored = BenchmarkResultFile.objects.filter(project=project, platform=platform.key, pk=file_id).first()
        if stored is None:
            return JsonResponse({"error": "That file is no longer held. Load the page again."}, status=404)
        file_name, text = results.records_text(stored)
        logger.info(
            "Benchmark result file %s of project %s (%s) downloaded as records for correction by user %s",
            stored.pk,
            project.pk,
            platform.key,
            request.user.pk,
        )
        response = HttpResponse(text.encode("utf-8"), content_type="application/x-ndjson; charset=utf-8")
        response["Content-Disposition"] = content_disposition_header(True, results.clean_name(file_name))
        response["X-Content-Type-Options"] = "nosniff"
        return response


def _preview_model(model):
    """A run's report model as JSON: the summary, and each tab's rows as the workbook will hold them."""

    platform = model["platform"]
    benchmarks = []
    for block in model["benchmarks"]:
        benchmark = block["benchmark"]
        areas = []
        for entry in block["areas"]:
            rows = []
            for row in entry["rows"]:
                details, cut = _shown(row["details"])
                rows.append(
                    {
                        "item": row["item"],
                        "status": row["status"],
                        "details": details,
                        "details_cut": cut,
                        "cis_controls": row["cis_controls"],
                        "reviewed": row["reviewed"],
                    }
                )
            areas.append(
                {
                    "tab": entry["area"].tab,
                    "label": entry["area"].label,
                    "counts": entry["counts"],
                    "rows": rows,
                    "rows_total": entry["rows_total"],
                }
            )
        benchmarks.append(
            {
                "name": benchmark.name,
                "version": benchmark.version,
                "short": benchmark.short,
                "counts": block["counts"],
                "areas": areas,
                "missing_areas": list(block["missing_areas"]),
            }
        )
    return {
        "platform": platform.label,
        "layout": platform.layout,
        "title_lines": list(platform.title_lines),
        "run_label": platform.run_label,
        "run": model["run"],
        "counts": model["counts"],
        "total": model["total"],
        "decided": model["decided"],
        "unresolved": model["unresolved"],
        # Every question answered, and each of the four on its own.
        "complete": model["complete"],
        "states": [dict(model["states"][key], key=key) for key in results.STATE_KEYS],
        # The same lines the workbook's summary carries.
        "coverage": list(model["coverage"]),
        "remarks": list(model["remarks"]),
        "reading_notes": results.parse_note_lines(model["parse_notes"]),
        "files": list(model["files"]),
        # The counts include rows of files nobody has compared with the script's.
        "provisional": bool(model.get("provisional")),
        "coverage_gaps": list(model["coverage_gaps"]),
        "not_assessed": list(model["not_assessed"]),
        "benchmarks": benchmarks,
        "external_files": [entry["name"] for entry in model["external"]],
    }


def _run_names(project, platform, definition, runs, run):
    """The workbook name of ``run`` as the bundle will give it, and the names taken before it.

    A platform's workbooks are named in the order of its runs, so a name
    that had to be numbered in the bundle is numbered the same way here.
    """

    from ghostwriter.reporting.benchmark_workbook import unique_name, workbook_stem

    taken = set()
    for other in runs:
        if other == run:
            break
        unique_name(f"{workbook_stem(project, definition, other, len(runs) > 1)}.xlsx", taken)
    return taken


class BenchmarkPreview(BenchmarkView):
    """Show one run's workbook before it is built: the summary and every tab."""

    changes_data = False

    def get(self, request, *args, **kwargs):
        from ghostwriter.reporting.benchmark_workbook import unique_name, workbook_stem

        project = self.get_object()
        platform, definition, error = self.platform_or_error(project)
        if error:
            return error
        runs = results.runs_of(project, platform.key)
        if not runs:
            return JsonResponse({"error": "No result file is uploaded for this benchmark."}, status=404)
        run = results.clean_run(request.GET.get("run")) or runs[0]
        if run not in runs:
            return JsonResponse({"error": "No result file is held for that tenant or account."}, status=404)
        taken = _run_names(project, platform, definition, runs, run)
        file_name = unique_name(f"{workbook_stem(project, definition, run, len(runs) > 1)}.xlsx", taken)
        # Only as much of each check as the page shows is read.
        model = results.report_model(
            project,
            platform.key,
            run,
            stem=file_name[: -len(".xlsx")],
            taken=taken,
            preview_chars=SHOWN_DETAIL_CHARS,
            max_rows=PREVIEW_ROWS_PER_AREA,
        )
        if model is None or not model["benchmarks"]:
            return JsonResponse({"error": "No result file is held for that tenant or account."}, status=404)
        preview = _preview_model(model)
        preview["runs"] = runs
        preview["file_name"] = file_name
        preview["can_edit"] = project.user_can_edit(request.user)
        return JsonResponse(preview)


class BenchmarkWorkbook(BenchmarkView):
    """Download one run's benchmark workbook, as the supplemental documents will hold it.

    A workbook whose cells name files delivered beside it comes with those
    files, in one archive: it is never handed over saying "delivered with
    this workbook" on its own.
    """

    changes_data = False

    def get(self, request, *args, **kwargs):
        from ghostwriter.reporting.benchmark_workbook import build_run_bundle

        project = self.get_object()
        platform, definition, error = self.platform_or_error(project)
        if error:
            return error
        runs = results.runs_of(project, platform.key)
        run = results.clean_run(request.GET.get("run")) or (runs[0] if runs else "")
        if run not in runs:
            return JsonResponse({"error": "No result file is uploaded for this benchmark."}, status=404)
        try:
            built = build_run_bundle(
                project,
                definition,
                platform.key,
                run,
                several=len(runs) > 1,
                taken=_run_names(project, platform, definition, runs, run),
            )
        except Exception:  # pylint: disable=broad-except
            # The error's own text can quote a check: it goes to the log only.
            logger.exception("Could not build the %s benchmark workbook for project %s", platform.key, project.pk)
            return JsonResponse(
                {"error": "The workbook could not be built. Nothing was downloaded. Tell an administrator."},
                status=500,
            )
        if built is None:
            return JsonResponse({"error": "No result file is uploaded for this benchmark."}, status=404)
        file_name, content, companions, _model = built
        if companions:
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.writestr(file_name, content)
                for name, data in companions:
                    archive.writestr(name, data)
            content = buffer.getvalue()
            file_name = f"{file_name[: -len('.xlsx')]}.zip"
            content_type = ZIP_CONTENT_TYPE
        else:
            content_type = XLSX_CONTENT_TYPE
        response = HttpResponse(content, content_type=content_type)
        # Written so that a name outside ASCII (a client's, a tenant's) reaches the browser whole.
        response["Content-Disposition"] = content_disposition_header(True, results.clean_name(file_name))
        response["X-Content-Type-Options"] = "nosniff"
        return response
