"""The cloud benchmark results of a project: upload the scripts' files, review checks, preview, download.

Every view works on one platform of one project (``cloud.<platform>``), and
only while that option is in the project's scope. A view that changes
anything needs edit access and takes the project's data lock, checking the
access and the scope again once it holds it, as every other change to a
project's data does. Files are read and checked before the lock is taken.
"""

# Standard Libraries
import json
import logging

# Django Imports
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
    FINAL_STATUSES,
    REVIEWABLE_STATUSES,
    BenchmarkCheck,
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
XLSX_CONTENT_TYPE = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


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


def check_payload(check, platform):
    """One check as the review list shows it."""

    stored = check.result_file
    benchmark = platform.benchmark(stored.benchmark)
    area = benchmark.area(stored.area) if benchmark else None
    details, details_cut = _shown(check.details)
    external, external_cut = _shown(check.external_details)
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
        "details": details,
        "details_cut": details_cut,
        "external_file_name": check.external_file_name,
        "external_details": external,
        "external_cut": external_cut,
        "cis_controls": results.controls_for_display(check.cis_controls),
        "review_status": check.review_status,
        "review_note": check.review_note,
        "reviewed_by": check.reviewed_by,
        "reviewed_at": check.reviewed_at.isoformat() if check.reviewed_at else None,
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
        return JsonResponse(payload)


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
                    external_files.append((name, results.decode_result_bytes(raw)))
                    continue
                match = catalog.match_file(platform, name)
                parsed = results.parse_result_file(raw)
                held_checks += len(parsed.checks)
                if held_checks > results.MAX_PROJECT_CHECKS:
                    raise results.ResultFileError(
                        f"These files hold more than {results.MAX_PROJECT_CHECKS} checks together.", status=413
                    )
                parsed_files.append((name, match, parsed, results.file_digest(raw)))
            except catalog.UnknownResultFile as exc:
                refused.append({"file": name, "reason": str(exc)})
            except (results.ResultFileError, UploadError) as exc:
                refused.append({"file": name, "reason": str(exc)})
        if not parsed_files and not external_files:
            return JsonResponse(
                {"error": "None of the files could be used.", "refused": refused, "skipped": skipped}, status=400
            )

        error = self.lock(project)
        if error:
            return error
        accepted = []
        for name, match, parsed, digest in parsed_files:
            try:
                results.store_result_file(
                    project, match, parsed, file_name=name, sha256=digest, user=request.user
                )
            except results.ResultFileError as exc:
                refused.append({"file": name, "reason": str(exc)})
                continue
            accepted.append({"file": name, "run": match.run, "checks": len(parsed.checks), "notes": parsed.warnings})
        # A long-details file sent with the results of one tenant or account is that one's.
        sent_runs = {match.run for _name, match, _parsed, _digest in parsed_files}
        if run is None and len(sent_runs) == 1:
            run = next(iter(sent_runs))
        for name, text in external_files:
            try:
                results.attach_external_details(project, platform.key, name, text, run=run)
            except results.ResultFileError as exc:
                refused.append({"file": name, "reason": str(exc)})
                continue
            accepted.append({"file": name, "run": run, "checks": 0, "notes": []})
        if not accepted:
            return JsonResponse(
                {"error": "None of the files could be used.", "refused": refused, "skipped": skipped}, status=400
            )
        logger.info(
            "Benchmark results uploaded for project %s (%s): %s accepted, %s refused",
            project.pk,
            platform.key,
            len(accepted),
            len(refused),
        )
        return self.changed_response(project, accepted=accepted, refused=refused, skipped=skipped)


class BenchmarkFilesRemove(BenchmarkView):
    """Remove one result file, or every file of a run."""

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
        if file_id is not None and (isinstance(file_id, bool) or not isinstance(file_id, int)):
            return JsonResponse({"error": "The request is not in the form the page sends."}, status=400)
        if file_id is not None and not 0 < file_id < 2**62:
            return JsonResponse({"error": "That file is no longer held. Load the page again."}, status=404)
        if file_id is None and not run:
            return JsonResponse({"error": "Say which file or which run to remove."}, status=400)
        error = self.lock(project)
        if error:
            return error
        removed = results.remove_result_files(
            project, platform.key, file_id=file_id, run=None if file_id is not None else run, user=request.user
        )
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
        checks = BenchmarkCheck.objects.filter(
            result_file__project=project, result_file__platform=platform.key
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
        reviewable = checks.filter(script_status__in=REVIEWABLE_STATUSES)
        counts = {
            "all": checks.count(),
            "unresolved": reviewable.exclude(review_status__in=FINAL_STATUSES).count(),
            "resolved": reviewable.filter(review_status__in=FINAL_STATUSES).count(),
        }
        state = request.GET.get("state") or "unresolved"
        if state == "unresolved":
            checks = reviewable.exclude(review_status__in=FINAL_STATUSES)
        elif state == "resolved":
            checks = reviewable.filter(review_status__in=FINAL_STATUSES)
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
        rows = [check_payload(check, platform) for check in checks[(page - 1) * size : page * size]]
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
                "final_statuses": list(FINAL_STATUSES),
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
            saved = results.apply_reviews(project, platform.key, payload.get("reviews"), request.user)
        except results.ReviewError as exc:
            return JsonResponse({"error": str(exc), "check": exc.check}, status=exc.status)
        if not saved:
            return JsonResponse({"saved": 0})
        return self.changed_response(project, saved=saved)


def _preview_model(model):
    """A run's report model as JSON: the summary, and each tab's rows as the workbook will hold them."""

    platform = model["platform"]
    benchmarks = []
    for block in model["benchmarks"]:
        benchmark = block["benchmark"]
        areas = []
        for entry in block["areas"]:
            rows = []
            for row in entry["rows"][:PREVIEW_ROWS_PER_AREA]:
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
                    "rows_total": len(entry["rows"]),
                }
            )
        benchmarks.append(
            {
                "name": benchmark.name,
                "version": benchmark.version,
                "short": benchmark.short,
                "counts": block["counts"],
                "areas": areas,
            }
        )
    return {
        "platform": platform.label,
        "layout": platform.layout,
        "title_lines": list(platform.title_lines),
        "run_label": platform.run_label,
        "run": model["run"],
        "counts": model["counts"],
        "unresolved": model["unresolved"],
        "benchmarks": benchmarks,
        "external_files": sorted({name for name, _text in model["external"]}),
    }


class BenchmarkPreview(BenchmarkView):
    """Show one run's workbook before it is built: the summary and every tab."""

    changes_data = False

    def get(self, request, *args, **kwargs):
        project = self.get_object()
        platform, definition, error = self.platform_or_error(project)
        if error:
            return error
        runs = results.runs_of(project, platform.key)
        if not runs:
            return JsonResponse({"error": "No result file is uploaded for this benchmark."}, status=404)
        run = results.clean_run(request.GET.get("run")) or runs[0]
        model = results.report_model(project, platform.key, run)
        if model is None or not model["benchmarks"]:
            return JsonResponse({"error": "No result file is held for that tenant or account."}, status=404)
        from ghostwriter.reporting.benchmark_workbook import workbook_file_name

        preview = _preview_model(model)
        preview["runs"] = runs
        preview["file_name"] = workbook_file_name(project, definition, run, several=len(runs) > 1)
        return JsonResponse(preview)


class BenchmarkWorkbook(BenchmarkView):
    """Download one run's benchmark workbook, as the supplemental documents will hold it."""

    changes_data = False

    def get(self, request, *args, **kwargs):
        from ghostwriter.reporting.benchmark_workbook import build_benchmark_workbook, workbook_file_name

        project = self.get_object()
        platform, definition, error = self.platform_or_error(project)
        if error:
            return error
        runs = results.runs_of(project, platform.key)
        run = results.clean_run(request.GET.get("run")) or (runs[0] if runs else "")
        model = results.report_model(project, platform.key, run)
        if model is None or not model["benchmarks"]:
            return JsonResponse({"error": "No result file is uploaded for this benchmark."}, status=404)
        content = build_benchmark_workbook(project, model)
        file_name = workbook_file_name(project, definition, run, several=len(runs) > 1)
        response = HttpResponse(content, content_type=XLSX_CONTENT_TYPE)
        # Written so that a name outside ASCII (a client's, a tenant's) reaches the browser whole.
        response["Content-Disposition"] = content_disposition_header(True, results.clean_name(file_name))
        response["X-Content-Type-Options"] = "nosniff"
        return response
