"""Views that resolve a Profile, Depth and Size scope for the project form.

Both views are stateless: they read answers or an uploaded file, run the
resolver and return the result. Nothing is saved until the project form is,
and the form resolves the scope again on the server when it is.
"""

# Standard Libraries
import json
import logging

# Django Imports
from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from django.views.decorators.http import require_POST

# Ghostwriter Libraries
from ghostwriter.rolodex import ca_scope

logger = logging.getLogger(__name__)

_PREVIEW_MAX_BYTES = 64 * 1024


def _scope_response(answers, adjustments=None, package_answers=None, **extra):
    extra_fields = {}
    if isinstance(package_answers, dict):
        extra_fields["package_answers"] = package_answers
    scope = ca_scope.build_scope(answers, adjustments, extra=extra_fields)
    data = {
        "result": "success",
        "scope": scope,
        "answers": ca_scope.answers_from_record(scope)[0],
        "gates": ca_scope.question_gates(answers),
    }
    data.update(extra)
    return JsonResponse(data)


@login_required
@require_POST
def ca_scope_preview(request):
    """Resolve the answers on the scope panel and return the scope record."""

    if len(request.body) > _PREVIEW_MAX_BYTES:
        return JsonResponse({"result": "error", "message": "The request is too large."}, status=413)
    try:
        payload = json.loads(request.body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return JsonResponse({"result": "error", "message": "The request is not JSON."}, status=400)
    if not isinstance(payload, dict):
        return JsonResponse({"result": "error", "message": "The request is not a set of answers."}, status=400)
    answers = payload.get("answers")
    if not isinstance(answers, dict):
        return JsonResponse({"result": "error", "message": "The request has no answers."}, status=400)
    return _scope_response(
        answers,
        payload.get("adjustments"),
        payload.get("package_answers"),
    )


@login_required
@require_POST
def ca_scope_import(request):
    """Read an uploaded scoping file or Tracer engagement package."""

    uploaded = request.FILES.get("file")
    if uploaded is None:
        return JsonResponse({"result": "error", "message": "Choose a file to load."}, status=400)
    if uploaded.size > ca_scope.CA_PACKAGE_MAX_BYTES:
        return JsonResponse(
            {"result": "error", "message": "The file is too large to be a scoping file or an engagement package."},
            status=413,
        )
    try:
        parsed = ca_scope.parse_upload(uploaded.read())
    except ca_scope.CaScopeError as exc:
        return JsonResponse({"result": "error", "message": str(exc)}, status=400)
    logger.info("%s loaded a CA %s into the scope panel", request.user, parsed["kind"])
    return _scope_response(
        parsed["answers"],
        parsed["adjustments"],
        parsed["package_answers"],
        kind=parsed["kind"],
        warnings=parsed["warnings"],
        organization=parsed["organization"],
    )
