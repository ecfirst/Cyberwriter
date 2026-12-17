"""Views that resolve a Profile, Depth and Size scope for the project form.

Both views are stateless: they read answers or an uploaded file, run the
resolver and return the result. Nothing is saved until the project form is,
and the form checks and resolves the answers again on the server when it is
(``ca_scope.validated_scope``). The preview reads answers leniently so that a
half-filled panel can be drawn, and says in ``errors`` what a save would
refuse.

Size limits (``ca_scope``): a preview request 64 KB, a scoping file 200 KB,
an engagement package 5 MB. Only the scope is read from a package, so what
the panel posts afterwards is always small.
"""

# Standard Libraries
import logging

# Django Imports
from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from django.views.decorators.http import require_POST

# Ghostwriter Libraries
from ghostwriter.rolodex import ca_scope

logger = logging.getLogger(__name__)


def _error(message, status=400):
    return JsonResponse({"result": "error", "message": message}, status=status)


def _scope_response(scope_answers, adjustments=None, **extra):
    scope = ca_scope.build_scope(scope_answers, adjustments)
    try:
        ca_scope.validate_answers(scope_answers)
        errors = []
    except ca_scope.CaScopeError as exc:
        errors = exc.messages
    data = {
        "result": "success",
        "scope": scope,
        "gates": ca_scope.question_gates(scope_answers),
        # What a save would refuse as the answers stand.
        "errors": errors,
    }
    data.update(extra)
    return JsonResponse(data)


def _content_length(request):
    try:
        return int(request.META.get("CONTENT_LENGTH") or 0)
    except (TypeError, ValueError):
        return 0


@login_required
@require_POST
def ca_scope_preview(request):
    """Resolve the answers on the scope panel and return the scope record."""

    # Checked from the header first, so an oversized body is never read.
    if _content_length(request) > ca_scope.CA_PREVIEW_MAX_BYTES:
        return _error("The request is too large.", status=413)
    body = request.body
    if len(body) > ca_scope.CA_PREVIEW_MAX_BYTES:
        return _error("The request is too large.", status=413)
    try:
        payload = ca_scope.loads_untrusted(body, "The request is not JSON.")
    except ca_scope.CaScopeError as exc:
        return _error(str(exc))
    if not isinstance(payload, dict):
        return _error("The request is not a set of answers.")
    answers = payload.get("answers")
    if not isinstance(answers, dict):
        return _error("The request has no answers.")
    adjustments = payload.get("adjustments")
    if adjustments is not None and not isinstance(adjustments, dict):
        return _error("The adjustments are malformed.")
    return _scope_response(answers, adjustments)


@login_required
@require_POST
def ca_scope_import(request):
    """Read an uploaded scoping file or Tracer engagement package."""

    uploaded = request.FILES.get("file")
    if uploaded is None:
        return _error("Choose a file to load.")
    if uploaded.size > ca_scope.CA_PACKAGE_MAX_BYTES:
        return _error("The file is too large to be a scoping file or an engagement package.", status=413)
    try:
        parsed = ca_scope.parse_upload(uploaded.read(ca_scope.CA_PACKAGE_MAX_BYTES + 1))
    except ca_scope.CaScopeError as exc:
        return _error(str(exc))
    logger.info("%s loaded a CA %s into the scope panel", request.user, parsed["kind"])
    return _scope_response(
        parsed["answers"],
        parsed["adjustments"],
        # The answers as read, with depth or users left empty when the file
        # does not give them: the panel shows them for the analyst to finish.
        answers=parsed["answers"],
        kind=parsed["kind"],
        warnings=parsed["warnings"],
        organization=parsed["organization"],
    )
