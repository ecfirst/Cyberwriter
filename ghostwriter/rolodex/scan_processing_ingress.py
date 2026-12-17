"""Ingress limits for the Scan Processing upload endpoint (CW-05).

Two layers, because the request body reaches Django differently per server:

:class:`ScanProcessingIngressLimiter` (ASGI, wired in ``config/asgi.py``)
    Under ASGI (uvicorn, the production server) Django spools the *whole* request body
    to a temporary file before any middleware or view runs, with no size limit of its
    own. This wrapper sits in front of Django for the upload URL only. It refuses a
    declared ``Content-Length`` over the limit without reading anything, counts the
    bytes that actually arrive (so a chunked request with no ``Content-Length`` is
    stopped at the limit, not spooled), and caps how many uploads one server process
    receives at once.

:class:`ScanUploadHandler` (Django upload handler, installed by the upload view)
    Applies while the multipart body is parsed, under WSGI and ASGI alike, whatever
    ``Content-Length`` said: one file part only, at most the largest accepted upload
    size, and a bounded check of the file's first bytes so something that is plainly
    not a scanner export is dropped before the rest of it is written to disk.

Neither replaces the reverse proxy's own body limit; see the Scan Processing notes in
``compose/production/nginx/nginx.conf``.
"""

from __future__ import annotations

# Standard Libraries
import json
import logging
from typing import Optional

# Django Imports
from django.core.files.uploadhandler import FileUploadHandler, StopUpload

logger = logging.getLogger(__name__)

UPLOAD_URL_NAME = "rolodex:ajax_upload_scan_processing_file"
FILE_FIELD = "file"

REFUSED_TOO_LARGE = "too_large"
REFUSED_UNEXPECTED = "unexpected"
REFUSED_INVALID = "invalid_xml"

TOO_LARGE_MESSAGE = "That file is too large to upload."
BUSY_MESSAGE = "The server is busy receiving other uploads. Try again in a few minutes."


class ScanUploadHandler(FileUploadHandler):
    """Bound what the multipart parser accepts for a Scan Processing upload.

    Must be the first handler in ``request.upload_handlers`` and must be installed
    before anything reads ``request.POST`` or ``request.FILES``. After parsing, a
    non-empty :attr:`refused` says the upload was cut short and why; the view answers
    from that instead of from the (then incomplete) form data.
    """

    def __init__(self, request=None, *, max_file_bytes: int, sniff_bytes: int):
        super().__init__(request)
        self.max_file_bytes = int(max_file_bytes)
        self.sniff_bytes = int(sniff_bytes)
        self.refused = ""
        self.message = ""
        self.received = 0
        self._files_seen = 0
        self._prefix = bytearray()
        self._sniffed = False

    def _refuse(self, code: str, message: str = "") -> None:
        self.refused = code
        self.message = message
        # connection_reset=True: do not read (and discard) the rest of the body.
        raise StopUpload(connection_reset=True)

    def new_file(self, field_name, *args, **kwargs):
        self._files_seen += 1
        if field_name != FILE_FIELD or self._files_seen > 1:
            self._refuse(REFUSED_UNEXPECTED, "Upload exactly one file.")
        super().new_file(field_name, *args, **kwargs)

    def _sniff(self) -> None:
        """Bounded root check, once ``sniff_bytes`` of a (therefore large) file arrived.

        Files shorter than the sniff window are left to the form, which checks them in
        full against the chosen scanner and words the error precisely.
        """
        # Imported here: scan_processing pulls in the report parsers.
        from ghostwriter.rolodex import scan_processing

        self._sniffed = True
        prefix = bytes(self._prefix)
        self._prefix = bytearray()
        try:
            root = scan_processing.sniff_xml_root(prefix)
        except scan_processing.InvalidScanXML as exc:
            self._refuse(REFUSED_INVALID, str(exc))
        # The scanner the file is for is a form field that may arrive after the file,
        # so only "is this the root of any supported export" is decided here.
        if root is None or root not in scan_processing.EXPECTED_XML_ROOTS.values():
            self._refuse(REFUSED_INVALID, "The file is not a supported XML export.")

    def receive_data_chunk(self, raw_data, start):
        self.received += len(raw_data)
        if self.received > self.max_file_bytes:
            self._refuse(REFUSED_TOO_LARGE, TOO_LARGE_MESSAGE)
        if not self._sniffed:
            self._prefix.extend(raw_data[: self.sniff_bytes - len(self._prefix)])
            if len(self._prefix) >= self.sniff_bytes:
                self._sniff()
        return raw_data

    def file_complete(self, file_size):
        return None


# ---------------------------------------------------------------------------
# ASGI
# ---------------------------------------------------------------------------


class ScanProcessingIngressLimiter:
    """ASGI wrapper that bounds request bodies for the Scan Processing upload URL.

    Every other request passes straight through. ``max_body_bytes``, ``max_in_flight``
    and ``path`` default to the Scan Processing settings and URL, resolved on first
    use (the URLconf is not importable while ``config/asgi.py`` is being loaded).
    The in-flight cap is per server process; the per-account and cross-process limits
    are the cache-backed reservations the view takes.
    """

    def __init__(self, app, *, path: Optional[str] = None, max_body_bytes: Optional[int] = None,
                 max_in_flight: Optional[int] = None):
        self.app = app
        self._path = path
        self._max_body_bytes = max_body_bytes
        self._max_in_flight = max_in_flight
        self._in_flight = 0

    def _upload_path(self) -> str:
        if self._path is None:
            # Django Imports
            from django.urls import reverse

            self._path = reverse(UPLOAD_URL_NAME)
        return self._path

    def _limits(self):
        # Imported here: scan_processing pulls in the report parsers.
        from ghostwriter.rolodex import scan_processing

        max_body = self._max_body_bytes
        if max_body is None:
            max_body = scan_processing.max_request_bytes()
        max_in_flight = self._max_in_flight
        if max_in_flight is None:
            max_in_flight = scan_processing.max_uploading_global()
        return max_body, max_in_flight

    @staticmethod
    async def _respond(send, status: int, message: str, retry_after: Optional[int] = None) -> None:
        body = json.dumps({"error": message}).encode("utf-8")
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
            # The unread request body makes the connection unusable for another request.
            (b"connection", b"close"),
        ]
        if retry_after:
            headers.append((b"retry-after", str(retry_after).encode("ascii")))
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http" or scope.get("method") != "POST":
            return await self.app(scope, receive, send)
        path = (scope.get("root_path") or "") + self._upload_path()
        if scope.get("path") not in (self._upload_path(), path):
            return await self.app(scope, receive, send)

        max_body, max_in_flight = self._limits()

        declared = None
        for name, value in scope.get("headers") or []:
            if name == b"content-length":
                try:
                    declared = int(value)
                except ValueError:
                    declared = None
        if declared is not None and declared > max_body:
            return await self._respond(send, 413, TOO_LARGE_MESSAGE)

        if self._in_flight >= max_in_flight:
            return await self._respond(send, 429, BUSY_MESSAGE, retry_after=60)

        state = {"received": 0, "exceeded": False, "started": False}

        async def limited_receive():
            if state["exceeded"]:
                return {"type": "http.disconnect"}
            message = await receive()
            if message.get("type") == "http.request":
                state["received"] += len(message.get("body") or b"")
                if state["received"] > max_body:
                    # Django treats this as the client going away: it discards the
                    # partly spooled body and produces no response of its own.
                    state["exceeded"] = True
                    return {"type": "http.disconnect"}
            return message

        async def tracking_send(message):
            if message.get("type") == "http.response.start":
                state["started"] = True
            await send(message)

        self._in_flight += 1
        try:
            await self.app(scope, limited_receive, tracking_send)
        finally:
            self._in_flight -= 1
        if state["exceeded"] and not state["started"]:
            logger.warning(
                "Refused a Scan Processing upload whose body exceeded %s bytes", max_body
            )
            await self._respond(send, 413, TOO_LARGE_MESSAGE)
