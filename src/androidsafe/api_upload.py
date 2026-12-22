"""Bounded, single-file streaming multipart admission into private staging."""

import asyncio
from typing import BinaryIO

from python_multipart import MultipartParser
from python_multipart.exceptions import MultipartParseError
from python_multipart.multipart import parse_options_header
from starlette.requests import ClientDisconnect, Request

MAX_OVERHEAD_BYTES = 64 * 1024
MAX_PART_HEADER_BYTES = 16 * 1024


class ApiError(Exception):
    def __init__(self, status: int, code: str):
        self.status = status
        self.code = code


class UploadParser:
    def __init__(self, boundary: bytes, destination: BinaryIO, max_bytes: int):
        self.destination = destination
        self.max_bytes = max_bytes
        self.size = self.parts = self.header_bytes = 0
        self.complete = self.headers_complete = False
        self.headers = {}
        self.field = bytearray()
        self.value = bytearray()
        callbacks = {"on_" + name: getattr(self, name) for name in (
            "part_begin", "header_field", "header_value", "header_end", "headers_finished",
            "part_data", "end",
        )}
        self.parser = MultipartParser(boundary, callbacks)

    def part_begin(self):
        self.parts += 1
        if self.parts != 1:
            raise ApiError(400, "invalid_request")

    def _header(self, target: bytearray, data: bytes, start: int, end: int):
        self.header_bytes += end - start
        if self.header_bytes > MAX_PART_HEADER_BYTES:
            raise ApiError(400, "invalid_request")
        target.extend(data[start:end])

    def header_field(self, data, start, end):
        self._header(self.field, data, start, end)

    def header_value(self, data, start, end):
        self._header(self.value, data, start, end)

    def header_end(self):
        field = bytes(self.field).lower()
        if field in self.headers:
            raise ApiError(400, "invalid_request")
        self.headers[field] = bytes(self.value)
        self.field.clear()
        self.value.clear()

    def headers_finished(self):
        disposition, options = parse_options_header(self.headers.get(b"content-disposition", b""))
        filename = options.get(b"filename", b"")
        if disposition != b"form-data" or options.get(b"name") != b"apk" or not filename:
            raise ApiError(400, "invalid_request")
        if not filename.lower().endswith(b".apk"):
            raise ApiError(415, "unsupported_media_type")
        content_type, _ = parse_options_header(self.headers.get(b"content-type", b""))
        if content_type not in (b"", b"application/octet-stream",
                                b"application/vnd.android.package-archive"):
            raise ApiError(415, "unsupported_media_type")
        if b"content-transfer-encoding" in self.headers:
            raise ApiError(415, "unsupported_media_type")
        self.headers_complete = True

    def part_data(self, data, start, end):
        if not self.headers_complete:
            raise ApiError(400, "invalid_request")
        self.size += end - start
        if self.size > self.max_bytes:
            raise ApiError(413, "payload_too_large")
        self.destination.write(data[start:end])

    def end(self):
        self.complete = True


async def receive_apk(request: Request, destination: BinaryIO, *, max_bytes: int,
                      timeout_seconds: int) -> None:
    """Authenticate before calling. Neither Content-Length nor filenames are trusted."""
    try:
        if any(len(request.headers.getlist(name)) > 1 for name in (
            "content-type", "content-length",
        )):
            raise ApiError(400, "invalid_request")
        media_type, options = parse_options_header(request.headers.get("content-type", ""))
        if media_type != b"multipart/form-data":
            raise ApiError(415, "unsupported_media_type")
        boundary = options.get(b"boundary", b"")
        if not 1 <= len(boundary) <= 70 or any(byte < 33 or byte > 126 for byte in boundary):
            raise ApiError(400, "invalid_request")
        declared = request.headers.get("content-length")
        if declared is not None:
            if not declared.isascii() or not declared.isdigit():
                raise ApiError(400, "invalid_request")
            if len(declared) > 20 or int(declared) > max_bytes + MAX_OVERHEAD_BYTES:
                raise ApiError(413, "payload_too_large")
        upload = UploadParser(boundary, destination, max_bytes)
        received = 0
        async with asyncio.timeout(timeout_seconds):
            async for chunk in request.stream():
                received += len(chunk)
                if received > max_bytes + MAX_OVERHEAD_BYTES:
                    raise ApiError(413, "payload_too_large")
                upload.parser.write(chunk)
        upload.parser.finalize()
        if not upload.complete or upload.parts != 1 or not upload.size:
            raise ApiError(400, "invalid_request")
        if declared is not None and received != int(declared):
            raise ApiError(400, "invalid_request")
    except (MultipartParseError, ValueError, ClientDisconnect, TimeoutError):
        raise ApiError(400, "invalid_request") from None
