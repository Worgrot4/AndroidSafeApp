"""Small AWS boundary for presigned APK uploads and durable scan messages.

This module deliberately does not read APK bytes, dataset archives, or model
artifacts.  It only creates short-lived S3 upload URLs and sends content
metadata to SQS.  The local filesystem API remains the default runtime.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from typing import Any

from androidsafe.config import AnalysisLimits

try:
    import boto3
except ImportError:  # pragma: no cover - optional AWS extra
    boto3 = None


_HEX = re.compile(r"^[0-9a-f]{64}$")
_SCAN_ID = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)


class AwsBridgeError(RuntimeError):
    """Configuration or provider failure at the AWS boundary."""


@dataclass(frozen=True)
class UploadRequest:
    """The metadata needed to mint one upload URL."""

    owner_id: str
    scan_id: str
    sha256: str
    size_bytes: int

    def __post_init__(self) -> None:
        if not self.owner_id or len(self.owner_id) > 64:
            raise ValueError("Invalid owner")
        if not _SCAN_ID.fullmatch(self.scan_id):
            raise ValueError("Invalid scan identifier")
        if not _HEX.fullmatch(self.sha256):
            raise ValueError("Invalid SHA-256")
        if (
            type(self.size_bytes) is not int
            or not 0 < self.size_bytes <= AnalysisLimits().max_apk_bytes
        ):
            raise ValueError("Invalid APK size")


def _client(name: str, *, region: str | None = None) -> Any:
    if boto3 is None:
        raise AwsBridgeError("Install the aws optional dependency before using AWS mode")
    return boto3.client(name, region_name=region or os.getenv("AWS_REGION", "us-east-1"))


def artifact_key(request: UploadRequest) -> str:
    """Return a non-user-controlled, content-addressed private object key."""

    return f"incoming/{request.sha256}.apk"


def create_upload_url(
    request: UploadRequest,
    *,
    bucket: str,
    expires_seconds: int = 300,
    s3: Any | None = None,
) -> dict[str, Any]:
    """Create a short-lived PUT URL without exposing the bucket publicly."""

    if not bucket or not 60 <= expires_seconds <= 900:
        raise ValueError("Invalid upload URL configuration")
    client = s3 or _client("s3")
    key = artifact_key(request)
    url = client.generate_presigned_url(
        "put_object",
        Params={
            "Bucket": bucket,
            "Key": key,
            "ContentType": "application/vnd.android.package-archive",
            "ServerSideEncryption": "AES256",
        },
        ExpiresIn=expires_seconds,
        HttpMethod="PUT",
    )
    return {
        "url": url,
        "method": "PUT",
        "key": key,
        "expires_in": expires_seconds,
        "headers": {
            "Content-Type": "application/vnd.android.package-archive",
            "x-amz-server-side-encryption": "AES256",
        },
    }


def enqueue_scan(
    request: UploadRequest,
    *,
    queue_url: str,
    bucket: str,
    sqs: Any | None = None,
) -> dict[str, str]:
    """Publish metadata only; the APK stays in private S3."""

    if not queue_url or not bucket:
        raise ValueError("Queue URL and artifact bucket are required")
    client = sqs or _client("sqs")
    body = {
        "version": 1,
        "scan_id": request.scan_id,
        "owner_id": request.owner_id,
        "bucket": bucket,
        "key": artifact_key(request),
        "sha256": request.sha256,
        "size_bytes": request.size_bytes,
    }
    result = client.send_message(QueueUrl=queue_url, MessageBody=json.dumps(body, sort_keys=True))
    message_id = result.get("MessageId")
    if not isinstance(message_id, str) or not message_id:
        raise AwsBridgeError("SQS did not return a message identifier")
    return {"message_id": message_id, "scan_id": request.scan_id}
