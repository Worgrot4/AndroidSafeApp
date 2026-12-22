import json

import pytest

from androidsafe.aws_bridge import (
    UploadRequest,
    artifact_key,
    create_upload_url,
    enqueue_scan,
)

SCAN = "12345678-1234-4234-8234-123456789abc"
HASH = "a" * 64


class FakeS3:
    def generate_presigned_url(self, operation, *, Params, ExpiresIn, HttpMethod):
        self.call = operation, Params, ExpiresIn, HttpMethod
        return "https://signed.example/upload"


class FakeSqs:
    def send_message(self, **kwargs):
        self.call = kwargs
        return {"MessageId": "message-1"}


def request():
    return UploadRequest("alice", SCAN, HASH, 1234)


def test_upload_url_is_content_addressed_and_short_lived():
    s3 = FakeS3()
    result = create_upload_url(request(), bucket="androidsafe-artifacts", s3=s3)
    assert result["url"] == "https://signed.example/upload"
    assert result["key"] == f"incoming/{HASH}.apk"
    assert s3.call[0] == "put_object"
    assert s3.call[1]["ServerSideEncryption"] == "AES256"
    assert s3.call[2] == 300


def test_queue_message_contains_metadata_only():
    sqs = FakeSqs()
    result = enqueue_scan(request(), queue_url="https://sqs/queue", bucket="bucket", sqs=sqs)
    body = json.loads(sqs.call["MessageBody"])
    assert result == {"message_id": "message-1", "scan_id": SCAN}
    assert body == {
        "version": 1,
        "scan_id": SCAN,
        "owner_id": "alice",
        "bucket": "bucket",
        "key": artifact_key(request()),
        "sha256": HASH,
        "size_bytes": 1234,
    }
    assert HASH in sqs.call["MessageBody"]
    assert "content" not in body


@pytest.mark.parametrize("field,value", [("scan_id", "bad"), ("sha256", "not-a-hash")])
def test_upload_request_rejects_untrusted_identity(field, value):
    values = {"owner_id": "alice", "scan_id": SCAN, "sha256": HASH, "size_bytes": 1234}
    values[field] = value
    with pytest.raises(ValueError):
        UploadRequest(**values)
