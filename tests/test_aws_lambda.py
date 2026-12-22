import json

from androidsafe.aws_lambda import handler


def event(method, path, *, body=None, token="secret"):
    return {"rawPath": path, "headers": {"authorization": f"Bearer {token}"},
            "body": json.dumps(body) if body is not None else None,
            "requestContext": {"http": {"method": method}}}


def test_live_health_requires_no_database_or_token():
    result = handler(event("GET", "/health/live", token="wrong"), None)
    assert result["statusCode"] == 200
    assert json.loads(result["body"]) == {"status": "ok"}


def test_unauthenticated_private_route(monkeypatch):
    monkeypatch.setenv("ANDROIDSAFE_API_TOKEN", "secret")
    result = handler(event("GET", "/api/v1/scans/nope", token="wrong"), None)
    assert result["statusCode"] == 401
    assert result["headers"]["www-authenticate"] == "Bearer"


def test_api_gateway_jwt_claims_can_authorize_private_route(monkeypatch):
    monkeypatch.delenv("ANDROIDSAFE_API_TOKEN", raising=False)
    monkeypatch.setenv("ANDROIDSAFE_API_GATEWAY_JWT_ENABLED", "true")
    jwt_event = event("GET", "/api/v1/scans/123e4567-e89b-42d3-a456-426614174000", token="wrong")
    jwt_event["headers"] = {}
    jwt_event["requestContext"]["authorizer"] = {"jwt": {"claims": {"sub": "user-123"}}}
    monkeypatch.setattr("androidsafe.aws_lambda._read", lambda *args: None)
    result = handler(jwt_event, None)
    assert result["statusCode"] == 404


def test_jwt_mode_does_not_fall_back_to_operator_token(monkeypatch):
    monkeypatch.setenv("ANDROIDSAFE_API_TOKEN", "secret")
    monkeypatch.setenv("ANDROIDSAFE_API_GATEWAY_JWT_ENABLED", "true")
    token_event = event("GET", "/api/v1/scans/123e4567-e89b-42d3-a456-426614174000")
    result = handler(token_event, None)
    assert result["statusCode"] == 401


def test_jwt_mode_rejects_empty_authorizer_claims_even_with_operator_token(monkeypatch):
    monkeypatch.setenv("ANDROIDSAFE_API_TOKEN", "secret")
    monkeypatch.setenv("ANDROIDSAFE_API_GATEWAY_JWT_ENABLED", "true")
    token_event = event("GET", "/api/v1/scans/123e4567-e89b-42d3-a456-426614174000")
    token_event["requestContext"]["authorizer"] = {"jwt": {"claims": {}}}
    result = handler(token_event, None)
    assert result["statusCode"] == 401


def test_api_gateway_jwt_claims_stay_disabled_by_default(monkeypatch):
    monkeypatch.delenv("ANDROIDSAFE_API_TOKEN", raising=False)
    monkeypatch.delenv("ANDROIDSAFE_API_GATEWAY_JWT_ENABLED", raising=False)
    jwt_event = event("GET", "/api/v1/scans/123e4567-e89b-42d3-a456-426614174000", token="wrong")
    jwt_event["headers"] = {}
    jwt_event["requestContext"]["authorizer"] = {"jwt": {"claims": {"sub": "user-123"}}}
    result = handler(jwt_event, None)
    assert result["statusCode"] == 401


def test_upload_url_persists_before_signing(monkeypatch):
    monkeypatch.setenv("ANDROIDSAFE_API_TOKEN", "secret")
    monkeypatch.setenv("ANDROIDSAFE_ARTIFACT_BUCKET", "bucket")
    calls = []
    monkeypatch.setattr("androidsafe.aws_lambda._persist", lambda snapshot: calls.append(snapshot))
    monkeypatch.setattr("androidsafe.aws_lambda.create_upload_url", lambda request, bucket: {
        "url": "https://signed", "method": "PUT", "key": f"incoming/{request.sha256}.apk",
        "expires_in": 300, "headers": {"Content-Type": "application/vnd.android.package-archive"},
    })
    result = handler(event("POST", "/api/v1/scans/upload-url",
                           body={"sha256": "a" * 64, "size_bytes": 1234}), None)
    assert result["statusCode"] == 200
    assert len(calls) == 1 and calls[0]["status"] == "queued"
    assert "upload" in json.loads(result["body"])
