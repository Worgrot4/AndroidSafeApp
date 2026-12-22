"""Strict Cognito access-token Lambda authorizer for the AndroidSafe HTTP API."""

from __future__ import annotations

import base64
import json
import os
import time
import urllib.request
from typing import Any

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers

_jwks: dict[str, Any] | None = None
_jwks_expiry = 0.0


def _b64(value: str) -> int:
    return int.from_bytes(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)), "big")


def _keys() -> dict[str, Any]:
    global _jwks, _jwks_expiry
    if _jwks is None or time.time() >= _jwks_expiry:
        issuer = os.environ["COGNITO_ISSUER"].rstrip("/")
        with urllib.request.urlopen(f"{issuer}/.well-known/jwks.json", timeout=5) as response:
            _jwks = json.load(response)
        _jwks_expiry = time.time() + 3600
    return {str(key["kid"]): key for key in _jwks["keys"]}


def _claims(token: str) -> dict[str, Any]:
    import jwt

    header = jwt.get_unverified_header(token)
    key = _keys().get(str(header.get("kid")))
    if not key or header.get("alg") != "RS256":
        raise ValueError("invalid signing key")
    public = RSAPublicNumbers(_b64(key["e"]), _b64(key["n"])).public_key()
    claims = jwt.decode(
        token, public, algorithms=["RS256"], issuer=os.environ["COGNITO_ISSUER"],
        options={"verify_aud": False},
    )
    if (claims.get("token_use") != "access"
            or claims.get("client_id") != os.environ["COGNITO_CLIENT_ID"]):
        raise ValueError("invalid token use")
    return claims


def handler(event: dict[str, Any], context: Any) -> dict[str, Any]:  # noqa: ARG001
    headers = {str(k).lower(): str(v) for k, v in (event.get("headers") or {}).items()}
    scheme, _, token = headers.get("authorization", "").partition(" ")
    try:
        if scheme.lower() != "bearer" or not token:
            raise ValueError("missing bearer token")
        claims = _claims(token)
        return {"isAuthorized": bool(claims.get("sub")), "context": {"sub": claims["sub"]}}
    except Exception:
        return {"isAuthorized": False}
