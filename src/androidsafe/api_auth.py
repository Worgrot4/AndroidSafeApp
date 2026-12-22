"""Local opaque bearer credentials; only their SHA-256 digests are persisted."""

import argparse
import hashlib
import hmac
import re
import secrets
from pathlib import Path

from androidsafe.scan_store import ScanStore, read_private_json, write_private_json

OWNER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
DIGEST = re.compile(r"[0-9a-f]{64}")


class TokenRegistry:
    """Operator-managed local credentials; reload on each request for revocation."""

    def __init__(self, path: Path):
        self.path = path
        self._load()

    def _load(self) -> dict[str, str]:
        document = read_private_json(self.path)
        if (set(document) != {"format_version", "tokens"}
                or type(document["format_version"]) is not int or document["format_version"] != 1):
            raise ValueError("Invalid credential registry")
        tokens = document["tokens"]
        if type(tokens) is not dict or len(tokens) > 100:
            raise ValueError("Invalid credential registry")
        if any(not DIGEST.fullmatch(digest) or type(owner) is not str
               or not OWNER.fullmatch(owner) for digest, owner in tokens.items()):
            raise ValueError("Invalid credential registry")
        return tokens

    def authenticate(self, authorization: str) -> str | None:
        # Tokens are random 256-bit credentials, not human passwords.
        scheme, separator, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not separator or not TOKEN.fullmatch(token):
            return None
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        owner = None
        for expected, candidate in self._load().items():
            if hmac.compare_digest(digest, expected):
                owner = candidate
        return owner


def provision(workspace: Path, owner: str, *, revoke: bool = False) -> str | None:
    """Rotate one owner's token, or revoke it. Return a new raw token only once."""
    if not OWNER.fullmatch(owner):
        raise ValueError("Owner must be an opaque identifier of 1-64 safe characters")
    store = ScanStore(workspace)
    path = store.root.parent / "api-auth.json"
    with store.locked():
        existing = TokenRegistry(path)._load() if path.exists() else {}
        tokens = {digest: identity for digest, identity in existing.items() if identity != owner}
        token = None if revoke else secrets.token_urlsafe(32)
        if token is not None:
            tokens[hashlib.sha256(token.encode("ascii")).hexdigest()] = owner
        if len(tokens) > 100:
            raise ValueError("Local credential registry is limited to 100 owners")
        write_private_json(path, {"format_version": 1, "tokens": tokens})
        return token


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, default=Path.cwd())
    parser.add_argument("--owner", required=True)
    parser.add_argument("--revoke", action="store_true")
    args = parser.parse_args()
    try:
        token = provision(args.workspace, args.owner, revoke=args.revoke)
    except (OSError, ValueError, RuntimeError):
        print("Credential configuration unavailable; check private storage and owner identifier")
        return 1
    print(token if token is not None else "Owner credential revoked")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
