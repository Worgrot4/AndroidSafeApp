"""One-time VPC-local PostgreSQL migration handler for staging."""

from __future__ import annotations

import hmac
import os
from importlib.resources import files
from typing import Any

import psycopg


def _authorized(event: dict[str, Any]) -> bool:
    return (
        os.getenv("ANDROIDSAFE_MIGRATION_ENABLED") == "true"
        and bool(os.getenv("ANDROIDSAFE_MIGRATION_TOKEN"))
        and hmac.compare_digest(
            str(event.get("token", "")), os.environ["ANDROIDSAFE_MIGRATION_TOKEN"]
        )
    )


def handler(event: dict[str, Any], context: Any) -> dict[str, Any]:  # noqa: ARG001
    """Apply committed migrations once, only through an explicit private invoke."""
    if not _authorized(event):
        return {"statusCode": 403, "body": "migration disabled"}
    database_url = os.getenv("ANDROIDSAFE_DATABASE_URL")
    secret_arn = os.getenv("ANDROIDSAFE_DATABASE_SECRET_ARN")
    if not database_url and not secret_arn:
        return {"statusCode": 503, "body": "database configuration missing"}
    from androidsafe.database.connection import open_connection
    migration_root = files("androidsafe.database.migrations")
    applied: list[str] = []
    with open_connection(database_url, secret_arn=secret_arn) as connection:
        with connection.cursor() as cursor:
            names = ("004_scan_history.sql",) if event.get("only_pending") else (
                "001_known_apk_hashes.sql", "002_llm_identification_apk_hashes.sql",
                "003_privacy_scans.sql", "004_scan_history.sql",
            )
            for name in names:
                cursor.execute(migration_root.joinpath(name).read_text())
                applied.append(name)
        connection.commit()
    return {"statusCode": 200, "applied": applied}
