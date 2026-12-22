"""Short-lived PostgreSQL connections for API and worker operations."""

import json
import os

import psycopg
from psycopg import Connection


class DatabaseError(RuntimeError):
    """A PostgreSQL operation could not be completed."""


class DatabaseUnavailable(DatabaseError):
    """PostgreSQL connection configuration is missing or unavailable."""


class DatabasePersistenceError(DatabaseError):
    """A scan snapshot could not be written to PostgreSQL."""


def _secret_database_url(secret_arn: str | None) -> str | None:
    if not secret_arn:
        return None
    try:
        import boto3
        client = boto3.client("secretsmanager", region_name=os.getenv("AWS_REGION", "us-east-1"))
        value = client.get_secret_value(
            SecretId=secret_arn,
        ).get("SecretString")
        if not isinstance(value, str) or not value:
            return None
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError:
            return value
        if isinstance(parsed, dict) and isinstance(parsed.get("url"), str):
            return parsed["url"]
        return None
    except Exception:
        return None


def open_connection(database_url: str | None, *, secret_arn: str | None = None) -> Connection:
    """Open one connection without including credentials in raised errors."""
    database_url = database_url or _secret_database_url(
        secret_arn or os.getenv("ANDROIDSAFE_DATABASE_SECRET_ARN")
    )
    if not database_url:
        raise DatabaseUnavailable("Database URL is not configured")
    try:
        return psycopg.connect(database_url)
    except psycopg.Error:
        raise DatabaseUnavailable("Could not connect to PostgreSQL") from None


def check_connection(database_url: str | None, *, secret_arn: str | None = None) -> None:
    """Verify connectivity and close the short-lived connection."""
    with open_connection(database_url, secret_arn=secret_arn) as connection:
        connection.execute("SELECT 1")
