import psycopg
import pytest

from androidsafe.database.connection import (
    DatabaseUnavailable,
    check_connection,
    open_connection,
)


def test_open_connection_uses_configured_url(monkeypatch):
    expected = object()
    received = []

    def connect(url):
        received.append(url)
        return expected

    monkeypatch.setattr("androidsafe.database.connection.psycopg.connect", connect)

    assert open_connection("postgresql://example") is expected
    assert received == ["postgresql://example"]


def test_check_connection_executes_probe_and_closes_connection(monkeypatch):
    class FakeConnection:
        def __init__(self):
            self.closed = False
            self.queries = []

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            self.closed = True
            return False

        def execute(self, query):
            self.queries.append(query)

    connection = FakeConnection()
    monkeypatch.setattr(
        "androidsafe.database.connection.psycopg.connect",
        lambda _url: connection,
    )

    check_connection("postgresql://example")

    assert connection.queries == ["SELECT 1"]
    assert connection.closed


def test_open_connection_rejects_missing_url():
    with pytest.raises(DatabaseUnavailable, match="not configured"):
        open_connection(None)


def test_open_connection_does_not_expose_driver_error(monkeypatch):
    def fail(_url):
        raise psycopg.OperationalError("password details must not escape")

    monkeypatch.setattr("androidsafe.database.connection.psycopg.connect", fail)

    with pytest.raises(DatabaseUnavailable, match="Could not connect to PostgreSQL") as error:
        open_connection("postgresql://example")

    assert "password details" not in str(error.value)
