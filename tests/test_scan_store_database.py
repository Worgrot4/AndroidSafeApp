import copy
from pathlib import Path

from androidsafe.scan_store import ScanStore
from androidsafe.storage import IntakeResult


class _ConnectionContext:
    def __enter__(self):
        return object()

    def __exit__(self, exc_type, exc_value, traceback):
        return False


def test_store_mirrors_transitions_and_can_resync_latest_snapshot(tmp_path, monkeypatch):
    persisted = []
    monkeypatch.setattr(
        "androidsafe.database.connection.open_connection",
        lambda _url: _ConnectionContext(),
    )
    monkeypatch.setattr(
        "androidsafe.database.repository.persist_latest_snapshot",
        lambda _connection, snapshot: persisted.append(copy.deepcopy(snapshot)),
    )
    store = ScanStore(tmp_path, database_url="postgresql://test")
    admitted = IntakeResult("a" * 64, 1024, Path("private.apk"))

    queued = store.create("owner", admitted)
    analyzing = store.claim_next()
    failed = store.finish(analyzing["scan_id"], error="runtime_failed")

    assert [snapshot["status"] for snapshot in persisted] == [
        "queued", "analyzing", "failed",
    ]
    assert store.sync_database() == 1
    assert persisted[-1] == failed
    assert persisted[-1]["scan_id"] == queued["scan_id"]
