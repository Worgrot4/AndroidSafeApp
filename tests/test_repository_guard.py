from unittest.mock import Mock

import pytest

from androidsafe.repository_guard import forbidden_path, main


@pytest.mark.parametrize("name", [
    ".private/androidsafe/logs/private.json", "sample.APK", "data/labels.csv",
    "datasets/pilot.csv", ".env", "sub/.env.local", "models/model.bin",
    "artifacts/manifest.xml", "outputs/private.json", ".venv/file", "sample.dex",
])
def test_private_files_are_rejected(name: str) -> None:
    assert forbidden_path(name)


@pytest.mark.parametrize("name", [
    ".env.example", "tests/test_intake.py", "analysis-policy.toml", "docs/isolation.md",
])
def test_public_sources_are_allowed(name: str) -> None:
    assert not forbidden_path(name)


def test_index_guard_catches_force_added_private_file(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "androidsafe.repository_guard.subprocess.run",
        Mock(return_value=Mock(stdout=b"src/androidsafe/config.py\0.private/labels.csv\0")),
    )
    assert main() == 1


def test_index_guard_rejects_populated_template_without_printing_values(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr("androidsafe.repository_guard.subprocess.run", Mock(side_effect=[
        Mock(stdout=b".env.example\0"), Mock(stdout=b"TEST_TOKEN=synthetic-placeholder\n"),
    ]))
    assert main() == 1
    assert "synthetic-placeholder" not in capsys.readouterr().out


def test_index_guard_accepts_blank_template(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("androidsafe.repository_guard.subprocess.run", Mock(side_effect=[
        Mock(stdout=b".env.example\0"), Mock(stdout=b"# local secrets only\nTEST_TOKEN=\n"),
    ]))
    assert main() == 0
