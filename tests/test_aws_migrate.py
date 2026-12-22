from androidsafe.aws_migrate import handler


def test_migration_handler_is_disabled_by_default(monkeypatch):
    monkeypatch.delenv("ANDROIDSAFE_MIGRATION_ENABLED", raising=False)
    assert handler({"token": "anything"}, None)["statusCode"] == 403


def test_migration_handler_requires_matching_token(monkeypatch):
    monkeypatch.setenv("ANDROIDSAFE_MIGRATION_ENABLED", "true")
    monkeypatch.setenv("ANDROIDSAFE_MIGRATION_TOKEN", "private")
    assert handler({"token": "wrong"}, None)["statusCode"] == 403
