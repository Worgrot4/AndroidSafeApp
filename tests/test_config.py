from androidsafe.config import load_settings


def test_settings_do_not_require_credentials(monkeypatch):
    # Never read a developer's real credentials into unit-test assertions.
    monkeypatch.setattr("androidsafe.config.load_dotenv", lambda: None)
    monkeypatch.delenv("ANDROZOO_API_KEY", raising=False)
    monkeypatch.delenv("LLM_PROVIDER", raising=False)
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    monkeypatch.delenv("ANDROIDSAFE_DATABASE_URL", raising=False)

    settings = load_settings()

    assert settings.androzo_api_key is None
    assert settings.llm_provider is None
    assert settings.llm_api_key is None
    assert settings.database_url is None


def test_settings_load_database_url_from_environment(monkeypatch):
    monkeypatch.setattr("androidsafe.config.load_dotenv", lambda: None)
    monkeypatch.setenv("ANDROIDSAFE_DATABASE_URL", "postgresql://test")

    settings = load_settings()

    assert settings.database_url == "postgresql://test"
