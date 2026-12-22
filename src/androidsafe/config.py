"""Application settings loaded from environment variables."""

import math
import os
import tomllib
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


@dataclass(frozen=True)
class AnalysisLimits:
    """Local analysis budgets; enforcement varies by OS (see docs/isolation.md)."""

    max_apk_bytes: int = 100 * 1024 * 1024
    timeout_seconds: int = 120
    cpu_count: float = 1.0
    memory_bytes: int = 512 * 1024 * 1024
    max_extracted_bytes: int = 512 * 1024 * 1024
    max_entries: int = 10_000
    max_compression_ratio: int = 100
    retention_days: int = 7
    allowed_extension: str = ".apk"

    def __post_init__(self) -> None:
        for name in (
            "max_apk_bytes", "timeout_seconds", "memory_bytes", "max_extracted_bytes",
            "max_entries", "max_compression_ratio", "retention_days",
        ):
            value = getattr(self, name)
            if type(value) is not int or value <= 0:
                raise ValueError(f"{name} must be a positive integer")
        if (
            isinstance(self.cpu_count, bool)
            or not isinstance(self.cpu_count, (int, float))
            or not math.isfinite(self.cpu_count)
            or self.cpu_count <= 0
        ):
            raise ValueError("cpu_count must be finite and positive")
        if self.allowed_extension != ".apk":
            raise ValueError("Only the .apk extension is supported")


def load_analysis_limits(path: Path | None = None) -> AnalysisLimits:
    """Read a trusted operator TOML policy, independently of service secrets."""
    if path is None:
        return AnalysisLimits()
    with path.open("rb") as stream:
        policy = tomllib.load(stream)
    if set(policy) != {"analysis"} or not isinstance(policy["analysis"], dict):
        raise ValueError("Policy must contain only an [analysis] table")
    try:
        return AnalysisLimits(**policy["analysis"])
    except TypeError:
        raise ValueError("Unknown analysis policy setting") from None


@dataclass(frozen=True)
class Settings:
    """Credentials and provider settings used by external services."""

    androzo_api_key: str | None
    llm_provider: str | None
    llm_api_key: str | None
    database_url: str | None


def load_settings() -> Settings:
    """Load local .env values without requiring credentials during import or tests."""

    load_dotenv()
    return Settings(
        androzo_api_key=os.getenv("ANDROZOO_API_KEY") or None,
        llm_provider=os.getenv("LLM_PROVIDER") or None,
        llm_api_key=os.getenv("LLM_API_KEY") or None,
        database_url=os.getenv("ANDROIDSAFE_DATABASE_URL") or None,
    )
