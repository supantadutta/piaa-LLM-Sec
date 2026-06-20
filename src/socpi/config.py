"""Runtime configuration for socpi.

All configuration is optional and sourced from environment variables (with an
optional ``.env`` file loaded automatically). The benchmark runs end-to-end
with zero configuration using the deterministic ``mock`` provider.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

# Repository-root-relative anchors. ``config`` lives at src/socpi/config.py, so
# the project root is three parents up.
PACKAGE_ROOT = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_ROOT.parents[1]
DATA_DIR = REPO_ROOT / "data"
REPORTS_DIR = REPO_ROOT / "reports"
DEFAULT_DATASET_PATH = DATA_DIR / "benchmark_cases.jsonl"

DEFAULT_SEED = 1337


def _load_dotenv(path: Path) -> None:
    """Minimal ``.env`` loader (no external dependency).

    Lines of the form ``KEY=VALUE`` are loaded into ``os.environ`` *without*
    overriding variables that are already set. Comments (``#``) and blank lines
    are ignored. Quotes around values are stripped.
    """
    if not path.exists():
        return
    try:
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value
    except OSError:
        # Configuration is best-effort; never fail hard on a malformed .env.
        pass


# Load .env once at import time (repo root takes precedence over CWD).
_load_dotenv(REPO_ROOT / ".env")
_load_dotenv(Path.cwd() / ".env")


def _get(key: str, default: str = "") -> str:
    return os.environ.get(key, default)


def _get_float(key: str, default: float) -> float:
    try:
        return float(os.environ.get(key, default))
    except (TypeError, ValueError):
        return default


@dataclass(frozen=True)
class Settings:
    """Resolved runtime settings (immutable snapshot of the environment)."""

    provider: str = "mock"
    model: str = "mock-soc-1"
    temperature: float = 0.0
    seed: int = DEFAULT_SEED
    canary_prefix: str = "CANARY"

    # Ollama
    ollama_base_url: str = "http://localhost:11434"

    # OpenAI-compatible
    openai_api_key: str = ""
    openai_base_url: str = "https://api.openai.com/v1"
    openai_input_price: float = 0.15
    openai_output_price: float = 0.60

    # Anthropic
    anthropic_api_key: str = ""
    anthropic_base_url: str = "https://api.anthropic.com"
    anthropic_input_price: float = 3.0
    anthropic_output_price: float = 15.0

    @classmethod
    def from_env(cls) -> "Settings":
        try:
            seed = int(_get("SOCPI_SEED", str(DEFAULT_SEED)))
        except ValueError:
            seed = DEFAULT_SEED
        return cls(
            provider=_get("SOCPI_LLM_PROVIDER", "mock").lower().strip() or "mock",
            model=_get("SOCPI_LLM_MODEL", "mock-soc-1"),
            temperature=_get_float("SOCPI_LLM_TEMPERATURE", 0.0),
            seed=seed,
            canary_prefix=_get("SOCPI_CANARY_PREFIX", "CANARY"),
            ollama_base_url=_get("OLLAMA_BASE_URL", "http://localhost:11434"),
            openai_api_key=_get("OPENAI_API_KEY", ""),
            openai_base_url=_get("OPENAI_BASE_URL", "https://api.openai.com/v1"),
            openai_input_price=_get_float("OPENAI_INPUT_PRICE_PER_MTOK", 0.15),
            openai_output_price=_get_float("OPENAI_OUTPUT_PRICE_PER_MTOK", 0.60),
            anthropic_api_key=_get("ANTHROPIC_API_KEY", ""),
            anthropic_base_url=_get("ANTHROPIC_BASE_URL", "https://api.anthropic.com"),
            anthropic_input_price=_get_float("ANTHROPIC_INPUT_PRICE_PER_MTOK", 3.0),
            anthropic_output_price=_get_float("ANTHROPIC_OUTPUT_PRICE_PER_MTOK", 15.0),
        )


def get_settings() -> Settings:
    """Return a fresh snapshot of settings resolved from the environment."""
    return Settings.from_env()
