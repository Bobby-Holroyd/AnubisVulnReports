"""Runtime configuration for Anubis.

All settings are read from environment variables with the ``ANUBIS_`` prefix.
Secrets (Nessus API keys, database URL, optional seed password) must never be
committed; ``.env.example`` documents the supported variables.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Optional

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="ANUBIS_", env_file=".env", extra="ignore")

    app_name: str = "Anubis"
    environment: str = "development"
    database_url: str = "sqlite:///./anubis.db"
    secret_key: str = "local-dev-only-change-me-in-production"

    data_dir: Path = REPO_ROOT / "data"
    existing_data_dir: Optional[Path] = None
    raw_archive_dir: Optional[Path] = None

    nessus_url: str = ""
    nessus_access_key: str = ""
    nessus_secret_key: str = ""
    nessus_verify_tls: bool = True
    nessus_poll_interval_seconds: float = 2.0
    nessus_export_timeout_seconds: int = 600

    kev_catalog_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    msrc_api_base: str = "https://api.msrc.microsoft.com/sug/v2.0/en-US"
    http_timeout_seconds: float = 30.0

    session_idle_minutes: int = 30
    session_absolute_hours: int = 8
    login_max_failures: int = 5
    login_lockout_minutes: int = 15
    cookie_name: str = "anubis_session"
    cookie_secure: bool = False

    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    static_dir: Optional[Path] = None
    auto_create_schema: bool = True
    log_level: str = "INFO"

    # Local/demo seeding only. Leave empty to generate one-time passwords at seed time.
    seed_admin_password: Optional[str] = None

    @model_validator(mode="after")
    def _derive_paths(self) -> "Settings":
        self.data_dir = Path(self.data_dir).expanduser()
        if self.existing_data_dir is None:
            self.existing_data_dir = self.data_dir / "nessus_existing"
        else:
            self.existing_data_dir = Path(self.existing_data_dir).expanduser()
        if self.raw_archive_dir is None:
            self.raw_archive_dir = self.data_dir / "raw"
        else:
            self.raw_archive_dir = Path(self.raw_archive_dir).expanduser()
        if self.static_dir is None:
            candidate = REPO_ROOT / "frontend" / "dist"
            self.static_dir = candidate if candidate.exists() else None
        return self

    @property
    def cors_origin_list(self) -> list[str]:
        return [item.strip() for item in self.cors_origins.split(",") if item.strip()]

    @property
    def watchlist_path(self) -> Path:
        return self.data_dir / "threat_watchlist.json"

    @property
    def kev_snapshot_path(self) -> Path:
        return self.data_dir / "kev_snapshot.json"

    @property
    def msrc_snapshot_path(self) -> Path:
        return self.data_dir / "msrc_patch_snapshot.json"

    @property
    def inventory_seed_path(self) -> Path:
        return self.data_dir / "poc_inventory.csv"

    @property
    def public_base_url(self) -> str:
        return "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"


@lru_cache
def get_settings() -> Settings:
    return Settings()


def clear_settings_cache() -> None:
    get_settings.cache_clear()
