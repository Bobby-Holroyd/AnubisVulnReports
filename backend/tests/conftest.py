"""Shared pytest fixtures for Anubis backend tests.

The committed demo dataset (120 assets, 4 completed scans, enrichments) is
seeded once per test session into SQLite; each test that needs to mutate the
database gets a fresh copy.
"""
from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.db import Database
from app.main import create_app
from app.seed import SEED_USERS, seed_demo
from app.utils import utcnow

REPO_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = REPO_ROOT / "data"
KEEP_PASSWORD = "Anubis-Test-{username}-Passw0rd!"


def make_settings(tmp_path: Path, *, data_dir: Path = DATA_DIR, database_name: str = "test.db", **overrides) -> Settings:
    kwargs = dict(
        database_url=f"sqlite:///{tmp_path / database_name}",
        data_dir=data_dir,
        existing_data_dir=data_dir / "nessus_existing",
        raw_archive_dir=tmp_path / "raw",
        auto_create_schema=True,
        static_dir=tmp_path / "no-static-build",
        log_level="WARNING",
    )
    kwargs.update(overrides)
    return Settings(**kwargs)


@pytest.fixture(scope="session")
def passwords() -> dict[str, str]:
    return {username: KEEP_PASSWORD.format(username=username) for username, *_ in SEED_USERS}


@pytest.fixture(scope="session")
def master_bundle(tmp_path_factory, passwords):
    base = tmp_path_factory.mktemp("anubis-master")
    settings = make_settings(base, database_name="master.db")
    db = Database(settings.database_url)
    db.create_all()
    with db.session() as session:
        seed_demo(session, settings, passwords=passwords, write_credentials=False, now=utcnow())
    db.dispose()
    return SimpleNamespace(settings=settings, path=base / "master.db")


@pytest.fixture
def app_bundle(tmp_path, master_bundle, monkeypatch):
    db_path = tmp_path / "test.db"
    shutil.copy2(master_bundle.path, db_path)
    settings = make_settings(tmp_path, database_name="test.db")
    db = Database(settings.database_url)
    app = create_app(settings, database=db)
    bundle = SimpleNamespace(app=app, settings=settings, db=db, tmp_path=tmp_path)
    yield bundle
    db.dispose()


@pytest.fixture
def client(app_bundle):
    with TestClient(app_bundle.app, base_url="https://anubis.test") as test_client:
        yield test_client


def login(client: TestClient, username: str, passwords: dict[str, str] | None = None, password: str | None = None) -> tuple[int, dict]:
    if password is None:
        assert passwords is not None
        password = passwords[username]
    response = client.post("/api/auth/login", json={"username": username, "password": password})
    return response.status_code, (response.json() if response.headers.get("content-type", "").startswith("application/json") else {})


def csrf_headers(token: str) -> dict[str, str]:
    return {"X-CSRF-Token": token}


def admin_headers(client: TestClient, passwords: dict[str, str]) -> dict[str, str]:
    code, payload = login(client, "admin", passwords)
    assert code == 200, payload
    return csrf_headers(payload["csrf_token"])


def copy_existing_data(tmp_path: Path) -> Path:
    target = tmp_path / "existing_data"
    shutil.copytree(DATA_DIR / "nessus_existing", target)
    return target
