"""A start of the service finds the newest migration and its sign-in client without slow imports."""

import os
import subprocess
import sys

import pytest
from alembic.script import ScriptDirectory

from blastradius.server import schema_head
from blastradius.server.db import migration_config


def test_the_newest_migration_is_the_one_alembic_names():
    schema_head.expected_head.cache_clear()
    assert schema_head.expected_head() == ScriptDirectory.from_config(migration_config()).get_current_head()


def test_a_migration_in_another_form_is_left_to_alembic(tmp_path, monkeypatch):
    (tmp_path / "0001_first.py").write_text('revision = "0001"\ndown_revision = None\n')
    (tmp_path / "0002_joined.py").write_text('revision = "0002"\ndown_revision = ("0001", "0001b")\n')
    monkeypatch.setattr(schema_head, "VERSIONS", tmp_path)
    monkeypatch.setattr(schema_head, "_alembic_head", lambda: "from alembic")
    schema_head.expected_head.cache_clear()
    try:
        assert schema_head.expected_head() == "from alembic"
    finally:
        schema_head.expected_head.cache_clear()


def test_two_newest_migrations_are_left_to_alembic(tmp_path, monkeypatch):
    (tmp_path / "0001_first.py").write_text('revision = "0001"\ndown_revision = None\n')
    (tmp_path / "0002_a.py").write_text('revision = "0002a"\ndown_revision = "0001"\n')
    (tmp_path / "0002_b.py").write_text("revision = '0002b'\ndown_revision = '0001'\n")
    monkeypatch.setattr(schema_head, "VERSIONS", tmp_path)
    monkeypatch.setattr(schema_head, "_alembic_head", lambda: "from alembic")
    schema_head.expected_head.cache_clear()
    try:
        assert schema_head.expected_head() == "from alembic"
    finally:
        schema_head.expected_head.cache_clear()


@pytest.mark.parametrize("url", ["", "sqlite:///./server.db", "postgresql://nobody@127.0.0.1:1/absent"])
def test_any_doubt_about_the_database_runs_the_migration_step(monkeypatch, url):
    monkeypatch.setenv("BR_DATABASE_URL", url)
    assert schema_head.main() == 1


def test_a_start_loads_neither_alembic_nor_the_sign_in_library(tmp_path):
    code = (
        "import sys\n"
        "from blastradius.server.app import create_app\n"
        "app = create_app()\n"
        "print(sorted(name for name in ('alembic', 'authlib', 'mako') if name in sys.modules))\n"
        "app.state.oauth.create_client('oidc')\n"
        "print('authlib' in sys.modules)\n"
    )
    env = {
        **{key: value for key, value in os.environ.items() if not key.startswith("BR_")},
        "BR_ENV": "test",
        "BR_AUTH_MODE": "oidc",
        "BR_PUBLIC_URL": "https://blast.example.test",
        "BR_SESSION_SECRET": "s" * 48,
        "BR_OIDC_ISSUER": "https://issuer.example.test",
        "BR_OIDC_CLIENT_ID": "client",
        "BR_OIDC_CLIENT_SECRET": "secret",
        "BR_DATABASE_URL": f"sqlite:///{tmp_path / 'server.db'}",
        "BR_DATA_DIR": str(tmp_path),
    }
    done = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr
    assert done.stdout.splitlines() == ["[]", "True"]


class _Connection:
    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def execute(self, _):
        return self

    def fetchall(self):
        return [(schema_head.expected_head(),)]


@pytest.mark.parametrize("url,skipped", [
    ("postgresql+psycopg://user:p%25a%40ss@db.example:5432/app", True),
    ("postgresql://us%2Der:secret@db.example/app?sslmode=require", True),
    ("postgresql+psycopg://user:secret@db.example/app%2Ddb", False),
    ("postgresql+psycopg://user:secret@db%2Dexample/app", False),
    ("postgresql+psycopg://user:secret@db.example/app?options=-csearch_path%3Dother", False),
    ("postgresql+psycopg://db.example/app%2Ddb", False),
    ("postgresql://user:secret@db.example/app%2Ddb@tenant", False),
    ("postgresql://user:se@cret@db.example/app", False),
    ("postgresql://db.example/app%2Ddb@tenant", False),
    ("postgresql://db.example/app@tenant", False),
    ("postgresql://db.example:5432/app?sslmode=require&connect_timeout=5", True),
    ("postgresql://user:se/cret@db.example/app", False),
    ("postgresql://user:secret@db.example/app?a=b#c", False),
    ("postgresql://user:secret@db.example,db2.example/app", False),
    ("postgresql://user:secret@[::1]/app", False),
    ("postgresql://user:secret@db.example/", False),
    ("postgresql://user:secret@/app?host=/var/run", False),
    ("postgresql://user:se@cr%25et@db.example/app", False),
    ("postgresql://me@db.example/app?host=primary&host=standby", False),
    ("postgresql://me@db.example/app?host=standby", False),
    ("postgresql://me@db.example/app?sslmode=disable&sslmode=require", False),
    ("postgresql://me@db.example/app?port=6432", False),
    ("postgresql://me@db.example/app?dbname=other", False),
])
def test_an_address_that_the_service_could_read_differently_runs_the_migration_step(monkeypatch, url, skipped):
    seen = []
    monkeypatch.setattr("psycopg.connect", lambda address, **_: seen.append(address) or _Connection())
    monkeypatch.setenv("BR_DATABASE_URL", url)
    assert schema_head.main() == (0 if skipped else 1)
    assert bool(seen) is skipped
