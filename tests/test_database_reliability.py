"""Connection pool settings and behaviour when PostgreSQL is briefly away.

The PostgreSQL cases need BR_TEST_DATABASE_URL (a disposable database).
"""

from __future__ import annotations

import os
import time
from dataclasses import replace

import pytest
from sqlalchemy import text
from sqlalchemy.exc import OperationalError
from sqlalchemy.exc import TimeoutError as PoolTimeout

from blastradius.server.config import Settings
from blastradius.server.db import Database

pytest.importorskip("fastapi")

POSTGRES = "postgresql+psycopg://user@db.invalid/app"


def make(tmp_path, **changes) -> Settings:
    return replace(
        Settings(
            environment="test",
            data_dir=tmp_path / "data",
            database_url=POSTGRES,
            public_url="http://testserver",
            auth_mode="demo",
        ),
        **changes,
    )


def test_default_pool_is_unchanged_and_settings_are_applied(tmp_path):
    pool = Database(make(tmp_path)).engine.pool
    assert (pool.size(), pool._max_overflow, pool._timeout, pool._recycle) == (5, 10, 30, -1)
    assert pool._pre_ping

    pool = Database(
        make(
            tmp_path,
            db_pool_size=3,
            db_max_overflow=0,
            db_pool_timeout_seconds=7,
            db_pool_recycle_seconds=600,
        )
    ).engine.pool
    assert (pool.size(), pool._max_overflow, pool._timeout, pool._recycle) == (3, 0, 7, 600)


def test_pool_settings_come_from_the_environment_and_are_bounded(tmp_path, monkeypatch):
    env = {
        "BR_ENV": "test",
        "BR_DATA_DIR": str(tmp_path),
        "BR_DB_POOL_SIZE": "4",
        "BR_DB_MAX_OVERFLOW": "2",
        "BR_DB_POOL_TIMEOUT": "9",
        "BR_DB_POOL_RECYCLE": "300",
        "BR_DB_CONNECT_TIMEOUT": "5",
    }
    defaults = Settings.from_env()
    assert (defaults.db_pool_size, defaults.db_max_overflow) == (5, 10)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    settings = Settings.from_env()
    assert (
        settings.db_pool_size,
        settings.db_max_overflow,
        settings.db_pool_timeout_seconds,
        settings.db_pool_recycle_seconds,
        settings.db_connect_timeout_seconds,
    ) == (4, 2, 9, 300, 5)
    for name, value in (
        ("BR_DB_POOL_SIZE", "0"),
        ("BR_DB_POOL_SIZE", "51"),
        ("BR_DB_MAX_OVERFLOW", "-1"),
        ("BR_DB_POOL_TIMEOUT", "0"),
        ("BR_DB_POOL_RECYCLE", "-1"),
        ("BR_DB_CONNECT_TIMEOUT", "0"),
    ):
        with pytest.raises(ValueError, match="pool settings"):
            monkeypatch.setenv(name, value)
            Settings.from_env()
        monkeypatch.setenv(name, env[name])


def test_sqlite_ignores_pool_settings(tmp_path):
    settings = make(tmp_path, database_url=f"sqlite:///{tmp_path / 'db.sqlite'}", db_pool_size=1)
    database = Database(settings)
    database.migrate()
    assert database.ready()
    database.engine.dispose()


def test_connect_timeout_is_set_unless_the_address_already_has_one(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(
        "blastradius.server.db.create_engine",
        lambda url, **options: seen.append(options.get("connect_args")) or _Engine(),
    )
    Database(make(tmp_path))
    Database(make(tmp_path, db_connect_timeout_seconds=3))
    Database(make(tmp_path, database_url=POSTGRES + "?connect_timeout=20"))
    assert seen == [{"connect_timeout": 10}, {"connect_timeout": 3}, None]


class _Engine:
    dialect = None


def test_unreachable_database_is_not_ready_and_answers_quickly(tmp_path):
    database = Database(make(tmp_path, database_url="postgresql+psycopg://user@127.0.0.1:1/app"))
    started = time.monotonic()
    assert database.ready() is False
    assert time.monotonic() - started < 5
    with pytest.raises(OperationalError), database.session():
        pass


@pytest.fixture
def postgres(tmp_path):
    url = os.environ.get("BR_TEST_DATABASE_URL")
    if not url:
        pytest.skip("set BR_TEST_DATABASE_URL to a disposable PostgreSQL database")
    databases = []

    def build(**changes) -> Database:
        databases.append(Database(make(tmp_path, database_url=url, **changes)))
        return databases[-1]

    yield build
    for database in databases:
        database.engine.dispose()


def test_full_pool_fails_after_the_wait_time_and_recovers(postgres):
    database = postgres(db_pool_size=1, db_max_overflow=0, db_pool_timeout_seconds=1)
    with database.engine.connect() as held:
        held.execute(text("SELECT 1"))
        started = time.monotonic()
        with pytest.raises(PoolTimeout), database.engine.connect():
            pass
        assert 0.9 < time.monotonic() - started < 5
    with database.engine.connect() as connection:
        assert connection.execute(text("SELECT 1")).scalar() == 1


def test_overflow_connections_are_bounded(postgres):
    database = postgres(db_pool_size=1, db_max_overflow=1, db_pool_timeout_seconds=1)
    with database.engine.connect(), database.engine.connect():
        with pytest.raises(PoolTimeout), database.engine.connect():
            pass
    assert database.engine.pool.checkedout() == 0


def test_pooled_connections_closed_by_the_server_are_replaced(postgres):
    """A database restart or failover closes every pooled connection."""
    database = postgres(db_pool_size=2, db_max_overflow=0)
    with database.engine.connect() as first, database.engine.connect() as second:
        pids = {
            connection.execute(text("SELECT pg_backend_pid()")).scalar()
            for connection in (first, second)
        }
    other = postgres()
    with other.engine.begin() as admin:
        for pid in pids:
            admin.execute(text("SELECT pg_terminate_backend(:pid)"), {"pid": pid})
    for _ in range(4):
        with database.session() as session:
            assert session.execute(text("SELECT 1")).scalar() == 1
    with database.engine.connect() as connection:
        assert connection.execute(text("SELECT pg_backend_pid()")).scalar() not in pids


def test_connection_lost_inside_a_transaction_fails_that_request_only(postgres):
    database = postgres(db_pool_size=1, db_max_overflow=0)
    other = postgres()
    with pytest.raises(OperationalError), database.session() as session:
        pid = session.execute(text("SELECT pg_backend_pid()")).scalar()
        with other.engine.begin() as admin:
            admin.execute(text("SELECT pg_terminate_backend(:pid)"), {"pid": pid})
        time.sleep(0.2)
        session.execute(text("SELECT 1"))
    with database.session() as session:
        assert session.execute(text("SELECT 1")).scalar() == 1
    assert database.engine.pool.checkedout() == 0
