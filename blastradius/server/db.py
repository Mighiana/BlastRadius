from __future__ import annotations

from contextlib import contextmanager
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import TYPE_CHECKING

from sqlalchemy import create_engine, event, make_url
from sqlalchemy.engine import Connection
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from blastradius.server.config import Settings
from blastradius.server.models import Base
from blastradius.server.schema_head import expected_head

if TYPE_CHECKING:  # pragma: no cover
    from alembic.config import Config

LOCK_TIMEOUT = "10s"
STATEMENT_TIMEOUT = "60s"
RETRYABLE_CONFLICT_SQLSTATES = ("40P01", "40001", "55P03")


def retryable_db_conflict_code(error: BaseException) -> str | None:
    orig = getattr(error, "orig", error)
    code = getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)
    return code if code in RETRYABLE_CONFLICT_SQLSTATES else None


class LeaseLost(RuntimeError):
    pass


def migration_config() -> Config:
    # Alembic is loaded only where a migration runs; a start of the service does not need it.
    from alembic.config import Config

    config = Config()
    config.set_main_option("script_location", str(Path(__file__).with_name("migrations")))
    return config


class Database:
    def __init__(self, settings: Settings):
        settings.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        sqlite = settings.database_url.startswith("sqlite")
        options: dict = (
            {"connect_args": {"check_same_thread": False, "timeout": 30}}
            if sqlite
            else {
                "pool_pre_ping": True,
                "pool_size": settings.db_pool_size,
                "max_overflow": settings.db_max_overflow,
                "pool_timeout": settings.db_pool_timeout_seconds,
                "pool_recycle": settings.db_pool_recycle_seconds or -1,
            }
        )
        if not sqlite and "connect_timeout" not in make_url(settings.database_url).query:
            # Without a bound, an unreachable host blocks readiness for minutes.
            options["connect_args"] = {"connect_timeout": settings.db_connect_timeout_seconds}
        if settings.database_url.endswith(":memory:"):
            options["poolclass"] = StaticPool
        self.engine = create_engine(settings.database_url, **options)
        if sqlite:
            event.listen(self.engine, "connect", _sqlite_options)
            event.listen(self.engine, "checkout", _sqlite_enforce_foreign_keys)
        self.sessions = sessionmaker(self.engine, expire_on_commit=False)
        self.fence: Callable[[Session], None] | None = None
        self.lease_healthy: Callable[[], bool] = lambda: True

    @contextmanager
    def session(self, write: bool = False) -> Iterator[Session]:
        with self.sessions() as session:
            try:
                _set_transaction_timeouts(session)
                if self.fence:
                    self.fence(session)
                if write and self.engine.dialect.name == "sqlite":
                    session.connection().exec_driver_sql("BEGIN IMMEDIATE")
                yield session
                if self.fence:
                    self.fence(session)
                session.commit()
            except BaseException:
                session.rollback()
                raise

    @contextmanager
    def intake(self) -> Iterator[Session]:
        """Unfenced transaction for durable, idempotent inbound records.

        Usable while another process holds the service lease; it must never
        execute or claim work, which stays behind ``session()``'s fence.
        """
        with self.sessions() as session:
            try:
                _set_transaction_timeouts(session)
                if self.engine.dialect.name == "sqlite":
                    session.connection().exec_driver_sql("BEGIN IMMEDIATE")
                yield session
                session.commit()
            except BaseException:
                session.rollback()
                raise

    def migrate(self) -> None:
        from alembic import command

        config = migration_config()
        with self.engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "head")

    def ready(self) -> bool:
        try:
            with self.engine.connect() as connection:
                return (
                    connection.exec_driver_sql("SELECT version_num FROM alembic_version").scalar()
                    == expected_head()
                )
        except Exception:
            return False


def _sqlite_options(connection, _record) -> None:
    cursor = connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.close()


def _sqlite_enforce_foreign_keys(connection, _record, _proxy) -> None:
    cursor = connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


def _set_transaction_timeouts(session: Session) -> None:
    if session.bind is not None and session.bind.dialect.name == "postgresql":
        connection = session.connection()
        connection.exec_driver_sql(f"SET LOCAL lock_timeout = '{LOCK_TIMEOUT}'")
        connection.exec_driver_sql(f"SET LOCAL statement_timeout = '{STATEMENT_TIMEOUT}'")


def run_migrations(connection: Connection) -> None:
    from alembic import context

    sqlite = connection.dialect.name == "sqlite"
    if sqlite:
        # Batch rebuilds drop and recreate tables; with enforcement on, dropping a
        # parent cascades ON DELETE into its children. Checkout re-enables it.
        connection.exec_driver_sql("PRAGMA foreign_keys=OFF")
    context.configure(connection=connection, target_metadata=Base.metadata, render_as_batch=True)
    with context.begin_transaction():
        context.run_migrations()
        if sqlite and connection.exec_driver_sql("PRAGMA foreign_key_check").first():
            raise RuntimeError("Migrations left SQLite foreign key violations.")
