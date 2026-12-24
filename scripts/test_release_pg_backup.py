"""Backup, integrity check and restore, only on a disposable PostgreSQL.

Needs BR_TEST_DATABASE_URL (a role that may create databases) plus the
PostgreSQL client tools and `age`; otherwise the database cases are skipped.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import make_url

import pg_backup
from blastradius.server.config import Settings
from blastradius.server.db import Database
from blastradius.server.models import Organization, Project


def test_prune_keeps_recent_backups_and_always_the_newest(tmp_path: Path) -> None:
    names = ["20270101T000000Z", "20270110T000000Z", "20270120T000000Z"]
    for name in names:
        (tmp_path / f"blastradius-{name}.dump.age").write_bytes(b"x")
        (tmp_path / f"blastradius-{name}.manifest.json").write_text("{}")
    (tmp_path / "notes.txt").write_text("keep")
    now = datetime(2027, 3, 1, tzinfo=UTC)

    removed = pg_backup.prune(tmp_path, 55, now)

    assert removed == ["blastradius-20270101T000000Z.dump.age"]
    assert pg_backup.prune(tmp_path, 1, now) == ["blastradius-20270110T000000Z.dump.age"]
    assert sorted(path.name for path in tmp_path.iterdir()) == [
        "blastradius-20270120T000000Z.dump.age",
        "blastradius-20270120T000000Z.manifest.json",
        "notes.txt",
    ]
    with pytest.raises(pg_backup.BackupError):
        pg_backup.prune(tmp_path, 0, now)


def test_check_fails_when_the_newest_backup_is_missing_old_or_changed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    now = datetime(2027, 1, 10, 12, tzinfo=UTC)
    with pytest.raises(pg_backup.BackupError, match="no backup found"):
        pg_backup.check(tmp_path, 26, now)
    old = tmp_path / "blastradius-20270101T000000Z.dump.age"
    old.write_bytes(b"old")
    newest = tmp_path / "blastradius-20270110T000000Z.dump.age"
    newest.write_bytes(b"encrypted")
    with pytest.raises(pg_backup.BackupError, match="manifest is missing"):
        pg_backup.check(tmp_path, 26, now)
    pg_backup.manifest_path(newest).write_text(
        json.dumps(
            {
                "file": newest.name,
                "bytes": 9,
                "sha256": pg_backup.sha256(newest),
                "migration_head": "0009",
                "rows": {},
            }
        )
    )
    assert pg_backup.check(tmp_path, 26, now)["age_hours"] == 12
    with pytest.raises(pg_backup.BackupError, match="newest backup is 12 hours old"):
        pg_backup.check(tmp_path, 12, now)
    with pytest.raises(pg_backup.BackupError):
        pg_backup.check(tmp_path, 0, now)
    newest.write_bytes(b"encryptex")
    with pytest.raises(pg_backup.BackupError, match="checksum differs"):
        pg_backup.check(tmp_path, 26, now)
    newest.write_bytes(b"")
    with pytest.raises(pg_backup.BackupError, match="size differs"):
        pg_backup.check(tmp_path, 26, now)
    assert pg_backup.main(["check", str(tmp_path / "absent"), "--max-age-hours", "26"]) == 1
    assert capsys.readouterr().err == "check failed: backup directory does not exist\n"


def test_connection_is_passed_by_environment_and_never_inherited(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PGPASSWORD", "stale")
    monkeypatch.setenv("BR_SOURCE_DATABASE_URL", "postgresql://a:secret@db.example/app")
    env = pg_backup.libpq_env("postgresql://u:p%40ss@db.example:6543/app?sslmode=require")
    assert env["PGPASSWORD"] == "p@ss" and env["PGHOST"] == "db.example"
    assert env["PGPORT"] == "6543" and env["PGSSLMODE"] == "require"
    assert "BR_SOURCE_DATABASE_URL" not in env
    with pytest.raises(pg_backup.BackupError):
        pg_backup.libpq_env("postgresql://u@h/db?passfile=/x")


def test_missing_settings_fail_without_printing_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("BR_SOURCE_DATABASE_URL", "postgresql://u:hunter2@127.0.0.1:1/x")
    monkeypatch.delenv("BR_BACKUP_RECIPIENT", raising=False)
    assert pg_backup.main(["backup", str(tmp_path)]) == 1
    monkeypatch.setenv("BR_BACKUP_RECIPIENT", "age1" + "q" * 58)
    assert pg_backup.main(["backup", str(tmp_path)]) == 1
    output = capsys.readouterr()
    assert "hunter2" not in output.out + output.err
    assert [path.name for path in tmp_path.iterdir()] == [".backup.lock"]


@pytest.fixture
def databases(tmp_path: Path) -> Iterator[tuple[str, str]]:
    base = os.environ.get("BR_TEST_DATABASE_URL")
    if not base or not all(shutil.which(tool) for tool in ("pg_dump", "pg_restore", "age")):
        pytest.skip("needs BR_TEST_DATABASE_URL, PostgreSQL client tools and age")
    url = make_url(base).set(drivername="postgresql")
    names = [f"br_backup_{uuid.uuid4().hex[:12]}" for _ in range(2)]
    admin = url.render_as_string(hide_password=False)
    with psycopg.connect(admin, autocommit=True) as connection:
        for name in names:
            connection.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    try:
        yield tuple(  # type: ignore[misc]
            url.set(database=name).render_as_string(hide_password=False) for name in names
        )
    finally:
        with psycopg.connect(admin, autocommit=True) as connection:
            for name in names:
                connection.execute(
                    sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(name))
                )


@pytest.fixture
def keys(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    identity = tmp_path / "identity.txt"
    subprocess.run(["age-keygen", "-o", str(identity)], check=True, capture_output=True)
    recipient = next(
        line.split(": ")[1]
        for line in identity.read_text().splitlines()
        if line.startswith("# public key")
    )
    monkeypatch.setenv("BR_BACKUP_RECIPIENT", recipient)
    monkeypatch.setenv("BR_BACKUP_IDENTITY_FILE", str(identity))
    return identity


def seeded(url: str, tmp_path: Path) -> Database:
    database = Database(
        Settings(
            environment="test",
            data_dir=tmp_path / "data",
            database_url=url.replace("postgresql://", "postgresql+psycopg://", 1),
            public_url="http://testserver",
            auth_mode="demo",
        )
    )
    database.migrate()
    with database.session(write=True) as session:
        organization = Organization(name="Backup")
        session.add(organization)
        session.flush()
        session.add_all(
            Project(organization_id=organization.id, name=f"p{index}") for index in range(3)
        )
    return database


def test_backup_is_encrypted_verified_and_restores_the_same_rows(
    databases: tuple[str, str], keys: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, target = databases
    database = seeded(source, tmp_path)
    database.engine.dispose()
    store = tmp_path / "store"
    store.mkdir()
    monkeypatch.setenv("BR_SOURCE_DATABASE_URL", source)
    monkeypatch.setenv("BR_TARGET_DATABASE_URL", target)

    assert pg_backup.main(["backup", str(store)]) == 0
    (file,) = [path for path in store.iterdir() if path.name.endswith(".dump.age")]
    manifest = json.loads(pg_backup.manifest_path(file).read_text())

    assert file.stat().st_mode & 0o777 == 0o600
    assert file.read_bytes().startswith(b"age-encryption.org/v1")
    assert b"PGDMP" not in file.read_bytes()
    assert manifest["rows"]["projects"] == 3 and manifest["rows"]["organizations"] == 1
    assert manifest["migration_head"] == "0007"
    assert not list(store.glob("*.partial"))

    # The integrity check needs the key but no database.
    monkeypatch.delenv("BR_SOURCE_DATABASE_URL")
    monkeypatch.delenv("BR_TARGET_DATABASE_URL")
    assert pg_backup.main(["verify", str(file)]) == 0
    monkeypatch.setenv("BR_TARGET_DATABASE_URL", target)

    assert pg_backup.main(["restore", str(file)]) == 0
    with psycopg.connect(target) as connection:
        assert pg_backup.counts(connection) == manifest["rows"]
    restored = Database(
        Settings(
            environment="test",
            data_dir=tmp_path / "data",
            database_url=target.replace("postgresql://", "postgresql+psycopg://", 1),
            public_url="http://testserver",
            auth_mode="demo",
        )
    )
    assert restored.ready()
    restored.engine.dispose()

    # A second restore over existing tables is refused and changes nothing.
    assert pg_backup.main(["restore", str(file)]) == 1
    with psycopg.connect(target) as connection:
        assert pg_backup.counts(connection) == manifest["rows"]


@pytest.mark.parametrize("damage", ["truncated", "flipped", "manifest", "wrong_key"])
def test_damaged_backup_fails_the_check_and_is_never_restored(
    damage: str,
    databases: tuple[str, str],
    keys: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source, target = databases
    seeded(source, tmp_path).engine.dispose()
    monkeypatch.setenv("BR_SOURCE_DATABASE_URL", source)
    monkeypatch.setenv("BR_TARGET_DATABASE_URL", target)
    file = pg_backup.backup(tmp_path)
    data = file.read_bytes()
    record = pg_backup.manifest_path(file)
    if damage == "truncated":
        file.write_bytes(data[: len(data) // 2])
    elif damage == "flipped":
        # Same size and a matching manifest: only decryption can notice it.
        changed = data[:-40] + bytes([data[-40] ^ 1]) + data[-39:]
        file.write_bytes(changed)
        manifest = json.loads(record.read_text())
        manifest["sha256"] = pg_backup.sha256(file)
        record.write_text(json.dumps(manifest))
    elif damage == "manifest":
        record.unlink()
    else:
        other = tmp_path / "other.txt"
        subprocess.run(["age-keygen", "-o", str(other)], check=True, capture_output=True)
        monkeypatch.setenv("BR_BACKUP_IDENTITY_FILE", str(other))

    assert pg_backup.main(["verify", str(file)]) == 1
    assert pg_backup.main(["restore", str(file)]) == 1
    with psycopg.connect(target) as connection:
        assert pg_backup.counts(connection) == {}


def test_failed_dump_leaves_no_file_that_looks_like_a_backup(
    databases: tuple[str, str], keys: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, _ = databases
    seeded(source, tmp_path).engine.dispose()
    monkeypatch.setenv("BR_SOURCE_DATABASE_URL", source)
    fake = tmp_path / "bin"
    fake.mkdir()
    (fake / "pg_dump").write_text("#!/bin/sh\nprintf partial\nexit 1\n")
    (fake / "pg_dump").chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake}{os.pathsep}{os.environ['PATH']}")
    store = tmp_path / "store"
    store.mkdir()

    assert pg_backup.main(["backup", str(store)]) == 1
    assert [path.name for path in store.iterdir()] == [".backup.lock"]
