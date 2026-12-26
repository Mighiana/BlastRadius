"""Backup, integrity check and restore, only on a disposable PostgreSQL.

Needs BR_TEST_DATABASE_URL (a role that may create databases) plus the
PostgreSQL client tools and `age`; otherwise the database cases are skipped.
"""

from __future__ import annotations

import json
import os
import shutil
import threading
from typing import Any
import subprocess
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import make_url

import pg_backup
from blastradius.server.config import Settings
from blastradius.server.db import Database
from blastradius.server.models import Organization, Project


def fake(directory: Path, stamp: str, content: bytes = b"x") -> Path:
    file = directory / f"blastradius-{stamp}.dump.age"
    file.write_bytes(content)
    pg_backup.manifest_path(file).write_text(
        json.dumps(
            {
                "file": file.name,
                "bytes": len(content),
                "sha256": pg_backup.sha256(file),
                "migration_head": "0009",
                "rows": {},
            }
        )
    )
    return file


def names(directory: Path) -> list[str]:
    return sorted(path.name[12:20] for path in directory.glob("*.dump.age"))


def test_prune_keeps_recent_backups_and_always_the_newest(tmp_path: Path) -> None:
    for name in ["20270101T000000Z", "20270110T000000Z", "20270120T000000Z"]:
        fake(tmp_path, name)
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
    with pytest.raises(pg_backup.BackupError):
        pg_backup.prune(tmp_path, 1, now, keep_weeks=-1)


def test_prune_keeps_the_first_backup_of_recent_weeks_and_months(tmp_path: Path) -> None:
    # One backup a day from 1 January to 31 March 2027.
    day = datetime(2027, 1, 1, tzinfo=UTC)
    while day < datetime(2027, 4, 1, tzinfo=UTC):
        fake(tmp_path, day.strftime(pg_backup.STAMP))
        day += timedelta(days=1)
    now = datetime(2027, 3, 31, 12, tzinfo=UTC)

    pg_backup.prune(tmp_path, 7, now, keep_weeks=4, keep_months=3)

    assert names(tmp_path) == [
        "20270101",  # first of January
        "20270201",  # first of February
        "20270301",  # first of March, and the Monday of its week
        "20270308",  # Mondays of the weeks before the last seven days
        "20270315",
        "20270322",
        "20270325",  # the last seven days
        "20270326",
        "20270327",
        "20270328",
        "20270329",
        "20270330",
        "20270331",
    ]
    # Without the two options the old behaviour stays: days only.
    pg_backup.prune(tmp_path, 7, now)
    assert names(tmp_path)[0] == "20270325" and len(names(tmp_path)) == 7


def test_prune_counts_calendar_months_and_weeks_not_the_ones_that_hold_a_backup(
    tmp_path: Path,
) -> None:
    for stamp in ["20240105T000000Z", "20261201T000000Z", "20261220T000000Z"]:
        fake(tmp_path, stamp)
    now = datetime(2026, 12, 26, tzinfo=UTC)

    # The last two months are November and December 2026; January 2024 is not one of them.
    pg_backup.prune(tmp_path, 1, now, keep_weeks=2, keep_months=2)

    assert names(tmp_path) == ["20261201", "20261220"]
    # The last week with a backup is two weeks back, so two weeks keep nothing of it.
    fake(tmp_path, "20261208T000000Z")
    pg_backup.prune(tmp_path, 1, now, keep_weeks=2)
    assert names(tmp_path) == ["20261220"]
    # The turn of the year: three months from January are November, December, January.
    for stamp in ["20261005T000000Z", "20261105T000000Z"]:
        fake(tmp_path, stamp)
    fake(tmp_path, "20270110T000000Z")
    pg_backup.prune(tmp_path, 1, datetime(2027, 1, 20, tzinfo=UTC), keep_months=3)
    assert names(tmp_path) == ["20261105", "20261220", "20270110"]


def test_prune_keeps_the_first_good_backup_of_a_period_not_a_damaged_one(tmp_path: Path) -> None:
    damaged = fake(tmp_path, "20261101T000000Z")
    fake(tmp_path, "20261102T000000Z")
    fake(tmp_path, "20261103T000000Z")
    lost = fake(tmp_path, "20261001T000000Z")
    fake(tmp_path, "20261220T000000Z")
    damaged.write_bytes(b"y")
    lost.write_bytes(b"y")
    now = datetime(2026, 12, 26, tzinfo=UTC)

    pg_backup.prune(tmp_path, 1, now, keep_months=3)

    # November: the damaged first one goes, the first good one stays. October has only
    # a damaged one, which stays for somebody to look at.
    assert names(tmp_path) == ["20261001", "20261102", "20261220"]


@pytest.mark.parametrize("damage", ["changed", "empty", "no manifest"])
def test_prune_deletes_nothing_while_the_newest_backup_is_damaged(
    tmp_path: Path, damage: str, capsys: pytest.CaptureFixture[str]
) -> None:
    fake(tmp_path, "20200101T000000Z")
    newest = fake(tmp_path, "20200120T000000Z")
    if damage == "changed":
        newest.write_bytes(b"y")
    elif damage == "empty":
        newest.write_bytes(b"")
    else:
        pg_backup.manifest_path(newest).unlink()

    assert pg_backup.main(["prune", str(tmp_path), "--keep-days", "1"]) == 1

    assert names(tmp_path) == ["20200101", "20200120"]
    assert capsys.readouterr().err.startswith("prune failed: ")


def test_copy_brings_only_complete_backups_to_the_second_place(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    here, there = tmp_path / "here", tmp_path / "there"
    here.mkdir()
    there.mkdir()
    first = fake(here, "20270101T000000Z", b"first")
    fake(here, "20270102T000000Z", b"second")
    (here / "blastradius-20270103T000000Z.dump.age.partial").write_bytes(b"running")
    (here / "notes.txt").write_text("not a backup")

    assert pg_backup.main(["copy", str(here), str(there)]) == 0
    assert capsys.readouterr().out == "copied 2 backup(s)\n"
    assert sorted(path.name for path in there.iterdir()) == sorted(
        path.name
        for path in here.iterdir()
        if path.name.startswith("blastradius-2027010") and not path.name.endswith(".partial")
    )
    copied = there / first.name
    assert copied.read_bytes() == b"first" and copied.stat().st_mode & 0o777 == 0o600
    assert pg_backup.check(there, 26, datetime(2027, 1, 2, 5, tzinfo=UTC))["age_hours"] == 5

    # A second run copies nothing and replaces nothing.
    assert pg_backup.copy(here, there) == []

    # A copy that was changed in the second place is reported and not replaced; the
    # backups that are still missing there are copied first.
    copied.write_bytes(b"other")
    fake(here, "20270102T120000Z", b"noon")
    assert pg_backup.main(["copy", str(here), str(there)]) == 1
    assert capsys.readouterr().err == (
        f"copy failed: copied 1 backup(s); damaged in the destination, not replaced: {first.name}\n"
    )
    assert copied.read_bytes() == b"other" and len(names(there)) == 3
    copied.write_bytes(b"first")
    (here / "blastradius-20270102T120000Z.dump.age").unlink()
    pg_backup.manifest_path(here / "blastradius-20270102T120000Z.dump.age").unlink()
    (there / "blastradius-20270102T120000Z.dump.age").unlink()
    pg_backup.manifest_path(there / "blastradius-20270102T120000Z.dump.age").unlink()

    # A backup that is damaged at the source is not copied, and the run fails.
    third = fake(here, "20270104T000000Z", b"third")
    third.write_bytes(b"thirx")
    assert pg_backup.main(["copy", str(here), str(there)]) == 1
    assert (
        not (there / third.name).exists()
        and not pg_backup.manifest_path(there / third.name).exists()
    )
    third.write_bytes(b"third")

    # A copy that stops in the middle leaves nothing that looks like a backup.
    def stops(source: object, target: object, length: int = 0) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(shutil, "copyfileobj", stops)
    with pytest.raises(OSError):
        pg_backup.copy(here, there)
    monkeypatch.undo()
    assert names(there) == ["20270101", "20270102"] and not list(there.glob(".*"))
    assert not pg_backup.manifest_path(there / third.name).exists()

    # A second run that finds the unfinished file of a first one leaves that file alone.
    running = there / f".{third.name}.partial"
    running.write_bytes(b"thi")
    assert pg_backup.main(["copy", str(here), str(there)]) == 1
    assert "another copy" in capsys.readouterr().err
    assert running.read_bytes() == b"thi"
    assert not pg_backup.manifest_path(there / third.name).exists()
    running.unlink()

    # Half a pair in the second place is reported, not repaired.
    (there / third.name).write_bytes(b"third")
    assert pg_backup.main(["copy", str(here), str(there)]) == 1
    assert "incomplete in the destination" in capsys.readouterr().err
    assert pg_backup.main(["copy", str(here), str(here)]) == 1
    assert pg_backup.main(["copy", str(here), str(tmp_path / "absent")]) == 1
    (there / third.name).unlink()
    capsys.readouterr()

    # Other content under the same name with a manifest of its own that fits it.
    (there / first.name).unlink()
    pg_backup.manifest_path(there / first.name).unlink()
    fake(there, "20270101T000000Z", b"other")
    assert pg_backup.main(["copy", str(here), str(there)]) == 1
    error = capsys.readouterr().err
    assert error.endswith(f"before you remove anything): {first.name}\n") and "damaged" not in error
    assert (there / first.name).read_bytes() == b"other"
    fake(there, "20270101T000000Z", b"first")

    # A source without a readable manifest says nothing against a whole copy.
    record = pg_backup.manifest_path(here / first.name)
    kept = record.read_text()
    for text in (None, "not JSON"):
        record.write_text(text) if text else record.unlink()
        assert pg_backup.main(["copy", str(here), str(there)]) == 1
        error = capsys.readouterr().err
        assert "damaged" not in error and "look at the source" in error and first.name in error
    # A copy that is damaged as well is still called damaged.
    (there / first.name).write_bytes(b"firsx")
    assert pg_backup.main(["copy", str(here), str(there)]) == 1
    assert capsys.readouterr().err.endswith(
        f"damaged in the destination, not replaced: {first.name}\n"
    )
    (there / first.name).write_bytes(b"first")
    record.write_text(kept)
    assert pg_backup.copy(here, there) == []

    # A backup that only the second place still holds is checked as well.
    only_there = fake(there, "20261201T000000Z", b"older")
    assert pg_backup.copy(here, there) == []
    only_there.write_bytes(b"oldex")
    assert pg_backup.main(["copy", str(here), str(there)]) == 1
    assert capsys.readouterr().err.endswith(f"not replaced: {only_there.name}\n")
    # Its manifest alone, after the file was lost, fails the run too.
    only_there.unlink()
    assert pg_backup.main(["copy", str(here), str(there)]) == 1
    assert capsys.readouterr().err == (
        "copy failed: copied 0 backup(s); manifest in the destination without its backup file: "
        f"{pg_backup.manifest_path(only_there).name}\n"
    )
    # The unfinished file of a copy that stopped does not hide it, also when the source
    # has removed that backup since.
    stopped = there / f".{only_there.name}.partial"
    stopped.write_bytes(b"old")
    assert pg_backup.main(["copy", str(here), str(there)]) == 1
    assert capsys.readouterr().err.endswith(
        f"without its backup file: {pg_backup.manifest_path(only_there).name}\n"
    )
    assert stopped.read_bytes() == b"old"
    stopped.unlink()
    pg_backup.manifest_path(only_there).unlink()
    assert pg_backup.copy(here, there) == []


def test_two_copies_at_once_do_not_remove_each_others_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    here, there = tmp_path / "here", tmp_path / "there"
    here.mkdir()
    there.mkdir()
    backup = fake(here, "20270101T000000Z", b"first")
    started, go_on = threading.Event(), threading.Event()
    really_copy = shutil.copyfileobj

    def slow(source: Any, target: Any, length: int = 0) -> None:
        if not started.is_set():
            started.set()
            assert go_on.wait(30)
        really_copy(source, target, length)

    monkeypatch.setattr(shutil, "copyfileobj", slow)
    first: list[Any] = []
    thread = threading.Thread(target=lambda: first.append(pg_backup.copy(here, there)))
    thread.start()
    assert started.wait(30)

    # The first run holds its unfinished file open; the second run starts now.
    with pytest.raises(pg_backup.BackupError, match="another copy"):
        pg_backup.copy(here, there)
    assert (there / f".{backup.name}.partial").exists()

    go_on.set()
    thread.join(30)
    assert first == [[backup.name]]
    assert (there / backup.name).read_bytes() == b"first" and not list(there.glob(".*"))
    assert pg_backup.copy(here, there) == []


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
    assert pg_backup.main(["drill", str(store)]) == 1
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


def test_drill_restores_the_newest_copy_and_records_the_result(
    databases: tuple[str, str],
    keys: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    source, target = databases
    seeded(source, tmp_path).engine.dispose()
    store, second = tmp_path / "store", tmp_path / "second"
    store.mkdir()
    second.mkdir()
    monkeypatch.setenv("BR_SOURCE_DATABASE_URL", source)
    assert pg_backup.main(["backup", str(store)]) == 0
    assert pg_backup.main(["copy", str(store), str(second)]) == 0
    # An older file that cannot be restored: a drill of the oldest copy would fail.
    fake(second, "20200101T000000Z")
    monkeypatch.delenv("BR_SOURCE_DATABASE_URL")
    monkeypatch.setenv("BR_TARGET_DATABASE_URL", target)
    capsys.readouterr()

    assert pg_backup.main(["drill", str(second)]) == 0

    out = capsys.readouterr().out
    record = json.loads(out.removeprefix("drill OK: "))
    assert record["file"] == next(store.glob("*.dump.age")).name
    manifest = pg_backup.load_manifest(second / record["file"])
    assert record["migration_head"] == "0007" and record["age_hours"] == 0
    assert record["rows"] == sum(manifest["rows"].values())
    assert record["tables"] == len(manifest["rows"])
    assert set(record) == {"file", "age_hours", "seconds", "tables", "rows", "migration_head"}
    assert "postgresql" not in out and "secret" not in out
    with psycopg.connect(target) as connection:
        assert pg_backup.counts(connection)["projects"] == 3
    assert pg_backup.main(["drill", str(tmp_path / "data")]) == 1
