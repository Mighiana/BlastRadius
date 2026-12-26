"""Encrypted PostgreSQL backups that can be scheduled, checked and restored.

    scripts/pg_backup.py backup  DIR   # BR_SOURCE_DATABASE_URL, BR_BACKUP_RECIPIENT
    scripts/pg_backup.py verify  FILE  # BR_BACKUP_IDENTITY_FILE; needs no database
    scripts/pg_backup.py restore FILE  # BR_TARGET_DATABASE_URL (empty), BR_BACKUP_IDENTITY_FILE
    scripts/pg_backup.py copy    DIR DEST  # a second place, e.g. a mounted bucket; needs no key
    scripts/pg_backup.py prune   DIR --keep-days N [--keep-weeks N] [--keep-months N]
    scripts/pg_backup.py check   DIR --max-age-hours N  # for a scheduler; needs no key
    scripts/pg_backup.py drill   DIR   # restore test of the newest backup; settings as for restore

Database addresses and keys are read from the environment only and are never
printed. Every backup is `blastradius-<UTC time>.dump.age` beside a
`.manifest.json` with its size, SHA-256, migration head and row counts.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import IO, Any

import psycopg
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict

NAME = re.compile(r"^blastradius-(\d{8}T\d{6}Z)\.dump\.age$")
STAMP = "%Y%m%dT%H%M%SZ"
TIMEOUT = 3600
LIBPQ = {
    "host": "PGHOST",
    "hostaddr": "PGHOSTADDR",
    "port": "PGPORT",
    "user": "PGUSER",
    "password": "PGPASSWORD",
    "dbname": "PGDATABASE",
    "sslmode": "PGSSLMODE",
    "sslrootcert": "PGSSLROOTCERT",
    "options": "PGOPTIONS",
}


class BackupError(RuntimeError):
    """A failure whose text is safe to print."""


def database_url(name: str) -> str:
    value = os.environ.get(name, "")
    if not value.startswith(("postgresql://", "postgres://")):
        raise BackupError(f"{name} must be set to a postgresql:// URL")
    return value


def libpq_env(url: str) -> dict[str, str]:
    """Pass the connection through the environment, never as an argument."""
    env = {key: value for key, value in os.environ.items() if not key.startswith("PG")}
    env.pop("BR_SOURCE_DATABASE_URL", None)
    env.pop("BR_TARGET_DATABASE_URL", None)
    for key, value in conninfo_to_dict(url).items():
        if key not in LIBPQ:
            raise BackupError(f"unsupported connection option: {key}")
        env[LIBPQ[key]] = str(value)
    return env


def manifest_path(backup: Path) -> Path:
    return backup.with_name(backup.name.removesuffix(".dump.age") + ".manifest.json")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def scalar(connection: psycopg.Connection[Any], query: str) -> Any:
    row = connection.execute(query.encode()).fetchone()
    if row is None:
        raise BackupError("database returned no row")
    return row[0]


def counts(connection: psycopg.Connection[Any]) -> dict[str, int]:
    tables = connection.execute(
        "SELECT tablename FROM pg_tables WHERE schemaname = current_schema() ORDER BY 1"
    ).fetchall()
    result = {}
    for (name,) in tables:
        row = connection.execute(
            sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier(name))
        ).fetchone()
        result[name] = int(row[0]) if row else 0
    return result


def pipeline(
    first: list[str],
    second: list[str],
    *,
    first_env: dict[str, str] | None = None,
    second_env: dict[str, str] | None = None,
    stdout: IO[bytes] | None = None,
) -> None:
    """Run `first | second`; both must succeed, and no output is echoed."""
    head = subprocess.Popen(
        first,
        env=first_env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    tail = subprocess.Popen(
        second, env=second_env, stdin=head.stdout, stdout=stdout, stderr=subprocess.DEVNULL
    )
    assert head.stdout is not None
    head.stdout.close()
    try:
        tail_code = tail.wait(timeout=TIMEOUT)
        head_code = head.wait(timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        head.kill()
        tail.kill()
        raise BackupError("timed out") from None
    if head_code or tail_code:
        raise BackupError(f"{Path(first[0]).name} or {Path(second[0]).name} failed")


def identity() -> str:
    path = os.environ.get("BR_BACKUP_IDENTITY_FILE", "")
    if not path or not Path(path).is_file():
        raise BackupError("BR_BACKUP_IDENTITY_FILE must name the age identity file")
    return path


def decrypt(backup: Path) -> list[str]:
    return ["age", "--decrypt", "--identity", identity(), str(backup)]


def load_manifest(backup: Path) -> dict[str, Any]:
    if not NAME.match(backup.name) or not backup.is_file():
        raise BackupError("not a backup file")
    try:
        manifest: Any = json.loads(manifest_path(backup).read_text())
    except (OSError, ValueError):
        raise BackupError("manifest is missing or unreadable") from None
    if not isinstance(manifest, dict) or not isinstance(manifest.get("rows"), dict):
        raise BackupError("manifest is missing or unreadable")
    if manifest.get("file") != backup.name:
        raise BackupError("manifest belongs to another file")
    return manifest


def backup(directory: Path) -> Path:
    url = database_url("BR_SOURCE_DATABASE_URL")
    recipient = os.environ.get("BR_BACKUP_RECIPIENT", "")
    if not re.fullmatch(r"age1[0-9a-z]{58}", recipient):
        raise BackupError("BR_BACKUP_RECIPIENT must be an age public key (age1...)")
    if not directory.is_dir():
        raise BackupError("backup directory does not exist")
    os.umask(0o077)
    with (directory / ".backup.lock").open("w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise BackupError("another backup is running") from None
        target = directory / f"blastradius-{datetime.now(UTC).strftime(STAMP)}.dump.age"
        partial = target.with_name(target.name + ".partial")
        if target.exists() or manifest_path(target).exists():
            raise BackupError("a backup with this time already exists")
        try:
            # One exported snapshot makes the dump and the recorded counts agree
            # even while the application keeps writing.
            with psycopg.connect(url) as connection:
                connection.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
                snapshot = scalar(connection, "SELECT pg_export_snapshot()")
                rows = counts(connection)
                head = scalar(connection, "SELECT version_num FROM alembic_version")
                server = scalar(connection, "SHOW server_version")
                with partial.open("xb") as out:
                    pipeline(
                        [
                            "pg_dump",
                            "--format=custom",
                            "--no-owner",
                            "--no-privileges",
                            f"--snapshot={snapshot}",
                        ],
                        ["age", "--encrypt", "--recipient", recipient],
                        first_env=libpq_env(url),
                        stdout=out,
                    )
                    out.flush()
                    os.fsync(out.fileno())
            size = partial.stat().st_size
            if not size:
                raise BackupError("backup is empty")
            manifest = {
                "file": target.name,
                "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
                "bytes": size,
                "sha256": sha256(partial),
                "migration_head": head,
                "server_version": server,
                "rows": rows,
            }
            record = manifest_path(target)
            with record.open("x") as handle:
                json.dump(manifest, handle, indent=2, sort_keys=True)
                handle.flush()
                os.fsync(handle.fileno())
            partial.rename(target)
        except BaseException:
            partial.unlink(missing_ok=True)
            if not target.exists():
                manifest_path(target).unlink(missing_ok=True)
            raise
    return target


def verify(backup_file: Path) -> dict[str, Any]:
    """Check size and checksum, then decrypt and read the whole archive."""
    manifest = load_manifest(backup_file)
    if backup_file.stat().st_size != manifest.get("bytes"):
        raise BackupError("size differs from the manifest")
    if sha256(backup_file) != manifest.get("sha256"):
        raise BackupError("checksum differs from the manifest")
    pipeline(decrypt(backup_file), ["pg_restore", "--file=/dev/null"])
    return manifest


def restore(backup_file: Path) -> dict[str, Any]:
    manifest = verify(backup_file)
    url = database_url("BR_TARGET_DATABASE_URL")
    with psycopg.connect(url) as connection:
        if counts(connection):
            raise BackupError("target already has tables; restore only into an empty database")
    env = libpq_env(url)
    pipeline(
        decrypt(backup_file),
        [
            "pg_restore",
            "--dbname",
            env["PGDATABASE"],
            "--no-owner",
            "--no-privileges",
            "--exit-on-error",
            "--single-transaction",
        ],
        second_env=env,
    )
    with psycopg.connect(url) as connection:
        head = scalar(connection, "SELECT version_num FROM alembic_version")
        if counts(connection) != manifest["rows"] or head != manifest["migration_head"]:
            raise BackupError("restored data differs from the manifest")
    return manifest


def found_backups(directory: Path) -> list[str]:
    if not directory.is_dir():
        raise BackupError("backup directory does not exist")
    return sorted(path.name for path in directory.iterdir() if NAME.match(path.name))


def taken_at(name: str) -> datetime:
    return datetime.strptime(name[12:28], STAMP).replace(tzinfo=UTC)


def matches_manifest(backup: Path) -> dict[str, Any]:
    """Size and checksum only; needs no key."""
    manifest = load_manifest(backup)
    if backup.stat().st_size != manifest.get("bytes"):
        raise BackupError("size differs from the manifest")
    if sha256(backup) != manifest.get("sha256"):
        raise BackupError("checksum differs from the manifest")
    return manifest


def prune(
    directory: Path,
    keep_days: int,
    now: datetime | None = None,
    *,
    keep_weeks: int = 0,
    keep_months: int = 0,
) -> list[str]:
    """Delete backups older than `keep_days`, never the newest one.

    The first backup of each of the last `keep_weeks` weeks and `keep_months`
    months stays as well: the first that still matches its manifest. Nothing is
    deleted while the newest backup is damaged.
    """
    if keep_days < 1:
        raise BackupError("--keep-days must be at least 1")
    if keep_weeks < 0 or keep_months < 0:
        raise BackupError("--keep-weeks and --keep-months must not be negative")
    found = found_backups(directory)
    limit = (now or datetime.now(UTC)) - timedelta(days=keep_days)
    old = [name for name in found[:-1] if taken_at(name) < limit]
    if not old:
        return []
    matches_manifest(directory / found[-1])
    # The last N weeks and months of the calendar, counted back from today: a week
    # or month without a backup uses up its place and keeps nothing.
    today = now or datetime.now(UTC)
    weeks = {(today - timedelta(weeks=back)).strftime("%G-%V") for back in range(keep_weeks)}
    newest_month = today.year * 12 + today.month - 1
    months = {
        f"{number // 12:04d}-{number % 12 + 1:02d}"
        for number in range(newest_month - keep_months + 1, newest_month + 1)
    }
    good: dict[str, bool] = {}

    def intact(name: str) -> bool:
        if name not in good:
            try:
                matches_manifest(directory / name)
                good[name] = True
            except BackupError:
                good[name] = False
        return good[name]

    # Of each period the first backup that still matches its manifest stays. A period
    # without one loses nothing: a damaged file may be all that is left of it.
    kept: set[str] = set()
    for periods, form in ((weeks, "%G-%V"), (months, "%Y-%m")):
        of_period: dict[str, list[str]] = {}
        for name in found:
            of_period.setdefault(taken_at(name).strftime(form), []).append(name)
        for key, names in of_period.items():
            if key in periods:
                first = next((name for name in names if intact(name)), None)
                kept.update(names if first is None else [first])
    removed = []
    for name in old:
        if name not in kept:
            (directory / name).unlink()
            manifest_path(directory / name).unlink(missing_ok=True)
            removed.append(name)
    return removed


def copy(directory: Path, destination: Path) -> list[str]:
    """Copy every finished backup that `destination` does not hold yet.

    A copy gets its final name only after its checksum was compared, so a
    stopped copy never looks like a backup. Existing files are never replaced;
    one that no longer matches its manifest, one that the source cannot confirm
    and a manifest without its file make the run fail after the rest was copied.
    """
    names = found_backups(directory)
    if not destination.is_dir():
        raise BackupError("destination directory does not exist")
    if destination.resolve() == directory.resolve():
        raise BackupError("destination must be another directory")
    copied = []
    damaged = []
    unsure = []  # the copy is whole by its own manifest, but the source cannot confirm it
    for name in names:
        target = destination / name
        record = manifest_path(target)
        if target.exists() and record.exists():
            try:
                there = matches_manifest(target)
            except BackupError:
                damaged.append(name)
                continue
            try:
                # Its own manifest could have been changed together with the file.
                here = load_manifest(directory / name)
            except BackupError:
                unsure.append(
                    name
                )  # the fault is at the source: this copy may be the only good one
                continue
            if (there["bytes"], there["sha256"]) != (here.get("bytes"), here.get("sha256")):
                unsure.append(name)
            continue
        manifest = matches_manifest(directory / name)
        if target.exists() or record.exists():
            raise BackupError(f"{name} is incomplete in the destination; remove it by hand")
        partial = destination / f".{name}.partial"
        created: list[Path] = []  # only these are removed: another run may be copying too
        try:
            for source, final in (
                (directory / name, partial),
                (manifest_path(directory / name), record),
            ):
                with source.open("rb") as read, final.open("xb") as write:
                    created.append(final)
                    os.chmod(write.fileno(), 0o600)
                    shutil.copyfileobj(read, write, 1 << 20)
                    write.flush()
                    os.fsync(write.fileno())
            if partial.stat().st_size != manifest["bytes"] or sha256(partial) != manifest["sha256"]:
                raise BackupError(f"copy of {name} differs from the manifest")
            partial.rename(target)
        except FileExistsError:
            for path in created:
                path.unlink(missing_ok=True)
            raise BackupError(
                f"another copy of {name} is running or has stopped; look at the destination"
            ) from None
        except BaseException:
            for path in created:
                path.unlink(missing_ok=True)
            raise
        copied.append(name)
    # Backups that only the destination still holds, because it keeps them longer.
    for name in found_backups(destination):
        if name not in names:
            try:
                matches_manifest(destination / name)
            except BackupError:
                damaged.append(name)
    # A manifest whose backup file is gone: nothing above lists it. An unfinished file beside it
    # is no excuse: a copy of a backup that the source still holds has already stopped the run.
    lost = sorted(
        path.name
        for path in destination.glob("blastradius-*.manifest.json")
        if not (destination / f"{path.name.removesuffix('.manifest.json')}.dump.age").exists()
    )
    faults = [
        f"{text}: " + ", ".join(sorted(found))
        for text, found in (
            ("damaged in the destination, not replaced", damaged),
            (
                "whole in the destination, but different from the source or without a readable "
                "manifest there (look at the source before you remove anything)",
                unsure,
            ),
            ("manifest in the destination without its backup file", lost),
        )
        if found
    ]
    if faults:
        raise BackupError(f"copied {len(copied)} backup(s); " + "; ".join(faults))
    return copied


def drill(directory: Path, now: datetime | None = None) -> dict[str, Any]:
    """Restore the newest backup into an empty database and say how long it took."""
    found = found_backups(directory)
    if not found:
        raise BackupError("no backup found")
    start = time.monotonic()
    manifest = restore(directory / found[-1])
    return {
        "file": found[-1],
        "age_hours": int(
            ((now or datetime.now(UTC)) - taken_at(found[-1])).total_seconds() // 3600
        ),
        "seconds": round(time.monotonic() - start, 1),
        "tables": len(manifest["rows"]),
        "rows": sum(manifest["rows"].values()),
        "migration_head": manifest["migration_head"],
    }


def check(directory: Path, max_age_hours: int, now: datetime | None = None) -> dict[str, Any]:
    """Fail unless the newest backup is recent and still matches its manifest."""
    if max_age_hours < 1:
        raise BackupError("--max-age-hours must be at least 1")
    found = found_backups(directory)
    if not found:
        raise BackupError("no backup found")
    newest = directory / found[-1]
    hours = int(((now or datetime.now(UTC)) - taken_at(newest.name)).total_seconds() // 3600)
    if hours >= max_age_hours:
        raise BackupError(f"newest backup is {hours} hours old")
    return {**matches_manifest(newest), "age_hours": hours}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("backup", "verify", "restore", "copy", "prune", "check", "drill"):
        command = commands.add_parser(name)
        command.add_argument("path", type=Path)
        if name == "copy":
            command.add_argument("destination", type=Path)
        if name == "prune":
            command.add_argument("--keep-days", type=int, required=True)
            command.add_argument("--keep-weeks", type=int, default=0)
            command.add_argument("--keep-months", type=int, default=0)
        if name == "check":
            command.add_argument("--max-age-hours", type=int, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "backup":
            target = backup(args.path)
            manifest = verify_checksum_only(target)
            print(
                f"backup written: {target.name} ({manifest['bytes']} bytes, "
                f"head {manifest['migration_head']})"
            )
        elif args.command == "verify":
            manifest = verify(args.path)
            print(
                f"verify OK: {args.path.name}, head {manifest['migration_head']}, "
                f"{sum(manifest['rows'].values())} rows in {len(manifest['rows'])} tables"
            )
        elif args.command == "restore":
            manifest = restore(args.path)
            print(
                f"restore OK: {len(manifest['rows'])} tables match, "
                f"head {manifest['migration_head']}"
            )
        elif args.command == "check":
            manifest = check(args.path, args.max_age_hours)
            print(f"check OK: {manifest['file']}, {manifest['age_hours']} hours old")
        elif args.command == "copy":
            copied = copy(args.path, args.destination)
            print(f"copied {len(copied)} backup(s)")
        elif args.command == "drill":
            print(f"drill OK: {json.dumps(drill(args.path), sort_keys=True)}")
        else:
            removed = prune(
                args.path, args.keep_days, keep_weeks=args.keep_weeks, keep_months=args.keep_months
            )
            print(f"pruned {len(removed)} backup(s)")
    except BackupError as error:
        print(f"{args.command} failed: {error}", file=sys.stderr)
        return 1
    except psycopg.Error:
        print(f"{args.command} failed: database error", file=sys.stderr)
        return 1
    return 0


def verify_checksum_only(backup_file: Path) -> dict[str, Any]:
    manifest = load_manifest(backup_file)
    if sha256(backup_file) != manifest["sha256"]:
        raise BackupError("checksum differs from the manifest")
    return manifest


if __name__ == "__main__":
    raise SystemExit(main())
