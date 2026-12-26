"""The newest migration, and whether a database already has it, without loading Alembic.

A start of the service needs only this answer. Alembic is loaded when a migration
really has to run, which is rare, and its import is slow on a small machine.
"""

from __future__ import annotations

import os
import re
import sys
from functools import lru_cache
from pathlib import Path

VERSIONS = Path(__file__).with_name("migrations") / "versions"
_ASSIGNED = re.compile(
    r"""^(revision|down_revision)\b[^=\n]*=[ \t]*(None|"[^"\n]+"|'[^'\n]+')[ \t]*$""", re.M
)
_PREFIXES = ("postgresql+psycopg://", "postgresql://", "postgres://")


@lru_cache(maxsize=1)
def expected_head() -> str:
    names: set[str] = set()
    parents: set[str] = set()
    for file in VERSIONS.glob("*.py"):
        if file.name == "__init__.py":
            continue
        found = dict(_ASSIGNED.findall(file.read_text(encoding="utf-8")))
        if "revision" not in found or "down_revision" not in found:
            return _alembic_head()
        names.add(found["revision"][1:-1])
        if found["down_revision"] != "None":
            parents.add(found["down_revision"][1:-1])
    heads = names - parents
    return heads.pop() if len(heads) == 1 else _alembic_head()


def _alembic_head() -> str:
    """For a migration written in another form, such as one that joins two branches."""
    from alembic.script import ScriptDirectory

    from blastradius.server.db import migration_config

    return ScriptDirectory.from_config(migration_config()).get_current_head() or ""


# user:password@host:port/name?options. The user part may hold anything but a separator.
_PLAIN = re.compile(
    r"(?:[^@/?#]*@)?[A-Za-z0-9._-]+(?::[0-9]+)?/[A-Za-z0-9._-]+(?:\?[A-Za-z0-9._=&-]+)?"
)


# An option that names the database again, or one given twice: with "host=a&host=b" psycopg
# takes the last one and SQLAlchemy both.
_WHERE = {"host", "hostaddr", "port", "dbname", "user", "password", "service", "passfile"}


def _two_readings(url: str) -> bool:
    keys = [part.partition("=")[0] for part in url.partition("?")[2].split("&") if part]
    return len(keys) != len(set(keys)) or bool(_WHERE.intersection(keys))


def main() -> int:
    """Exit 0 only when the PostgreSQL database certainly is at the newest migration."""
    url = os.environ.get("BR_DATABASE_URL", "")
    prefix = next((prefix for prefix in _PREFIXES if url.startswith(prefix)), None)
    # psycopg and the service read some addresses differently ("%2D" in a database name, a
    # second "@"), so the two could look at different databases. Only the plain form is checked
    # here; every other address is left to Alembic.
    if prefix is None or not _PLAIN.fullmatch(url[len(prefix) :]) or _two_readings(url):
        return 1
    try:
        import psycopg

        with psycopg.connect("postgresql://" + url[len(prefix) :], connect_timeout=10) as connection:
            rows = connection.execute("SELECT version_num FROM alembic_version").fetchall()
        return 0 if len(rows) == 1 and rows[0][0] == expected_head() else 1
    except Exception:
        return 1


if __name__ == "__main__":
    sys.exit(main())
