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


def main() -> int:
    """Exit 0 only when the PostgreSQL database certainly is at the newest migration."""
    url = os.environ.get("BR_DATABASE_URL", "")
    prefix = next((prefix for prefix in _PREFIXES if url.startswith(prefix)), None)
    # psycopg decodes "%2D" in a host or database name and the service does not, so the two
    # could look at different databases. A user name or password with "%" reads the same in both,
    # and they end at the first "@" at the latest.
    if prefix is None or "%" in (url.partition("@")[2] or url):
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
