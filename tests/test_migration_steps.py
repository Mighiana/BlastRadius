"""Every migration step: upgrade, rollback and upgrade again, with data present.

The PostgreSQL cases need BR_TEST_DATABASE_URL (a disposable database).
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
from alembic import command
from alembic.script import ScriptDirectory
from sqlalchemy import inspect, text

import test_server
from blastradius.server.db import migration_config

pytest.importorskip("fastapi")

migration_database = test_server.migration_database
settings = test_server.settings
both = pytest.mark.parametrize("migration_database", ["sqlite", "postgres"], indirect=True)

SCRIPTS = ScriptDirectory.from_config(migration_config())
REVISIONS = [script.revision for script in reversed(list(SCRIPTS.walk_revisions()))]
# Migrations up to this one are already live. Later ones must be additive.
LAST_UNCHECKED = "0007"
# This step refuses to roll back by design: it needs a backup from before it.
NO_ROLLBACK = {"0002"}
DESTRUCTIVE = {
    "drop_table",
    "drop_column",
    "drop_index",
    "drop_constraint",
    "alter_column",
    "rename_table",
    "execute",
}


def move(database, direction, revision: str) -> None:
    config = migration_config()
    with database.engine.begin() as connection:
        config.attributes["connection"] = connection
        getattr(command, direction)(config, revision)


def schema(database) -> dict:
    inspector = inspect(database.engine)
    result = {}
    for table in sorted(inspector.get_table_names()):
        if table == "alembic_version":
            continue
        result[table] = {
            "columns": sorted(
                (column["name"], bool(column["nullable"]))
                for column in inspector.get_columns(table)
            ),
            "primary": sorted(inspector.get_pk_constraint(table)["constrained_columns"]),
            "unique": sorted(
                tuple(sorted(item["column_names"]))
                for item in inspector.get_unique_constraints(table)
            ),
            "indexes": sorted(
                (tuple(item["column_names"]), bool(item["unique"]))
                for item in inspector.get_indexes(table)
            ),
            "foreign": sorted(
                (tuple(item["constrained_columns"]), item["referred_table"])
                for item in inspector.get_foreign_keys(table)
            ),
        }
    return result


def seed(database) -> None:
    with database.engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO users (id,issuer,subject,email,name,created_at)"
                " VALUES ('u1','https://issuer.test','s1','owner@example.test','Owner',1)"
            )
        )
        connection.execute(
            text(
                "INSERT INTO organizations (id,name,plan,subscription_status,billing_event_created,created_at)"
                " VALUES ('o1','Org','free','none',0,1)"
            )
        )
        connection.execute(
            text(
                "INSERT INTO memberships (organization_id,user_id,role) VALUES ('o1','u1','owner')"
            )
        )
        connection.execute(
            text(
                "INSERT INTO projects (id,organization_id,name,created_at)"
                " VALUES ('p1','o1','Project',1)"
            )
        )


def seeded_rows(database) -> list:
    with database.engine.begin() as connection:
        return [
            connection.execute(text(query)).one()
            for query in (
                "SELECT id,email FROM users",
                "SELECT id,name,plan FROM organizations",
                "SELECT organization_id,user_id,role FROM memberships",
                "SELECT id,organization_id,name FROM projects",
            )
        ]


@both
def test_every_step_rolls_back_and_upgrades_again_with_data(migration_database):
    database = migration_database
    move(database, "upgrade", REVISIONS[0])
    seed(database)
    rows = seeded_rows(database)
    before = schema(database)
    for previous, revision in zip(REVISIONS, REVISIONS[1:]):
        move(database, "upgrade", revision)
        after = schema(database)
        assert seeded_rows(database) == rows, revision

        if revision in NO_ROLLBACK:
            with pytest.raises(RuntimeError, match="Restore a pre-upgrade backup"):
                move(database, "downgrade", previous)
            assert schema(database) == after and seeded_rows(database) == rows
            before = after
            continue
        move(database, "downgrade", previous)
        assert schema(database) == before, f"rollback of {revision}"
        assert seeded_rows(database) == rows, f"rollback of {revision}"

        move(database, "upgrade", revision)
        assert schema(database) == after, f"second upgrade to {revision}"
        assert seeded_rows(database) == rows, revision
        before = after
    assert database.ready()


@both
def test_full_rollback_then_upgrade_gives_the_same_schema(migration_database):
    database = migration_database
    database.migrate()
    head = schema(database)
    move(database, "downgrade", max(NO_ROLLBACK))
    database.migrate()
    assert schema(database) == head
    assert database.ready()


def destructive_calls(source: str) -> list[str]:
    """Names of schema operations in `upgrade()` that an older app could not survive."""
    found = []
    for node in ast.parse(source).body:
        if isinstance(node, ast.FunctionDef) and node.name == "upgrade":
            for call in ast.walk(node):
                if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute):
                    name = call.func.attr
                    if name in DESTRUCTIVE:
                        found.append(name)
                    if name == "add_column":
                        column = call.args[-1]
                        keywords = {
                            item.arg: item.value for item in getattr(column, "keywords", [])
                        }
                        required = (
                            isinstance(keywords.get("nullable"), ast.Constant)
                            and keywords["nullable"].value is False
                        )
                        if required and "server_default" not in keywords:
                            found.append("add_column without a default")
    return found


def test_the_additive_check_recognises_unsafe_migrations():
    safe = (
        "def upgrade():\n"
        "    op.create_table('t', sa.Column('id', sa.Integer()))\n"
        "    op.add_column('t', sa.Column('a', sa.Integer(), nullable=True))\n"
        "    op.add_column('t', sa.Column('b', sa.Integer(), nullable=False,"
        " server_default='0'))\n"
        "    op.create_index('i', 't', ['a'])\n"
        "def downgrade():\n"
        "    op.drop_table('t')\n"
    )
    assert destructive_calls(safe) == []
    unsafe = (
        "def upgrade():\n"
        "    op.drop_column('t', 'a')\n"
        "    with op.batch_alter_table('t') as batch_op:\n"
        "        batch_op.alter_column('b', nullable=False)\n"
        "        batch_op.add_column(sa.Column('c', sa.Integer(), nullable=False))\n"
    )
    assert destructive_calls(unsafe) == [
        "drop_column",
        "alter_column",
        "add_column without a default",
    ]


def test_new_migrations_are_additive_so_the_previous_app_keeps_working():
    assert LAST_UNCHECKED in REVISIONS
    for revision in REVISIONS[REVISIONS.index(LAST_UNCHECKED) + 1 :]:
        path = Path(SCRIPTS.get_revision(revision).path)
        assert destructive_calls(path.read_text()) == [], path.name
