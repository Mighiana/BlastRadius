# PostgreSQL backup and restore

This runbook describes the logical backup and restore procedure for the private
beta. It is an operator procedure, not a claim that the free Render plan
provides managed backup or point-in-time recovery.

## Scope

A PostgreSQL backup includes the application tables and their relationships,
including:

- `users`, `organizations`, `memberships`, and `projects`;
- `analyses`, `findings`, `attack_paths`, `attack_path_hops`, and
  `analysis_artifacts`;
- policy snapshots stored in `analyses.policy_snapshot`;
- plan assignments stored in `organizations.plan` and
  `organizations.plan_limits`; and
- the `github_*` tables, including installations, deliveries, and runs.

The database backup does **not** contain the session secret, OIDC secrets, or
the GitHub private key. Those values live in the environment or secret store
and must be backed up, rotated, and restored separately.

## Backup procedure

Set `BR_SOURCE_DATABASE_URL` in the trusted operator environment, then run:

```bash
scripts/pg_migrate.sh dump /secure/backup/path/blastradius-$(date -u +%Y%m%dT%H%M%SZ)
```

The script invokes `pg_dump --format=custom` and records non-sensitive row
counts and the Alembic head beside the dump. For the private beta, take a
backup daily, before every deployment, and before every migration.

### Encrypted storage expectation

Dump files are sensitive. Store them encrypted at rest with `age`, `gpg`, or a
provider-encrypted bucket; restrict access to approved recovery operators;
delete copies when they are superseded; and never commit a dump to this
repository. Keep backup credentials separate from application credentials.

## Restore procedure

Restore only into a fresh, empty target database:

```bash
export BR_TARGET_DATABASE_URL='postgresql://.../empty-target'
scripts/pg_migrate.sh restore /secure/backup/path/blastradius-YYYYmmddTHHMMSSZ
```

Then apply migrations and verify:

```bash
python -m blastradius.server.migrate
# Or, where Alembic is operated directly:
# alembic upgrade head
scripts/pg_migrate.sh verify /secure/backup/path/blastradius-YYYYmmddTHHMMSSZ
```

Never restore into a non-empty database. The migration step should be a no-op
when the restored rehearsal target is already at migration revision `0004`.

## Integrity validation

Record row counts per table and compare source with target. Confirm the
Alembic head, and confirm that `Database.ready()` returns `True` using the
target settings. Spot-check one organization through its members, projects,
analyses, and findings; use opaque IDs and counts in recovery evidence rather
than names, email addresses, or other personal data.

Keep the old database untouched until all verification passes. If verification
fails, switch `BR_DATABASE_URL` back to the old database, investigate the
target separately, and do not retry by restoring over a non-empty target.

## Encrypted backups, a second place, retention and the restore test

`scripts/pg_backup.py` is the scheduled form of the procedure above: the dump
is encrypted with `age` before it reaches the disk, and a manifest beside it
holds size, SHA-256, migration head and row counts. Its properties are in
[Database reliability](database-reliability.md). Nothing here is installed or
scheduled anywhere yet; the commands were run on a disposable PostgreSQL only.

One daily run, in this order (a template):

```bash
set -e
python scripts/pg_backup.py backup /var/backups/blastradius
python scripts/pg_backup.py copy   /var/backups/blastradius /mnt/second-place
python scripts/pg_backup.py check  /mnt/second-place --max-age-hours 26
python scripts/pg_backup.py prune  /var/backups/blastradius --keep-days 7
python scripts/pg_backup.py prune  /mnt/second-place \
  --keep-days 30 --keep-weeks 8 --keep-months 12
```

Any failing step stops the run with status 1, so nothing is deleted after a
failed backup or copy. Alert on the status, and separately on the age (see
[Operations](operations.md)): a scheduler that stopped reports nothing.

### A second place

`copy DIR DEST` brings every finished backup that `DEST` does not hold yet to a
second directory. `DEST` is any mounted folder: a bucket mounted with `rclone
mount` or the provider's tool, a synced folder, a second disk. The script holds
no storage credentials and speaks to no provider; the mount does.

- A backup is copied only when it still matches its manifest.
- The copy has a temporary name until its SHA-256 was compared with the
  manifest, so a stopped copy never looks like a backup.
- An existing file is never replaced. Half a pair in `DEST` fails the run and
  must be removed by hand.
- Every backup that `DEST` holds is compared with its manifest on each run,
  also the older ones that the source no longer has. One that the source still
  has must also have the size and checksum of the source's manifest, so a file
  and manifest that were exchanged together are found. A damaged one is named, the run fails after the missing backups were
  copied, and the file stays as it is: look at it, then remove the pair by hand
  and run `copy` again. `check` looks only at the newest backup.
- A copy that matches its own manifest, while the source has other values or no
  readable manifest, is named apart ("whole in the destination, but ..."). The
  fault may be at the source, and this copy may be the only good one: look at
  the source first and remove nothing in `DEST` until you know which side is right.
- A manifest in `DEST` whose backup file is gone is named and fails the run,
  also when an unfinished `.NAME.partial` of a stopped copy lies beside it.
- A run removes only the unfinished files it made itself. When it finds the
  unfinished file of another run it fails and leaves that file; after a crash,
  remove `.NAME.partial` by hand.
- It needs no key and no database, so the machine that copies cannot read the
  data.

Choose the second place at a different provider than the database, with
encryption at rest and, where the provider has it, a rule that forbids deleting
or changing an object for the retention time (object lock). A mount that
appears empty must fail the run: create `DEST` inside the mount, not as the
mount point, so that `copy` stops with "destination directory does not exist"
when the mount is missing.

### Retention

| Kept | Option | Default proposed here |
|---|---|---|
| every backup of the last N days | `--keep-days` (required) | 30 in the second place, 7 beside the database |
| the first backup of each of the last N weeks | `--keep-weeks` | 8 |
| the first backup of each of the last N months | `--keep-months` | 12 |

Weeks and months are those of the calendar, counted back from today and with
the present one included: `--keep-months 2` in December keeps the first backup of
November and of December. A month without a backup keeps nothing in its place.
"The first" is the first one that still matches its manifest; when a week or
month has no such backup, nothing of it is deleted.

Without the two new options `prune` behaves as before. It never deletes the
newest backup, and it deletes nothing at all while the newest backup is missing
its manifest or differs from it in size or checksum: the older ones may then be
the only good ones. With one backup a day these defaults keep at most 50 backups.
The numbers are a proposal; the owner sets them, also from what customers are
promised about deletion.

### Restore test

```bash
export BR_TARGET_DATABASE_URL='postgresql://.../new-empty-database'
export BR_BACKUP_IDENTITY_FILE=/path/to/private-key
python scripts/pg_backup.py drill /mnt/second-place
```

`drill` takes the newest backup of the directory, checks it, restores it into
the empty database, compares every table's row count and the migration head
with the manifest and prints one line to keep as evidence (here from an
almost empty disposable database):

```text
drill OK: {"age_hours": 0, "file": "blastradius-20261226T100443Z.dump.age", "migration_head": "0007", "rows": 2, "seconds": 0.4, "tables": 22}
```

Run it from the second place, not from the directory beside the database: that
tests the copy that is left when the first machine is gone. Do it once a month
and after every migration, each time into a new database that is deleted
afterwards. It refuses a database that already has tables, so it cannot write
over production. `seconds` is the restore alone; the time to create the
database and switch the service comes on top when the RTO is judged.

### What is prepared and what the owner provides

Prepared without any account or credential: the commands above with their
tests (`scripts/test_release_pg_backup.py`, on a disposable PostgreSQL).

Needed before the first real backup, each one the owner's decision:

- [ ] an `age` key pair; the public key (`BR_BACKUP_RECIPIENT`) on the machine
      that makes backups, the private key somewhere else
- [ ] the second place: provider, bucket or folder, who may read it
- [ ] where the daily run happens (a scheduled job needs a machine or a paid
      scheduler; the free web service has none)
- [ ] the retention numbers
- [ ] who gets the alarm

### Before the free database expires

The free database expires on 2027-01-22 at 16:48 UTC. A backup taken before
that date is the only copy of the data afterwards. The steps, for the owner or
with the owner's credentials, none of them done yet:

1. `backup` from the present database, `verify` it, `copy` it to a second place.
2. Create the new database (paid, or another free one) and leave it empty.
3. `restore` into it, then `python -m blastradius.server.migrate`.
4. Set `BR_DATABASE_URL` of the service to the new database and start it.
5. Keep the old database untouched until sign-in, one project and one check
   were seen working on the new one.

## Beta recovery objectives

The private-beta recommendation is an RPO of 24 hours with daily dumps and an
RTO of one hour on the free tier. Production V1 requires managed PITR and
tested restores. That is a Production V1 target, not an achieved capability
of this beta deployment.

## Hosted-to-local rehearsal evidence

The rehearsal used the hosted Render database as the source and a fresh,
disposable PostgreSQL 18.6 database on local port `55432` as the target. The
source URL was loaded from `/home/ubuntu/beta-prep/.render_db_url` into
`BR_SOURCE_DATABASE_URL` without printing it. A new `br_restore_drill` database
was created, and the sequence was dump, restore, migration, and verify.

The restore reached Alembic `0004`; `python -m blastradius.server.migrate`
completed with no migration output, and `scripts/pg_migrate.sh verify`
reported `23 tables match, head 0004`. The target check returned
`Database.ready()=True`.

The exact requested count queries produced these sanitized result sets:

### Source

```text
users|2
organizations|3
memberships|3
projects|2
analyses|11
findings|32
attack_paths|4
attack_path_hops|20
analysis_artifacts|24
analyses_with_policy_snapshot|11
```

Plan distribution:

```text
free|3
```

Alembic head:

```text
0004
```

### Target

```text
users|2
organizations|3
memberships|3
projects|2
analyses|11
findings|32
attack_paths|4
attack_path_hops|20
analysis_artifacts|24
analyses_with_policy_snapshot|11
```

Plan distribution:

```text
free|3
```

Alembic head:

```text
0004
```

No names, email addresses, credentials, or other personal data were recorded.
The disposable dump directory was deleted after the rehearsal, and no dump or
environment file was added to the repository.
