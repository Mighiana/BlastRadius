# Database reliability

This page covers the scheduled backup, its integrity check, restore, migration
rules, the connection pool, behaviour during a database outage, and capacity.
It adds to the [backup and restore runbook](backup-restore.md), the
[provider move runbook](database-migration.md) and the
[restore drill](operations.md#local-postgresql-restore-drill); it replaces
none of them.

Nothing here is installed on the hosted service. The scheduler, the storage
bucket, the key holder and the alert address are owner decisions.

## Scheduled encrypted backup

`scripts/pg_backup.py` needs Python with the `server` extra, the PostgreSQL
client tools (`pg_dump`, `pg_restore`, same major version as the server or
newer) and [`age`](https://age-encryption.org/).

| Command | Reads | Result |
|---|---|---|
| `pg_backup.py backup DIR` | `BR_SOURCE_DATABASE_URL`, `BR_BACKUP_RECIPIENT` | `blastradius-<UTC time>.dump.age` and a `.manifest.json` |
| `pg_backup.py verify FILE` | `BR_BACKUP_IDENTITY_FILE` | Checks one backup without any database |
| `pg_backup.py restore FILE` | `BR_TARGET_DATABASE_URL`, `BR_BACKUP_IDENTITY_FILE` | Restores into an empty database and compares it with the manifest |
| `pg_backup.py copy DIR DEST` | nothing | Copies finished backups to a second directory and compares the checksum |
| `pg_backup.py prune DIR --keep-days N [--keep-weeks N] [--keep-months N]` | nothing | Deletes backups older than N days, never the newest, and nothing while the newest is damaged |
| `pg_backup.py drill DIR` | as for `restore` | Restore test of the newest backup with one line of evidence |

Properties:

- The dump is encrypted before it reaches the disk. Only the public key
  (`age1...`) is on the machine that makes backups; the private key is needed
  only for `verify` and `restore` and must be kept somewhere else.
- The database address is read from the environment and handed to the
  PostgreSQL tools through the environment. It is never a command argument and
  never printed.
- The dump and the row counts in the manifest come from one database snapshot,
  so they agree while the application keeps writing.
- A file gets its final name only after the dump, the encryption and the
  manifest succeeded. A failed run leaves no file that looks like a backup and
  exits with status 1.
- Two backups cannot run at the same time in one directory.
- Files are created with mode `0600`.

Example schedule (a template, not installed anywhere):

```bash
python scripts/pg_backup.py backup /var/backups/blastradius \
  && python scripts/pg_backup.py prune /var/backups/blastradius --keep-days 30 \
  || notify-owner "BlastRadius backup failed"
```

Copy each finished pair of files to storage at a different provider than the
database with `pg_backup.py copy`; the second place, the weekly and monthly
retention and the restore test are in [Backup and restore](backup-restore.md). Alert when the newest backup is older than 26 hours, not only when a
run reports failure: a scheduler that stopped reports nothing.

## Integrity check

`verify` checks the size and SHA-256 from the manifest, decrypts the file and
lets `pg_restore` read the complete archive. It fails for a truncated file, a
changed byte, a missing manifest and a wrong key. Run it after every copy to
the storage bucket and once a week on a machine that holds the private key.

It proves that the archive is complete and readable. Only a restore proves
that the data loads; do one each month and after every migration.

`prune` keeps the newest file without knowing whether it is readable. Run
`verify` on the newest backup before pruning, so that the last good backup is
never the one that is deleted.

## Recovery checklist

1. Stop writes: put the service in maintenance or scale it to zero. Note the time.
2. Decide the source. Use the provider's point-in-time recovery if the
   database still exists; use the newest encrypted backup if it does not.
3. Create a new, empty PostgreSQL database. Never restore over the old one.
4. `pg_backup.py verify FILE`, then `pg_backup.py restore FILE` with
   `BR_TARGET_DATABASE_URL` set to the new database.
5. `python -m blastradius.server.migrate` (does nothing if the backup is at
   the current migration).
6. Start one instance with `BR_DATABASE_URL` set to the new database and wait
   for `/health/ready`.
7. Check one workspace by opaque ID: members, projects, newest analysis.
8. Reapply deletion requests received after the backup time, as
   [operations](operations.md#backup-and-recovery) requires.
9. Keep the old database untouched until the owner confirms the result.
10. Record: backup file name, its time, data lost (now minus backup time),
    time to recover.

Secrets (session secret, OIDC secret, GitHub App key) are not in the backup
and must be restored from the secret store.

## Migrations

Rules for every new migration, enforced by `tests/test_migration_steps.py`:

- Additive only: new tables, new indexes, new columns that are nullable or
  have a server default. The previous application version must keep working
  on the new schema, because a deployment can be rolled back without rolling
  back the database.
- Removing or renaming something takes two releases: first stop using it,
  then remove it.
- Every step is tested on SQLite and PostgreSQL with rows present: upgrade,
  roll back, upgrade again. Schema and rows must be the same each time.

Migration `0002` refuses to roll back by design; returning to `0001` needs a
backup taken before it. Migrations up to `0007` are already live and are not
subject to the additive check.

Run the PostgreSQL cases against a disposable database only:

```bash
BR_TEST_DATABASE_URL='postgresql+psycopg://.../disposable' \
  python -m pytest -o addopts='' -q tests/test_migration_steps.py \
  tests/test_database_reliability.py scripts/test_release_pg_backup.py
```

Without `BR_TEST_DATABASE_URL` these cases are skipped, which is the state of
the hosted CI today.

## Connection pool

These settings apply to PostgreSQL only. The defaults are the values that were
in effect before the settings existed, except the connect timeout.

| Variable | Default | Meaning |
|---|---|---|
| `BR_DB_POOL_SIZE` | 5 | Connections kept open (1 to 50) |
| `BR_DB_MAX_OVERFLOW` | 10 | Extra connections under load (0 to 50) |
| `BR_DB_POOL_TIMEOUT` | 30 | Seconds a request waits for a free connection (1 to 300) |
| `BR_DB_POOL_RECYCLE` | 0 | Replace connections older than this many seconds; 0 means never |
| `BR_DB_CONNECT_TIMEOUT` | 10 | Seconds to wait for a new connection (1 to 120); ignored when the database address already sets `connect_timeout` |

One instance uses at most pool size plus overflow, 15 by default. Keep that
sum below the provider's connection limit minus five, to leave room for the
backup (two connections), migrations and an operator session. If the provider
closes idle connections, set `BR_DB_POOL_RECYCLE` below its idle limit.

## When the database is away

| Situation | Behaviour |
|---|---|
| Database unreachable | `/health/ready` answers 503 within the connect timeout; `/health/live` stays 200. Requests that need the database fail; nothing is retried automatically. |
| Database restarted or failed over | Pooled connections are tested before use and replaced. The next request works without a restart of the application. |
| Connection lost inside a request | That request fails and is rolled back; the connection is discarded. |
| All connections busy | A request waits `BR_DB_POOL_TIMEOUT` seconds, then fails. It does not wait forever. |

Analyses that were running when the database went away are handled by the
existing startup recovery described in [operations](operations.md#capacity-and-restart-behavior).

## Capacity and storage

Measured on 2026-12-24 on a disposable PostgreSQL 14 with 40 analyses of the
small bundled example: about 52 KB per stored analysis, all tables and
indexes included. Real inputs are larger, so the estimates use 150 KB.

Stored changes per workspace at full use of the plan are the monthly quota
times the retention period: Free 75, Starter 1,500, Team 60,000. The table assumes
70% Free, 25% Starter and 5% Team workspaces, each using 20% of its quota, and
one stored analysis for each change. A pull request stores one more analysis for each
update, up to 20 for one counted change, so multiply by the real average. These
shares are assumptions, not measurements; replace them with real numbers when
there are customers.

| Customers | Database size | Suggested Render Postgres | Database per month | 30 daily backups | Backup storage per month |
|---|---|---|---|---|---|
| 10 | about 1 GB | 256 MB instance, 5 GB storage | $6 + $1.50 | up to 30 GB | $0.21 to $0.56 |
| 100 | about 10 GB | 1 GB instance, 15 GB storage | $19 + $4.50 | up to 300 GB | $2.09 to $5.55 |
| 1000 | about 100 GB | 8 GB instance, 150 GB storage | $100 + $45 | up to 3 TB | $20.85 to $55.50 |

The backup column assumes a dump as large as the database; dumps are
compressed and are usually smaller. The instance sizes for 100 and 1000
customers are a starting point until the performance phase has measured
query load.

Prices read on 2026-12-24 from the official pages:

- Render Postgres instances and storage ($0.30 per GB per month):
  <https://render.com/pricing>
- Cloudflare R2 standard storage, $0.0185 per GB per month for subscriptions
  starting on or after 2027-01-01: <https://developers.cloudflare.com/r2/pricing/>
- Backblaze B2, $6.95 per TB per 30 days:
  <https://www.backblaze.com/cloud-storage/pricing>

Watch these and act before the limit:

- Database storage above 70% of the purchased size.
- Open connections above 70% of the provider's limit.
- Age of the newest verified backup above 26 hours.
- Retention cleanup removing nothing for a week while analyses expire
  (see [data lifecycle](data-lifecycle.md#physical-cleanup)).
