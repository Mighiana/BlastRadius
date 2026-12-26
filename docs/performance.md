# Analysis engine benchmark

Run from the repository root with the core dependencies installed.
Keep the saved report outside version control.

```sh
python scripts/benchmark.py
python scripts/benchmark.py --json > old.json
python scripts/benchmark.py --compare old.json
python scripts/benchmark.py --compare old.json --max-slowdown 1.25 --json
```

Use the same machine, Python environment and workload for both runs.
Keep other activity low. The script builds temporary Terraform files from
the safe demo and adds security groups and instances linked using seed 42.
One line changes the SSH source from a private subnet to the internet.

The script prepares the baseline once per size. It then measures parsing
the changed file, building its graph, analyzing it, comparing the two
analyses and making the deployment decision. Each stage gets one warm-up
and five timed calls. Median and maximum are wall times in milliseconds.
Peak bytes are Python allocations tracked by `tracemalloc` during a separate
call for each stage. They exclude previously allocated inputs and do not
represent total process memory.

Delta is the current median minus the saved median for that size and stage.
A row marked FAIL exceeds both the slowdown factor (default 1.5 times the
saved median) and a 1 ms increase. Any such row gives exit 1. Otherwise
the run exits 0. Invalid arguments and missing baseline rows give exit 2.

These measurements exclude startup, input generation, baseline preparation,
reporting and the UI. They do not cover Terraform execution, cloud calls
or other graph shapes.

## Example from one local run

Linux, Python 3.13.18, BlastRadius 0.1.0. These values are illustrative.

| Resources | Stage | Median ms | Max ms | Peak bytes |
| ---: | --- | ---: | ---: | ---: |
| 50 | Parse | 28.0199 | 44.9396 | 4200016 |
| 50 | Graph | 2.0817 | 3.3254 | 79088 |
| 50 | Analysis | 0.1088 | 0.1435 | 7111 |
| 50 | Comparison | 0.0624 | 0.0814 | 10392 |
| 50 | Decision | 0.1684 | 0.2177 | 4554 |
| 200 | Parse | 123.2020 | 313.9556 | 4472842 |
| 200 | Graph | 6.0011 | 6.3839 | 299492 |
| 200 | Analysis | 0.1580 | 0.1990 | 20031 |
| 200 | Comparison | 0.1434 | 0.1697 | 35808 |
| 200 | Decision | 0.1920 | 0.2251 | 4490 |
| 800 | Parse | 750.8527 | 1256.0623 | 17422509 |
| 800 | Graph | 73.0210 | 89.8581 | 1157540 |
| 800 | Analysis | 1.0065 | 1.3359 | 78112 |
| 800 | Comparison | 1.4519 | 1.9273 | 137168 |
| 800 | Decision | 0.9271 | 1.0005 | 4426 |

## Service benchmark

`scripts/benchmark_service.py` measures the hosted service from a source
checkout installed in editable mode
(`pip install -e ".[server,dev]"`; the worker imports the installed package): API response time, database
queries, the queue, the worker process and the repository list.

```sh
python scripts/benchmark_service.py
python scripts/benchmark_service.py --json > old.json
python scripts/benchmark_service.py --compare old.json
python scripts/benchmark_service.py --database-url postgresql+psycopg://user@127.0.0.1:5432/disposable
```

Without `--database-url` it uses a temporary SQLite file. The script writes
synthetic workspaces and checks, so give it only a disposable database. A
database host other than this machine is refused unless
`--allow-remote-database` is given. Use a new, empty database for each run.
Nothing is sent to GitHub: the repository list is served by a fake client.

What it does:

| Group | Measured |
| --- | --- |
| `api` | One check of 250 resources is run, then copied 2000 times with its findings, paths and reports into one project. Each endpoint gets one warm-up and 15 timed calls. Queries and DB ms are per call, counted at the database driver. |
| `queue` | 1, 2 and 8 checks submitted at the same moment with two workers. Median is the run time of one check, `total_ms` the time until all are finished, wait the time between submission and start. |
| `worker` | The worker process as the service starts it, 5 runs: wall time and peak resident memory of that process. `start and imports` is the same process without a check. |
| `github` | Reading 2000 repositories of an installation through the cache, and one search in them. |

`--compare` marks a row FAIL when its median exceeds both the factor
(`--max-slowdown`, default 1.5) and a 2 ms increase, and exits 1.
The readiness row answers 503 because the benchmark starts without the
bundled demos; it does the same database work.

### Measurements, 24 December 2026

One machine, Linux, Python 3.12.16, PostgreSQL 14 on the same machine,
BlastRadius 0.1.0. "Before" is `main` at `b749b7c`, "after" is this change.
Median milliseconds; the values are from one run each and vary by about 10%.

| Row | Before | After | Queries | DB ms |
| --- | ---: | ---: | ---: | ---: |
| api: me | 7.9 | 7.9 | 13 | 2.9 |
| api: projects | 6.5 | 5.8 | 9 | 2.3 |
| api: history first page (50 rows) | 92.6 | 93.1 | 13 | 15.3 |
| api: history page 20 | 87.9 | 84.0 | 13 | 15.3 |
| api: history 100 rows | 238.6 | 228.5 | 13 | 24.5 |
| api: check | 17.8 | 20.0 | 11 | 3.1 |
| api: findings | 10.8 | 7.9 | 12 | 2.2 |
| api: paths | 10.1 | 9.1 | 13 | 3.3 |
| api: report | 11.3 | 10.9 | 13 | 3.5 |
| api: overview | 1122.3 | 1102.6 | 15 | 1121.6 |
| api: usage | 8.5 | 9.2 | 14 | 3.6 |
| api: ready | 6.6 | 5.9 | 2 | 0.8 |
| queue: 1 at once | 1401.4 | 1033.3 | | |
| queue: 2 at once | 1658.9 | 1040.1 | | |
| queue: 8 at once, per check | 1424.0 | 1096.0 | | |
| queue: 8 at once, until all finished | 5842.2 | 4723.6 | | |
| queue: 8 at once, checks per minute | 82.2 | 101.6 | | |
| worker: start and imports | 341.4 | 340.2 | | |
| worker: process | 1350.7 | 994.0 | | |
| worker: peak memory, bytes | 70897664 | 68800512 | | |
| github: read 2000 repositories | 55.3 | 33.8 | | |
| github: search 2000 repositories | 1.8 | 1.8 | | |

### What was changed

A check parsed both Terraform directories twice: once for the analysis and
once more to prepare the fix. The fix now reuses the parsed result, and reads
the earlier settings and ingress rules in one pass over the files. One check
of 250 resources takes about 26% less time and the queue completes about 24%
more checks per minute. The result of a check is unchanged.

### What was measured and left as it is

* **Overview** takes about 1.1 s with 2000 large checks in the period,
  almost all of it in one query: counting verified fixes reads a value inside
  each stored result (about 200 KB each here). Making it fast needs a new
  column filled when a check finishes, which is a database migration and a
  change in `overview.py`. It is not in this change; the cost grows with the
  number and size of checks in the chosen period.
* **History** spends most of its time decoding the stored result of every row
  to show three summary values. Reading only those values in the database was
  tried and was 35 times slower on PostgreSQL (3479 ms for the first page),
  because the database parses each stored result again for every value. The
  same new columns as above would solve it.
* **Worker start** is about 340 ms of every check (interpreter and imports).
  A worker process per check is the isolation boundary, so it stays.
* **Concurrency** is bounded by `BR_WORKERS`: with two workers, eight checks
  wait a median of 1.7 s. More workers need more memory (about 70 MB peak
  per worker for 250 resources) and more CPU.
* **Repository list**: a search in 2000 cached repositories takes 2 ms.
  Nothing to change.

## Start of the service

Measured on 26 December 2026 with the production image, PostgreSQL 16 beside it,
`docker run --cpus 0.1 --memory 512m`, the schema already at the newest migration.
The time is from the start of the container to the first `200` of `/health/ready`.

| Command | Before | After |
| --- | --- | --- |
| `migrate-serve` (three runs before, two after) | 32.8 s, 33.1 s, 39.5 s | 26.6 s, 27.9 s |
| `serve` (four runs before, two after) | 19.2 s, 20.5 s, 21.5 s, 22.8 s | 19.4 s, 19.7 s |
| Memory after the first requests | 84 MiB | 73 to 81 MiB |
| Modules loaded by `import blastradius.server.app` | 1109 | 793 |
| CPU time of that import without a limit, median of ten | 1.08 s | 0.98 s |

### What was changed

* `migrate-serve` first asks the database for its migration with
  `python -m blastradius.server.schema_head`, which loads only the PostgreSQL
  driver (about 4 s at 0.1 CPU). When it is the newest one, the Alembic process
  (about 12 s) is not started. Any doubt, such as no answer, another database or
  another migration, runs `alembic upgrade head` as before, and a failure there
  still stops the start. Only a plain address is checked this way: an optional
  `user:password@`, then host, optional port, `/name` and optional options, each
  from letters, digits, `.`, `_` and `-` (options also `=` and `&`). Every other
  address counts as a doubt, because the driver and the service can read it
  differently (`%2D` in a database name, a second `@`). A password may hold `%`
  but no raw `@`, `/`, `?` or `#`.
* The service no longer loads Alembic. The newest migration is read from the
  migration files; a file in a form the short reader does not know is left to
  Alembic.
* The sign-in library is loaded 15 seconds after the service is ready, or at the
  first sign-in if that comes sooner, and no longer before the first page.

### What was measured and left as it is

* Most of the remaining import time is FastAPI with Pydantic (about 250 ms
  without a limit), SQLAlchemy (about 180 ms) and the service's own modules.
  Every request needs them.
* The Terraform reader (`hcl2`, about 40 ms) is loaded by the decision models. It
  belongs to the engine and is not changed here.
* The time before the first log line of the process, while the host starts the
  container, is not in these numbers and cannot be changed in this repository.

