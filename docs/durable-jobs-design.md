# Durable jobs: design for the owner's decision

Status: proposal, no code. Nothing here is built until the owner approves.
Read on `main` at `e309bb3`, 2026-12-24. Assumption: one running instance.

## What is lost today when the service restarts during a check

There are two kinds of check, and they behave differently.

| Kind | Where its input lives | After a restart |
|---|---|---|
| GitHub pull request check | Fetched from GitHub when the check runs | **Nothing is lost.** The delivery is stored in the database, re-armed by the next start, and run again (up to 3 attempts). |
| Uploaded check (web or API) | In memory, and in a scratch folder while it runs; removed when it ends | **The check is lost.** Its row becomes `failed / server_restarted`, the month's count is given back, and the user sees "Submit it again". |

So the only loss is: a user who uploaded files during a restart must upload again.
Results, history, usage counts and GitHub checks are already safe.

How often this happens: a check runs for at most 30 seconds (`BR_JOB_TIMEOUT`).
On shutdown the service waits up to 20 seconds for running checks. A check is
lost only if a restart falls into the remaining window. Restarts happen on each
merge to `main` and when Render restarts or moves the service.

## The smallest change that lets an uploaded check restart by itself

The check cannot restart without its input, so the input must be kept until
the check ends. The smallest version is:

1. When an upload is accepted, write the files, encrypted, into one new table
   row linked to the check, in the same transaction that creates the check.
2. When the check ends (success, failure or cancel), delete that row in the
   same transaction that stores the result.
3. At start, a check found `queued` or `running` with a stored input is put
   back in the queue instead of being failed, at most 2 extra times. After
   that it fails as today and the count is given back.
4. A sweep deletes any stored input older than 1 hour, whatever its state.

No new service and no second process: the existing queue, lease and worker
stay as they are. It needs one additive migration (one new table).

## What must be stored, for how long, and what it means for Terraform files

- **Stored:** the uploaded Terraform files of checks that have not finished.
  At most 1 MiB per check and at most 8 checks at once (`BR_MAX_JOBS`).
- **For how long:** normally under one minute. Hard upper limit 1 hour.
- **What we say today** ([data lifecycle](data-lifecycle.md)): whole uploaded
  files are temporary and removed when the check ends. Stored reports do keep
  parts of them: resource names, diffs and suggested patches.
- **What changes for customers:** whole files would enter the database for
  the first time. The true sentence becomes "your files are stored encrypted
  until the check ends, normally under a minute, at most one hour".
  `docs/data-lifecycle.md` and the trust page must say so.
- **Backups:** a database backup taken in that minute contains the encrypted
  files. To keep them unreadable there, the key must live outside the
  database (an environment variable). If that key is lost, waiting checks fail
  as they do today; nothing else is affected.
- **A new secret to manage:** the encryption key, with a way to change it.

## Cost on the current single Render service

- No paid service is needed. No Redis, no queue product, no second service.
- Database space: at most about 8 MiB for a short time. This is negligible on
  any plan.
- The free Render web service stops after 15 minutes without traffic
  ([Render free tier](https://render.com/docs/free), read 2026-12-24). A stop
  while a check runs is the same case as a restart. Durable jobs do not change
  that plan question; prices are on the
  [Render pricing page](https://render.com/pricing) (read 2026-12-24).

## How it is tested and rolled back

Tests, on a disposable PostgreSQL:
- stop the service while a check is queued, running, and finishing; the check
  finishes after the next start, once, and is counted once;
- the stored input is gone after success, failure, cancel and the 1-hour sweep;
- a check that crashes the worker every time stops after the retry limit;
- the stored bytes cannot be read without the key; a wrong key fails safely;
- the migration is applied and removed, and the previous app version runs on
  the new schema.

Rollback: the feature sits behind one setting that is off by default. Turning
it off returns to today's behaviour at once; the sweep empties the table. The
table is additive, so the previous version of the app keeps working with it.

## Recommendation: do nothing yet

1. The loss is small and honest: a rare re-upload, not charged, clearly
   explained. No result is ever wrong or missing because of it.
2. The price is real for a security tool: whole customer files would be in
   the database and possibly in a backup, with a new key to protect, to save
   a rare re-upload.
3. GitHub checks, the main paid use, are already durable.

Instead, two small things that store nothing (both described on issue #70):
- **Run again in the browser:** when an upload fails with `server_restarted`
  and the files are still open in the tab, offer one button to send them again.
- **Count it:** show in the operator status how many uploaded checks were lost
  to restarts in the last 30 days. This number decides whether to build more.

Build the stored-input version only if that number shows a real problem, or if
a customer needs long-running uploads through the API.

## Decisions for the owner

1. Do nothing now, as recommended (yes or no)?
2. If yes: may I build "Run again in the browser" and the restart counter?
   The first changes `web/src`, which Claude owns at the moment.
3. If no: do you accept changing the promise to "stored encrypted until the
   check ends, at most one hour", including in backups?
4. If no: who holds the new encryption key, and where?
5. In both cases: is a re-upload after a deployment acceptable for API users
   as well as for the web page?
