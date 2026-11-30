# Deploying RiskDesk to Fly.io

A single-container Fly deploy with a persistent volume for SQLite and
platform-native secrets. No external vault, no Postgres, no CI setup —
you run three commands locally.

## Prerequisites

1. A Fly.io account: https://fly.io/docs/getting-started/
2. The `fly` CLI (aka `flyctl`): https://fly.io/docs/flyctl/install/
3. Sign in once: `fly auth login`

All commands below run from the **repository root**, which is where
`Dockerfile` and `fly.toml` live so Fly's own tooling (and its GitHub
integration / "Launch on Fly" button) finds them without extra
configuration. The build context is also the repo root, so the
Dockerfile's COPY paths are `riskdesk/requirements.txt` and
`riskdesk/app/` — nothing else gets baked in.

## First deploy (one-time setup)

### 1. Pick an app name and region

Edit `fly.toml` at the repo root and change:

- `app = "riskdesk"` — Fly app names are globally unique. Change it to
  something like `riskdesk-<yourcompany>`.
- `primary_region = "iad"` — pick the airport code closest to you
  (`sjc`, `lhr`, `fra`, `syd`, etc.). Full list:
  `fly platform regions`.

### 2. Create the app

```sh
fly launch --no-deploy --copy-config
```

- `--no-deploy` skips the first deploy so we can attach a volume first.
- `--copy-config` reuses the `fly.toml` you just edited instead of
  prompting for a new one.

Decline Postgres, Redis, and Upstash when asked — this app doesn't use
them.

### 3. Create a persistent volume for SQLite

```sh
fly volumes create riskdesk_data --size 50 --region <same region as fly.toml>
```

- **Sizing:** 50 GB is a comfortable default. At ~1 KB compressed per
  finding plus audit log, adjudications, and sync history, that
  comfortably holds several million findings with years of retention.
  Fly bills at $0.15 per GB / month (so 50 GB ≈ $7.50 / month), and
  you can grow the volume later with `fly volumes extend <id> --size
  <new-gb>` without downtime. Avoid sizing below 20 GB — once you hit
  the cap, writes start failing and the UI shuts you out. SQLite also
  keeps a write-ahead log (`.db-wal`) that can briefly double disk use
  during heavy sync.
- The name `riskdesk_data` must match `[[mounts]].source` in `fly.toml`.

### 4. Upload your secrets

Copy the template, fill in the ones you need (missing connectors just
show "Not configured"), then push them in one batch:

```sh
cp riskdesk/.env.production.example .env.production
# edit .env.production — fill WIZ_*, FALCON_*, GITHUB_*, auth, etc.
riskdesk/deploy/set-fly-secrets.sh .env.production
```

The script batches every key into a single `fly secrets set` call so
Fly only restarts the machine once. `.env.production` is in
`.gitignore` so it never gets committed.

### 5. Deploy

```sh
fly deploy
```

Fly builds the Docker image, pushes it, and starts one machine.
Watch the logs with `fly logs`. When it says `Uvicorn running on
0.0.0.0:8080`, open the app:

```sh
fly open
```

## Updating later

> ⚠️ **Never run `fly launch` against this app a second time.** It
> rewrites `fly.toml` in Fly's canonical format and in doing so
> clobbers the `processes.app` value (changing it to the full
> `python -m app.cli serve`). That breaks the deploy because Fly
> appends `processes.app` to the Dockerfile's ENTRYPOINT (which
> already provides `python -m app.cli`). Use `fly deploy` for every
> subsequent push.

### Pushing new code

```sh
git pull
fly deploy
```

### Rotating a secret

Edit `.env.production` (never commit it) and rerun:

```sh
riskdesk/deploy/set-fly-secrets.sh .env.production
```

Or set / unset one key at a time:

```sh
fly secrets set WIZ_CLIENT_SECRET=newvalue
fly secrets unset FALCON_MEMBER_CID
fly secrets list              # names only, never values
```

Any `fly secrets` write rolls the machine automatically.

### Inspecting what's set

```sh
fly secrets list              # names + last-updated timestamp (no values)
fly ssh console               # drop into the running container
  env | grep RISKDESK         # inside the container, env vars are present
```

### Looking at the database

SQLite file lives on the volume at `/data/riskdesk.db`. To grab a
snapshot locally:

```sh
fly ssh sftp get /data/riskdesk.db ./riskdesk.local.db
```

To open a shell with `sqlite3` already installed:

```sh
fly ssh console
sqlite3 /data/riskdesk.db
```

## Health checks and observability

- `GET /healthz` — cheap liveness probe, no DB.
- `GET /readyz` — readiness, round-trips `SELECT 1`.
- `fly status` — machine state and the two configured checks.
- `fly logs` — stream the container logs.

## Scaling notes

RiskDesk uses SQLite, so **don't scale past one machine** — multiple
machines would fight over the same file on the volume. If you outgrow
one machine (unlikely for this workload), the migration is:

1. Add Postgres: `fly postgres create`, then `fly postgres attach`.
2. Set `RISKDESK_DB_URL` to the Postgres URL Fly injects.
3. Backfill with `pgloader` or by re-running your connector syncs.
4. Then raise `min_machines_running` and remove the volume mount.

Until you need that, `min_machines_running = 1` in `fly.toml` keeps
one machine always up so the background scheduler (daily syncs, SLA
sweeps) keeps running even when nobody is browsing the UI.

## Cost

The default config (`shared-cpu-1x`, 512 MB RAM, one machine always on,
3 GB volume) runs around $5–8 USD/month. Check current pricing at
https://fly.io/docs/about/pricing/.

## Troubleshooting

- **`fly deploy` fails during build.** Run `fly logs` while a deploy
  is in progress, or `fly releases` to see the last failure's
  description.
- **Health check keeps failing.** `fly logs` will show uvicorn start
  errors. The most common cause is a missing secret an auth middleware
  needs; `fly secrets list` to confirm what's set.
- **App is slow after idle.** With `auto_stop_machines = "stop"` the
  machine suspends when idle and takes ~2s to wake. Set it to `false`
  in `fly.toml` to keep it hot (slightly more expensive).
- **Need to roll back.** `fly releases` lists past deploys;
  `fly deploy --image <image-ref from the release>` ships it again.
