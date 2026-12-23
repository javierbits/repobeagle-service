# Contabo single-host runbook

This runbook assumes root SSH access by the dedicated key only. Never put
passwords, DSNs, signing keys or tokens in command arguments, logs, Git or
chat. All paths below are examples; replace placeholders privately.

## 1. Offline preflight

```sh
python3 -m ops.contabo_preflight ops/contabo-inventory.example.json \
  --as-of 2026-12-22T12:00:00Z
python3 -m unittest \
  tests.test_contabo_preflight tests.test_contabo_image_check \
  tests.test_contabo_backup tests.test_contabo_monitor \
  tests.test_contabo_rollback tests.test_contabo_infra -q
```

The preflight validates Ubuntu 24.04 amd64, minimum 6 vCPU / 12 GB / 200 GB,
local MySQL separation, loopback API, isolated amd64 Docker, encrypted
off-host backup, monitoring, rollback evidence and the no-production-change
scope. Unknown, stale, negative and boolean-as-number values fail closed.

## 2. Host packages and loopback services

Install Docker Engine, MySQL Server, nginx, certbot, Python venv, GnuPG, rsync,
jq, curl, CA certificates and UFW. Create the dedicated `repobeagle` user,
enable lingering, add it to `docker`, and create private data/config dirs.
Create the internal isolated Docker network:

```sh
docker network create --internal \
  --opt com.docker.network.bridge.gateway_mode_ipv4=isolated \
  --label repobeagle.private=contabo rb-restricted-contabo
```

Install `infra/contabo/mysql/99-repobeagle.cnf` as
`/etc/mysql/mysql.conf.d/99-repobeagle.cnf` (mode 644 so `mysql` can read it).
Generate the CA/server certificate on-host under `/etc/mysql/repobeagle/`
(CA/server cert readable by the service user; server/CA keys 0600). Restart
MySQL and verify `@@bind_address=127.0.0.1`,
`@@require_secure_transport=1`, and TLS certificate paths.

Create databases and least-privilege accounts using
`infra/contabo/mysql/00-databases.sql` and the grant template with unique
generated passwords. Verify `SHOW GRANTS` for `catalog_api` contains only
`SELECT ON repobeagle_catalog.*` and zero history privileges. Write DSN files
under `~repobeagle/.config/repobeagle/` mode 0600:

- `api.env`: `RB_API_PORT=8080`, `RB_ORACLE_MYSQL_DSN=mysql+tls://catalog_api:...@127.0.0.1:3306/repobeagle_catalog?ssl=required&ssl_ca=...`
- `publisher.env`: `catalog_writer` DSN for public projection
- `migrator.env`: `catalog_migrator` DSN for public schema migrations
- `history.env`: `RB_ORACLE_HISTORY_MYSQL_DSN=...` for `history_importer`
- `history-monitor.dsn`: raw `history_importer` DSN for monitoring
- `mysql-backup.cnf`: `[client]` with `backup_reader`, `ssl-mode=VERIFY_CA`

Install the Hugging Face token used by the previous host as a regular mode-0600
file at `/home/repobeagle/.cache/huggingface/token` (or point
`RB_HF_TOKEN_FILE` at another private path). Transfer it over an encrypted
operator channel, never argv, logs or Git. All Hub API roles read this file and
isolated workers receive it through `--env-file`:

```sh
install -d -m700 /home/repobeagle/.cache/huggingface
# Write the token from the existing host without printing it:
# ssh faraday 'cat ~/.cache/huggingface/token' | \
#   ssh contabo 'umask 077; cat > /home/repobeagle/.cache/huggingface/token'
test -s /home/repobeagle/.cache/huggingface/token &&
  test ! -L /home/repobeagle/.cache/huggingface/token &&
  test "$(stat -c '%a' /home/repobeagle/.cache/huggingface/token)" = 600
```

Apply public migrations with `catalog_migrator`:

```sh
python3 - <<'PY'
from pathlib import Path
from rb_service.sqlcompat import apply_migrations, connect_mysql
dsn = next(line.split("=", 1)[1] for line in Path("/home/repobeagle/.config/repobeagle/migrator.env").read_text().splitlines() if line.startswith("RB_ORACLE_MYSQL_DSN="))
conn = connect_mysql(dsn)
try:
    print(apply_migrations(conn, "/home/repobeagle/.local/share/repobeagle-service/current/migrations/mysql"))
finally:
    conn.close()
PY
```

## 3. Service code, API venv and units

Copy the reviewed `rb_service/`, `ops/` and `migrations/` trees into an
immutable release directory under
`/home/repobeagle/.local/share/repobeagle-service/releases/<id>` and point
`current` at it. Copy `api/` into `api-app/api/`. Create the isolated venv:

```sh
python3 -m venv /home/repobeagle/.local/share/repobeagle-service/venv
/home/repobeagle/.local/share/repobeagle-service/venv/bin/python -m pip install \
  -r /home/repobeagle/.local/share/repobeagle-service/api-app/api/requirements.txt
```

Install the role units needed on Contabo (discovery, admission, staging,
health, scan timer) plus the Contabo units from `infra/contabo/systemd/`
(API, single-worker scan override, encrypted backup, monitor, public sync,
auto-deploy) in `~repobeagle/.config/systemd/user/`. Do not install or enable
the Cloudflare Pages deploy/live units or the finite observer timer. Use the
Contabo single-worker scan unit.

Enable `repobeagle-autodeploy.timer` so merges to the public `main` branch are
staged as immutable releases, migrated, switched atomically, and followed by an
API restart and timer recovery. The timer fetches
`https://github.com/javierbits/repobeagle-service.git` without credentials into
`~/.local/share/repobeagle-service-deploy/src`; it never copies uncommitted
files, waits for active passes instead of interrupting them, and preserves the
platform-specific `spec.json` in the data directory. Run it once manually with
`--dry-run` to inspect the pending commit before enabling the timer.

Copy the existing evidence signing key/public key from the existing service
host into `~repobeagle/.config/repobeagle/` over SSH, never via logs. Generate
a separate backup GPG key pair; keep the private key only on existing
hardware and import only the public key into `~repobeagle/.gnupg`. Generate
separate backup and history HMAC signing keys and keep them off-host.

Write `~/.config/repobeagle/contabo-backup.json` and
`contabo-monitor.json` from the examples, with private key paths and the
verified image digest. Never put key values in the JSON.

## 4. amd64 image qualification

Resolve the multi-arch index digest, verify with cosign against the RepoBeagle
image workflow identity, pull it on Contabo, and run:

```sh
python3 -m ops.contabo_image_check \
  --image ghcr.io/javierbits/repobeagle@sha256:<index-digest> \
  --spec /home/repobeagle/.local/share/repobeagle-service/spec.json \
  --network rb-restricted-contabo \
  --out /home/repobeagle/.local/share/repobeagle-service/qualification.json
```

Qualification fails closed for arm64, missing repo digest, non-isolated
network or unpinned images. The Contabo spec uses `platform: linux/amd64`,
`network: rb-restricted-contabo`, the relay proxy and one worker.

## 5. Historical preservation before cutover

Record original active/enabled states for every RepoBeagle unit/timer on the
existing host and the legacy workflow state. In a coordinated freeze:

1. Stop all RepoBeagle timers on the existing host and wait for active writer
   passes to finish. Disable the legacy `index.yml` workflow. Do not disable
   unrelated workloads.
2. Take a signed backup including the observer and retain all originals:

```sh
export RB_BACKUP_SIGNING_KEY="$(cat ~/.config/repobeagle/backup-signing.key)"
python3 -m ops.backup --data-dir "$DATA" --dest "$BACKUP_DEST" \
  --observer-dir "$OBSERVER" --commit "$DEPLOYED_COMMIT" --require-signature
```

3. Copy the sealed backup and pinned legacy repository to independent existing
   hardware, verify/restore it there, and keep an encrypted off-host copy.
   Preserve the full legacy `index` branch pinned to the full commit recorded
   at freeze time (`<FULL_LEGACY_COMMIT>`) with all reachable commits.
4. On Contabo, write a capacity JSON with observed facts (MySQL capacity <= 50
   GiB for the preservation validator, log overhead, staging free space,
   independent encrypted off-host free space and `restore_tested=true`) and a
   freeze attestation with `frozen=true`, `legacy_writer_stopped=true`,
   `service_writer_stopped=true`, `frozen_at` and `writer_id`.
5. Run inventory, import, reconcile, restore and cutover-check:

```sh
export RB_HISTORY_SIGNING_KEY="$(cat /home/repobeagle/.config/repobeagle/history-signing.key)"
python3 -m ops.oracle_history inventory \
  --service-backup "$SIGNED_BACKUP" \
  --legacy-repo "$LEGACY_REPO" \
  --legacy-commit "$FULL_COMMIT" \
  --capacity "$CAPACITY_JSON" \
  --freeze-attestation "$FREEZE_JSON" \
  --observer-dir "$OBSERVER" \
  --out "$INVENTORY_DIR"
python3 -m ops.oracle_history import --inventory "$INVENTORY_DIR" --dsn-env RB_ORACLE_HISTORY_MYSQL_DSN
python3 -m ops.oracle_history reconcile --inventory "$INVENTORY_DIR"
python3 -m ops.oracle_history restore --inventory "$INVENTORY_DIR" --dest "$FRESH_RESTORE"
python3 -m ops.oracle_history cutover-check --inventory "$INVENTORY_DIR" --restore-dir "$FRESH_RESTORE"
```

Never prune sources or delete originals to make capacity fit.

## 6. Public projection, API and frontend

Restore the verified service backup into a fresh data directory on Contabo,
keeping private evidence/DBs mode 700/600. Project the public catalog with the
`catalog_writer` DSN:

```sh
python3 -m rb_service.catalog_projection \
  --publisher-db "$DATA/vault/publisher.sqlite3" --site "$DATA/site"
```

 When changing scanner platform/spec from the existing host, use
`ops.contabo_spec_migrate.py` (not the normal policy-change CLI, which marks
all current assessments stale and enqueues a full re-scan). It moves pending
queue work to the new spec, leaves failed historical queue rows untouched,
updates the publisher checkpoint without clearing selected evidence, and
verifies the chosen evidence count is unchanged. New-spec scans replace old
evidence only when promoted or when a repository head changes.

Install and enable `repobeagle-public-projection.timer` so the MySQL public
catalog follows publisher/staging updates, and `repobeagle-public-sync.timer`
so nginx serves the latest public static copy.

Start/enable `repobeagle-api.service` and verify:

```sh
curl -fsS http://127.0.0.1:8080/livez
curl -fsS http://127.0.0.1:8080/readyz
curl -fsS http://127.0.0.1:8080/v1/manifest.json
```

Run public sync and verify nginx locally. For production HTTPS, obtain the
certificate after DNS points at Contabo (or via the approved tunnel/origin
certificate), install `infra/contabo/nginx/repobeagle.conf`, and test with
`nginx -t` and an independent external TLS check. The temporary self-signed
certificate is not a production certificate.

## 7. Backups, monitoring and restore tests

Configure `~/.config/repobeagle/contabo-backup.json` with the existing
hardware GPG public key fingerprint, MySQL defaults file, signing key file,
private GPG home, data/observer/out dirs. Run a manual backup, verify/copy on
existing hardware and restore into a fresh directory:

```sh
python3 -m ops.contabo_backup create --config ~/.config/repobeagle/contabo-backup.json
python3 -m ops.contabo_backup verify --artifact "$ARTIFACT" \
  --signing-key-file ~/.config/repobeagle/backup-signing.key --gpg-home ~/.gnupg
python3 -m ops.contabo_backup restore --artifact "$ARTIFACT" \
  --signing-key-file ~/.config/repobeagle/backup-signing.key \
  --gpg-home ~/.gnupg --dest "$NEW_EMPTY_RESTORE_DIR"
```

Enable `repobeagle-contabo-backup.timer` daily and pull verified encrypted
artifacts to independent existing hardware with its own retention; do not rely
on the VPS copy alone. Enable `repobeagle-contabo-monitor.timer`; pull
`status.json` off-host independently and alert on stale heartbeat, failed
backup, disk reserve, API readiness, MySQL history access, Docker platform
and spec mismatch.

## 8. Cutover, rollback and pausing the old host

1. Snapshot Cloudflare Pages project settings, DNS/TLS behavior and the
   previous public release. Verify the Contabo stack end-to-end, including a
   scan/publication through the isolated amd64 worker and a tested restore.
2. Freeze the existing service writers only for the final handover, take a fresh
   independent backup, import and reconcile every new write on the existing
   service host into Contabo, and verify complete count/hash reconciliation
   before switching. Read a scoped DNS token only from
   `~/.config/repobeagle/cloudflare-dns.token` on the operator workstation
   (mode 0600, outside Git); never place tokens in argv, logs or Git.
   Snapshot the previous DNS records before any change. Only with authorized
   DNS/TLS access, switch the RepoBeagle DNS/custom domain to Contabo. Verify
   HTTPS, `/v1/manifest.json`, `/readyz`, historical report URLs, repository
   pages, freshness and CLI verification from independent clients.
3. On success, stop and disable every RepoBeagle-specific timer, service and
   scheduled trigger on the old host and keep the legacy workflow disabled.
   Record exact resume commands. Leave data, configuration, reports, keys,
   backups and unrelated workloads untouched; keep independent backups running.
4. Verify no RepoBeagle writer/timer remains active on the old host and recheck
   Contabo health. If cutover fails, restore the previous routing and resume
   the old host as sole writer; never run both writers.

## 9. Rollback

Projection rollback:

```sh
python3 -m ops.contabo_rollback list --dsn-env RB_ORACLE_MYSQL_DSN
python3 -m ops.contabo_rollback rollback --dsn-env RB_ORACLE_MYSQL_DSN \
  --to-generation N --expected-active-generation M \
  --data-dir /home/repobeagle/.local/share/repobeagle-service
```

It verifies the target generation's status/digests/counts, acquires the
exclusive writer lock when given `--data-dir`, conditionally switches state and
bumps `cache_epoch` atomically. Refuses staging/failed generations, incomplete
counts and stale expected state.
