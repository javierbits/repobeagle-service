# RepoBeagle on a single Contabo VPS

Target: one Ubuntu 24.04 amd64 Contabo VPS (expected 6 vCPU, 12 GB RAM, 200 GB
disk) running the frontend, HTTPS origin, loopback FastAPI, local MySQL with
separate private history and public projection, scheduler roles, isolated amd64
Docker scanners, publishing, monitoring and daily encrypted off-host backups.
The existing service host and legacy CLI index remain authoritative until the
cutover gates pass.

## Resource envelope and boundaries

- Host firewall: deny incoming by default; only SSH (key-only), HTTP/HTTPS are
  allowed. MySQL (3306), FastAPI (8080), Docker sockets and private controls
  are never publicly bound or published.
- Frontend: nginx serves the public static site from `/srv/repobeagle-public`,
  populated from the private staging tree by `repobeagle-public-sync.timer`.
  The FastAPI process binds `127.0.0.1:8080`; nginx proxies `/v1/` and
  `/openapi.json` to it.
- MySQL: local server bound to `127.0.0.1` with TLS required. Databases are
  `repobeagle_catalog` (public projection) and `repobeagle_history` (private
  preservation). `catalog_api` is SELECT-only on the public catalog and has no
  history privileges. `catalog_writer` writes only the public catalog.
  `catalog_migrator` owns public schema migrations. `history_importer` writes
  only private history. `backup_reader` is read-only on both schemas.
- Docker: the scanner runs on the internal, isolated-gateway network
  `rb-restricted-contabo` with the existing relay restriction. The image is
  digest-pinned, verified with cosign against the RepoBeagle image workflow
  identity, and qualified as `linux/amd64` before enabling scans. The Contabo
  scan unit uses one worker.
- Secrets: MySQL DSNs, backup signing key, history signing key, evidence
  signing key, Hugging Face provider token, GPG keyring and Cloudflare
  credentials live outside Git in mode-0600 files or private keyrings. They are
  never written to argv, logs, status output or the repository.

## Components

| Path | Purpose |
| --- | --- |
| `infra/contabo/mysql/` | Loopback/TLS server config, database bootstrap and least-privilege grant template |
| `infra/contabo/firewall/` | UFW template; only 22/80/443 inbound |
| `infra/contabo/nginx/repobeagle.conf` | HTTPS frontend and loopback API proxy |
| `infra/contabo/systemd/` | API, single-worker scan, encrypted backup, monitoring, public catalog projection and public-sync units |
| `ops/contabo_preflight.py` | Offline inventory validator for host, MySQL, API, Docker, backup, monitoring, rollback and scope |
| `ops/contabo_image_check.py` | Read-only Docker image/network qualification; rejects non-amd64 and unpinned images |
| `ops/contabo_backup.py` | Sealed service backup + public/private MySQL dumps -> signed envelope -> OpenPGP archive; verify/copy/restore |
| `ops/contabo_monitor.py` | Loopback API, MySQL history, disk, backup, Docker and spec checks with existing alert rules |
| `ops/contabo_rollback.py` | Fenced, verified rollback between retained public catalog generations |
| `ops/contabo_spec_migrate.py` | Evidence-preserving one-time scanner spec migration |
| `ops/contabo-inventory.example.json` | Example staging inventory |
| `ops/contabo-monitor.example.json` | Example monitoring configuration |
| `ops/spec.contabo.example.json` | Example amd64 worker spec |

## Historical preservation and cutover

1. Keep the existing service host and legacy publisher operational while
   staging Contabo.
2. Record original active/enabled service and timer states, the deployed
   release, Cloudflare Pages settings and the legacy workflow state.
3. In a coordinated writer freeze, stop the existing service timers and
   disable the legacy index workflow, wait for active passes to finish, then
   take a signed service backup including the observer and retain all
   originals.
4. Build a signed historical inventory from the service backup, observer,
   pinned legacy CLI Git history and capacity facts. Import into
   `repobeagle_history` idempotently, reconcile every count/hash/reference,
   restore byte-for-byte into a fresh directory and pass `cutover-check`.
5. Project the verified public catalog into `repobeagle_catalog`, verify
   `catalog_api` has no history access, and confirm `/readyz`, `/v1/manifest.json`,
   historical URLs and freshness.
 6. Migrate the worker spec to the amd64/Contabo spec while preserving the
    existing selected evidence (`ops/contabo_spec_migrate.py`): pending queue
    rows move to the new spec, failed historical queue rows remain unchanged,
    and the publisher checkpoint is updated without clearing chosen evidence.
    Run the end-to-end scan and publication through the isolated amd64 image,
    verify evidence/withdrawal semantics and public output, and test an
    encrypted off-host backup + restore. `repobeagle-public-projection.timer`
    keeps the MySQL public catalog synchronized with the publisher after
    staging updates; `repobeagle-public-sync.timer` refreshes the nginx public
    copy.
7. Cut over DNS/TLS only when the authorized Cloudflare DNS change is
   available. Snapshot previous DNS/Pages settings for rollback. Verify
   external HTTPS, API, historical links, freshness and alerting before
   retiring the old writers.
8. After successful cutover, stop and disable all RepoBeagle-specific timers,
   services and scheduled triggers on the old host; leave data, keys, backups
   and unrelated workloads untouched and record exact resume commands.

## Known live blocker

The existing Cloudflare Pages token can inspect/deploy the Pages projects but
cannot read or edit the `repobeagle.com` DNS zone. DNS cutover requires a
scoped Cloudflare DNS Edit credential for that zone or an operator-performed
DNS change. No secret should be pasted into prompts or Git.

## Rollback

- Public projection: freeze writers, verify the retained target generation
  (`catalog_generations`, digests and exact counts) and run
  `python3 -m ops.contabo_rollback rollback --to-generation N
  --expected-active-generation M --data-dir $DATA`. The switch is atomic,
  bumps `cache_epoch` and never deletes history.
- Application release: keep the previous release directory and signed backup;
  restore the verified backup into a fresh directory, switch the release and
  restart only the safe timers. Never delete raw reports, vault objects,
  historical scans or backups.
- DNS/frontend: restore the snapshotted Cloudflare Pages custom domains/routing
  and verify TLS, historical URLs and API before resuming a single writer.
