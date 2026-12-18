# Private Linux pilot

This pilot serves the historical catalog at <http://127.0.0.1:8787/>. Other local users can read that address. Keep the port off public networks. From another machine, forward it over SSH with `ssh -N -L 8787:127.0.0.1:8787 user@host`. The CLI workflow continues to own the public index.

## Start

Use a trusted ARM64 Linux host with Python 3.11 or 3.12, Git, jq, GNU core utilities, util-linux, systemd user services and Docker Engine with isolated bridge gateway mode (tested with Docker 29). Docker access is privileged. Use a dedicated operator account on a trusted host. Verify the pinned image and its provenance before provisioning it. The checked-in specification uses an existing local image and requests the download decision. Never pass tokens or signing keys into the worker. Use a fresh checkout of this service for installation.

1. Set `umask 077` and `d=$HOME/.local/share/repobeagle-service`. Create this private directory. Follow [the approved snapshot restore procedure](staging.md#restore-an-approved-snapshot) with `$d/vault` as vault and `$d/site` as output. Save the full snapshot SHA in `$d/snapshot` and the archive command's JSON summary in `$d/import.json`. Review exclusions before proceeding. Keep the export outside this directory.
2. Review `ops/spec.json` and `ops/tools`. Run `bash ops/install.sh` from the service root. The installer copies the runtime out of the checkout, preserves existing lists and refuses a changed specification. To upgrade, stop the timer, let the current pass finish, back up and rerun the installer. Compare the installed modules with the checkout and remove obsolete modules on upgrades.
3. Run `systemctl --user start repobeagle-pilot.service` for an immediate pass. Check `loginctl show-user "$USER" -p Linger` for unattended operation after logout. Ensure Docker starts at boot.

## Operating bounds

The timer schedules another pass ten minutes after completion. Each pass checks at most three watched sources and claims at most one job. Each attempt gets 180 seconds, two CPUs, 2 GiB RAM and 1 GiB temporary space. The helper has a separate half CPU, 256 MiB and a 180 MiB tunnel budget. No GPU is requested. The controller skips work below 32 GiB free or at 2 GiB of pilot data. These are checks at the start of each pass, so allow room for in-flight writes, Docker, journals and separate backups.

The internal network must be dedicated to this pilot. Its temporary relay listens on the internal address only. It restricts HTTPS CONNECT destinations to the provider hosts in `ops/relay.py`. This is a limited rehearsal. The relay cannot inspect TLS contents and external vulnerability, trust or weight CDN checks can be unavailable. Requalify egress and containment before expanding the list. Review every partial result. A successful job can yield BLOCK or REVIEW. Raw attempts stay under `$d/raw`. The staged page remains pending until explicit review and signing as described in the runbook.

## Check, restart and stop

```bash
curl -sS http://127.0.0.1:8787/healthz
systemctl --user list-timers repobeagle-pilot.timer
journalctl --user -u repobeagle-pilot.service --since '7 days ago' -o cat
systemctl --user restart repobeagle-local.service
# Stop new work, wait for the oneshot to finish, then stop serving.
systemctl --user disable --now repobeagle-pilot.timer
while systemctl --user show -p ActiveState --value repobeagle-pilot.service | grep -Eq "^(active|activating|deactivating)$"; do sleep 2; done
systemctl --user disable --now repobeagle-local.service
```

A missing or stale heartbeat (25 minutes), storage hold, failed pass or queue health failure returns HTTP 503. Check the user journal and run the [recovery checks](staging.md#monitoring-and-operator-recovery) before retrying. To resume use `systemctl --user enable --now repobeagle-local.service repobeagle-pilot.timer`.

For the first week compare timestamps, attempted revisions, coverage, verdicts and provider errors with the scheduled public refresh. Track durations, failed passes, pending retries and storage growth from the journal. Compare only like-for-like scan scopes. Keep review and publishing manual. Three sources cannot establish full catalog throughput.

## Backup, restore and move

Run `bash ops/backup.sh /private/backup-directory` with a pre-existing directory outside the pilot. The command takes the same exclusive writer lock as the timer and fails if busy. Keep the printed folder private. It contains raw results. Keep credentials and keys outside the pilot tree. A checksum detects accidental damage. Transfer over an authenticated channel to independent storage and protect the checksum separately.

For a migration, disable the old timer, wait for the writer to finish and take a final backup. Leave the old state intact. Use the same reviewed code on the destination. Restore only trusted archives into a **new empty** private directory, initially without a timer.

```bash
umask 077
# Set backup to the transferred folder and dest to a new directory.
(cd "$backup" && sha256sum -c SHA256SUMS)
mkdir "$dest" && tar -xf "$backup/pilot.tar" -C "$dest"
python3 -m ops.check "$dest"
python3 -m rb_service.stage --db "$dest/state.sqlite3" --spec "$dest/spec.json" \
  --vault "$dest/vault" --out "$dest/site"
```

Expect clean SQLite integrity checks, matching raw digests, valid page links and zero changed entries for an unchanged checkpoint. For identical ARM64 hosts use the normal data path and run the installer only after confirming the old timer is disabled. A different architecture requires a newly verified image, updated specification and fresh scans. For rollback stop the new writer first, preserve any new attempts and reconcile them before resuming the old writer. Never run two writers against shared state or switch the public origin as part of this procedure.
