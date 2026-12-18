# Rehearse the public index migration

This is a private rehearsal. Keep the production site on the existing publisher until release sign-off. The CLI index workflow is a temporary fallback. **Disable its schedule and all legacy publishing triggers, fence manual publishing and drain outstanding runs before enabling the service as sole writer.** If the new publisher fails, stop it before restoring the old writer.

Use Python 3.11 or 3.12 and cosign 3.1.3. Run as an unprivileged user with a private working directory. Start with `umask 077`. Keep the DB, scanner output, vault, keys, logs and staged site in separate directories outside any web root. No production key or deployment credential is needed.

## Restore an approved snapshot

1. Fetch the CLI repository's index branch into a trusted checkout. Record its full commit and export a clean tree. Use an empty target directory. Do not copy a live checkout or execute its contents.
2. Initialize the local Sigstore trust cache through the normal trusted cosign bootstrap. Pass the approved trusted root from that cache. Modern bundles use an explicit trust root. Legacy bundles need cosign's cached verification path and require a matching local root. Both paths check the exact main index workflow and GitHub issuer.
3. Review the manifest digest, quarantine count and every exclusion. The vault is private trusted state. Recreate it from a pinned snapshot to force a fresh verification audit. Import retries reuse successes only for identical report, bundle, path and trust digest.

```bash
umask 077
git -C ../repobeagle fetch origin index
snapshot=$(git -C ../repobeagle rev-parse FETCH_HEAD)
echo "$snapshot"
mkdir -p data
mkdir data/export
git -C ../repobeagle archive "$snapshot" | tar -xf - -C data/export
python3 -m rb_service.archive data/export data/vault \
  --trusted-root "$HOME/.sigstore/root/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json"
# Set MANIFEST to the reviewed SHA-256 printed above.
python3 -m rb_service.publish data/vault "$MANIFEST" data/shadow
```

Historical reports keep their bytes, URLs and signatures. The site regenerates HTML and preserves the old per-repository URLs as aliases. Ambiguous names, orphaned bundles and invalid reports must be resolved before promotion. Old signatures authenticate past reports only. A changed report for an existing legacy URL will conflict rather than overwrite history. Rehearse every final delta in a fresh vault and reconcile conflicts before changing traffic.

For the initial pinned snapshot `c8ae177b9128468c80f72e8fbd315248bcef9bc1`, the local rehearsal accounted for 3,902 files, verified 1,420 signed reports and generated 1,058 historical repository pages. Repeating the restore rendered zero changed repositories. These numbers describe that export only.

## Migrate existing SQLite state

Stop all pilot processes. Run `python3 -m rb_service.migrate data/state.sqlite3` for preflight, then repeat with `--apply`. The latter creates an exclusive .pre-migration SQLite backup, rebuilds the two legacy tables under a transaction and checks row counts. Old state uses the original Hugging Face owner/name namespace and legacy scan specification. To roll back, stop workers, restore the backup into a clean path without WAL sidecars, and use the prior service revision. Back up the immutable report directory separately. Use fresh databases for staging if there is no pilot data.

## Reconcile and scan

Pin the reviewed scanner image in the local Docker daemon. Supply a JSON scan specification outside the web root. An example shape follows. Replace all placeholder values before use.

```json
{
  "image": "ghcr.io/javierbits/repobeagle@sha256:<approved-digest>",
  "network": "rb-restricted-staging",
  "proxy": "http://egress:3128",
  "ruleset": "<exact meta.ruleset>",
  "toolchain": "<approved toolchain digest>",
  "profile": "balanced",
  "policy": "builtin",
  "selection": "repository",
  "platform": "linux/arm64",
  "args": ["--consumer", "--action", "load"]
}
```

The scheduler hashes the entire spec. Use the same immutable file across processes. The image and CLI args determine actual behavior. Toolchain, policy, selection and platform labels are operator-supplied cache inputs. Check them against the image before approval. Use separate specifications for different actions.

**Provision and test egress controls externally.** The worker checks that Docker reports the network as internal and requires an explicit proxy URL without credentials. Attach a restricted proxy to that network and permit HTTPS only to reviewed provider hosts. Keep the host gateway and other tenants unreachable. An internal bridge alone cannot enforce the proxy policy. Restrict destinations and transfer quotas at the network boundary, deny private network and host access, and run the worker controller on a dedicated host without signing or publishing credentials. The scanner container receives no host mounts, socket or API tokens. The controller needs Docker access. Do not grant that access to the publisher.

```bash
# One bounded reconciliation pass. Omit --limit for the full curated set.
python3 -m rb_service.scheduler ../repobeagle/tools --db data/state.sqlite3 --spec data/spec.json --limit 20
python3 -m rb_service --db data/state.sqlite3 --spec data/spec.json scan --workers 2 --max-scans 10 --out data/raw
python3 -m rb_service --db data/state.sqlite3 status
```

Use a single scheduled discovery process per DB and separate scan workers. Full curated reconciliation can run daily. Optional Hub-wide discovery uses the separate `poll` command with the same global options and an initial ten-minute interval. With a page cap the next invocation resumes a partial crawl. A first full crawl can be large. Keep Hub-wide discovery off until budgets and lag monitoring are in place. Polling observes heads and can miss intermediate pushes. Inaccessibility holds publication. Investigate permanent failures in queue.failure before requeueing. Never use pilot `run` or `build-site` output as a signed site.

## Stage review and publication

```bash
python3 -m rb_service.stage --db data/state.sqlite3 --spec data/spec.json \
  --vault data/vault --out data/shadow
```

This reads a durable change cursor and renders affected history, status and search files. The first run synchronizes the whole catalog. A newer report for the same commit, changed specification or moved HEAD holds the current decision until review. Incomplete ALLOW reports cannot be staged as approved. Missing tools are displayed separately from the action outcome. Inspect the private scan, actual artifact coverage, privacy redaction, policy, action, report digest and provider before signing. To rehearse with an ephemeral local key, add `--attempt ID --digest SHA256 --raw data/raw --key PATH --public-key PATH` to that command. Local signatures omit public log upload and are tested with the supplied public key. They do not have the production workflow identity. Never substitute them for production signatures. Only an explicitly approved, current attempt may be staged. Use `--full` for a metadata rebuild. Restore the evidence objects separately if files are lost.

Keep one publisher per catalog. Immutable objects precede the manifest update. Retry after interruptions. Stable HTML aliases are separate writes, so deploy complete generations behind an atomic origin switch before serving real traffic. Preserve both the last verified generation and matching database backups. Test rollback to that generation before handover.

## Remaining production gates

- Approve the signing backend, constrain the identity and release compatible client verification before switching. Test failed promotion, trust rotation and restoration with the production-equivalent signer.
- Qualify network containment, platform and byte quotas on the actual worker hosts. Exercise timeouts, worker death and disk exhaustion. Set retention and deletion procedures for inaccessible models.
- Provision storage, CDN, timers, budget limits and alerts. Monitor oldest queued work, cursor progress, unavailable sources, incomplete results, signing failures and last successful publication.
- Compare staging for at least one production refresh cycle, reconcile every changed link and scan outcome, and test a final delta. Verify the public UI and search under load. Keep the pilot renderer and staging catalog private until reviewed.
- Obtain deployment approval. Disable the temporary weekly fallback and fence all other writers, then switch the origin. On failure restore the previous origin before re-enabling legacy jobs.

## Monitoring and operator recovery

Run the read-only health check with the same spec as the worker. Choose the age threshold to cover the configured discovery cadence plus processing time. A nonzero exit indicates missing or old discovery activity, stale queued work, expired leases or permanently failed jobs. The JSON also includes incomplete scan counts and unavailable sources. Track these separately from worker health. An operational service can still produce a partial assessment.

```bash
python3 -m rb_service.health --db data/state.sqlite3 --spec data/spec.json --max-age 900
python3 -m rb_service --db data/state.sqlite3 --spec data/spec.json retry "$REPO" "$SHA"
```

Retry only after investigating the failure. The command matches one failed, unleased job by canonical repository ID, full revision and specification. For GitHub use `owner@github.com/name`, for Hugging Face use `owner/name`, and for ModelScope use `owner@modelscope.ai/name` or `owner@modelscope.cn/name`.

### Suggested private pilot schedule

Use the host supervisor to run independent one-shot commands from the service checkout with absolute paths and non-overlapping locks. Run each role with the minimum required privileges. Do not copy approval keys into any timer environment.

| Role | Pilot cadence | Command and bounds |
| --- | --- | --- |
| Curated discovery | Every 10 minutes | `python3 -m rb_service.scheduler ../repobeagle/tools --db data/state.sqlite3 --spec data/spec.json --limit 20` |
| Scan controller | Every minute when idle | `python3 -m rb_service --db data/state.sqlite3 --spec data/spec.json scan --workers 2 --max-scans 10 --timeout 600 --out data/raw` |
| Staging metadata | Every two minutes | `python3 -m rb_service.stage --db data/state.sqlite3 --spec data/spec.json --vault data/vault --out data/shadow` |
| Monitoring | Every minute | Use the health command above and route failures to the operator |

At 1,071 entries, a rolling batch of 20 every ten minutes takes 54 successful batches, roughly nine hours per complete sweep. The ten-minute timer is not a ten-minute guarantee for every repository. Set per-provider budgets before increasing frequency. Hub-wide polling is separate. A staging metadata pass never signs new results. Human review remains mandatory for the temporary local signer.

### Local qualification record

An internal Docker network with a temporary proxy limited to GitHub served one pinned RepoBeagle self-scan on Linux arm64. The image revision was `1b2b556d234fa9f8214ebf0366e0f08a1668dc6d`. The open action returned BLOCK, with OSV and trust tools unavailable on this deliberately restricted network. The staging page showed both gaps. A second reconciliation queued no duplicate scan. Live revision lookups also succeeded for Hugging Face and both ModelScope hosts. Full scanner containment and throughput for those providers still require qualification.
