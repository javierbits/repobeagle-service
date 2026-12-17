# Moving the public RepoBeagle index to the continuous service

Proposal for review · 17 December 2026

The first deliverable is fast, predictable CLI pull requests. The second is a public index that stays useful when discovery, scanning or publishing falls behind. Ship those independently. Keep the standalone CLI, including its local index command, usable offline where the inputs permit it.

## Baseline and ownership

The CLI baseline is c547d84. The service baseline is 93ede22. The observed index tip was c8ae177. Pin a fresh full SHA for every import. Later deployments may already have moved the branch.

| Responsibility | Today | Target |
| --- | --- | --- |
| Test scanner and index behavior | CLI CI, including a full live rehearsal | CLI CI with fixtures plus service contract tests |
| Discover new commits | Curated lists on CI runs and a separate Hub poller | Service scheduler with durable progress per source |
| Run scans | CLI workflow and service subprocesses | Isolated service workers running an approved CLI build |
| Store evidence | Git index branch and service output tree | Immutable report and signature objects, SQL catalog |
| Sign and publish | CLI index workflow | Separate trusted publisher with narrowly scoped identity |
| Serve visitors | GitHub Pages | Static pages and small JSON files via CDN, API only when needed |

The CLI workflow currently checks GitHub, Hugging Face and ModelScope. The service currently polls Hugging Face. Keep all three existing lists covered before retiring the legacy publisher. Start with the curated catalog. Expand open-ended discovery behind explicit budgets.

## PR 1 — bound CLI CI immediately

Repository: repobeagle. Files include .github/workflows/index.yml, tests/test_index.py, a dedicated smoke workflow if needed, and README.md.

- Move pull requests to a read-only smoke job. Use a separate concurrency group per PR and cancel superseded runs. Give it no production signing identity, deployment permissions, secrets or history branch checkout.
- Exercise local fixtures through the real index command. Include clean and flagged fixtures, reuse of an unchanged input, invalidation after edits, malformed input, generated report links and HTML escaping. Test signature verification and tamper rejection with an ephemeral test key or existing isolated test fixtures. Keep a trusted live signing check on the publisher.
- Remove full refreshes on ordinary pushes to main. Preserve the existing weekly and manual publisher on trusted main during migration, including signature verification and deployment. Allow a maintainer to dispatch a refresh after important rule releases. Avoid changing the workflow filename while its identity is trusted. Keep any required check names stable.
- Confirm a PR cannot reach the production job, manually verify publication from main, and compare the smoke run with the previous full job. Target under two minutes for the index smoke job with no live catalog dependency. Separate the existing architecture and coverage suites from this measurement.
- Roll back the trigger change independently if publication fails. No database or infrastructure dependency for this PR.

## PR 2 — establish the service contract

Repository: repobeagle-service. Start in rb_service/worker.py, db.py, poller.py and tests. Generate sanitized fixtures from the pinned CLI and test the actual subprocess boundary.

- Split scan status, advisory risk, coverage, action decision and publication status. A successful scan can legitimately report BLOCK or INSUFFICIENT. For consumer reports validate schema, requested action, source, pinned revision, artifact identity and outcome against exit codes 0 through 3. Treat absent, malformed or contradictory results as errors. Keep legacy advisory results display-only. Retain the tool and coverage gaps.
- Validate a provider-specific canonical repository ID and full revision before enqueue and again at ingest. Separate observed upstream HEAD, latest attempted revision and latest verified publication. An older worker finishing late must never replace a newer HEAD. A rollback to a previously seen SHA must be represented correctly.
- Include provider and host in every identifier. Distinguish GitHub, Hugging Face and both ModelScope hosts. Use a migration with backup, dry run and row counts. Assign existing service rows to Hugging Face only where provenance is established.
- Add a scan specification digest covering scanner build or image digest, ruleset digest, profile, toolchain, policy, selected files and relevant platform or loader inputs. Version strings alone can stay unchanged across builds. Deduplicate pending work by source, revision and specification. Keep every completed attempt immutable by execution ID and report digest.
- Add tests for exit 3, invalid output, wrong SHA, stale worker results, identical names across providers, policy changes, a rescan of the same revision and database migration. Prove older report bytes remain retrievable.

## PR 3 — import the existing catalog without rescanning

- Capture a read-only snapshot of the index branch, the three seed lists and the current public URL map. Inventory all report files, signature bundles, HTML routes and assets. Record counts and content digests. Check for orphans, collisions and old revisions in Git history if earlier versions have been overwritten. Record what can actually be recovered.
- Verify each original report and bundle using the existing trusted release policy. Keep the signed bytes unchanged. Cross-check filename, source metadata, commit and SHA. Quarantine ambiguous or unverifiable entries with reasons. Never silently assign a provider or re-sign historical bytes as a new assessment.
- Store private originals by digest, with separate immutable signature objects. Catalog their relationship, signing identity, verification time and trust policy. Only verified, public-safe artifacts may enter public storage. If redaction is needed, produce a separately signed public derivative with provenance.
- Preserve /results/<owner>/<name>@<sha>.json, its .sigstore.json companion, /repo/<owner>/<name>.html, /llms.txt and the public hostname. Freeze legacy report URLs to imported bytes. Use provider-qualified canonical routes for new records and explicit aliases for unambiguous old links. Surface ambiguous routes for manual resolution.
- Make import resumable and idempotent. Running twice must create no duplicate records or overwrite objects. Reconcile all input files as verified, quarantined or explicitly excluded. Test a restore into an empty database from backup and object manifests.

## PR 4 — reliable scheduling and bounded scanning

- Run discovery independently of the scan queue and site generation. Begin with a ten-minute poll and daily reconciliation of tracked repositories as pilot settings. Use a per-provider cursor, overlap and durable deduplication. Never advance the completed watermark until all pages back to the previous boundary have been consumed. Persist unfinished work on a page cap. Restart safely if pagination tokens expire.
- Resolve tracked GitHub and ModelScope HEADs as well as Hugging Face. Budget requests per host. Back off on rate limiting and transient failures. Distinguish deleted, inaccessible, unavailable and pending sources. Stop publishing new results for private targets. Handle removal requests and cache eviction separately from historical retention.
- Track observed HEADs honestly. Polling can miss intermediate pushes. Add event feeds or commit walks if a future product requires every commit. Measure discovery lag and oldest unprocessed item.
- Give jobs expiring leases, heartbeats, bounded retries with jitter and a review queue for persistent failures. Reject completion by a superseded lease. Ensure process restarts do not release another worker's active jobs. Prioritize changed tracked revisions and urgent safety updates over backfill.
- Run an approved, digest-pinned CLI in disposable workers. Bound time, CPU, memory, disk, requests and bytes. Use restricted fetching, no host Docker socket or signing credentials, and no execution of target code. Separate public acquisition from any future private targets. Keep weights in bounded temporary storage only when inspection requires it.
- Reevaluate stored facts when sufficient for a new policy or advisory. Rescan when required facts are absent, content changed or scanner changes invalidate old evidence. Record the reason. A matching commit alone cannot establish freshness.
- Test capped pagination with three pages, equal timestamps, a crash between pages, upstream changes during paging, retries, duplicate jobs, worker death, unavailable tools and an out-of-order completion.

## PR 5 — trusted incremental publication

- Separate scan workers from the publisher. Validate source identity, report structure, public disclosure rules, coverage and exact bytes before signing. Keep the signing key or workload identity out of scan processes. Verify signatures again before promotion. Reject stale or replayed publication updates.
- Decide the production signing identity before cutover. The CLI verifier in repobeagle/fetch.py currently recognizes specific RepoBeagle GitHub workflows. Prefer a dedicated protected publisher identity. Add narrowly scoped verifier support and release it before switching signers. Retain historical verification. Test wrong issuer, repository, workflow, ref, expired trust material and tampering. Never broaden trust to arbitrary pull requests. Document older client behavior.
- Upload verified immutable objects first. Atomically update published pointers only after all referenced objects are readable. Use a transactional outbox or equivalent retryable publication record. A failed publish keeps the previous verified result visible with explicit revision and freshness.
- Replace rb_service/site.py's full-history rewrite with changed pages, paginated history, small search shards and a versioned manifest. Cache immutable files long term and mutable pointers briefly. Keep the website usable without a database query on each page view. Schedule integrity audits independently of publication.
- Show observed HEAD, assessed revision, time, tool gaps, evidence scope and action-specific limitations. A new unscanned HEAD must say pending even when an older SHA was green. Compare revisions separately from changes caused by rules or scanners. Public evidence never authorizes local execution by itself.
- Test one changed model in a large seeded catalog. Verify the number of reports read and pages rewritten stays bounded. Simulate storage failure, stale CDN cache, interrupted promotion and failed signature verification.

## PR 6 — shadow operation and cutover

1. Use a staging hostname and independent storage. Run the new pipeline alongside the old one for at least one legacy refresh cycle. Compare matched revisions and scanner specifications, latency, coverage gaps, signing failures, broken links, queue backlog and cost per scan. Investigate every unexplained result difference.
2. Require complete import accounting, no broken historical links without an explicit resolution, no unverified public objects, successful restore and rollback drills, working alerts and sustainable queue processing. Publish a freshness target only after measuring it under load.
3. Disable the temporary weekly GitHub Actions schedule, block manual publication, drain the old writer, import and reconcile the final delta, record the last known-good site and switch traffic. Preserve the previous deployment and branch read-only for rollback. Keep one active production writer.
4. If trust, freshness or availability fails, pause promotion, restore the previous origin or manifest and show its timestamp. Keep collected jobs and evidence for replay. Re-enable the old publisher only after fencing the new one.
5. After a stable observation period retire production CI triggers, update CLI documentation and verification instructions, and retain an independently invocable recovery process.

## Operating choices and later work

Start with the existing SQLite database on persistent storage, one scheduler and bounded workers. Use SQLite's backup API and test restores. Move to PostgreSQL before multiple independent writers or when measured lock contention, recovery needs or availability justify it. Put immutable public files behind object storage and a CDN. Defer Redis, a separate queue broker and a public write API until there is evidence they are needed.

Track discovery age, queue age, success and retry rates, incomplete evidence, signature verification failures, publication lag, data transfer, object growth and cost by provider. Alert on stalled progress even when processes are alive. Keep logs free of sensitive report contents and credentials.

Later client work can add opt-in signed evidence lookup, local digest verification and advisory notifications. The CLI must remain useful without the service. Decide hosting budget, signing backend, retention period and the first public freshness objective before production cutover. None of those decisions blocks PR 1.
