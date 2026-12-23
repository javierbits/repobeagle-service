# Worker isolation, leases, validation and coverage (PR E)

## Containment

- `rb_service/isolation.py` validates a digest-pinned image, a dedicated
  internal `rb-restricted-*` network, an explicit credential-free proxy on the
  supported relay port (3128), the profile, an explicit consumer action, and a
  complete versioned scan specification (`validate_spec` accepts the
  unversioned v1 compatibility document or `schema_version: 2`, rejects other
  versions and rejects a declared `action` that disagrees with the executable
  consumer action).
- Before running, it inspects the local image platform (`docker image inspect`)
  and refuses a mismatch with the spec's `platform`.
- The worker container keeps the existing bounds: one job, 180 s default
  timeout, 2 CPUs, 2 GiB memory, 128 PIDs, 1 GiB tmpfs, read-only root,
  numeric UID 10001, all capabilities dropped, no-new-privileges, no host
  mounts/socket, no GPU, `--pull=never`, `--log-driver=none`, plus
  `--ulimit nofile=256:256`.
- Each job has a unique `rb-job-<uuid>` name and labels
  `repobeagle.job=<name>`, `repobeagle.managed=pilot`.
- Provider tokens are never placed in argv or logs. All Hub API callers read
  the Hugging Face token from `RB_HF_TOKEN_FILE` (default
  `~/.cache/huggingface/token`), falling back to `HF_TOKEN` or
  `HUGGING_FACE_HUB_TOKEN` when no token file is configured. Discovery,
  curated reconciliation, admission resolution and worker jobs therefore send
  authenticated Hub requests. The worker also reads optional ModelScope/GitHub
  tokens from `RB_MODELSCOPE_TOKEN_FILE`/`RB_GITHUB_TOKEN_FILE`, writes a
  mode-0600 temporary env file, passes it with Docker `--env-file`, and
  removes it after the job. This avoids unauthenticated Hub rate limits without
  exposing tokens in process listings or reports.
- `bounded_run` uses a new process session, reads stdout non-blocking only up
  to 32 MiB + 1, and kills the process group on cap or timeout. A timeout or
  oversized output triggers `docker kill <unique-name>`; `--rm` removes the
  container. A timed-out shell cannot leave an unowned Docker process.
 - `rb_service.isolation.relay_for()` manages a unique relay container name per
   scan job (`rb-pilot-relay-<pid>-<random>`) with a `--network-alias` matching
   the spec proxy host and cleanup in `finally`. Both `ops/scan.sh` and the
   split-role worker use the same Python path, so the worker no longer bypasses
   relay setup/cleanup. The relay still cannot inspect TLS contents; full
   egress qualification remains required before raising concurrency.
  Relay containers use an explicit lifecycle (no `--rm`): cleanup always
  attempts forced removal, accepts only complete missing-container/object
  diagnostics naming the requested reference as absence (rejecting empty,
  unrelated, mixed, nonempty-stdout or reference-case-mismatched output), and
  preserves daemon/socket/context or ambiguous cleanup failures alongside
  startup errors. Curated provider lookups validate
  visibility field types, classify authoritative 404/gated/private visibility
  separately from malformed Hub payloads and transient transport errors, and
  preserve existing visibility on malformed responses.
- The service host's 32 GiB free-space floor and 2 GiB pilot data threshold are
  unchanged.

## Leases and attempts

- `claim` increments `lease_generation` and returns an unguessable lease token
  plus generation.
- `heartbeat`, `retry`, `finish` and `record_scan` are conditional on the exact
  lease and generation. A stale worker cannot extend, delete or complete
  another controller's job.
- A late result after lease loss is stored as an audit attempt with
  `status='lease_lost'`; it is excluded from `latest_scan`, publisher selection
  and eligibility, so it cannot move the serving pointer.
- Failed attempts record retry class and bounded backoff. Valid scanner
  outcomes (exit 0–3 = ALLOW/REVIEW/BLOCK/INSUFFICIENT) are completed work and
  are never retried merely because the process exited nonzero.

## Result validation and coverage

- Reports are read with a 32 MiB hard cap before parsing; malformed JSON,
  wrong target/SHA/action/outcome/digest and contradictory consumer decisions
  are rejected.
- Tool states are explicit: `applicable`, `successful`, `failed`, `disabled`,
  `unavailable`, `budget_limited`, `not_applicable`. Legacy `ok` maps to
  successful/failed; `status=skipped` without an explicit
  `applicable: false`/`not_applicable` state is treated as a gap, not clean.
- `coverage_summary` keeps report completeness, tool/check coverage, risk
  color and action outcome separate. A fresh partial REVIEW and a fully
  covered BLOCK are both representable. A missing required check or tool gap
  can never produce a public ALLOW; a verified partial BLOCK remains valuable.
- `classify_failure` separates retryable infrastructure/timeout/scanner
  failures from non-retryable validation/containment failures. Deterministic
  failures move to a visible failed state on the first attempt.
- `State.should_enqueue` adds a bounded repair path: a complete eligible attempt
  stops work, one partial attempt may be repaired, and repeated partial
  attempts stop (default max 2) instead of spinning.

## Observed OSV and trust gaps (sanitized)

Read-only inspection of the three pilot attempts on the service host (17 December 2026)
shows all three had `complete=0`, `tools_ok=0`:

| Target | Verdict/outcome | Missing/partial tools |
| --- | --- | --- |
| `javierbits@github.com/repobeagle` | RED / BLOCK | `osv-scanner` ok=false; `trust` ok=false |
| `0xbyt4/LFM3-1.7B-Apple5-GGUF` | YELLOW / REVIEW | `osv-scanner` ok=false; bandit/guarddog explicitly skipped (no applicable files) |
| `Qwen@modelscope.ai/Qwen3-0.6B-GGUF` | YELLOW / REVIEW | `osv-scanner` ok=false; bandit/guarddog explicitly skipped (no applicable files) |

The failing `osv-scanner`/`trust` entries contained only `ok:false`,
`findings` and `seconds` — no `reason`, `status` or `version` — so the exact
cause (missing binary, missing dataset, egress denial or intentional skip)
cannot be established from the report alone. The restricted relay cannot
attest encrypted content; OSV and GitHub trust lookups were expected to be
unavailable on that network. `trust` is absent from the Hugging Face and
ModelScope safety tool maps, which is expected for non-GitHub targets.

### Resolution plan (not changing tool labels to make dashboards green)

1. Prefer a separately refreshed, verified, dated **offline advisory snapshot**
   mounted read-only for OSV. Track provenance and expiry in the scan spec
   (`intelligence.osv_snapshot`), which is included in the v2 spec fingerprint.
   If remote lookup is unavoidable, use a constrained broker with privacy
   review for minimum public identifiers only; never send private code or raw
   reports externally.
2. Fetch GitHub trust metadata only for applicable GitHub targets through the
   provider boundary. Bind canonical identity, observed SHA, source, time and
   expiry in the spec (`trust`), included in the v2 fingerprint. Tokens stay in
   the broker. Trust signals are contextual and cannot override direct harm.
3. Align the CLI tool-state vocabulary (`completed`, `unavailable`, `timed_out`,
   `failed`, `skipped`, `partial`) and versions with the service taxonomy
   (`successful`, `failed`, `disabled`, `unavailable`, `budget_limited`,
   `not_applicable`), including failure reasons; do not map skipped to clean.
4. After CLI changes, rerun a controlled sample for all three providers
   including `load` and `open` actions; compare old/new gaps, false positives
   and decisions explicitly.
5. For CLI #207, maintain a labeled benign/positive regression corpus per rule
   and action and release a new ruleset ID for severity changes. Never grant
   blanket exceptions for security fixtures.

## Rollback

Revert the module changes; schema is unchanged in this milestone. Any failed
containment probe should pause admission (`scan_enabled=false`) immediately.
