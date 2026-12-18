# Bounded manifest comparison (PR B)

Separates observed repository edits from actual artifact changes **before**
anything enters the scan queue. Nothing in this path imports `db.State` or
calls `enqueue`.

## Contracts

- `rb_service/providers/base.py` — normalized `RepoRef` (provider, exact host,
  owner, name, optional provider-native ID, canonical key), per-pass `Budget`,
  `HttpTransport` and typed results (`HeadResult`, `ManifestResult`,
  `ChangePage`). Canonical keys preserve existing service encodings:
  Hugging Face `owner/name`, GitHub `owner@github.com/name`, ModelScope
  `owner@modelscope.ai/name` and `owner@modelscope.cn/name`. Same names or
  shared digests across providers never merge; case rules and renames are
  explicit (`RepoRef.identity_key`, `RepoRef.renamed`).
- `rb_service/providers/huggingface.py` — newest-first listing with explicit
  `sha`, `createdAt`, `lastModified`, `private`, `gated`, `disabled` fields;
  public eligibility re-queried before file listing; revision-pinned tree
  (`/tree/<full_sha>?recursive=true`) with LFS metadata. Missing visibility
  flags are `unknown`, never public.
- `rb_service/providers/github.py` — constrained `git ls-remote` HEAD lookup
  (no redirects, system/global config disabled, terminal prompt disabled) and
  commit-pinned tree API. Truncated trees walk required subtrees within the
  budget; submodules and symlinks are recorded, never followed; LFS pointers
  remain git object references (no body resolution).
- `rb_service/providers/modelscope.py` — `.ai` and `.cn` are separate hosts
  with separate API origins; HEAD via constrained git; pinned file listing via
  `Revision=<full_sha>&Recursive=true`; provider SHA-256 and LFS flags
  preserved. Unknown visibility is held.
- `rb_service/manifests.py` — immutable sidecar tables `manifests` and
  `manifest_items` (PK `manifest_id`, `path`). Path validation rejects absolute
  paths, traversal, NUL, backslash, control characters, over-long components,
  duplicates and NFC/casefold collisions. `tree_digest` is a SHA-256 over
  deterministic UTF-8 path-ordered records with a schema version. Complete and
  incomplete manifests are stored separately; identical content is idempotent
  and immutable. Provider names never become filesystem paths.
- `rb_service/compare.py` — sorted-merge diff and classification:
  `unavailable`/`unknown` (gaps, incomplete, identity mismatch),
  `baseline`, `code_or_loader_change`, `weight_change`, `metadata_change`,
  `docs_only`, `content_equivalent`. Renames require an unambiguous one-to-one
  content identity. Flags distinguish additions, removals, replacements,
  renames, shard membership, identity/size mismatch and incomplete trees.
  Incomplete current manifests never report removals. `docs_only` still
  requires a fresh revision-bound scan (risky instructions cannot be waived).
  `content_equivalent` only permits scoped reuse after a new revision binding.

## Transport controls

- Exact HTTPS origin, no credentials/port/fragment, path prefix enforced on
  every request and pagination link.
- Redirects rejected; 401/403/410/404 and 5xx classified distinctly; 429
  honours `Retry-After` seconds or HTTP-date; GitHub 403 rate-limit headers
  map to `rate_limited`.
- Response byte cap checked from `Content-Length` and while reading; total byte,
  page, request and deadline budgets enforced per pass.
- `ETag`/`Last-Modified` validators are cached per exact `(URL, key)`; a 304
  validates only that exact cached representation.
- No weight body requests: only provider metadata endpoints are constructed.
  `resolve_artifact` is unsupported by default.

## Dry-run pass

```bash
python3 -m rb_service.compare --db /private/manifests.sqlite3 \
  --candidates /private/candidates.txt --format markdown
python3 -m rb_service.compare --db /private/manifests.sqlite3 --repo owner/model
```

Defaults: 10 candidates per pass, 3 pages per candidate, 2 MiB per response,
10 MiB overall, 60 s pass deadline, sequential requests, provider cooldown
after a 429. It emits `jobs_enqueued: 0` and never opens the scan database.

### Measured live sample (17 December 2026, isolated DB)

Four public repositories, metadata only, 160,960 bytes total, 0 jobs enqueued:

| Repository | Items | Listed bytes | Fetched bytes | First pass | Second pass | Latency (first / second) |
| --- | ---: | ---: | ---: | --- | --- | ---: |
| `hf-internal-testing/tiny-random-bert` | 10 | 28,183,891 | 1,950 | baseline | content_equivalent | 656 / ~650 ms |
| `Qwen/Qwen3-0.6B-GGUF` | 5 | 639,466,546 | 929 | baseline | content_equivalent | 634 / ~630 ms |
| `javierbits@github.com/repobeagle` | 424 | 12,270,590 | 123,576 | baseline | content_equivalent | 2,625 / ~2,600 ms |
| `Qwen@modelscope.cn/Qwen3-0.6B-GGUF` | 6 | 639,466,919 | 34,505 | baseline | content_equivalent | 5,330 / ~5,200 ms |

Total wall time: 9.25 s first pass, 8.13 s second pass. Fetched bytes are
metadata only; listed bytes are never downloaded. Counts describe that sample
only.

## Limitations

- Git LFS pointers are references until an approved resolver exists; GitHub
  blob identity is a Git object ID, not a SHA-256 of downloaded bytes.
- ModelScope public visibility assumes the observed `Visibility == 5` enum;
  other values are held as unknown until documented.
- Manifests record provider metadata; they do not parse weights or judge
  safety. A `docs_only` change can still carry prompt injection or unsafe
  commands and must be scanned by the CLI.
- A bounded dry-run is a sample, not full Hub coverage.
