-- Private historical preservation schema. This database is separate from the
-- public catalog projection. The public API account must have no privileges on
-- this schema. Raw reports, legacy CLI history, signatures, manifests and
-- attempts are stored only here; credentials and signing keys are excluded.

CREATE TABLE IF NOT EXISTS schema_migrations (
  version INT NOT NULL PRIMARY KEY,
  name VARCHAR(128) NOT NULL,
  applied_at VARCHAR(32) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS history_import_runs (
  run_id VARCHAR(128) NOT NULL PRIMARY KEY,
  manifest_digest CHAR(64) NOT NULL,
  source_set_digest CHAR(64) NOT NULL,
  created_at VARCHAR(32) NOT NULL,
  completed_at VARCHAR(32),
  status VARCHAR(16) NOT NULL,
  counts_json TEXT NOT NULL,
  capacity_json TEXT,
  freeze_json TEXT,
  error_text VARCHAR(255)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE INDEX idx_history_runs_manifest ON history_import_runs(manifest_digest);
CREATE INDEX idx_history_runs_status ON history_import_runs(status);

CREATE TABLE IF NOT EXISTS history_blobs (
  digest CHAR(64) NOT NULL PRIMARY KEY,
  size BIGINT NOT NULL,
  chunk_size INT NOT NULL,
  chunk_count INT NOT NULL,
  created_at VARCHAR(32) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS history_blob_chunks (
  digest CHAR(64) NOT NULL,
  chunk_index INT NOT NULL,
  size INT NOT NULL,
  sha256 CHAR(64) NOT NULL,
  data LONGBLOB NOT NULL,
  PRIMARY KEY (digest, chunk_index)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS history_sources (
  source_id VARCHAR(255) NOT NULL PRIMARY KEY,
  kind VARCHAR(32) NOT NULL,
  root_label VARCHAR(128) NOT NULL,
  relative_path VARCHAR(512) NOT NULL,
  source_commit VARCHAR(64),
  source_ref VARCHAR(128),
  size BIGINT NOT NULL,
  sha256 CHAR(64) NOT NULL,
  blob_digest CHAR(64),
  metadata_json TEXT,
  imported_at VARCHAR(32) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE INDEX idx_history_sources_kind ON history_sources(kind);
CREATE INDEX idx_history_sources_sha ON history_sources(sha256);
CREATE INDEX idx_history_sources_blob ON history_sources(blob_digest);

CREATE TABLE IF NOT EXISTS history_sqlite_snapshots (
  source_id VARCHAR(255) NOT NULL PRIMARY KEY,
  role VARCHAR(32) NOT NULL,
  relative_path VARCHAR(512) NOT NULL,
  sha256 CHAR(64) NOT NULL,
  size BIGINT NOT NULL,
  integrity VARCHAR(16) NOT NULL,
  tables_json MEDIUMTEXT NOT NULL,
  record_digest CHAR(64) NOT NULL,
  imported_at VARCHAR(32) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS history_attempts (
  attempt_key VARCHAR(255) NOT NULL PRIMARY KEY,
  source_id VARCHAR(255) NOT NULL,
  source_kind VARCHAR(32) NOT NULL,
  repo VARCHAR(320),
  host VARCHAR(64),
  revision VARCHAR(64),
  spec_id VARCHAR(128),
  action VARCHAR(64),
  outcome VARCHAR(32),
  verdict VARCHAR(32),
  status VARCHAR(32),
  exit_code INT,
  scanned_at VARCHAR(32),
  started_at VARCHAR(32),
  ended_at VARCHAR(32),
  original_attempt_id BIGINT,
  report_path VARCHAR(512),
  report_source_id VARCHAR(255),
  report_digest CHAR(64),
  raw_digest CHAR(64),
  complete TINYINT,
  tools_ok TINYINT,
  missing_json MEDIUMTEXT,
  counts_json MEDIUMTEXT,
  tool_inventory_json MEDIUMTEXT,
  spec_json MEDIUMTEXT,
  worker VARCHAR(128),
  lease_generation BIGINT,
  bytes BIGINT,
  metadata_json MEDIUMTEXT,
  record_digest CHAR(64) NOT NULL,
  imported_at VARCHAR(32) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE INDEX idx_history_attempts_repo ON history_attempts(repo, revision);
CREATE INDEX idx_history_attempts_report ON history_attempts(report_digest);
CREATE INDEX idx_history_attempts_status ON history_attempts(status);
CREATE INDEX idx_history_attempts_source ON history_attempts(source_id);

CREATE TABLE IF NOT EXISTS history_assessments (
  assessment_key VARCHAR(255) NOT NULL PRIMARY KEY,
  source_id VARCHAR(255) NOT NULL,
  source_kind VARCHAR(32) NOT NULL,
  repo VARCHAR(320),
  host VARCHAR(64),
  revision VARCHAR(64),
  report_digest CHAR(64),
  bundle_digest CHAR(64),
  public_digest CHAR(64),
  path VARCHAR(512),
  bundle_path VARCHAR(512),
  scanned VARCHAR(32),
  risk VARCHAR(32),
  action VARCHAR(64),
  outcome VARCHAR(32),
  complete TINYINT,
  missing_json MEDIUMTEXT,
  expiry VARCHAR(32),
  attempt_id BIGINT,
  quarantined TINYINT NOT NULL DEFAULT 0,
  record_digest CHAR(64) NOT NULL,
  metadata_json MEDIUMTEXT,
  imported_at VARCHAR(32) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE INDEX idx_history_assessments_repo ON history_assessments(repo, revision);
CREATE INDEX idx_history_assessments_report ON history_assessments(report_digest);
CREATE INDEX idx_history_assessments_source ON history_assessments(source_id);

CREATE TABLE IF NOT EXISTS history_specs (
  spec_id VARCHAR(128) NOT NULL PRIMARY KEY,
  canonical_json MEDIUMTEXT NOT NULL,
  action VARCHAR(64),
  tool_provenance MEDIUMTEXT,
  schema_version INT,
  approval VARCHAR(128),
  created_at VARCHAR(32),
  source_id VARCHAR(255),
  record_digest CHAR(64) NOT NULL,
  imported_at VARCHAR(32) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS history_withdrawals (
  withdrawal_key VARCHAR(255) NOT NULL PRIMARY KEY,
  source_id VARCHAR(255) NOT NULL,
  repo VARCHAR(320),
  revision VARCHAR(64),
  withdrawn_at VARCHAR(32),
  reason VARCHAR(255),
  kind VARCHAR(64) NOT NULL,
  metadata_json MEDIUMTEXT,
  record_digest CHAR(64) NOT NULL,
  imported_at VARCHAR(32) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE INDEX idx_history_withdrawals_repo ON history_withdrawals(repo);

CREATE TABLE IF NOT EXISTS history_manifests (
  manifest_key VARCHAR(255) NOT NULL PRIMARY KEY,
  manifest_digest CHAR(64) NOT NULL,
  kind VARCHAR(32) NOT NULL,
  source_id VARCHAR(255) NOT NULL,
  path VARCHAR(512),
  signer VARCHAR(512),
  issuer VARCHAR(512),
  trust_digest CHAR(64),
  verifier_version VARCHAR(128),
  accounting_json MEDIUMTEXT,
  record_digest CHAR(64) NOT NULL,
  imported_at VARCHAR(32) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE INDEX idx_history_manifests_digest ON history_manifests(manifest_digest);

CREATE TABLE IF NOT EXISTS history_signatures (
  signature_key VARCHAR(255) NOT NULL PRIMARY KEY,
  source_id VARCHAR(255) NOT NULL,
  repo VARCHAR(320),
  revision VARCHAR(64),
  report_digest CHAR(64),
  bundle_digest CHAR(64),
  path VARCHAR(512),
  bundle_path VARCHAR(512),
  signer VARCHAR(512),
  issuer VARCHAR(512),
  trust_digest CHAR(64),
  verified_at VARCHAR(32),
  metadata_json MEDIUMTEXT,
  record_digest CHAR(64) NOT NULL,
  imported_at VARCHAR(32) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE INDEX idx_history_signatures_report ON history_signatures(report_digest);
CREATE INDEX idx_history_signatures_bundle ON history_signatures(bundle_digest);

CREATE TABLE IF NOT EXISTS history_archive_verified (
  archive_key VARCHAR(255) NOT NULL PRIMARY KEY,
  source_id VARCHAR(255) NOT NULL,
  path VARCHAR(512) NOT NULL,
  repo VARCHAR(320),
  revision VARCHAR(64),
  report_digest CHAR(64),
  bundle_digest CHAR(64),
  trust_digest CHAR(64),
  verified_at VARCHAR(32),
  record_digest CHAR(64) NOT NULL,
  imported_at VARCHAR(32) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS history_legacy_commits (
  repo_id VARCHAR(128) NOT NULL,
  commit_sha VARCHAR(64) NOT NULL,
  parent_shas MEDIUMTEXT,
  tree_sha VARCHAR(64),
  author_name VARCHAR(255),
  author_email VARCHAR(255),
  authored_at VARCHAR(64),
  committer_name VARCHAR(255),
  committer_email VARCHAR(255),
  committed_at VARCHAR(64),
  message MEDIUMTEXT,
  raw_digest CHAR(64),
  raw_size BIGINT,
  entry_count INT NOT NULL DEFAULT 0,
  total_bytes BIGINT NOT NULL DEFAULT 0,
  record_digest CHAR(64) NOT NULL,
  imported_at VARCHAR(32) NOT NULL,
  PRIMARY KEY (repo_id, commit_sha)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS history_legacy_entries (
  repo_id VARCHAR(128) NOT NULL,
  commit_sha VARCHAR(64) NOT NULL,
  path_hash CHAR(64) NOT NULL,
  path VARCHAR(512) NOT NULL,
  mode VARCHAR(16),
  git_blob_sha VARCHAR(64),
  blob_digest CHAR(64),
  size BIGINT NOT NULL DEFAULT 0,
  record_digest CHAR(64) NOT NULL,
  imported_at VARCHAR(32) NOT NULL,
  PRIMARY KEY (repo_id, commit_sha, path_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE INDEX idx_history_legacy_entries_blob ON history_legacy_entries(blob_digest);
CREATE INDEX idx_history_legacy_entries_commit ON history_legacy_entries(commit_sha);

CREATE TABLE IF NOT EXISTS history_exclusions (
  exclusion_key VARCHAR(255) NOT NULL PRIMARY KEY,
  source_id VARCHAR(255),
  root_label VARCHAR(128),
  relative_path VARCHAR(512),
  commit_sha VARCHAR(64),
  reason VARCHAR(64) NOT NULL,
  size BIGINT,
  metadata_json MEDIUMTEXT,
  recorded_at VARCHAR(32) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS history_restores (
  restore_id VARCHAR(128) NOT NULL PRIMARY KEY,
  inventory_digest CHAR(64) NOT NULL,
  source_set_digest CHAR(64) NOT NULL,
  restored_at VARCHAR(32) NOT NULL,
  status VARCHAR(16) NOT NULL,
  files_verified INT NOT NULL,
  bytes_verified BIGINT NOT NULL,
  destination_hash CHAR(64) NOT NULL,
  details_json MEDIUMTEXT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE INDEX idx_history_restores_inventory ON history_restores(inventory_digest, status);
