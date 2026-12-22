-- Public catalog projection schema. Private queue, leases, raw bytes and
-- signer material are deliberately absent from this database.

CREATE TABLE IF NOT EXISTS schema_migrations (
  version INT NOT NULL PRIMARY KEY,
  name VARCHAR(128) NOT NULL,
  applied_at VARCHAR(32) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS catalog_state (
  id TINYINT NOT NULL PRIMARY KEY,
  active_generation BIGINT NOT NULL,
  cache_epoch BIGINT NOT NULL,
  updated_at VARCHAR(32) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS catalog_generations (
  generation BIGINT NOT NULL PRIMARY KEY,
  status VARCHAR(16) NOT NULL,
  snapshot_digest CHAR(64) NOT NULL,
  source_snapshot_digest CHAR(64) NOT NULL,
  created_at VARCHAR(32) NOT NULL,
  activated_at VARCHAR(32),
  counts_json TEXT NOT NULL,
  manifest_digest CHAR(64)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS catalog_repositories (
  generation BIGINT NOT NULL,
  host VARCHAR(64) NOT NULL,
  repo_key VARCHAR(320) NOT NULL,
  provider VARCHAR(32) NOT NULL,
  owner VARCHAR(128) NOT NULL,
  name VARCHAR(128) NOT NULL,
  head_sha VARCHAR(64),
  observed_at VARCHAR(32),
  visibility VARCHAR(16) NOT NULL,
  availability VARCHAR(16) NOT NULL,
  status VARCHAR(32) NOT NULL,
  status_reason VARCHAR(64),
  freshness VARCHAR(32) NOT NULL,
  withdrawn TINYINT NOT NULL DEFAULT 0,
  withdrawn_reason VARCHAR(255),
  unavailable TINYINT NOT NULL DEFAULT 0,
  alias VARCHAR(320),
  history_total INT NOT NULL DEFAULT 0,
  has_other_revision TINYINT NOT NULL DEFAULT 0,
  chosen_revision VARCHAR(64),
  chosen_action VARCHAR(64),
  chosen_spec_digest CHAR(64),
  chosen_report_digest CHAR(64),
  chosen_bundle_digest CHAR(64),
  chosen_public_digest CHAR(64),
  chosen_evidence_path VARCHAR(512),
  chosen_bundle_path VARCHAR(512),
  chosen_scanned_at VARCHAR(32),
  chosen_expiry VARCHAR(32),
  chosen_risk VARCHAR(32),
  chosen_outcome VARCHAR(32),
  chosen_verdict VARCHAR(32),
  chosen_complete TINYINT NOT NULL DEFAULT 0,
  chosen_missing_json TEXT,
  chosen_public_json MEDIUMTEXT,
  page_path VARCHAR(512) NOT NULL,
  latest_path VARCHAR(512) NOT NULL,
  history_path VARCHAR(512),
  updated_at VARCHAR(32) NOT NULL,
  PRIMARY KEY (generation, host, repo_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE INDEX idx_catalog_repo_status ON catalog_repositories(generation, status);
CREATE INDEX idx_catalog_repo_prefix ON catalog_repositories(generation, repo_key);
CREATE INDEX idx_catalog_repo_alias ON catalog_repositories(generation, host, alias);

CREATE TABLE IF NOT EXISTS catalog_revisions (
  generation BIGINT NOT NULL,
  host VARCHAR(64) NOT NULL,
  repo_key VARCHAR(320) NOT NULL,
  revision VARCHAR(64) NOT NULL,
  observed_at VARCHAR(32),
  available TINYINT NOT NULL DEFAULT 1,
  PRIMARY KEY (generation, host, repo_key, revision)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS catalog_assessments (
  generation BIGINT NOT NULL,
  host VARCHAR(64) NOT NULL,
  repo_key VARCHAR(320) NOT NULL,
  revision VARCHAR(64) NOT NULL,
  action VARCHAR(64) NOT NULL,
  spec_digest CHAR(64) NOT NULL,
  report_digest CHAR(64) NOT NULL,
  bundle_digest CHAR(64) NOT NULL,
  public_digest CHAR(64) NOT NULL,
  risk VARCHAR(32),
  outcome VARCHAR(32),
  verdict VARCHAR(32),
  status VARCHAR(32) NOT NULL,
  scanned_at VARCHAR(32),
  expiry VARCHAR(32),
  complete TINYINT NOT NULL DEFAULT 0,
  missing_json TEXT NOT NULL,
  evidence_path VARCHAR(512) NOT NULL,
  bundle_path VARCHAR(512) NOT NULL,
  attempt_id BIGINT,
  public_json MEDIUMTEXT NOT NULL,
  approved TINYINT NOT NULL DEFAULT 1,
  selected TINYINT NOT NULL DEFAULT 0,
  PRIMARY KEY (generation, host, repo_key, revision, action, spec_digest, report_digest)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE INDEX idx_catalog_assessment_history
  ON catalog_assessments(generation, host, repo_key, scanned_at);

CREATE TABLE IF NOT EXISTS catalog_withdrawals (
  generation BIGINT NOT NULL,
  host VARCHAR(64) NOT NULL,
  repo_key VARCHAR(320) NOT NULL,
  withdrawn_at VARCHAR(32) NOT NULL,
  reason VARCHAR(255),
  PRIMARY KEY (generation, host, repo_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
