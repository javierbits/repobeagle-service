-- Bounded public pipeline snapshot and idempotent import tracking.

CREATE TABLE IF NOT EXISTS catalog_pipeline (
  generation BIGINT NOT NULL PRIMARY KEY,
  as_of VARCHAR(32),
  digest CHAR(64) NOT NULL,
  snapshot_json MEDIUMTEXT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS catalog_imports (
  snapshot_digest CHAR(64) NOT NULL PRIMARY KEY,
  generation BIGINT NOT NULL,
  status VARCHAR(16) NOT NULL,
  started_at VARCHAR(32) NOT NULL,
  completed_at VARCHAR(32),
  counts_json TEXT,
  error_text VARCHAR(255)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE INDEX idx_catalog_generations_status ON catalog_generations(status);
CREATE INDEX idx_catalog_imports_generation ON catalog_imports(generation);
