-- =============================================================================
-- 05_multi_branch_git_tracking.sql
-- Additive Cloud Spanner Migration: Multi-Branch Git Tracking & Branch Isolation
-- Target: Cloud Spanner Enterprise Edition | Dialect: GOOGLE_STANDARD_SQL
-- 100% idempotent (`IF NOT EXISTS`) for safe repeated Cloud Build DDL runs.
-- =============================================================================

ALTER TABLE Specs ADD COLUMN IF NOT EXISTS repo STRING(256);
ALTER TABLE Specs ADD COLUMN IF NOT EXISTS branch STRING(128);
ALTER TABLE Specs ADD COLUMN IF NOT EXISTS commit_sha STRING(64);

ALTER TABLE DocumentChunks ADD COLUMN IF NOT EXISTS repo STRING(256);
ALTER TABLE DocumentChunks ADD COLUMN IF NOT EXISTS branch STRING(128);
ALTER TABLE DocumentChunks ADD COLUMN IF NOT EXISTS commit_sha STRING(64);

CREATE INDEX IF NOT EXISTS SpecsByRepoBranch ON Specs (repo, branch);
CREATE INDEX IF NOT EXISTS ChunksByRepoBranch ON DocumentChunks (repo, branch);
