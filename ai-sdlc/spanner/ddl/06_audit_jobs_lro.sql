-- =============================================================================
-- 06_audit_jobs_lro.sql
-- Additive Idempotent DDL Migration: Async Long-Running Operations (`AuditJobs`)
--
-- Backs non-blocking CodeMender SAST scans (`run_codemender_audit` mode="async")
-- and autonomous PR tasks (`run_autonomous_pr_task`) polled via
-- `get_audit_job_status(job_id)` so MCP calls return in < 2s and never hit the
-- 180s IDE MCP timeout.
-- =============================================================================

CREATE TABLE IF NOT EXISTS AuditJobs (
  job_id STRING(128) NOT NULL,
  job_type STRING(64) NOT NULL,
  repo STRING(256),
  commit_sha STRING(64),
  status STRING(32) NOT NULL,
  stage STRING(64) NOT NULL,
  prompt STRING(MAX),
  min_severity STRING(16),
  started_at TIMESTAMP NOT NULL OPTIONS (allow_commit_timestamp=true),
  updated_at TIMESTAMP NOT NULL OPTIONS (allow_commit_timestamp=true),
  result_summary JSON,
  error STRING(MAX),
) PRIMARY KEY (job_id),
  ROW DELETION POLICY (OLDER_THAN(started_at, INTERVAL 30 DAY));

CREATE INDEX IF NOT EXISTS AuditJobsByStatusUpdated
  ON AuditJobs(status, updated_at DESC);
