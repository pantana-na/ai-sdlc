-- =============================================================================
-- 01_sdlc_graph.sql
-- Industry-Agnostic Enterprise AI-SDLC Governing Knowledge Graph (`SdlcGraph`)
-- Target: Cloud Spanner Enterprise Edition | Dialect: GOOGLE_STANDARD_SQL
-- Default Region: Singapore (regional-asia-southeast1, parameterized via Terraform)
-- Enforces INV-01 through INV-09 (Zero hardcoded org/demo records in DDL)
-- =============================================================================

CREATE LOCALITY GROUP sdlc_cold_archive
OPTIONS (
  storage = 'ssd',
  ssd_to_hdd_spill_timespan = '30d'
);

-- 1. Core Node Tables (8 Industry-Agnostic SDLC Entity Tables)

CREATE TABLE Owners (
  owner_id STRING(64) NOT NULL,
  team_name STRING(256) NOT NULL,
  org_unit STRING(128) NOT NULL,
  slack_channel STRING(128) NOT NULL,
  email STRING(256) NOT NULL,
  oncall_pager STRING(256) NOT NULL,
  clearance_tier STRING(64) NOT NULL,
  escalation_lead STRING(256) NOT NULL,
  updated_at TIMESTAMP NOT NULL OPTIONS (allow_commit_timestamp=true),
) PRIMARY KEY (owner_id);

CREATE TABLE Services (
  service_id STRING(64) NOT NULL,
  service_name STRING(256) NOT NULL,
  tier STRING(32) NOT NULL,
  criticality STRING(32) NOT NULL,
  owner_id STRING(64) NOT NULL,
  sla_target_pct FLOAT64 NOT NULL,
  domain STRING(64) NOT NULL,
  lifecycle_status STRING(32) NOT NULL,
  description STRING(MAX) NOT NULL,
  search_tokens TOKENLIST AS (
    TOKENLIST_CONCAT([
      TOKENIZE_FULLTEXT(service_name, token_category => 'title'),
      TOKENIZE_FULLTEXT(description)
    ])
  ) STORED HIDDEN,
  updated_at TIMESTAMP NOT NULL OPTIONS (allow_commit_timestamp=true),
  CONSTRAINT fk_services_owner FOREIGN KEY (owner_id) REFERENCES Owners (owner_id),
) PRIMARY KEY (service_id);

CREATE TABLE Apis (
  api_id STRING(64) NOT NULL,
  service_id STRING(64) NOT NULL,
  http_method STRING(16) NOT NULL,
  http_path STRING(512) NOT NULL,
  api_version STRING(32) NOT NULL,
  lifecycle_status STRING(32) NOT NULL,
  criticality STRING(32) NOT NULL,
  is_public BOOL NOT NULL,
  latency_budget_ms INT64 NOT NULL,
  description STRING(MAX) NOT NULL,
  metadata JSON,
  search_tokens TOKENLIST AS (
    TOKENLIST_CONCAT([
      TOKENIZE_FULLTEXT(http_path, token_category => 'title'),
      TOKENIZE_FULLTEXT(description)
    ])
  ) STORED HIDDEN,
  updated_at TIMESTAMP NOT NULL OPTIONS (allow_commit_timestamp=true),
  CONSTRAINT fk_apis_service FOREIGN KEY (service_id) REFERENCES Services (service_id),
) PRIMARY KEY (api_id);

CREATE TABLE Adrs (
  adr_id STRING(64) NOT NULL,
  title STRING(512) NOT NULL,
  lifecycle_status STRING(32) NOT NULL,
  owner_id STRING(64) NOT NULL,
  decision_date DATE NOT NULL,
  summary STRING(MAX) NOT NULL,
  proposer_email STRING(256),
  idempotency_key STRING(128),
  updated_at TIMESTAMP NOT NULL OPTIONS (allow_commit_timestamp=true),
  CONSTRAINT fk_adrs_owner FOREIGN KEY (owner_id) REFERENCES Owners (owner_id),
) PRIMARY KEY (adr_id);

CREATE TABLE Requirements (
  req_id STRING(64) NOT NULL,
  framework STRING(128) NOT NULL,
  policy_source STRING(64) NOT NULL,
  title STRING(512) NOT NULL,
  severity STRING(32) NOT NULL,
  owner_id STRING(64),
  description STRING(MAX) NOT NULL,
  content_sha256 STRING(64) NOT NULL,
  search_tokens TOKENLIST AS (
    TOKENLIST_CONCAT([
      TOKENIZE_FULLTEXT(title, token_category => 'title'),
      TOKENIZE_FULLTEXT(description)
    ])
  ) STORED HIDDEN,
  updated_at TIMESTAMP NOT NULL OPTIONS (allow_commit_timestamp=true),
) PRIMARY KEY (req_id);

CREATE TABLE Specs (
  spec_id STRING(128) NOT NULL,
  spec_kind STRING(32) NOT NULL,
  workload_type STRING(32) NOT NULL,
  title STRING(512) NOT NULL,
  lifecycle_status STRING(32) NOT NULL,
  source_path STRING(512) NOT NULL,
  owner_id STRING(64),
  content_sha256 STRING(64) NOT NULL,
  updated_at TIMESTAMP NOT NULL OPTIONS (allow_commit_timestamp=true),
) PRIMARY KEY (spec_id);

CREATE TABLE SecurityFindings (
  finding_id STRING(128) NOT NULL,
  scanner STRING(64) NOT NULL,
  severity STRING(32) NOT NULL,
  cwe_id STRING(32),
  saif_risk_id STRING(16),
  triage_status STRING(32) NOT NULL,
  affected_file STRING(512) NOT NULL,
  summary STRING(MAX) NOT NULL,
  updated_at TIMESTAMP NOT NULL OPTIONS (allow_commit_timestamp=true),
) PRIMARY KEY (finding_id);

CREATE TABLE DocumentChunks (
  chunk_id STRING(128) NOT NULL,
  source_path STRING(512) NOT NULL,
  doc_kind STRING(64) NOT NULL,
  section_heading STRING(512) NOT NULL,
  chunk_text STRING(MAX) NOT NULL,
  content_sha256 STRING(64) NOT NULL,
  embedding ARRAY<FLOAT32>(vector_length=>768),
  search_tokens TOKENLIST AS (
    TOKENLIST_CONCAT([
      TOKENIZE_FULLTEXT(section_heading, token_category => 'title'),
      TOKENIZE_FULLTEXT(chunk_text)
    ])
  ) STORED HIDDEN,
  updated_at TIMESTAMP NOT NULL OPTIONS (allow_commit_timestamp=true),
) PRIMARY KEY (chunk_id),
  OPTIONS (locality_group = 'sdlc_cold_archive');

CREATE TABLE AuditEvents (
  event_id STRING(128) NOT NULL,
  created_at TIMESTAMP NOT NULL OPTIONS (allow_commit_timestamp=true),
  actor_email STRING(256) NOT NULL,
  action_type STRING(64) NOT NULL,
  target_id STRING(128) NOT NULL,
  idempotency_key STRING(128),
  details JSON,
) PRIMARY KEY (event_id),
  ROW DELETION POLICY (OLDER_THAN(created_at, INTERVAL 90 DAY));

-- 2. Edge Tables (INV-06: Standalone dual-FK tables for self-referential edges)

CREATE TABLE ServiceCallsApi (
  service_id STRING(64) NOT NULL,
  api_id STRING(64) NOT NULL,
  call_mode STRING(32) NOT NULL,
  criticality STRING(32) NOT NULL,
  CONSTRAINT fk_sca_service FOREIGN KEY (service_id) REFERENCES Services (service_id),
  CONSTRAINT fk_sca_api FOREIGN KEY (api_id) REFERENCES Apis (api_id),
) PRIMARY KEY (service_id, api_id);

CREATE TABLE ServiceDependsOnService (
  source_service_id STRING(64) NOT NULL,
  target_service_id STRING(64) NOT NULL,
  dependency_type STRING(32) NOT NULL,
  CONSTRAINT fk_sds_src FOREIGN KEY (source_service_id) REFERENCES Services (service_id),
  CONSTRAINT fk_sds_dst FOREIGN KEY (target_service_id) REFERENCES Services (service_id),
) PRIMARY KEY (source_service_id, target_service_id);

CREATE TABLE AdrGovernsApi (
  adr_id STRING(64) NOT NULL,
  api_id STRING(64) NOT NULL,
  CONSTRAINT fk_aga_adr FOREIGN KEY (adr_id) REFERENCES Adrs (adr_id),
  CONSTRAINT fk_aga_api FOREIGN KEY (api_id) REFERENCES Apis (api_id),
) PRIMARY KEY (adr_id, api_id);

CREATE TABLE AdrSupersedesAdr (
  newer_adr_id STRING(64) NOT NULL,
  older_adr_id STRING(64) NOT NULL,
  CONSTRAINT fk_asa_new FOREIGN KEY (newer_adr_id) REFERENCES Adrs (adr_id),
  CONSTRAINT fk_asa_old FOREIGN KEY (older_adr_id) REFERENCES Adrs (adr_id),
) PRIMARY KEY (newer_adr_id, older_adr_id);

CREATE TABLE ReqAppliesToService (
  req_id STRING(64) NOT NULL,
  service_id STRING(64) NOT NULL,
  CONSTRAINT fk_rats_req FOREIGN KEY (req_id) REFERENCES Requirements (req_id),
  CONSTRAINT fk_rats_svc FOREIGN KEY (service_id) REFERENCES Services (service_id),
) PRIMARY KEY (req_id, service_id);

CREATE TABLE ReqAppliesToApi (
  req_id STRING(64) NOT NULL,
  api_id STRING(64) NOT NULL,
  CONSTRAINT fk_rata_req FOREIGN KEY (req_id) REFERENCES Requirements (req_id),
  CONSTRAINT fk_rata_api FOREIGN KEY (api_id) REFERENCES Apis (api_id),
) PRIMARY KEY (req_id, api_id);

CREATE TABLE SpecDefinesService (
  spec_id STRING(128) NOT NULL,
  service_id STRING(64) NOT NULL,
  CONSTRAINT fk_spec_def_spec FOREIGN KEY (spec_id) REFERENCES Specs (spec_id),
  CONSTRAINT fk_spec_def_svc FOREIGN KEY (service_id) REFERENCES Services (service_id),
) PRIMARY KEY (spec_id, service_id);

CREATE TABLE FindingAffectsService (
  finding_id STRING(128) NOT NULL,
  service_id STRING(64) NOT NULL,
  CONSTRAINT fk_fas_finding FOREIGN KEY (finding_id) REFERENCES SecurityFindings (finding_id),
  CONSTRAINT fk_fas_svc FOREIGN KEY (service_id) REFERENCES Services (service_id),
) PRIMARY KEY (finding_id, service_id);

CREATE TABLE FindingViolatesReq (
  finding_id STRING(128) NOT NULL,
  req_id STRING(64) NOT NULL,
  CONSTRAINT fk_fvr_finding FOREIGN KEY (finding_id) REFERENCES SecurityFindings (finding_id),
  CONSTRAINT fk_fvr_req FOREIGN KEY (req_id) REFERENCES Requirements (req_id),
) PRIMARY KEY (finding_id, req_id);

CREATE TABLE ChunkEntityMentions (
  chunk_id STRING(128) NOT NULL,
  entity_type STRING(32) NOT NULL,
  entity_id STRING(128) NOT NULL,
  confidence FLOAT64 NOT NULL,
  CONSTRAINT fk_cem_chunk FOREIGN KEY (chunk_id) REFERENCES DocumentChunks (chunk_id),
) PRIMARY KEY (chunk_id, entity_type, entity_id);

-- 3. Bridge Views (INV-05: Explicit SQL SECURITY INVOKER + Strict Name Resolution + PK Uniqueness)

CREATE OR REPLACE VIEW ChunkCitesApiView SQL SECURITY INVOKER AS
SELECT cem.chunk_id, cem.entity_type, cem.entity_id AS api_id, cem.confidence
FROM ChunkEntityMentions AS cem WHERE cem.entity_type = 'API';

CREATE OR REPLACE VIEW ChunkCitesServiceView SQL SECURITY INVOKER AS
SELECT cem.chunk_id, cem.entity_type, cem.entity_id AS service_id, cem.confidence
FROM ChunkEntityMentions AS cem WHERE cem.entity_type = 'SERVICE';

CREATE OR REPLACE VIEW ChunkCitesReqView SQL SECURITY INVOKER AS
SELECT cem.chunk_id, cem.entity_type, cem.entity_id AS req_id, cem.confidence
FROM ChunkEntityMentions AS cem WHERE cem.entity_type = 'REQ';

CREATE OR REPLACE VIEW ChunkCitesSpecView SQL SECURITY INVOKER AS
SELECT cem.chunk_id, cem.entity_type, cem.entity_id AS spec_id, cem.confidence
FROM ChunkEntityMentions AS cem WHERE cem.entity_type = 'SPEC';

-- 4. Unified Property Graph Definition (INV-02, INV-03, INV-04)

CREATE PROPERTY GRAPH SdlcGraph
  NODE TABLES (
    Owners KEY (owner_id) LABEL Owner,
    Services KEY (service_id) LABEL Service,
    Apis KEY (api_id) LABEL Api,
    Adrs KEY (adr_id) LABEL Adr,
    Requirements KEY (req_id) LABEL Requirement,
    Specs KEY (spec_id) LABEL Spec,
    SecurityFindings KEY (finding_id) LABEL SecurityFinding,
    DocumentChunks KEY (chunk_id) LABEL DocumentChunk
  )
  EDGE TABLES (
    Services AS OwnsService
      KEY (service_id)
      SOURCE KEY (owner_id) REFERENCES Owners (owner_id)
      DESTINATION KEY (service_id) REFERENCES Services (service_id)
      LABEL OWNS_SERVICE,
    Apis AS ExposesApi
      KEY (api_id)
      SOURCE KEY (service_id) REFERENCES Services (service_id)
      DESTINATION KEY (api_id) REFERENCES Apis (api_id)
      LABEL EXPOSES,
    ServiceCallsApi
      KEY (service_id, api_id)
      SOURCE KEY (service_id) REFERENCES Services (service_id)
      DESTINATION KEY (api_id) REFERENCES Apis (api_id)
      LABEL CALLS_API,
    ServiceDependsOnService
      KEY (source_service_id, target_service_id)
      SOURCE KEY (source_service_id) REFERENCES Services (service_id)
      DESTINATION KEY (target_service_id) REFERENCES Services (service_id)
      LABEL DEPENDS_ON,
    AdrGovernsApi
      KEY (adr_id, api_id)
      SOURCE KEY (adr_id) REFERENCES Adrs (adr_id)
      DESTINATION KEY (api_id) REFERENCES Apis (api_id)
      LABEL GOVERNS_API,
    AdrSupersedesAdr
      KEY (newer_adr_id, older_adr_id)
      SOURCE KEY (newer_adr_id) REFERENCES Adrs (adr_id)
      DESTINATION KEY (older_adr_id) REFERENCES Adrs (adr_id)
      LABEL SUPERSEDES,
    ReqAppliesToService
      KEY (req_id, service_id)
      SOURCE KEY (req_id) REFERENCES Requirements (req_id)
      DESTINATION KEY (service_id) REFERENCES Services (service_id)
      LABEL APPLIES_TO_SERVICE,
    ReqAppliesToApi
      KEY (req_id, api_id)
      SOURCE KEY (req_id) REFERENCES Requirements (req_id)
      DESTINATION KEY (api_id) REFERENCES Apis (api_id)
      LABEL APPLIES_TO_API,
    SpecDefinesService
      KEY (spec_id, service_id)
      SOURCE KEY (spec_id) REFERENCES Specs (spec_id)
      DESTINATION KEY (service_id) REFERENCES Services (service_id)
      LABEL DEFINES_SERVICE,
    FindingAffectsService
      KEY (finding_id, service_id)
      SOURCE KEY (finding_id) REFERENCES SecurityFindings (finding_id)
      DESTINATION KEY (service_id) REFERENCES Services (service_id)
      LABEL AFFECTS_SERVICE,
    FindingViolatesReq
      KEY (finding_id, req_id)
      SOURCE KEY (finding_id) REFERENCES SecurityFindings (finding_id)
      DESTINATION KEY (req_id) REFERENCES Requirements (req_id)
      LABEL VIOLATES_REQ,
    ChunkCitesApiView
      KEY (chunk_id, entity_type, api_id)
      SOURCE KEY (chunk_id) REFERENCES DocumentChunks (chunk_id)
      DESTINATION KEY (api_id) REFERENCES Apis (api_id)
      LABEL CITES_API,
    ChunkCitesServiceView
      KEY (chunk_id, entity_type, service_id)
      SOURCE KEY (chunk_id) REFERENCES DocumentChunks (chunk_id)
      DESTINATION KEY (service_id) REFERENCES Services (service_id)
      LABEL CITES_SERVICE,
    ChunkCitesReqView
      KEY (chunk_id, entity_type, req_id)
      SOURCE KEY (chunk_id) REFERENCES DocumentChunks (chunk_id)
      DESTINATION KEY (req_id) REFERENCES Requirements (req_id)
      LABEL CITES_REQ,
    ChunkCitesSpecView
      KEY (chunk_id, entity_type, spec_id)
      SOURCE KEY (chunk_id) REFERENCES DocumentChunks (chunk_id)
      DESTINATION KEY (spec_id) REFERENCES Specs (spec_id)
      LABEL CITES_SPEC
  );
