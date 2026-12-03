-- =============================================================================
-- 03_fgac_roles_views.sql
-- Fine-Grained Access Control (FGAC) Database Roles & Caller-Scoped Views
-- =============================================================================

CREATE ROLE sdlc_readonly_role;
CREATE ROLE sdlc_curator_role;
CREATE ROLE sdlc_security_auditor_role;

CREATE VIEW SecurityComplianceImpactView SQL SECURITY DEFINER AS
SELECT
  f.finding_id,
  f.scanner,
  f.severity,
  f.saif_risk_id,
  f.triage_status,
  s.service_id,
  s.service_name,
  r.req_id,
  r.framework
FROM SecurityFindings f
LEFT JOIN FindingAffectsService fas ON f.finding_id = fas.finding_id
LEFT JOIN Services s ON fas.service_id = s.service_id
LEFT JOIN FindingViolatesReq fvr ON f.finding_id = fvr.finding_id
LEFT JOIN Requirements r ON fvr.req_id = r.req_id;

GRANT SELECT ON TABLE Owners, Services, Apis, Adrs, Requirements, Specs, DocumentChunks
  TO ROLE sdlc_readonly_role;
GRANT SELECT ON VIEW SecurityComplianceImpactView TO ROLE sdlc_security_auditor_role;
GRANT SELECT ON TABLE SecurityFindings, FindingAffectsService, FindingViolatesReq, Requirements
  TO ROLE sdlc_security_auditor_role;
GRANT SELECT, INSERT, UPDATE ON TABLE Adrs, Specs, AuditEvents TO ROLE sdlc_curator_role;
