# Deployed Toolkit Endpoints & Resource Outputs (`ai-sdlc/terraform/outputs.tf`)

output "unified_mcp_middleware_url" {
  description = "HTTPS URL of the deployed Cloud Run Unified MCP Facade (`/mcp`)."
  value       = length(google_cloud_run_v2_service.unified_mcp_middleware) > 0 ? google_cloud_run_v2_service.unified_mcp_middleware[0].uri : ""
}

output "hitl_policy_gate_url" {
  description = "HTTPS URL of the deployed Externalized HITL Policy Gate."
  value       = length(google_cloud_run_v2_service.hitl_policy_gate) > 0 ? google_cloud_run_v2_service.hitl_policy_gate[0].uri : ""
}

output "mcp_toolbox_urls" {
  description = "Internal HTTPS URLs of the 3 isolated per-persona Cloud Run MCP Toolbox services."
  value       = { for k, v in google_cloud_run_v2_service.mcp_toolbox_persona : k => v.uri }
}

output "skills_gcs_bucket" {
  description = "Regional GCS bucket storing Cloud KMS P-256 signed skill ZIPs & catalog.json."
  value       = length(google_storage_bucket.skills_registry) > 0 ? google_storage_bucket.skills_registry[0].name : ""
}

output "spanner_instance_name" {
  value = length(google_spanner_instance.sdlc_graph) > 0 ? google_spanner_instance.sdlc_graph[0].name : ""
}

output "spanner_database_name" {
  value = length(google_spanner_database.sdlc_graph_db) > 0 ? google_spanner_database.sdlc_graph_db[0].name : ""
}

output "kms_skill_signing_key" {
  value = length(data.google_kms_crypto_key.skill_signing_key) > 0 ? data.google_kms_crypto_key.skill_signing_key[0].id : ""
}

output "model_armor_template_id" {
  value = length(google_model_armor_template.saif_4pt_guardrail) > 0 ? google_model_armor_template.saif_4pt_guardrail[0].id : ""
}
