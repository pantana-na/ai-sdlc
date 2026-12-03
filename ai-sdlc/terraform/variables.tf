# Centralized Variables rendered deterministically by `scripts/render_env_config.py`

variable "environment" { type = string }
variable "deployment_id" { type = string }
variable "project_id" { type = string }
variable "toolkit_profile" {
  type    = string
  default = "standard"
  validation {
    condition     = contains(["lite", "standard", "sovereign"], var.toolkit_profile)
    error_message = "toolkit_profile must be lite, standard, or sovereign."
  }
}
variable "org_name" { type = string }
variable "gcp_region" {
  type    = string
  default = "asia-southeast1"
}
variable "ai_region" {
  type    = string
  default = "asia-southeast1"
}
variable "model_location" {
  type    = string
  default = "global"
}
variable "registry_skills_location" {
  type    = string
  default = "global"
}
variable "artifact_registry_repo" { type = string }

variable "spanner_instance_name" { type = string }
variable "spanner_database_name" { type = string }
variable "spanner_processing_units" { type = number }
variable "spanner_edition" {
  type    = string
  default = "ENTERPRISE"
}
variable "spanner_ssd_to_hdd_spill_days" { type = number }
variable "spanner_audit_ttl_days" { type = number }

variable "cloud_run_cpu" { type = number }
variable "cloud_run_memory" { type = string }
variable "cloud_run_min_instances" { type = number }
variable "cloud_run_max_instances" { type = number }
variable "middleware_service_name" { type = string }
variable "hitl_service_name" { type = string }
variable "middleware_cache_ttl_sec" { type = number }
variable "require_kms_signature" {
  type    = bool
  default = true
}

variable "ingress_pattern" {
  type    = string
  default = "1B"
  validation {
    condition     = contains(["1A", "1B", "2"], var.ingress_pattern)
    error_message = "Zero-Trust Rule 10: ingress_pattern must be 1A, 1B, or 2 (Pattern 3 forbidden)."
  }
}
variable "enable_tier1_alb_cloud_armor" {
  type    = bool
  default = false
}
variable "enable_vpc_sc" {
  type    = bool
  default = false
}
variable "enable_cmek" {
  type    = bool
  default = false
}
variable "enable_sandbox_zero_egress" {
  type    = bool
  default = false
}
variable "enable_semantic_governance" {
  type    = bool
  default = false
}
variable "enable_gke_sandbox_escape_hatch" {
  type    = bool
  default = false
}
variable "enable_agent_autonomous_coder" {
  type    = bool
  default = true
}
variable "enable_agent_codemender" {
  type    = bool
  default = true
}
variable "enable_spanner_dual_path_write" {
  type    = bool
  default = true
}

variable "iap_allowed_principals" {
  type = list(string)
  validation {
    condition = alltrue([
      for p in var.iap_allowed_principals :
      !contains(["allusers", "allauthenticatedusers"], lower(p))
    ])
    error_message = "Rule 10 violation: allUsers and allAuthenticatedUsers are strictly forbidden."
  }
}

variable "scm_provider" { type = string }
variable "scm_connection_name" { type = string }
variable "labels" { type = map(string) }
variable "monthly_budget_usd" { type = number }
variable "alert_notification_channel" {
  type    = string
  default = ""
}
variable "region_cfe_pct" {
  type    = number
  default = 58
}

variable "middleware_image_digest" {
  type        = string
  description = "Immutable SHA-256 image digest produced by Cloud Build (SLSA L3)."
  default     = "asia-southeast1-docker.pkg.dev/PROJECT/ai-sdlc-toolkit/middleware@sha256:placeholder"
}
variable "hitl_image_digest" {
  type    = string
  default = "asia-southeast1-docker.pkg.dev/PROJECT/ai-sdlc-toolkit/hitl-gate@sha256:placeholder"
}
variable "mcp_toolbox_image_digest" {
  type        = string
  description = "Immutable SHA-256 pinned googleapis/genai-toolbox image (never :latest)."
  default     = "us-central1-docker.pkg.dev/database-toolbox/toolbox/toolbox@sha256:placeholder"
}
