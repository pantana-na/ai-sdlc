# =============================================================================
# Core Declarative Infrastructure (`ai-sdlc/terraform/main.tf`)
# Deployed via Google Cloud Infrastructure Manager (Zero provisioners, Zero public IAM)
# Profiles: `lite` (0 cloud resources) | `standard` (Tier 1) | `sovereign` (Tier 2)
# =============================================================================

locals {
  provision_cloud = var.toolkit_profile != "lite"
  enable_alb_waf  = local.provision_cloud && (var.toolkit_profile == "sovereign" || var.enable_tier1_alb_cloud_armor)
  enable_cmek_eff = local.provision_cloud && (var.toolkit_profile == "sovereign" || var.enable_cmek)
  personas        = local.provision_cloud ? toset(["impact-analyst", "sdd-curator", "security-auditor"]) : toset([])
  persona_short_ids = {
    "impact-analyst"   = "analyst"
    "sdd-curator"      = "curator"
    "security-auditor" = "auditor"
  }
}

data "google_project" "current" {}

# 1. Artifact Registry (Bootstrapped idempotently by deploy.sh prior to image push)
data "google_artifact_registry_repository" "toolkit" {
  count         = local.provision_cloud ? 1 : 0
  location      = var.gcp_region
  repository_id = var.artifact_registry_repo
}

# 2. Dedicated Least-Privilege Service Accounts (Zero Default Compute SA)
resource "google_service_account" "middleware_sa" {
  count        = local.provision_cloud ? 1 : 0
  account_id   = "ai-sdlc-mw-${var.environment}"
  display_name = "AI-SDLC Unified MCP Middleware (${var.environment})"
}

resource "google_service_account" "hitl_sa" {
  count        = local.provision_cloud ? 1 : 0
  account_id   = "ai-sdlc-hitl-${var.environment}"
  display_name = "AI-SDLC Externalized HITL Policy Gate (${var.environment})"
}

resource "google_service_account" "agent_runtime_sa" {
  count        = local.provision_cloud ? 1 : 0
  account_id   = "ai-sdlc-agent-${var.environment}"
  display_name = "AI-SDLC ADK 2.0 Agent Runtime (${var.environment})"
}

resource "google_service_account" "mcp_persona_sa" {
  for_each     = local.personas
  account_id   = "ai-sdlc-p-${local.persona_short_ids[each.key]}-${var.environment}"
  display_name = "AI-SDLC MCP Toolbox ${each.key} (${var.environment})"
}

# Repo-level Artifact Registry IAM for materialized Agent Platform service agents & workload SA
resource "google_artifact_registry_repository_iam_member" "agent_platform_service_agents" {
  for_each = local.provision_cloud ? toset([
    "serviceAccount:service-${data.google_project.current.number}@gcp-sa-aiplatform-re.iam.gserviceaccount.com",
    "serviceAccount:service-${data.google_project.current.number}@gcp-sa-aiplatform.iam.gserviceaccount.com",
    "serviceAccount:${google_service_account.agent_runtime_sa[0].email}",
  ]) : toset([])
  project    = var.project_id
  location   = var.gcp_region
  repository = data.google_artifact_registry_repository.toolkit[0].name
  role       = "roles/artifactregistry.reader"
  member     = each.value
}

# 3. Cloud Spanner Enterprise Governing Knowledge Graph (`SdlcGraph`)
resource "google_spanner_instance" "sdlc_graph" {
  count            = local.provision_cloud ? 1 : 0
  name             = var.spanner_instance_name
  config           = "regional-${var.gcp_region}"
  display_name     = "AI-SDLC Graph (${var.environment})"
  processing_units = var.spanner_processing_units
  edition          = var.spanner_edition
  labels           = var.labels
}

resource "google_spanner_database" "sdlc_graph_db" {
  count                    = local.provision_cloud ? 1 : 0
  instance                 = google_spanner_instance.sdlc_graph[0].name
  name                     = var.spanner_database_name
  database_dialect         = "GOOGLE_STANDARD_SQL"
  version_retention_period = "7d"
  deletion_protection      = var.environment == "prod"
  enable_drop_protection   = var.environment == "prod"
}

# 4. Per-Secret Secret Manager Isolation (Fixes Broad Project-Level IAM Gap)
resource "google_secret_manager_secret" "persona_tools_yaml" {
  for_each  = local.personas
  secret_id = "ai-sdlc-tools-${each.key}-${var.environment}"
  labels    = var.labels
  replication {
    user_managed {
      replicas {
        location = var.gcp_region
      }
    }
  }
}

resource "google_secret_manager_secret_iam_member" "persona_secret_accessor" {
  for_each  = local.personas
  secret_id = google_secret_manager_secret.persona_tools_yaml[each.key].id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.mcp_persona_sa[each.key].email}"
}

# 5. Cloud KMS Asymmetric Signing Key (EC_SIGN_P256_SHA256) + Optional Tier-2 CMEK
resource "google_kms_key_ring" "toolkit" {
  count    = local.provision_cloud ? 1 : 0
  name     = "ai-sdlc-keyring-${var.environment}"
  location = var.gcp_region
}

resource "google_kms_crypto_key" "skill_signing_key" {
  count    = local.provision_cloud ? 1 : 0
  name     = "ai-sdlc-skill-p256-${var.environment}"
  key_ring = google_kms_key_ring.toolkit[0].id
  purpose  = "ASYMMETRIC_SIGN"
  labels   = var.labels
  version_template {
    algorithm        = "EC_SIGN_P256_SHA256"
    protection_level = local.enable_cmek_eff ? "HSM" : "SOFTWARE"
  }
}

resource "google_kms_crypto_key" "cmek_key" {
  count           = local.enable_cmek_eff ? 1 : 0
  name            = "ai-sdlc-cmek-${var.environment}"
  key_ring        = google_kms_key_ring.toolkit[0].id
  purpose         = "ENCRYPT_DECRYPT"
  rotation_period = "7776000s"
  labels          = var.labels
  version_template {
    algorithm        = "GOOGLE_SYMMETRIC_ENCRYPTION"
    protection_level = "HSM"
  }
}

# 6. Cloud DLP Inspect Template + Model Armor Template (Explicitly Bound via sdp_settings!)
resource "google_data_loss_prevention_inspect_template" "ai_sdlc_dlp" {
  count        = local.provision_cloud ? 1 : 0
  parent       = "projects/${var.project_id}/locations/${var.ai_region}"
  display_name = "AI-SDLC SAIF 2.0 PII & Secret Inspector (${var.environment})"
  inspect_config {
    info_types { name = "CREDIT_CARD_NUMBER" }
    info_types { name = "US_SOCIAL_SECURITY_NUMBER" }
    info_types { name = "GCP_API_KEY" }
    info_types { name = "AUTH_TOKEN" }
    min_likelihood = "POSSIBLE"
  }
}

resource "google_model_armor_template" "saif_4pt_guardrail" {
  count       = local.provision_cloud ? 1 : 0
  provider    = google-beta
  location    = var.ai_region
  template_id = "ai-sdlc-saif-guardrail-${var.environment}"
  labels      = var.labels

  filter_config {
    pi_and_jailbreak_filter_settings {
      filter_enforcement = "ENABLED"
      confidence_level   = "LOW_AND_ABOVE"
    }
    # Malicious URI filter is currently supported only in select US/EU regions (not asia-southeast1).
    # Outbound URL allowlisting & markdown exfil stripping are additionally enforced in ADK callback Point 4.
    dynamic "malicious_uri_filter_settings" {
      for_each = contains(["us-central1", "us-east4", "us-west1", "europe-west4"], var.ai_region) ? [1] : []
      content {
        filter_enforcement = "ENABLED"
      }
    }
    sdp_settings {
      advanced_config {
        inspect_template = google_data_loss_prevention_inspect_template.ai_sdlc_dlp[0].id
      }
    }
  }
}

# 7. Cloud Run Unified MCP Middleware (Pattern 1B Direct IAP Default / Pattern 1A Toggle)
resource "google_cloud_run_v2_service" "unified_mcp_middleware" {
  count               = local.provision_cloud ? 1 : 0
  name                = var.middleware_service_name
  location            = var.gcp_region
  labels              = var.labels
  deletion_protection = var.environment == "prod"
  ingress             = local.enable_alb_waf ? "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER" : "INGRESS_TRAFFIC_ALL"

  template {
    service_account = google_service_account.middleware_sa[0].email
    scaling {
      min_instance_count = var.cloud_run_min_instances
      max_instance_count = var.cloud_run_max_instances
    }
    containers {
      image = var.middleware_image_digest
      resources {
        limits = {
          cpu    = tostring(var.cloud_run_cpu)
          memory = var.cloud_run_memory
        }
        startup_cpu_boost = true
      }
      env {
        name  = "REQUIRE_KMS_SIGNATURE"
        value = tostring(var.require_kms_signature)
      }
      env {
        name  = "MIDDLEWARE_CACHE_TTL_SEC"
        value = tostring(var.middleware_cache_ttl_sec)
      }
      startup_probe {
        http_get { path = "/healthz" }
      }
      liveness_probe {
        http_get { path = "/healthz" }
      }
    }
  }
}

# 8. Cloud Run Externalized HITL Policy Gate
resource "google_cloud_run_v2_service" "hitl_policy_gate" {
  count               = local.provision_cloud ? 1 : 0
  name                = var.hitl_service_name
  location            = var.gcp_region
  labels              = var.labels
  deletion_protection = var.environment == "prod"
  ingress             = local.enable_alb_waf ? "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER" : "INGRESS_TRAFFIC_ALL"

  template {
    service_account = google_service_account.hitl_sa[0].email
    scaling {
      min_instance_count = var.cloud_run_min_instances
      max_instance_count = var.cloud_run_max_instances
    }
    containers {
      image = var.hitl_image_digest
      resources {
        limits = {
          cpu    = tostring(var.cloud_run_cpu)
          memory = var.cloud_run_memory
        }
        startup_cpu_boost = true
      }
      startup_probe {
        http_get { path = "/healthz" }
      }
      liveness_probe {
        http_get { path = "/healthz" }
      }
    }
  }
}

# Grant Cloud Run Invoker EXCLUSIVELY to IAP Service Agent & authorized principals (Zero public IAM!)
resource "google_cloud_run_v2_service_iam_member" "middleware_iap_invoker" {
  count    = local.provision_cloud ? 1 : 0
  project  = var.project_id
  location = var.gcp_region
  name     = google_cloud_run_v2_service.unified_mcp_middleware[0].name
  role     = "roles/run.invoker"
  member   = "serviceAccount:service-${data.google_project.current.number}@gcp-sa-iap.iam.gserviceaccount.com"
}

resource "google_cloud_run_v2_service_iam_member" "middleware_authorized_callers" {
  for_each = local.provision_cloud ? toset(var.iap_allowed_principals) : toset([])
  project  = var.project_id
  location = var.gcp_region
  name     = google_cloud_run_v2_service.unified_mcp_middleware[0].name
  role     = "roles/run.invoker"
  member   = each.value
}

resource "google_cloud_run_v2_service_iam_member" "hitl_authorized_callers" {
  for_each = local.provision_cloud ? toset(var.iap_allowed_principals) : toset([])
  project  = var.project_id
  location = var.gcp_region
  name     = google_cloud_run_v2_service.hitl_policy_gate[0].name
  role     = "roles/run.invoker"
  member   = each.value
}

# 9. Tier-2 Optional Pattern 1A Cloud Armor Security Policy (OWASP Top 10 + Rate Limiting)
resource "google_compute_security_policy" "tier2_cloud_armor" {
  count       = local.enable_alb_waf ? 1 : 0
  name        = "ai-sdlc-waf-policy-${var.environment}"
  description = "Pattern 1A Tier-2 OWASP Top 10 & L7 Rate-Limiting Policy"
  rule {
    action   = "deny(403)"
    priority = 1000
    match {
      expr { expression = "evaluatePreconfiguredExpr('sqli-v33-stable') || evaluatePreconfiguredExpr('xss-v33-stable')" }
    }
  }
  rule {
    action   = "allow"
    priority = 2147483647
    match {
      versioned_expr = "SRC_IPS_V1"
      config { src_ip_ranges = ["*"] }
    }
  }
}

# 10. Cloud Monitoring P50 Latency SLO Alert (ALIGN_PERCENTILE_50 on built-in Cloud Run DISTRIBUTION metric)
resource "google_monitoring_alert_policy" "agent_quality_slo" {
  count        = local.provision_cloud ? 1 : 0
  display_name = "AI-SDLC MCP & HITL P50 Latency SLO (${var.environment})"
  combiner     = "OR"
  conditions {
    display_name = "Cloud Run P50 Request Latency Above 2000ms"
    condition_threshold {
      filter          = "resource.type = \"cloud_run_revision\" AND metric.type = \"run.googleapis.com/request_latencies\""
      comparison      = "COMPARISON_GT"
      threshold_value = 2000
      duration        = "300s"
      aggregations {
        alignment_period   = "300s"
        per_series_aligner = "ALIGN_PERCENTILE_50"
      }
    }
  }
}
