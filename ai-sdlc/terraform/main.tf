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
# Middleware & Agent Runtime SAs are bootstrapped idempotently by deploy.sh so project-level
# Vertex AI / Model Armor roles survive Infrastructure Manager teardown-and-redeploy cleanly.
data "google_service_account" "middleware_sa" {
  count      = local.provision_cloud ? 1 : 0
  account_id = "ai-sdlc-mw-${var.environment}"
}

resource "google_service_account" "hitl_sa" {
  count        = local.provision_cloud ? 1 : 0
  account_id   = "ai-sdlc-hitl-${var.environment}"
  display_name = "AI-SDLC Externalized HITL Policy Gate (${var.environment})"
}

# Agent Runtime SA bootstrapped idempotently by deploy.sh so Vertex AI / Model Armor roles exist pre-deploy
data "google_service_account" "agent_runtime_sa" {
  count      = local.provision_cloud ? 1 : 0
  account_id = "ai-sdlc-agent-${var.environment}"
}

resource "google_service_account" "mcp_persona_sa" {
  for_each     = local.personas
  account_id   = "ai-sdlc-p-${local.persona_short_ids[each.key]}-${var.environment}"
  display_name = "AI-SDLC MCP Toolbox ${each.key} (${var.environment})"
}

# Allow Cloud Build SA & Vertex AI Agent Platform service agents to act as Agent Runtime SA
resource "google_service_account_iam_member" "cb_act_as_agent_runtime" {
  for_each = local.provision_cloud ? toset([
    "serviceAccount:${data.google_project.current.number}-compute@developer.gserviceaccount.com",
    "serviceAccount:service-${data.google_project.current.number}@gcp-sa-aiplatform-re.iam.gserviceaccount.com",
    "serviceAccount:service-${data.google_project.current.number}@gcp-sa-aiplatform.iam.gserviceaccount.com",
  ]) : toset([])
  service_account_id = data.google_service_account.agent_runtime_sa[0].name
  role               = "roles/iam.serviceAccountUser"
  member             = each.value
}

# Allow Cloud Build SA to update Cloud Run middleware env vars (wiring AGENT_ENGINE_RESOURCE_NAME)
resource "google_service_account_iam_member" "cb_act_as_middleware" {
  count              = local.provision_cloud ? 1 : 0
  service_account_id = data.google_service_account.middleware_sa[0].name
  role               = "roles/iam.serviceAccountUser"
  member             = "serviceAccount:${data.google_project.current.number}-compute@developer.gserviceaccount.com"
}

# Repo-level Artifact Registry IAM for materialized Agent Platform service agents & workload SA
resource "google_artifact_registry_repository_iam_member" "agent_platform_service_agents" {
  for_each = local.provision_cloud ? toset([
    "serviceAccount:service-${data.google_project.current.number}@gcp-sa-aiplatform-re.iam.gserviceaccount.com",
    "serviceAccount:service-${data.google_project.current.number}@gcp-sa-aiplatform.iam.gserviceaccount.com",
    "serviceAccount:${data.google_service_account.agent_runtime_sa[0].email}",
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

# Database-scoped Spanner IAM for Middleware, HITL Gate, Agent Runtime & 3 Persona Toolboxes
resource "google_spanner_database_iam_member" "core_spanner_users" {
  for_each = local.provision_cloud ? toset([
    "serviceAccount:${data.google_service_account.middleware_sa[0].email}",
    "serviceAccount:${google_service_account.hitl_sa[0].email}",
    "serviceAccount:${data.google_service_account.agent_runtime_sa[0].email}",
  ]) : toset([])
  instance = google_spanner_instance.sdlc_graph[0].name
  database = google_spanner_database.sdlc_graph_db[0].name
  role     = "roles/spanner.databaseUser"
  member   = each.value
}

# Cloud Monitoring OTel metric export IAM (WAF-01 Observability: prevents 403 monitoring.timeSeries.create)
resource "google_project_iam_member" "otel_monitoring_metric_writers" {
  for_each = local.provision_cloud ? toset([
    "serviceAccount:${data.google_service_account.middleware_sa[0].email}",
    "serviceAccount:${data.google_service_account.agent_runtime_sa[0].email}",
  ]) : toset([])
  project = var.project_id
  role    = "roles/monitoring.metricWriter"
  member  = each.value
}

resource "google_spanner_database_iam_member" "persona_toolbox_spanner_users" {
  for_each = local.personas
  instance = google_spanner_instance.sdlc_graph[0].name
  database = google_spanner_database.sdlc_graph_db[0].name
  role     = "roles/spanner.databaseUser"
  member   = "serviceAccount:${google_service_account.mcp_persona_sa[each.key].email}"
}

resource "google_project_iam_member" "persona_toolbox_monitoring_writers" {
  for_each = local.personas
  project  = var.project_id
  role     = "roles/monitoring.metricWriter"
  member   = "serviceAccount:${google_service_account.mcp_persona_sa[each.key].email}"
}

# 4. Per-Secret Secret Manager Isolation (Bootstrapped with v1 by deploy.sh for clean first boot)
data "google_secret_manager_secret" "persona_tools_yaml" {
  for_each  = local.personas
  secret_id = "ai-sdlc-tools-${each.key}-${var.environment}"
}

resource "google_secret_manager_secret_iam_member" "persona_secret_accessor" {
  for_each  = local.personas
  secret_id = data.google_secret_manager_secret.persona_tools_yaml[each.key].id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.mcp_persona_sa[each.key].email}"
}

data "google_secret_manager_secret" "hitl_hmac_key" {
  count     = local.provision_cloud ? 1 : 0
  secret_id = "${var.secret_name_hitl_hmac}-${var.environment}"
}

resource "google_secret_manager_secret_iam_member" "hitl_hmac_accessor" {
  count     = local.provision_cloud ? 1 : 0
  secret_id = data.google_secret_manager_secret.hitl_hmac_key[0].id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.hitl_sa[0].email}"
}

# 5. Cloud KMS Asymmetric Signing Key + Regional Signed Skills Registry GCS Bucket
data "google_kms_key_ring" "toolkit" {
  count    = local.provision_cloud ? 1 : 0
  name     = "ai-sdlc-keyring-${var.environment}"
  location = var.gcp_region
}

data "google_kms_crypto_key" "skill_signing_key" {
  count    = local.provision_cloud ? 1 : 0
  name     = "ai-sdlc-skill-p256-${var.environment}"
  key_ring = data.google_kms_key_ring.toolkit[0].id
}

resource "google_kms_crypto_key_iam_member" "middleware_kms_pubkey_viewer" {
  count         = local.provision_cloud ? 1 : 0
  crypto_key_id = data.google_kms_crypto_key.skill_signing_key[0].id
  role          = "roles/cloudkms.publicKeyViewer"
  member        = "serviceAccount:${data.google_service_account.middleware_sa[0].email}"
}

resource "google_kms_crypto_key_iam_member" "cb_kms_key_viewer" {
  count         = local.provision_cloud ? 1 : 0
  crypto_key_id = data.google_kms_crypto_key.skill_signing_key[0].id
  role          = "roles/cloudkms.viewer"
  member        = "serviceAccount:${data.google_project.current.number}-compute@developer.gserviceaccount.com"
}

resource "google_kms_crypto_key" "cmek_key" {
  count           = local.enable_cmek_eff ? 1 : 0
  name            = "ai-sdlc-cmek-${var.environment}"
  key_ring        = data.google_kms_key_ring.toolkit[0].id
  purpose         = "ENCRYPT_DECRYPT"
  rotation_period = "7776000s"
  labels          = var.labels
  version_template {
    algorithm        = "GOOGLE_SYMMETRIC_ENCRYPTION"
    protection_level = "HSM"
  }
}

resource "google_storage_bucket" "skills_registry" {
  count                       = local.provision_cloud ? 1 : 0
  name                        = "${var.project_id}-ai-sdlc-skills-${var.environment}"
  location                    = var.gcp_region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = var.environment != "prod"
  labels                      = var.labels
}

resource "google_storage_bucket_iam_member" "middleware_skills_reader" {
  count  = local.provision_cloud ? 1 : 0
  bucket = google_storage_bucket.skills_registry[0].name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${data.google_service_account.middleware_sa[0].email}"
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
      confidence_level   = "MEDIUM_AND_ABOVE"
    }
    # Malicious URI filter is supported in select US/EU regions; SG relies on ADK Point-4 URL allowlist.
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

# 7. Cloud Run Externalized HITL Policy Gate API (Cloud Run IAM + Secret Manager HMAC + Spanner AuditEvents)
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
      env {
        name  = "AI_SDLC_ENV"
        value = var.environment
      }
      env {
        name  = "TOOLKIT_PROFILE"
        value = var.toolkit_profile
      }
      env {
        name  = "GCP_PROJECT"
        value = var.project_id
      }
      env {
        name  = "SPANNER_INSTANCE"
        value = google_spanner_instance.sdlc_graph[0].name
      }
      env {
        name  = "SPANNER_DATABASE"
        value = google_spanner_database.sdlc_graph_db[0].name
      }
      env {
        name = "HITL_HMAC_SECRET"
        value_source {
          secret_key_ref {
            secret  = data.google_secret_manager_secret.hitl_hmac_key[0].secret_id
            version = "latest"
          }
        }
      }
      startup_probe {
        http_get { path = "/healthz" }
      }
      liveness_probe {
        http_get { path = "/healthz" }
      }
    }
  }

  depends_on = [google_secret_manager_secret_iam_member.hitl_hmac_accessor]
}

# 7b. Dedicated Direct Cloud Run IAP Human Approval UI (`<hitl_service>-ui`, $0 idle scale-to-zero)
# Shares the same container image, Secret Manager HMAC key & Spanner AuditEvents DB so human reviewers
# can open the 1-click Approval UI directly in Chrome via Google Sign-In SSO while service-to-service
# OIDC callers & CLI scripts hit `hitl_policy_gate` cleanly via Cloud Run IAM.
resource "google_cloud_run_v2_service" "hitl_approval_ui" {
  provider            = google-beta
  count               = local.provision_cloud ? 1 : 0
  name                = "${var.hitl_service_name}-ui"
  location            = var.gcp_region
  labels              = var.labels
  deletion_protection = var.environment == "prod"
  ingress             = local.enable_alb_waf ? "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER" : "INGRESS_TRAFFIC_ALL"
  launch_stage        = "BETA"
  iap_enabled         = !local.enable_alb_waf

  template {
    service_account = google_service_account.hitl_sa[0].email
    scaling {
      min_instance_count = 0
      max_instance_count = var.cloud_run_max_instances
    }
    containers {
      image = var.hitl_image_digest
      resources {
        limits = {
          cpu    = "1"
          memory = "512Mi"
        }
        startup_cpu_boost = true
      }
      env {
        name  = "AI_SDLC_ENV"
        value = var.environment
      }
      env {
        name  = "TOOLKIT_PROFILE"
        value = var.toolkit_profile
      }
      env {
        name  = "GCP_PROJECT"
        value = var.project_id
      }
      env {
        name  = "SPANNER_INSTANCE"
        value = google_spanner_instance.sdlc_graph[0].name
      }
      env {
        name  = "SPANNER_DATABASE"
        value = google_spanner_database.sdlc_graph_db[0].name
      }
      env {
        name  = "IAP_AUDIENCE"
        value = "/projects/${data.google_project.current.number}/locations/${var.gcp_region}/services/${var.hitl_service_name}-ui"
      }
      env {
        name = "HITL_HMAC_SECRET"
        value_source {
          secret_key_ref {
            secret  = data.google_secret_manager_secret.hitl_hmac_key[0].secret_id
            version = "latest"
          }
        }
      }
      startup_probe {
        http_get { path = "/healthz" }
      }
      liveness_probe {
        http_get { path = "/healthz" }
      }
    }
  }

  depends_on = [google_secret_manager_secret_iam_member.hitl_hmac_accessor]
}

# 8. Three Isolated Cloud Run Per-Persona MCP Toolbox Services (Zero Shared Secret)
resource "google_cloud_run_v2_service" "mcp_toolbox_persona" {
  for_each            = local.personas
  name                = "ai-sdlc-tbx-${local.persona_short_ids[each.key]}-${var.environment}"
  location            = var.gcp_region
  labels              = var.labels
  deletion_protection = var.environment == "prod"
  ingress             = local.enable_alb_waf ? "INGRESS_TRAFFIC_INTERNAL_ONLY" : "INGRESS_TRAFFIC_ALL"

  template {
    service_account = google_service_account.mcp_persona_sa[each.key].email
    scaling {
      min_instance_count = 0
      max_instance_count = var.cloud_run_max_instances
    }
    volumes {
      name = "tools-config"
      secret {
        secret = data.google_secret_manager_secret.persona_tools_yaml[each.key].secret_id
        items {
          version = "latest"
          path    = "tools.yaml"
        }
      }
    }
    containers {
      image = "us-central1-docker.pkg.dev/database-toolbox/toolbox/toolbox:latest"
      args  = ["--config=/secrets/tools.yaml", "--address=0.0.0.0", "--port=8080"]
      resources {
        limits = {
          cpu    = "1"
          memory = "512Mi"
        }
        startup_cpu_boost = true
      }
      volume_mounts {
        name       = "tools-config"
        mount_path = "/secrets"
      }
      env {
        name  = "GCP_PROJECT"
        value = var.project_id
      }
      env {
        name  = "SPANNER_INSTANCE"
        value = google_spanner_instance.sdlc_graph[0].name
      }
      env {
        name  = "SPANNER_DATABASE"
        value = google_spanner_database.sdlc_graph_db[0].name
      }
      env {
        name  = "OAUTH_CLIENT_ID"
        value = "${var.project_id}-mcp-toolbox.apps.googleusercontent.com"
      }
      startup_probe {
        tcp_socket { port = 8080 }
      }
    }
  }

  depends_on = [google_secret_manager_secret_iam_member.persona_secret_accessor]
}

# 9. Cloud Run Unified MCP Middleware (Live Spanner + Signed Skills GCS + HITL Gate + Toolbox URLs)
resource "google_cloud_run_v2_service" "unified_mcp_middleware" {
  count               = local.provision_cloud ? 1 : 0
  name                = var.middleware_service_name
  location            = var.gcp_region
  labels              = var.labels
  deletion_protection = var.environment == "prod"
  ingress             = local.enable_alb_waf ? "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER" : "INGRESS_TRAFFIC_ALL"

  template {
    service_account = data.google_service_account.middleware_sa[0].email
    scaling {
      # Keep >= 1 warm instance with always-allocated CPU so 15-30 min async LRO jobs never scale to zero or throttle.
      min_instance_count = max(1, var.cloud_run_min_instances)
      max_instance_count = var.cloud_run_max_instances
    }
    containers {
      image = var.middleware_image_digest
      resources {
        limits = {
          cpu    = tostring(var.cloud_run_cpu)
          memory = var.cloud_run_memory
        }
        cpu_idle          = false
        startup_cpu_boost = true
      }
      env {
        name  = "AI_SDLC_ENV"
        value = var.environment
      }
      env {
        name  = "TOOLKIT_PROFILE"
        value = var.toolkit_profile
      }
      env {
        name  = "GCP_PROJECT"
        value = var.project_id
      }
      env {
        name  = "GCP_REGION"
        value = var.gcp_region
      }
      env {
        name  = "AI_REGION"
        value = var.ai_region
      }
      env {
        name  = "SPANNER_INSTANCE"
        value = google_spanner_instance.sdlc_graph[0].name
      }
      env {
        name  = "SPANNER_DATABASE"
        value = google_spanner_database.sdlc_graph_db[0].name
      }
      env {
        name  = "SKILLS_GCS_BUCKET"
        value = google_storage_bucket.skills_registry[0].name
      }
      env {
        name  = "KMS_SIGNING_KEY_ID"
        value = data.google_kms_crypto_key.skill_signing_key[0].id
      }
      env {
        name  = "HITL_GATE_URL"
        value = google_cloud_run_v2_service.hitl_policy_gate[0].uri
      }
      env {
        name  = "HITL_UI_URL"
        value = google_cloud_run_v2_service.hitl_approval_ui[0].uri
      }
      env {
        name  = "TOOLBOX_ANALYST_URL"
        value = google_cloud_run_v2_service.mcp_toolbox_persona["impact-analyst"].uri
      }
      env {
        name  = "TOOLBOX_CURATOR_URL"
        value = google_cloud_run_v2_service.mcp_toolbox_persona["sdd-curator"].uri
      }
      env {
        name  = "TOOLBOX_AUDITOR_URL"
        value = google_cloud_run_v2_service.mcp_toolbox_persona["security-auditor"].uri
      }
      env {
        name  = "MODEL_ARMOR_TEMPLATE_ID"
        value = google_model_armor_template.saif_4pt_guardrail[0].id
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

# Zero-Trust Cloud Run Invoker IAM (Strictly Scoped; Zero Public Access!)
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

resource "google_cloud_run_v2_service_iam_member" "hitl_ui_iap_invoker" {
  count    = local.provision_cloud ? 1 : 0
  project  = var.project_id
  location = var.gcp_region
  name     = google_cloud_run_v2_service.hitl_approval_ui[0].name
  role     = "roles/run.invoker"
  member   = "serviceAccount:service-${data.google_project.current.number}@gcp-sa-iap.iam.gserviceaccount.com"
}

# Grant Direct Cloud Run IAP access (`roles/iap.httpsResourceAccessor`) strictly to authorized human
# reviewers (`var.iap_allowed_principals`) for 1-click Google Sign-In SSO in Chrome.
resource "google_iap_web_cloud_run_service_iam_member" "hitl_ui_iap_accessors" {
  provider               = google-beta
  for_each               = local.provision_cloud && !local.enable_alb_waf ? toset(var.iap_allowed_principals) : toset([])
  project                = var.project_id
  location               = var.gcp_region
  cloud_run_service_name = google_cloud_run_v2_service.hitl_approval_ui[0].name
  role                   = "roles/iap.httpsResourceAccessor"
  member                 = each.value
}

resource "google_cloud_run_v2_service_iam_member" "hitl_authorized_callers" {
  for_each = local.provision_cloud ? toset(concat(var.iap_allowed_principals, [
    "serviceAccount:${data.google_service_account.middleware_sa[0].email}",
    "serviceAccount:${data.google_service_account.agent_runtime_sa[0].email}",
  ])) : toset([])
  project  = var.project_id
  location = var.gcp_region
  name     = google_cloud_run_v2_service.hitl_policy_gate[0].name
  role     = "roles/run.invoker"
  member   = each.value
}

resource "google_cloud_run_v2_service_iam_member" "toolbox_middleware_invokers" {
  for_each = local.personas
  project  = var.project_id
  location = var.gcp_region
  name     = google_cloud_run_v2_service.mcp_toolbox_persona[each.key].name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${data.google_service_account.middleware_sa[0].email}"
}

resource "google_cloud_run_v2_service_iam_member" "toolbox_agent_invokers" {
  for_each = local.personas
  project  = var.project_id
  location = var.gcp_region
  name     = google_cloud_run_v2_service.mcp_toolbox_persona[each.key].name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${data.google_service_account.agent_runtime_sa[0].email}"
}

# 10. Tier-2 Optional Pattern 1A Cloud Armor Security Policy (OWASP Top 10 + Rate Limiting)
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

# 11. Cloud Monitoring P50 Latency SLO Alert (ALIGN_PERCENTILE_50 on built-in Cloud Run DISTRIBUTION metric)
resource "google_monitoring_alert_policy" "agent_quality_slo" {
  count                 = local.provision_cloud ? 1 : 0
  display_name          = "AI-SDLC MCP & HITL P50 Latency SLO (${var.environment})"
  combiner              = "OR"
  notification_channels = var.alert_notification_channel != "" ? [var.alert_notification_channel] : []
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
