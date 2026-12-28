package eu_ai_act_test

import future.keywords.if
import future.keywords.in

# ─────────────────────────────────────────────────────────────────────────────
# Tests for all the policies
# Run with: opa test policies/ tests/ schemas/ -v
# ─────────────────────────────────────────────────────────────────────────────

# Helper: fully compliant high-risk employment manifest
compliant_high_risk := {
  "system": {
    "id": "test-hr-tool",
    "name": "Test HR Tool",
    "version": "1.0.0",
    "risk_tier": "high",
    "use_case_domain": "employment",
    "agent_type": "semi_autonomous",
    "deployer": "Test Corp"
  },
  "data_governance": {
    "training_data_documented": true,
    "bias_assessment_completed": true,
    "gdpr_lawful_basis": "legitimate_interests",
    "data_provenance_url": "https://example.com/data-card",
    "personal_data_processed": true,
    "special_category_data": false
  },
  "logging": {
    "enabled": true,
    "retention_days": 365,
    "storage_location": "s3://test-logs/",
    "covers_inputs": true,
    "covers_outputs": true,
    "covers_human_overrides": true,
    "integrity_protected": true
  },
  "oversight": {
    "human_in_loop_threshold": "All candidate decisions require recruiter review",
    "override_mechanism": "Recruiter can exclude any ranked candidate",
    "responsible_person": "Head of HR Technology",
    "review_required_for_high_impact": true,
    "autonomy_scope": "System may only rank CVs. Cannot contact candidates."
  },
  "transparency": {
    "ai_disclosure_implemented": true,
    "synthetic_content_labelled": false,
    "machine_readable_marking": false,
    "instructions_for_use_documented": true,
    "limitations_documented": true
  },
  "risk_management": {
    "risk_management_documented": true,
    "residual_risks_identified": true,
    "risk_assessment_url": "https://example.com/risk",
    "post_market_monitoring_plan": true,
    "incident_reporting_process": true
  },
  "conformity": {
    "conformity_assessment_completed": true,
    "ce_marking_affixed": false,
    "eu_database_registered": false
  }
}

# ─── Passing tests ────────────────────────────────────────────────────────────

test_compliant_system_no_denies if {
  count(data.eu_ai_act.article14.deny) == 0 with input as compliant_high_risk
}

# ─── Article 14 denial tests ──────────────────────────────────────────────────

test_deny_missing_oversight_threshold if {
  manifest := json.patch(compliant_high_risk, [
    {"op": "remove", "path": "/oversight/human_in_loop_threshold"}
  ])
  denies := data.eu_ai_act.article14.deny with input as manifest
  count(denies) > 0
}

test_deny_missing_override_mechanism if {
  manifest := json.patch(compliant_high_risk, [
    {"op": "remove", "path": "/oversight/override_mechanism"}
  ])
  denies := data.eu_ai_act.article14.deny with input as manifest
  count(denies) > 0
}

test_deny_missing_responsible_person if {
  manifest := json.patch(compliant_high_risk, [
    {"op": "remove", "path": "/oversight/responsible_person"}
  ])
  denies := data.eu_ai_act.article14.deny with input as manifest
  count(denies) > 0
}

test_deny_employment_without_review_flag if {
  manifest := json.patch(compliant_high_risk, [
    {"op": "replace", "path": "/oversight/review_required_for_high_impact", "value": false}
  ])
  denies := data.eu_ai_act.article14.deny with input as manifest
  count(denies) > 0
}

test_deny_autonomous_agent_no_autonomy_scope if {
  manifest := json.patch(compliant_high_risk, [
    {"op": "replace", "path": "/system/agent_type", "value": "autonomous"},
    {"op": "remove", "path": "/oversight/autonomy_scope"}
  ])
  denies := data.eu_ai_act.article14.deny with input as manifest
  count(denies) > 0
}

test_deny_autonomous_agent_threshold_none if {
  manifest := json.patch(compliant_high_risk, [
    {"op": "replace", "path": "/system/agent_type", "value": "autonomous"},
    {"op": "replace", "path": "/oversight/human_in_loop_threshold", "value": "none"}
  ])
  denies := data.eu_ai_act.article14.deny with input as manifest
  count(denies) > 0
}

# ─── Article 12 tests ─────────────────────────────────────────────────────────

test_deny_logging_disabled if {
  manifest := json.patch(compliant_high_risk, [
    {"op": "replace", "path": "/logging/enabled", "value": false}
  ])
  denies := data.eu_ai_act.article12.deny with input as manifest
  count(denies) > 0
}

test_deny_logging_retention_below_180 if {
  manifest := json.patch(compliant_high_risk, [
    {"op": "replace", "path": "/logging/retention_days", "value": 90}
  ])
  denies := data.eu_ai_act.article12.deny with input as manifest
  count(denies) > 0
}

test_pass_logging_retention_exactly_180 if {
  manifest := json.patch(compliant_high_risk, [
    {"op": "replace", "path": "/logging/retention_days", "value": 180}
  ])
  denies := data.eu_ai_act.article12.deny with input as manifest
  count(denies) == 0
}

# ─── Annex III classification tests ──────────────────────────────────────────

test_annex_iii_elevates_credit_to_high if {
  manifest := json.patch(compliant_high_risk, [
    {"op": "replace", "path": "/system/use_case_domain", "value": "credit_scoring"},
    {"op": "replace", "path": "/system/risk_tier", "value": "minimal"}
  ])
  data.eu_ai_act.classification.effective_risk_tier == "high" with input as manifest
}

test_non_annex_iii_keeps_declared_tier if {
  manifest := json.patch(compliant_high_risk, [
    {"op": "replace", "path": "/system/use_case_domain", "value": "internal_tooling"},
    {"op": "replace", "path": "/system/risk_tier", "value": "minimal"}
  ])
  data.eu_ai_act.classification.effective_risk_tier == "minimal" with input as manifest
}

# ─── Article 10 GDPR stacking tests ──────────────────────────────────────────

test_deny_personal_data_no_lawful_basis if {
  manifest := json.patch(compliant_high_risk, [
    {"op": "replace", "path": "/data_governance/personal_data_processed", "value": true},
    {"op": "remove", "path": "/data_governance/gdpr_lawful_basis"}
  ])
  denies := data.eu_ai_act.article10.deny with input as manifest
  count(denies) > 0
}

test_deny_special_category_without_article9_condition if {
  manifest := json.patch(compliant_high_risk, [
    {"op": "replace", "path": "/data_governance/special_category_data", "value": true},
    {"op": "replace", "path": "/data_governance/gdpr_lawful_basis", "value": "legitimate_interests"}
  ])
  denies := data.eu_ai_act.article10.deny with input as manifest
  count(denies) > 0
}

# ─── Article 5 prohibited practice test ──────────────────────────────────────

test_deny_unacceptable_risk_system if {
  manifest := json.patch(compliant_high_risk, [
    {"op": "replace", "path": "/system/risk_tier", "value": "unacceptable"}
  ])
  denies := data.eu_ai_act.classification.deny with input as manifest
  count(denies) > 0
}

test_pass_special_category_with_article9_condition if {
  manifest := json.patch(compliant_high_risk, [
    {"op": "replace", "path": "/data_governance/special_category_data", "value": true},
    {"op": "add", "path": "/data_governance/gdpr_article9_condition", "value": "explicit_consent"}
  ])
  count(data.eu_ai_act.article10.deny) == 0 with input as manifest
}

test_deny_personal_data_not_applicable if {
  manifest := json.patch(compliant_high_risk, [{"op": "replace", "path": "/data_governance/gdpr_lawful_basis", "value": "not_applicable"}])
  count(data.eu_ai_act.article10.deny) > 0 with input as manifest
}

test_deny_missing_retention if {
  manifest := json.patch(compliant_high_risk, [{"op": "remove", "path": "/logging/retention_days"}])
  count(data.eu_ai_act.article12.deny) > 0 with input as manifest
}

test_deny_retention_as_text if {
  manifest := json.patch(compliant_high_risk, [{"op": "replace", "path": "/logging/retention_days", "value": "365"}])
  count(data.eu_ai_act.article12.deny) > 0 with input as manifest
}

test_deny_no_oversight_any_spelling_or_agent if {
  every threshold in ["none", "None", " NONE "] {
    every agent in ["none", "assisted", "semi_autonomous", "autonomous"] {
      manifest := json.patch(compliant_high_risk, [
        {"op": "replace", "path": "/oversight/human_in_loop_threshold", "value": threshold},
        {"op": "replace", "path": "/system/agent_type", "value": agent}
      ])
      count(data.eu_ai_act.article14.deny) > 0 with input as manifest
    }
  }
}

test_deny_semi_autonomous_no_autonomy_scope if {
  manifest := json.patch(compliant_high_risk, [{"op": "remove", "path": "/oversight/autonomy_scope"}])
  count(data.eu_ai_act.article14.deny) > 0 with input as manifest
}

# ─── Manifest checks ──────────────────────────────────────────────────────────

test_manifest_complete_passes if {
  count(data.eu_ai_act.manifest.deny) == 0 with input as compliant_high_risk
}

test_deny_empty_manifest if {
  count(data.eu_ai_act.manifest.deny) > 0 with input as {}
}

test_deny_each_missing_section if {
  every section in data.eu_ai_act.manifest.sections {
    manifest := object.remove(compliant_high_risk, [section])
    count(data.eu_ai_act.manifest.deny) > 0 with input as manifest
  }
}

test_deny_each_missing_system_field if {
  every field in data.eu_ai_act.manifest.system_fields {
    manifest := json.remove(compliant_high_risk, [sprintf("system/%v", [field])])
    count(data.eu_ai_act.manifest.deny) > 0 with input as manifest
  }
}

test_deny_misspelt_domain if {
  manifest := json.patch(compliant_high_risk, [{"op": "replace", "path": "/system/use_case_domain", "value": "Employment"}])
  count(data.eu_ai_act.manifest.deny) > 0 with input as manifest
}

test_deny_blank_text if {
  manifest := json.patch(compliant_high_risk, [{"op": "replace", "path": "/oversight/override_mechanism", "value": "  "}])
  count(data.eu_ai_act.manifest.deny) > 0 with input as manifest
}

test_warn_other_domain if {
  manifest := json.patch(compliant_high_risk, [{"op": "replace", "path": "/system/use_case_domain", "value": "other"}])
  count(data.eu_ai_act.manifest.warn) > 0 with input as manifest
}

# The schema file is loaded as data, so the two lists cannot drift apart.
test_allowed_values_match_schema if {
  every field, values in data.eu_ai_act.manifest.allowed {
    values == {v | some v in data.properties.system.properties[field].enum}
  }
}

# The complete manifest should pass every article, not just one.
test_complete_manifest_passes_all if {
  every name in ["manifest", "classification", "article9", "article10", "article12", "article13_50", "article14"] {
    count(data.eu_ai_act[name].deny) == 0 with input as compliant_high_risk
  }
}
