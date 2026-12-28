package eu_ai_act.manifest

import future.keywords.contains
import future.keywords.if
import future.keywords.in

# Checks that the manifest is filled in properly before any article is checked.
# Without this, a missing field or a misspelt domain would skip the high-risk rules.
# The lists below match schemas/ai-system.schema.json, and a test keeps them the same.

sections := {"system", "data_governance", "logging", "oversight", "transparency", "risk_management"}

system_fields := {"id", "name", "version", "risk_tier", "use_case_domain", "agent_type", "deployer"}

allowed := {
  "risk_tier": {"minimal", "limited", "high", "unacceptable"},
  "agent_type": {"none", "assisted", "semi_autonomous", "autonomous"},
  "use_case_domain": {
    "employment", "credit_scoring", "insurance", "biometrics", "education",
    "law_enforcement", "healthcare_critical", "critical_infrastructure",
    "migration_asylum", "administration_of_justice", "essential_public_services",
    "customer_support", "internal_tooling", "code_generation",
    "content_generation", "analytics", "other"
  }
}

deny contains msg if {
  some section in sections
  not is_object(object.get(input, section, null))
  msg := sprintf("Manifest: section '%v' is missing.", [section])
}

deny contains msg if {
  some field in system_fields
  not filled(object.get(input, ["system", field], ""))
  msg := sprintf("Manifest: system.%v is missing or empty.", [field])
}

deny contains msg if {
  some field, values in allowed
  value := input.system[field]
  filled(value)
  not value in values
  msg := sprintf("Manifest: system.%v '%v' is not a known value. Use one of: %v", [field, value, concat(", ", sort(values))])
}

# A field left blank is treated as an error rather than as an answer.
deny contains msg if {
  some section in sections
  some field, value in input[section]
  is_string(value)
  not filled(value)
  section != "system"
  msg := sprintf("Manifest: %v.%v is empty.", [section, field])
}

# "other" cannot be checked against Annex III, so a person has to look at it.
warn contains msg if {
  input.system.use_case_domain == "other"
  msg := "Annex III: use_case_domain is 'other', so high-risk status was not checked automatically. Ask someone to confirm the risk tier."
}

filled(value) if {
  is_string(value)
  trim_space(value) != ""
}
