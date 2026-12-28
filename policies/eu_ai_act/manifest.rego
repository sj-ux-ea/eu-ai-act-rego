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

# These sections can be left out, but if present they must be filled in properly.
deny contains msg if {
  some section in {"content_risks", "dpdp", "conformity"}
  value := input[section]
  not is_object(value)
  msg := sprintf("Manifest: section '%v' must be an object.", [section])
}

# "no" in quotes is text, and text counts as true. Yes/no answers must be true or false.
deny contains msg if {
  some section in sections | {"content_risks", "dpdp", "conformity"}
  some field, value in input[section]
  is_string(value)
  lower(trim_space(value)) in {"yes", "no", "true", "false"}
  msg := sprintf("Manifest: %v.%v is the text \"%v\". Use true or false without quotes, or describe it in words.", [section, field, value])
}

text_fields := {
  "oversight": {"human_in_loop_threshold", "override_mechanism", "responsible_person", "autonomy_scope"},
  "logging": {"storage_location"},
  "data_governance": {"gdpr_lawful_basis", "gdpr_article9_condition", "data_provenance_url"},
  "risk_management": {"risk_assessment_url"},
  "dpdp": {"lawful_basis", "legitimate_use_clause"}
}

deny contains msg if {
  some section, fields in text_fields
  some field in fields
  value := input[section][field]
  not is_string(value)
  msg := sprintf("Manifest: %v.%v must be text.", [section, field])
}

# A DPDP section with no "IN" would be skipped without anyone noticing.
deny contains msg if {
  input.dpdp
  not "IN" in object.get(input, ["system", "used_in"], [])
  msg := "Manifest: there is a dpdp section, but system.used_in does not include \"IN\", so DPDP would not be checked. Add \"IN\" or remove the section."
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
