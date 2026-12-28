package dpdp

import future.keywords.contains
import future.keywords.if
import future.keywords.in
import data.jurisdiction

# India: Digital Personal Data Protection Act, 2023 and Rules, 2025.
# The duties below apply from 13 May 2027.
#
# settings/settings.json decides what happens when a check fails:
#   "dpdp_mode": "warn"   the message is shown, the pull request can still merge
#   "dpdp_mode": "block"  the check fails
#
# If the settings folder is not passed to Conftest, the mode is warn.
#
# Not covered: Consent Managers, transfers outside India, extra duties of
# Significant Data Fiduciaries, and the exemptions for some uses of children's data.

modes := {"warn", "block"}

default mode := "warn"

mode := data.settings.dpdp_mode

minimum_log_days := 365

# Anything other than a filled-in section counts as nothing declared.
default declared := {}

declared := input.dpdp if is_object(input.dpdp)

personal_data := object.get(input, ["data_governance", "personal_data_processed"], null)

default applies := false

applies if {
  jurisdiction.india
  personal_data == true
}

# Yes/no fields that must be true for every system that uses personal data in India.
always_required := {
  "encryption_or_masking": "Rule 6: Personal data must be protected, for example by encryption or masking.",
  "access_controls": "Rule 6: Access to personal data must be controlled.",
  "backups": "Rule 6: There must be backups so that processing can continue after a loss.",
  "breach_notice_to_people": "Rule 7: People affected by a breach must be told without delay.",
  "breach_report_to_board": "Rule 7: A breach must be reported to the Data Protection Board without delay, with full details within 72 hours.",
  "erasure_process": "Section 8(7): Personal data must be erased when consent is withdrawn or the purpose is over, unless a law requires it to be kept."
}

# Extra yes/no fields when the basis is consent.
consent_required := {
  "notice_given": "Section 5 and Rule 3: People must get a clear notice of what data is used and why.",
  "withdrawal_as_easy_as_consent": "Section 6(4): Withdrawing consent must be as easy as giving it."
}

finding contains msg if {
  jurisdiction.india
  not is_boolean(personal_data)
  msg := "State whether the system uses personal data. Set data_governance.personal_data_processed to true or false."
}

finding contains msg if {
  applies
  not object.get(declared, "lawful_basis", "") in {"consent", "legitimate_use"}
  msg := "Section 4: Use either consent or a legitimate use listed in section 7. Set dpdp.lawful_basis to consent or legitimate_use. GDPR 'legitimate interests' is not a basis here."
}

finding contains msg if {
  applies
  declared.lawful_basis == "legitimate_use"
  not clause_given
  msg := "Section 7: Say which listed use applies. Set dpdp.legitimate_use_clause, for example 7(i)."
}

clause_given if {
  is_string(declared.legitimate_use_clause)
  trim_space(declared.legitimate_use_clause) != ""
}

finding contains msg if {
  applies
  some field, text in always_required
  object.get(declared, field, false) != true
  msg := sprintf("%v Set dpdp.%v = true.", [text, field])
}

finding contains msg if {
  applies
  declared.lawful_basis == "consent"
  some field, text in consent_required
  object.get(declared, field, false) != true
  msg := sprintf("%v Set dpdp.%v = true.", [text, field])
}

finding contains msg if {
  applies
  not logs_kept_long_enough
  msg := "Rules 6 and 8(3): Logs must be on and kept for at least one year. Set logging.enabled = true and logging.retention_days >= 365."
}

logs_kept_long_enough if {
  input.logging.enabled == true
  is_number(input.logging.retention_days)
  input.logging.retention_days >= minimum_log_days
}

finding contains msg if {
  applies
  not is_boolean(object.get(declared, "uses_children_data", null))
  msg := "Section 9: State whether the system uses data of anyone under 18. Set dpdp.uses_children_data to true or false."
}

finding contains msg if {
  applies
  declared.uses_children_data == true
  object.get(declared, "verifiable_parental_consent", false) != true
  msg := "Section 9(1) and Rule 10: Data of under-18s needs verifiable consent from a parent or guardian. Set dpdp.verifiable_parental_consent = true."
}

finding contains msg if {
  applies
  declared.uses_children_data == true
  object.get(declared, "tracks_or_targets_children", true) != false
  msg := "Section 9(3): Tracking children, or showing them targeted ads, is not allowed. Set dpdp.tracks_or_targets_children = false once this is true of the system."
}

deny contains msg if {
  mode == "block"
  some text in finding
  msg := sprintf("DPDP %v", [text])
}

warn contains msg if {
  mode == "warn"
  some text in finding
  msg := sprintf("DPDP (applies from 13 May 2027) %v", [text])
}

# A misspelt mode must not hide the results.
deny contains msg if {
  not mode in modes
  msg := sprintf("Settings: dpdp_mode is '%v'. Use warn or block.", [mode])
}
