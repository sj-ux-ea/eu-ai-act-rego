package new_rules_test

import future.keywords.if
import future.keywords.in
import data.eu_ai_act_test.compliant_high_risk

dpdp_ok := {
  "lawful_basis": "consent", "notice_given": true, "withdrawal_as_easy_as_consent": true,
  "encryption_or_masking": true, "access_controls": true, "backups": true,
  "breach_notice_to_people": true, "breach_report_to_board": true, "erasure_process": true,
  "uses_children_data": false
}

with_places(places) := json.patch(compliant_high_risk, [
  {"op": "add", "path": "/system/used_in", "value": places},
  {"op": "add", "path": "/dpdp", "value": dpdp_ok}
])

india := with_places(["IN"])

change(path, value) := json.patch(india, [{"op": "add", "path": path, "value": value}])

# ─── Where the system is used ─────────────────────────────────────────────────

test_no_place_means_eu if {
  data.jurisdiction.eu with input as compliant_high_risk
  not data.jurisdiction.india with input as compliant_high_risk
}

test_india_only_skips_eu_rules if {
  bad := json.patch(change("/oversight", {}), [{"op": "replace", "path": "/data_governance/bias_assessment_completed", "value": false}])
  every name in ["classification", "article5", "article9", "article10", "article12", "article13_50", "article14"] {
    count(data.eu_ai_act[name].deny) == 0 with input as bad
    count(data.eu_ai_act[name].warn) == 0 with input as bad
  }
}

test_both_places_checks_both if {
  bad := json.patch(with_places(["EU", "IN"]), [
    {"op": "remove", "path": "/oversight/override_mechanism"},
    {"op": "remove", "path": "/dpdp/backups"}
  ])
  count(data.eu_ai_act.article14.deny) == 1 with input as bad
  count(data.dpdp.finding) == 1 with input as bad
}

test_bad_place_is_blocked_and_eu_still_checked if {
  every places in [[], ["India"], "IN", ["IN", "UK"]] {
    count(data.jurisdiction.deny) == 1 with input as with_places(places)
    data.jurisdiction.eu with input as with_places(places)
  }
}

# ─── EU: Article 5 ────────────────────────────────────────────────────────────

eu_change(path, value) := json.patch(compliant_high_risk, [{"op": "add", "path": path, "value": value}])

test_deny_banned_purposes if {
  every field in ["intended_for_intimate_content_without_consent", "intended_for_child_abuse_material"] {
    count(data.eu_ai_act.article5.deny) == 1 with input as eu_change("/content_risks", {field: true})
  }
}

test_banned_content_needs_safeguards if {
  count(data.eu_ai_act.article5.deny) == 1 with input as eu_change("/content_risks", {"could_produce_banned_content": true})
  count(data.eu_ai_act.article5.deny) == 0 with input as eu_change("/content_risks", {"could_produce_banned_content": true, "safeguards_against_banned_content": true})
}

test_content_generation_must_answer if {
  count(data.eu_ai_act.article5.warn) == 1 with input as eu_change("/system/use_case_domain", "content_generation")
}

# ─── EU: Article 50(3) and 50(4) ──────────────────────────────────────────────

transparency(extra) := eu_change("/transparency", object.union(compliant_high_risk.transparency, extra))

test_exposed_people_must_be_told if {
  every field in ["uses_emotion_recognition", "uses_biometric_categorisation"] {
    count(data.eu_ai_act.article13_50.deny) == 1 with input as transparency({field: true})
    count(data.eu_ai_act.article13_50.deny) == 0 with input as transparency({field: true, "exposed_people_informed": true})
  }
}

test_deepfakes_must_be_disclosed if {
  count(data.eu_ai_act.article13_50.deny) == 1 with input as transparency({"creates_deepfakes": true})
  count(data.eu_ai_act.article13_50.deny) == 0 with input as transparency({"creates_deepfakes": true, "deepfakes_disclosed": true})
}

test_public_text_disclosed_or_reviewed if {
  count(data.eu_ai_act.article13_50.deny) == 1 with input as transparency({"publishes_public_interest_text": true})
  every field in ["public_text_disclosed", "public_text_editorial_review"] {
    count(data.eu_ai_act.article13_50.deny) == 0 with input as transparency({"publishes_public_interest_text": true, field: true})
  }
}

# ─── DPDP ─────────────────────────────────────────────────────────────────────

test_dpdp_complete_passes if {
  count(data.dpdp.finding) == 0 with input as india
}

test_dpdp_not_checked_outside_india if {
  count(data.dpdp.finding) == 0 with input as json.remove(with_places(["EU"]), ["/dpdp"])
}

test_dpdp_not_checked_without_personal_data if {
  bad := json.patch(json.remove(india, ["/dpdp"]), [{"op": "replace", "path": "/data_governance/personal_data_processed", "value": false}])
  count(data.dpdp.finding) == 0 with input as bad
}

test_dpdp_personal_data_must_be_stated if {
  count(data.dpdp.finding) == 1 with input as json.remove(india, ["/data_governance/personal_data_processed"])
}

test_dpdp_missing_section_is_not_a_pass if {
  count(data.dpdp.finding) > 5 with input as json.remove(india, ["/dpdp"])
}

test_dpdp_each_required_field if {
  every field in object.keys(object.union(data.dpdp.always_required, data.dpdp.consent_required)) {
    count(data.dpdp.finding) == 1 with input as change(sprintf("/dpdp/%v", [field]), false)
    count(data.dpdp.finding) == 1 with input as json.remove(india, [sprintf("/dpdp/%v", [field])])
  }
}

test_dpdp_rejects_legitimate_interests if {
  count(data.dpdp.finding) == 1 with input as change("/dpdp/lawful_basis", "legitimate_interests")
}

test_dpdp_legitimate_use_needs_clause_not_notice if {
  base := json.patch(json.remove(india, ["/dpdp/notice_given", "/dpdp/withdrawal_as_easy_as_consent"]), [{"op": "replace", "path": "/dpdp/lawful_basis", "value": "legitimate_use"}])
  count(data.dpdp.finding) == 1 with input as base
  count(data.dpdp.finding) == 0 with input as json.patch(base, [{"op": "add", "path": "/dpdp/legitimate_use_clause", "value": "7(i)"}])
}

test_dpdp_logs_for_a_year if {
  count(data.dpdp.finding) == 1 with input as change("/logging/retention_days", 364)
  count(data.dpdp.finding) == 1 with input as change("/logging/retention_days", "365")
  count(data.dpdp.finding) == 1 with input as change("/logging/enabled", false)
  count(data.dpdp.finding) == 0 with input as change("/logging/retention_days", 365)
}

test_dpdp_children if {
  count(data.dpdp.finding) == 1 with input as json.remove(india, ["/dpdp/uses_children_data"])
  count(data.dpdp.finding) == 2 with input as change("/dpdp/uses_children_data", true)
  good := json.patch(change("/dpdp/uses_children_data", true), [
    {"op": "add", "path": "/dpdp/verifiable_parental_consent", "value": true},
    {"op": "add", "path": "/dpdp/tracks_or_targets_children", "value": false}
  ])
  count(data.dpdp.finding) == 0 with input as good
}

# ─── Warn or block ────────────────────────────────────────────────────────────

broken := change("/dpdp/backups", false)

test_warn_mode if {
  count(data.dpdp.warn) == 1 with input as broken with data.settings.dpdp_mode as "warn"
  count(data.dpdp.deny) == 0 with input as broken with data.settings.dpdp_mode as "warn"
}

test_block_mode if {
  count(data.dpdp.deny) == 1 with input as broken with data.settings.dpdp_mode as "block"
  count(data.dpdp.warn) == 0 with input as broken with data.settings.dpdp_mode as "block"
}

test_misspelt_mode_is_blocked if {
  count(data.dpdp.deny) == 1 with input as india with data.settings.dpdp_mode as "blok"
}

# ─── Answers that look filled in but are not ──────────────────────────────────

test_dpdp_junk_section_is_not_a_pass if {
  every junk in ["n/a", [], 5, false, null] {
    count(data.dpdp.finding) > 5 with input as change("/dpdp", junk)
    count(data.eu_ai_act.manifest.deny) >= 1 with input as change("/dpdp", junk)
  }
}

test_yes_no_as_text_is_blocked if {
  every path in ["/data_governance/bias_assessment_completed", "/logging/enabled", "/dpdp/backups"] {
    every word in ["no", "Yes", "false"] {
      count(data.eu_ai_act.manifest.deny) == 1 with input as change(path, word)
    }
  }
}

test_text_field_must_be_text if {
  count(data.eu_ai_act.manifest.deny) == 1 with input as change("/oversight/override_mechanism", true)
}

test_clause_must_be_text if {
  bad := json.patch(india, [
    {"op": "replace", "path": "/dpdp/lawful_basis", "value": "legitimate_use"},
    {"op": "add", "path": "/dpdp/legitimate_use_clause", "value": 7}
  ])
  count(data.dpdp.finding) == 1 with input as bad
}

test_dpdp_section_without_india_is_blocked if {
  count(data.eu_ai_act.manifest.deny) == 1 with input as with_places(["EU"])
  count(data.eu_ai_act.manifest.deny) == 1 with input as json.remove(india, ["/system/used_in"])
  count(data.eu_ai_act.manifest.deny) == 0 with input as india
}
