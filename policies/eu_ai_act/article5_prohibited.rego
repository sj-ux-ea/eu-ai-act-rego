package eu_ai_act.article5

import future.keywords.contains
import future.keywords.if
import data.jurisdiction

# EU AI Act, Article 5(1)(ba) and (bb): two bans that apply from 2 December 2026.
# They cover AI that makes or alters
#   (ba) realistic intimate images, video or audio of an identifiable person
#        without that person's explicit consent
#   (bb) child sexual abuse material
#
# Under Article 5(1a) a provider is caught if that is the purpose of the system, or if
# the system can foreseeably produce it and has no adequate safeguards.
# These checks rely on what the manifest declares.

risks := object.get(input, "content_risks", {})

deny contains msg if {
  jurisdiction.eu
  risks.intended_for_intimate_content_without_consent == true
  msg := "Article 5(1)(ba): AI that makes intimate content of a person without their consent is banned in the EU."
}

deny contains msg if {
  jurisdiction.eu
  risks.intended_for_child_abuse_material == true
  msg := "Article 5(1)(bb): AI that makes child sexual abuse material is banned in the EU."
}

deny contains msg if {
  jurisdiction.eu
  risks.could_produce_banned_content == true
  not risks.safeguards_against_banned_content
  msg := "Article 5(1a): The system could produce banned intimate or child abuse content and declares no safeguards. Add safeguards and set content_risks.safeguards_against_banned_content = true."
}

warn contains msg if {
  jurisdiction.eu
  input.system.use_case_domain == "content_generation"
  not is_boolean(object.get(risks, "could_produce_banned_content", null))
  msg := "Article 5(1a): Content generation system does not say whether it could produce banned intimate or child abuse content. Set content_risks.could_produce_banned_content."
}
