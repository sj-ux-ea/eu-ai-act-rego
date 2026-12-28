package jurisdiction

import future.keywords.contains
import future.keywords.every
import future.keywords.if
import future.keywords.in

# Where the system is used decides which law is checked.
# system.used_in is a list: ["EU"], ["IN"] or ["EU", "IN"].
# If it is left out, the system is treated as used in the EU.

known := {"EU", "IN"}

used_in := object.get(input, ["system", "used_in"], ["EU"])

default eu := false

eu if "EU" in used_in

# A bad or empty list must not switch the checks off.
eu if not valid

default india := false

india if "IN" in used_in

default valid := false

valid if {
  is_array(used_in)
  count(used_in) > 0
  every place in used_in { place in known }
}

deny contains msg if {
  not valid
  msg := "Manifest: system.used_in must be a list with \"EU\", \"IN\" or both."
}
