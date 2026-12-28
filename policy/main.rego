# Entry point: collects findings from every policy package, applies control
# severity and reviewed exceptions, and returns one decision.
#
#   opa eval -d policy -d metadata -d exceptions -i plan.json data.main.report
#   conftest test --policy policy --data metadata --data exceptions plan.json
package main

import rego.v1

severities := {"HIGH", "MEDIUM", "LOW"}

terraform_packages := ["ec2", "s3", "iam", "vpc"]

raw_findings contains f if {
	some pkg in terraform_packages
	some f in data.terraform.aws[pkg].deny
}

raw_findings contains f if {
	some f in data.runtime.aws.deny
}

default controls := {}

controls := data.controls

# The control's severity counts, not the rule author's opinion. A rule with no
# entry (or an invalid severity) in metadata/controls.yaml counts as MEDIUM so
# a person still sees it: fail closed, never silently pass.
severity(id) := s if {
	s := controls[id].severity
	s in severities
} else := "MEDIUM"

iso27001(id) := object.get(controls, [id, "frameworks", "iso27001"], [])

findings contains object.union(f, {
	"severity": severity(f.id),
	"iso27001": iso27001(f.id),
	"mapped": object.get(controls, id_key, null) != null,
}) if {
	some f in raw_findings
	id_key := f.id
}

# --- exceptions --------------------------------------------------------------

default exceptions := []

exceptions := data.exceptions

valid_exception(e) if {
	e.rule_id != ""
	e.resource != ""
	trim_space(object.get(e, "reason", "")) != ""
	trim_space(object.get(e, "owner", "")) != ""
	time.parse_ns("2006-01-02", e.expires)
}

expired(e) if time.parse_ns("2006-01-02", e.expires) <= time.now_ns()

covers(e, f) if {
	e.rule_id == f.id
	e.resource == f.resource
}

excepted contains f if {
	some f in findings
	some e in exceptions
	valid_exception(e)
	not expired(e)
	covers(e, f)
}

expired_exceptions contains e if {
	some e in exceptions
	valid_exception(e)
	expired(e)
}

invalid_exceptions contains e if {
	some e in exceptions
	not valid_exception(e)
}

active := findings - excepted

# --- decision ----------------------------------------------------------------

count_of(sev) := count([f | some f in active; f.severity == sev])

decision := "fail" if {
	count_of("HIGH") > 0
} else := "warn" if {
	count_of("MEDIUM") > 0
} else := "pass"

report := {
	"decision": decision,
	"counts": {s: count_of(s) | some s in severities},
	"findings": sort_findings(active),
	"excepted": sort_findings(excepted),
	"expired_exceptions": [e | some e in expired_exceptions],
	"invalid_exceptions": [e | some e in invalid_exceptions],
}

sort_findings(fs) := [f |
	some key in sort([k | some x in fs; k := concat("|", [x.id, x.resource, x.message])])
	some f in fs
	concat("|", [f.id, f.resource, f.message]) == key
]

# --- conftest interface --------------------------------------------------------

deny contains sprintf("[%s] %s", [f.id, f.message]) if {
	some f in active
	f.severity == "HIGH"
}

warn contains sprintf("[%s] %s (%s)", [f.id, f.message, f.severity]) if {
	some f in active
	f.severity != "HIGH"
}

warn contains sprintf("Exception for %s on %s expired on %s and no longer applies", [e.rule_id, e.resource, e.expires]) if {
	some e in expired_exceptions
}

deny contains sprintf("Exception for %v on %v is missing a reason, owner or valid expiry date", [object.get(e, "rule_id", "?"), object.get(e, "resource", "?")]) if {
	some e in invalid_exceptions
}
