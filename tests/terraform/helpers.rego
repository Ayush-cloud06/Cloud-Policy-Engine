package test.helpers

import rego.v1

# Smallest plan document the policies understand.
plan(resources) := {"planned_values": {"root_module": {"resources": resources}}}

# Same, with configuration blocks for reference-based linking.
plan_with_config(resources, config) := {
	"planned_values": {"root_module": {"resources": resources}},
	"configuration": {"root_module": {"resources": config}},
}

res(type, name, values) := {
	"address": sprintf("%s.%s", [type, name]),
	"mode": "managed",
	"type": type,
	"name": name,
	"values": values,
}

# A configuration block whose `attr` references another resource.
ref(type, name, attr, target) := {
	"address": sprintf("%s.%s", [type, name]),
	"expressions": {attr: {"references": [sprintf("%s.id", [target]), target]}},
}

ids(findings) := {f.id | some f in findings}
