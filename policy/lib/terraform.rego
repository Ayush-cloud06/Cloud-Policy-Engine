# Helpers shared by every Terraform-plan policy.
#
# Input is the JSON from `terraform show -json <planfile>`. Rules read
# `planned_values` for attribute values and `configuration` for references,
# because a reference such as `bucket = aws_s3_bucket.logs.id` is unknown
# (absent from planned_values) until apply when the bucket is new.
package lib.terraform

import rego.v1

# Every managed resource in the plan, in the root module and all child modules.
resources contains r if {
	walk(input.planned_values.root_module, [path, r])
	count(path) >= 2
	path[count(path) - 2] == "resources"
	r.mode == "managed"
}

resources_of_type(t) := {r | some r in resources; r.type == t}

# Every resource block in the configuration, with its module prefix so that
# relative references can be turned into full plan addresses.
config_resources contains res if {
	walk(input.configuration.root_module, [path, value])
	count(path) >= 2
	path[count(path) - 2] == "resources"
	prefix := module_prefix(array.slice(path, 0, count(path) - 2))
	res := {
		"address": concat("", [prefix, value.address]),
		"expressions": object.get(value, "expressions", {}),
	}
}

module_prefix(path) := concat("", [sprintf("module.%s.", [path[i + 1]]) |
	some i, step in path
	step == "module_calls"
])

# Terraform instance keys are integers or quoted strings. A string key can
# itself contain dots, closing brackets and escaped quotes.
index_pattern := `\[(?:[0-9]+|"(?:[^"\\]|\\.)*")\]`

strip_index(address) := regex.replace(address, index_pattern, "")

# Remove only the resource suffix, keeping the module's own instance keys.
instance_prefix(address) := regex.replace(address, concat("", [`[^.\[]+\.[^.\[]+`, "(?:", index_pattern, ")?$"]), "")

# Resolved child values take precedence over configuration dependencies.
links(child, attr, parent, parent_attr) if {
	value := object.get(child.values, attr, null)
	value != null
	value == object.get(parent.values, parent_attr, null)
}

# Terraform records both aws_vpc.main[0].id and its less specific prefixes.
# A block alone cannot identify an indexed instance. Reject ambiguous sets
# (dynamic indexes, multiple possible targets) instead of crediting siblings.
links(child, attr, parent, parent_attr) if {
	object.get(child.values, attr, null) == null
	some cfg in config_resources
	cfg.address == strip_index(child.address)
	refs := cfg.expressions[attr].references
	prefix := instance_prefix(child.address)
	instance_prefix(parent.address) == prefix
	target := trim_prefix(parent.address, prefix)
	field := concat(".", [target, parent_attr])
	some ref in refs
	ref in {target, field}
	every dep in refs {
		dep in {strip_index(target), target, field}
	}
}

# --- small value helpers ---------------------------------------------------

as_array(x) := x if is_array(x)

as_array(x) := [x] if not is_array(x)

as_object(x) := x if is_object(x)

as_object(x) := {} if not is_object(x)

# tags_all includes provider default_tags; fall back to tags.
tags(r) := object.union(
	as_object(object.get(r.values, "tags", {})),
	as_object(object.get(r.values, "tags_all", {})),
)

public_cidrs := {"0.0.0.0/0", "::/0"}

all_protocols := {"-1", "all"}

tcp_protocols := {"tcp", "6"}

# True when a rule with this protocol and port range reaches `port`.
covers_port(protocol, _, _, _) if lower(sprintf("%v", [protocol])) in all_protocols

covers_port(protocol, from, to, port) if {
	lower(sprintf("%v", [protocol])) in tcp_protocols
	from <= port
	port <= to
}

# Account-wide EBS default encryption declared in the same plan.
ebs_default_encryption if {
	some r in resources_of_type("aws_ebs_encryption_by_default")
	object.get(r.values, "enabled", true) == true
}

finding(id, resource, message) := {
	"id": id,
	"resource": resource,
	"message": message,
}
