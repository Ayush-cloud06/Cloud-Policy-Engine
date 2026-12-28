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
		"prefix": prefix,
		"expressions": object.get(value, "expressions", {}),
	}
}

module_prefix(path) := concat("", [sprintf("module.%s.", [path[i + 1]]) |
	some i, step in path
	step == "module_calls"
])

# Plan address without instance keys: module.a["x"].aws_s3_bucket.b[0] -> module.a.aws_s3_bucket.b
strip_index(address) := regex.replace(address, `\[[^\]]*\]`, "")

# child.values[attr] points at parent: either the literal values match
# (both known at plan time) or the configuration references the parent.
links(child, attr, parent, parent_attr) if {
	value := object.get(child.values, attr, null)
	value != null
	value == object.get(parent.values, parent_attr, null)
}

links(child, attr, parent, _) if {
	some cfg in config_resources
	cfg.address == strip_index(child.address)
	expr := object.get(cfg.expressions, attr, {})
	some ref in object.get(expr, "references", [])
	target := concat("", [cfg.prefix, ref, "."])
	startswith(target, concat("", [strip_index(parent.address), "."]))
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
