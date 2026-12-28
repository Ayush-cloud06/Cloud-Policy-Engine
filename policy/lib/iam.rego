# Helpers for IAM policy documents found in a plan.
package lib.iam

import data.lib.terraform as tf
import rego.v1

# Parsed statements of a JSON policy string. A policy that references a
# resource created in the same apply is unknown at plan time and is absent
# from planned_values, so it cannot be judged here (see README limitations).
statements(policy_json) := [s |
	is_string(policy_json)
	doc := json.unmarshal(policy_json)
	some s in tf.as_array(object.get(doc, "Statement", []))
]

actions(s) := {lower(a) | some a in tf.as_array(object.get(s, "Action", []))}

resources(s) := {r | some r in tf.as_array(object.get(s, "Resource", []))}

allows(s) if s.Effect == "Allow"

# Principal "*" or {"AWS": "*"}.
any_principal(s) if s.Principal == "*"

any_principal(s) if {
	some p in tf.as_array(object.get(tf.as_object(s.Principal), "AWS", []))
	p == "*"
}
