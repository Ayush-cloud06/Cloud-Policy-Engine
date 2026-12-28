# IAM rules for Terraform plans.
package terraform.aws.iam

import data.lib.iam
import data.lib.terraform as tf
import rego.v1

policy_types := {"aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"}

inline_policy_types := {"aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"}

policy_statements contains [r.address, s] if {
	some r in tf.resources
	r.type in policy_types
	some s in iam.statements(object.get(r.values, "policy", null))
}

deny contains tf.finding(
	"IAM_POLICY_FULL_ADMIN",
	address,
	sprintf("%s allows every action on every resource (\"*\" on \"*\")", [address]),
) if {
	some [address, s] in policy_statements
	iam.allows(s)
	"*" in iam.actions(s)
	"*" in iam.resources(s)
}

deny contains tf.finding(
	"IAM_POLICY_SERVICE_WILDCARD",
	address,
	sprintf("%s allows %s on all resources", [address, action]),
) if {
	some [address, s] in policy_statements
	iam.allows(s)
	not "*" in iam.actions(s)
	some action in iam.actions(s)
	endswith(action, ":*")
	"*" in iam.resources(s)
}

deny contains tf.finding(
	"IAM_INLINE_POLICY",
	r.address,
	sprintf("%s is an inline policy; use a managed policy so it can be reviewed and reused", [r.address]),
) if {
	some r in tf.resources
	r.type in inline_policy_types
}

deny contains tf.finding(
	"IAM_USER_DEFINED",
	r.address,
	sprintf("%s creates an IAM user; workforce access should be federated into roles", [r.address]),
) if {
	some r in tf.resources_of_type("aws_iam_user")
}

deny contains tf.finding(
	"IAM_USER_ACCESS_KEY",
	r.address,
	sprintf("%s creates a long-lived access key, and its secret ends up in Terraform state", [r.address]),
) if {
	some r in tf.resources_of_type("aws_iam_access_key")
}

deny contains tf.finding(
	"IAM_ROLE_TRUSTS_ANY_PRINCIPAL",
	r.address,
	sprintf("%s can be assumed by any AWS principal without a condition", [r.address]),
) if {
	some r in tf.resources_of_type("aws_iam_role")
	some s in iam.statements(object.get(r.values, "assume_role_policy", null))
	iam.allows(s)
	iam.any_principal(s)
	not s.Condition
}
