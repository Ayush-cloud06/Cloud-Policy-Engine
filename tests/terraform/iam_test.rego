package terraform.aws.iam_test

import data.terraform.aws.iam
import data.test.helpers as h
import rego.v1

policy(statement) := h.res("aws_iam_policy", "p", {"policy": json.marshal({"Version": "2012-10-17", "Statement": statement})})

test_full_admin_denied if {
	h.ids(iam.deny) == {"IAM_POLICY_FULL_ADMIN"} with input as h.plan([policy([{"Effect": "Allow", "Action": "*", "Resource": "*"}])])
}

test_full_admin_as_single_statement_object if {
	h.ids(iam.deny) == {"IAM_POLICY_FULL_ADMIN"} with input as h.plan([policy({"Effect": "Allow", "Action": ["*"], "Resource": ["*"]})])
}

test_deny_statement_with_wildcards_allowed if {
	count(iam.deny) == 0 with input as h.plan([policy([{"Effect": "Deny", "Action": "*", "Resource": "*"}])])
}

test_service_wildcard_on_all_resources_flagged if {
	h.ids(iam.deny) == {"IAM_POLICY_SERVICE_WILDCARD"} with input as h.plan([policy([{"Effect": "Allow", "Action": "S3:*", "Resource": "*"}])])
}

test_service_wildcard_on_scoped_resource_allowed if {
	count(iam.deny) == 0 with input as h.plan([policy([{"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::b/*"}])])
}

test_scoped_policy_allowed if {
	count(iam.deny) == 0 with input as h.plan([policy([{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": ["arn:aws:s3:::b/*"]}])])
}

test_unknown_policy_is_skipped if {
	# policy JSON that depends on a new resource is absent from planned_values
	count(iam.deny) == 0 with input as h.plan([h.res("aws_iam_policy", "p", {})])
}

test_inline_policy_flagged if {
	"IAM_INLINE_POLICY" in h.ids(iam.deny) with input as h.plan([h.res("aws_iam_role_policy", "inline", {"policy": "{}"})])
}

test_user_and_access_key_flagged if {
	h.ids(iam.deny) == {"IAM_USER_DEFINED", "IAM_USER_ACCESS_KEY"} with input as h.plan([
		h.res("aws_iam_user", "u", {"name": "u"}),
		h.res("aws_iam_access_key", "k", {"user": "u"}),
	])
}

trust(principal, condition) := h.res("aws_iam_role", "r", {"assume_role_policy": json.marshal({"Statement": [object.union(
	{"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"},
	condition,
)]})})

test_role_trusting_any_aws_principal_denied if {
	h.ids(iam.deny) == {"IAM_ROLE_TRUSTS_ANY_PRINCIPAL"} with input as h.plan([trust({"AWS": "*"}, {})])
}

test_role_trusting_star_denied if {
	h.ids(iam.deny) == {"IAM_ROLE_TRUSTS_ANY_PRINCIPAL"} with input as h.plan([trust("*", {})])
}

test_any_principal_with_condition_allowed if {
	count(iam.deny) == 0 with input as h.plan([trust({"AWS": "*"}, {"Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-abc"}}})])
}

test_service_principal_allowed if {
	count(iam.deny) == 0 with input as h.plan([trust({"Service": "ec2.amazonaws.com"}, {})])
}
