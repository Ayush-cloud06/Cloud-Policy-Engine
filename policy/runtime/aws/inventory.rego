# Rules for a runtime inventory snapshot of an AWS account.
#
# Input schema (see fixtures/runtime/inventory.json and README):
#   buckets[]:   name, public_access_block{BlockPublicAcls, IgnorePublicAcls,
#                BlockPublicPolicy, RestrictPublicBuckets} or null, acl_public
#   instances[]: id, http_tokens ("required" | "optional"), state
#   iam_users[]: name, console_access, mfa_enabled, access_keys[]{key_suffix, age_days, active}
package runtime.aws

import data.lib.terraform as tf
import rego.v1

pab_keys := ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"]

max_key_age_days := 90

deny contains tf.finding(
	"RT_S3_PUBLIC_ACCESS_BLOCK",
	b.name,
	sprintf("Bucket %s does not have all four public access block settings enabled", [b.name]),
) if {
	some b in input.buckets
	not fully_blocked(b)
}

fully_blocked(b) if every k in pab_keys {
	object.get(tf.as_object(b.public_access_block), k, false) == true
}

deny contains tf.finding(
	"RT_S3_PUBLIC_ACL",
	b.name,
	sprintf("Bucket %s has an ACL grant to a public group", [b.name]),
) if {
	some b in input.buckets
	b.acl_public == true
}

deny contains tf.finding(
	"RT_EC2_IMDSV2_NOT_REQUIRED",
	i.id,
	sprintf("Instance %s accepts IMDSv1 requests", [i.id]),
) if {
	some i in input.instances
	object.get(i, "state", "running") != "terminated"
	i.http_tokens != "required"
}

deny contains tf.finding(
	"RT_IAM_CONSOLE_WITHOUT_MFA",
	u.name,
	sprintf("IAM user %s can sign in to the console without MFA", [u.name]),
) if {
	some u in input.iam_users
	u.console_access == true
	u.mfa_enabled != true
}

deny contains tf.finding(
	"RT_IAM_ACCESS_KEY_OLD",
	sprintf("%s/%s", [u.name, k.key_suffix]),
	sprintf("Active access key ending %s for %s is %d days old (limit %d)", [k.key_suffix, u.name, k.age_days, max_key_age_days]),
) if {
	some u in input.iam_users
	some k in u.access_keys
	k.active == true
	k.age_days > max_key_age_days
}
