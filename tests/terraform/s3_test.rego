package terraform.aws.s3_test

import data.terraform.aws.s3
import data.test.helpers as h
import rego.v1

bucket := h.res("aws_s3_bucket", "data", {"bucket": "data-bucket"})

pab_values := {"bucket": "data-bucket", "block_public_acls": true, "block_public_policy": true, "ignore_public_acls": true, "restrict_public_buckets": true}

# Child resources linked by literal bucket name.
compliant := [
	bucket,
	h.res("aws_s3_bucket_public_access_block", "data", pab_values),
	h.res("aws_s3_bucket_server_side_encryption_configuration", "data", {"bucket": "data-bucket"}),
	h.res("aws_s3_bucket_versioning", "data", {"bucket": "data-bucket", "versioning_configuration": [{"status": "Enabled"}]}),
	h.res("aws_s3_bucket_logging", "data", {"bucket": "data-bucket"}),
]

without(type) := [r | some r in compliant; r.type != type]

test_compliant_bucket_has_no_findings if {
	count(s3.deny) == 0 with input as h.plan(compliant)
}

test_bare_bucket_reports_every_gap if {
	h.ids(s3.deny) == {"S3_PUBLIC_ACCESS_BLOCK_MISSING", "S3_SSE_NOT_DECLARED", "S3_VERSIONING_DISABLED", "S3_ACCESS_LOGGING_MISSING"} with input as h.plan([bucket])
}

test_public_canned_acl_denied if {
	acl := h.res("aws_s3_bucket_acl", "data", {"bucket": "data-bucket", "acl": "public-read"})
	"S3_PUBLIC_ACL" in h.ids(s3.deny) with input as h.plan(array.concat(compliant, [acl]))
}

test_private_acl_allowed if {
	acl := h.res("aws_s3_bucket_acl", "data", {"bucket": "data-bucket", "acl": "private"})
	count(s3.deny) == 0 with input as h.plan(array.concat(compliant, [acl]))
}

test_public_grantee_denied if {
	acl := h.res("aws_s3_bucket_acl", "data", {"access_control_policy": [{"grant": [{"grantee": [{"uri": "http://acs.amazonaws.com/groups/global/AllUsers"}], "permission": "READ"}]}]})
	"S3_PUBLIC_ACL" in h.ids(s3.deny) with input as h.plan([acl])
}

test_partial_public_access_block_denied if {
	partial := h.res("aws_s3_bucket_public_access_block", "data", json.patch(pab_values, [{"op": "replace", "path": "/restrict_public_buckets", "value": false}]))
	"S3_PUBLIC_ACCESS_BLOCK_MISSING" in h.ids(s3.deny) with input as h.plan(array.concat(without("aws_s3_bucket_public_access_block"), [partial]))
}

test_account_level_block_satisfies if {
	account := h.res("aws_s3_account_public_access_block", "this", json.remove(pab_values, ["bucket"]))
	not "S3_PUBLIC_ACCESS_BLOCK_MISSING" in h.ids(s3.deny) with input as h.plan(array.concat(without("aws_s3_bucket_public_access_block"), [account]))
}

test_block_on_another_bucket_does_not_count if {
	other := h.res("aws_s3_bucket_public_access_block", "other", json.patch(pab_values, [{"op": "replace", "path": "/bucket", "value": "other-bucket"}]))
	"S3_PUBLIC_ACCESS_BLOCK_MISSING" in h.ids(s3.deny) with input as h.plan(array.concat(without("aws_s3_bucket_public_access_block"), [other]))
}

test_link_through_configuration_reference if {
	# The bucket id is unknown at plan time, so the child has no bucket value;
	# the configuration still names aws_s3_bucket.data.
	pab := h.res("aws_s3_bucket_public_access_block", "data", json.remove(pab_values, ["bucket"]))
	p := h.plan_with_config(
		array.concat(without("aws_s3_bucket_public_access_block"), [pab]),
		[h.ref("aws_s3_bucket_public_access_block", "data", "bucket", "aws_s3_bucket.data")],
	)
	count(s3.deny) == 0 with input as p
}

test_suspended_versioning_flagged if {
	v := h.res("aws_s3_bucket_versioning", "data", {"bucket": "data-bucket", "versioning_configuration": [{"status": "Suspended"}]})
	h.ids(s3.deny) == {"S3_VERSIONING_DISABLED"} with input as h.plan(array.concat(without("aws_s3_bucket_versioning"), [v]))
}

test_legacy_inline_blocks_accepted if {
	legacy := h.res("aws_s3_bucket", "legacy", {
		"bucket": "legacy",
		"server_side_encryption_configuration": [{"rule": []}],
		"versioning": [{"enabled": true}],
		"logging": [{"target_bucket": "logs"}],
	})
	account := h.res("aws_s3_account_public_access_block", "this", json.remove(pab_values, ["bucket"]))
	count(s3.deny) == 0 with input as h.plan([legacy, account])
}
