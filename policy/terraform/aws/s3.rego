# S3 rules for Terraform plans (AWS provider v4+ split bucket resources).
package terraform.aws.s3

import data.lib.terraform as tf
import rego.v1

buckets := tf.resources_of_type("aws_s3_bucket")

public_acls := {"public-read", "public-read-write", "authenticated-read"}

public_grantee_uris := {
	"http://acs.amazonaws.com/groups/global/AllUsers",
	"http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}

# A child resource (aws_s3_bucket_*) that configures this bucket.
configures(child, bucket) if tf.links(child, "bucket", bucket, "bucket")

configures(child, bucket) if tf.links(child, "bucket", bucket, "id")

# --- public ACLs -----------------------------------------------------------

deny contains tf.finding(
	"S3_PUBLIC_ACL",
	r.address,
	sprintf("%s grants a public canned ACL (%s)", [r.address, r.values.acl]),
) if {
	some r in tf.resources
	r.type in {"aws_s3_bucket", "aws_s3_bucket_acl"}
	object.get(r.values, "acl", "") in public_acls
}

deny contains tf.finding(
	"S3_PUBLIC_ACL",
	r.address,
	sprintf("%s grants access to a public group (%s)", [r.address, grantee.uri]),
) if {
	some r in tf.resources_of_type("aws_s3_bucket_acl")
	some acp in tf.as_array(object.get(r.values, "access_control_policy", []))
	some grant in tf.as_array(object.get(acp, "grant", []))
	some grantee in tf.as_array(object.get(grant, "grantee", []))
	object.get(grantee, "uri", "") in public_grantee_uris
}

# --- public access block -----------------------------------------------------

pab_fields := ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]

full_block(values) if every f in pab_fields {
	object.get(values, f, false) == true
}

account_block if {
	some r in tf.resources_of_type("aws_s3_account_public_access_block")
	full_block(r.values)
}

bucket_block(bucket) if {
	some r in tf.resources_of_type("aws_s3_bucket_public_access_block")
	configures(r, bucket)
	full_block(r.values)
}

deny contains tf.finding(
	"S3_PUBLIC_ACCESS_BLOCK_MISSING",
	b.address,
	sprintf("Plan does not establish all four public access block settings for %s at bucket or account level", [b.address]),
) if {
	some b in buckets
	not bucket_block(b)
	not account_block
}

# --- encryption declared in code ---------------------------------------------
# Since January 2023 AWS encrypts new objects with SSE-S3 by default. The rule
# asks for an explicit configuration so the choice of key is reviewable in code.

declares_sse(b) if {
	some r in tf.resources_of_type("aws_s3_bucket_server_side_encryption_configuration")
	configures(r, b)
}

declares_sse(b) if count(tf.as_array(object.get(b.values, "server_side_encryption_configuration", []))) > 0

deny contains tf.finding(
	"S3_SSE_NOT_DECLARED",
	b.address,
	sprintf("Plan does not establish an explicit server-side encryption configuration for %s", [b.address]),
) if {
	some b in buckets
	not declares_sse(b)
}

# --- versioning ----------------------------------------------------------------

versioned(b) if {
	some r in tf.resources_of_type("aws_s3_bucket_versioning")
	configures(r, b)
	some vc in tf.as_array(r.values.versioning_configuration)
	vc.status == "Enabled"
}

versioned(b) if {
	some v in tf.as_array(object.get(b.values, "versioning", []))
	v.enabled == true
}

deny contains tf.finding(
	"S3_VERSIONING_DISABLED",
	b.address,
	sprintf("Plan does not establish enabled versioning for %s", [b.address]),
) if {
	some b in buckets
	not versioned(b)
}

# --- access logging --------------------------------------------------------------

logged(b) if {
	some r in tf.resources_of_type("aws_s3_bucket_logging")
	configures(r, b)
}

logged(b) if count(tf.as_array(object.get(b.values, "logging", []))) > 0

deny contains tf.finding(
	"S3_ACCESS_LOGGING_MISSING",
	b.address,
	sprintf("Plan does not establish server access logging for %s", [b.address]),
) if {
	some b in buckets
	not logged(b)
}
