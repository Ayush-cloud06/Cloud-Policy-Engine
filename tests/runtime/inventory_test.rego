package runtime.aws_test

import data.runtime.aws
import rego.v1

full_block := {"BlockPublicAcls": true, "IgnorePublicAcls": true, "BlockPublicPolicy": true, "RestrictPublicBuckets": true}

clean := {
	"buckets": [{"name": "logs", "public_access_block": full_block, "acl_public": false}],
	"instances": [{"id": "i-1", "http_tokens": "required", "state": "running"}],
	"iam_users": [{"name": "alice", "console_access": true, "mfa_enabled": true, "access_keys": [{"key_suffix": "AB12", "age_days": 30, "active": true}]}],
}

ids(input_doc) := {f.id | some f in aws.deny with input as input_doc}

test_clean_inventory_has_no_findings if {
	count(ids(clean)) == 0
}

test_missing_block_flagged if {
	ids({"buckets": [{"name": "b", "public_access_block": null, "acl_public": false}]}) == {"RT_S3_PUBLIC_ACCESS_BLOCK"}
}

test_partial_block_flagged if {
	partial := json.patch(full_block, [{"op": "replace", "path": "/IgnorePublicAcls", "value": false}])
	ids({"buckets": [{"name": "b", "public_access_block": partial, "acl_public": false}]}) == {"RT_S3_PUBLIC_ACCESS_BLOCK"}
}

test_public_acl_flagged if {
	ids({"buckets": [{"name": "b", "public_access_block": full_block, "acl_public": true}]}) == {"RT_S3_PUBLIC_ACL"}
}

test_imdsv1_instance_flagged if {
	ids({"instances": [{"id": "i-2", "http_tokens": "optional", "state": "running"}]}) == {"RT_EC2_IMDSV2_NOT_REQUIRED"}
}

test_terminated_instance_ignored if {
	count(ids({"instances": [{"id": "i-3", "http_tokens": "optional", "state": "terminated"}]})) == 0
}

test_console_without_mfa_flagged if {
	ids({"iam_users": [{"name": "bob", "console_access": true, "mfa_enabled": false, "access_keys": []}]}) == {"RT_IAM_CONSOLE_WITHOUT_MFA"}
}

test_old_active_key_flagged if {
	ids({"iam_users": [{"name": "bob", "console_access": false, "access_keys": [{"key_suffix": "ZZ99", "age_days": 120, "active": true}]}]}) == {"RT_IAM_ACCESS_KEY_OLD"}
}

test_old_inactive_key_ignored if {
	count(ids({"iam_users": [{"name": "bob", "console_access": false, "access_keys": [{"key_suffix": "ZZ99", "age_days": 400, "active": false}]}]})) == 0
}
