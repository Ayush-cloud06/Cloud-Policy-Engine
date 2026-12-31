package terraform.aws.links_test

import data.terraform.aws.s3
import data.terraform.aws.vpc
import data.test.helpers as h
import rego.v1

# A static index produces three references, including the shared block.
test_exact_key_protects_only_one_bucket if {
	first := h.res("aws_s3_bucket", `data["foo.bar]"]`, {})
	second := h.res("aws_s3_bucket", `data["other"]`, {})
	block := h.res("aws_s3_bucket_public_access_block", "first", {
		"block_public_acls": true,
		"block_public_policy": true,
		"ignore_public_acls": true,
		"restrict_public_buckets": true,
	})
	cfg := {"address": block.address, "expressions": {"bucket": {"references": [
		`aws_s3_bucket.data["foo.bar]"].id`, first.address, "aws_s3_bucket.data",
	]}}}
	findings := s3.deny with input as h.plan_with_config([first, second, block], [cfg])
	{f.resource | some f in findings; f.id == "S3_PUBLIC_ACCESS_BLOCK_MISSING"} == {second.address}
}

vpcs := [h.res("aws_vpc", "net[0]", {"id": "vpc-0"}), h.res("aws_vpc", "net[1]", {"id": "vpc-1"})]

unlogged(values, refs) := addresses if {
	log := h.res("aws_flow_log", "record[0]", values)
	cfg := {"address": "aws_flow_log.record", "expressions": {"vpc_id": {"references": refs}}}
	findings := vpc.deny with input as h.plan_with_config(array.concat(vpcs, [log]), [cfg])
	addresses := {f.resource | some f in findings}
}

test_dynamic_index_cannot_prove_coverage if {
	unlogged({}, ["count.index", "aws_vpc.net"]) == {"aws_vpc.net[0]", "aws_vpc.net[1]"}
}

test_multiple_possible_targets_do_not_prove_coverage if {
	unlogged({}, ["aws_vpc.net[0].id", "aws_vpc.net[1].id", "aws_vpc.net"]) == {"aws_vpc.net[0]", "aws_vpc.net[1]"}
}

test_resolved_value_overrides_dependencies if {
	unlogged({"vpc_id": "vpc-1"}, ["aws_vpc.net[0].id", "aws_vpc.net"]) == {"aws_vpc.net[0]"}
}

test_module_instances_do_not_share_flow_logs if {
	a := object.union(h.res("aws_vpc", "net", {}), {"address": `module.region["a"].aws_vpc.net`})
	b := object.union(a, {"address": `module.region["b"].aws_vpc.net`})
	log := object.union(h.res("aws_flow_log", "record", {}), {"address": `module.region["a"].aws_flow_log.record`})
	cfg := h.ref("aws_flow_log", "record", "vpc_id", "aws_vpc.net")
	plan := {
		"planned_values": {"root_module": {"child_modules": [{"resources": [a, log]}, {"resources": [b]}]}},
		"configuration": {"root_module": {"module_calls": {"region": {"module": {"resources": [cfg]}}}}},
	}
	findings := vpc.deny with input as plan
	{f.resource | some f in findings} == {b.address}
}
