package terraform.aws.ec2_test

import data.terraform.aws.ec2
import data.test.helpers as h
import rego.v1

sg(ingress) := h.res("aws_security_group", "web", {"name": "web", "ingress": ingress})

ingress(port, cidr) := {"protocol": "tcp", "from_port": port, "to_port": port, "cidr_blocks": [cidr], "ipv6_cidr_blocks": []}

good_instance := h.res("aws_instance", "app", {
	"instance_type": "m6i.large",
	"metadata_options": [{"http_tokens": "required"}],
	"root_block_device": [{"encrypted": true}],
	"tags": {"Environment": "prod", "Owner": "team", "CostCenter": "CC-1"},
})

test_ssh_from_internet_denied if {
	"EC2_SG_ADMIN_PORT_PUBLIC" in h.ids(ec2.deny) with input as h.plan([sg([ingress(22, "0.0.0.0/0")])])
}

test_rdp_inside_port_range_over_ipv6_denied if {
	r := h.res("aws_vpc_security_group_ingress_rule", "wide", {"ip_protocol": "tcp", "from_port": 1000, "to_port": 4000, "cidr_ipv6": "::/0"})
	"EC2_SG_ADMIN_PORT_PUBLIC" in h.ids(ec2.deny) with input as h.plan([r])
}

test_all_protocols_rule_denied if {
	r := h.res("aws_security_group_rule", "all", {"type": "ingress", "protocol": "-1", "from_port": 0, "to_port": 0, "cidr_blocks": ["0.0.0.0/0"]})
	"EC2_SG_ADMIN_PORT_PUBLIC" in h.ids(ec2.deny) with input as h.plan([r])
}

test_egress_rule_ignored if {
	r := h.res("aws_security_group_rule", "out", {"type": "egress", "protocol": "-1", "from_port": 0, "to_port": 0, "cidr_blocks": ["0.0.0.0/0"]})
	count(ec2.deny) == 0 with input as h.plan([r])
}

test_ssh_from_private_range_allowed if {
	count(ec2.deny) == 0 with input as h.plan([sg([ingress(22, "10.0.0.0/8")])])
}

test_https_from_internet_allowed if {
	count(ec2.deny) == 0 with input as h.plan([sg([ingress(443, "0.0.0.0/0")])])
}

test_http_from_internet_flagged if {
	h.ids(ec2.deny) == {"EC2_SG_HTTP_PUBLIC"} with input as h.plan([sg([ingress(80, "0.0.0.0/0")])])
}

test_compliant_instance_has_no_findings if {
	count(ec2.deny) == 0 with input as h.plan([good_instance])
}

test_imdsv1_denied if {
	i := json.patch(good_instance, [{"op": "replace", "path": "/values/metadata_options", "value": [{"http_tokens": "optional"}]}])
	h.ids(ec2.deny) == {"EC2_IMDSV2_NOT_REQUIRED"} with input as h.plan([i])
}

test_missing_metadata_options_denied if {
	i := json.remove(good_instance, ["values/metadata_options"])
	"EC2_IMDSV2_NOT_REQUIRED" in h.ids(ec2.deny) with input as h.plan([i])
}

test_launch_template_checked_for_imdsv2 if {
	lt := h.res("aws_launch_template", "lt", {})
	"EC2_IMDSV2_NOT_REQUIRED" in h.ids(ec2.deny) with input as h.plan([lt])
}

test_unencrypted_root_volume_denied if {
	i := json.remove(good_instance, ["values/root_block_device"])
	"EC2_ROOT_VOLUME_UNENCRYPTED" in h.ids(ec2.deny) with input as h.plan([i])
}

test_ebs_default_encryption_satisfies_root_volume if {
	i := json.remove(good_instance, ["values/root_block_device"])
	d := h.res("aws_ebs_encryption_by_default", "this", {"enabled": true})
	not "EC2_ROOT_VOLUME_UNENCRYPTED" in h.ids(ec2.deny) with input as h.plan([i, d])
}

test_missing_tags_reported if {
	i := json.patch(good_instance, [{"op": "replace", "path": "/values/tags", "value": {"Environment": "dev"}}])
	some f in ec2.deny with input as h.plan([i])
	f.id == "EC2_REQUIRED_TAGS_MISSING"
	contains(f.message, "CostCenter")
}

test_default_tags_count_as_tags if {
	i := json.patch(good_instance, [
		{"op": "replace", "path": "/values/tags", "value": {}},
		{"op": "add", "path": "/values/tags_all", "value": {"Environment": "dev", "Owner": "o", "CostCenter": "c"}},
	])
	count(ec2.deny) == 0 with input as h.plan([i])
}

test_required_tags_can_be_overridden if {
	i := json.patch(good_instance, [{"op": "replace", "path": "/values/tags", "value": {"Environment": "dev"}}])
	count(ec2.deny) == 0 with input as h.plan([i]) with data.config.required_tags as ["Environment"]
}

test_undersized_production_flagged if {
	i := json.patch(good_instance, [{"op": "replace", "path": "/values/instance_type", "value": "t3.micro"}])
	h.ids(ec2.deny) == {"EC2_PROD_UNDERSIZED"} with input as h.plan([i])
}

test_undersized_dev_allowed if {
	i := json.patch(good_instance, [
		{"op": "replace", "path": "/values/instance_type", "value": "t3.micro"},
		{"op": "replace", "path": "/values/tags/Environment", "value": "dev"},
	])
	count(ec2.deny) == 0 with input as h.plan([i])
}

test_spot_in_production_flagged if {
	i := json.patch(good_instance, [{"op": "add", "path": "/values/instance_market_options", "value": [{"market_type": "spot"}]}])
	h.ids(ec2.deny) == {"EC2_PROD_SPOT"} with input as h.plan([i])
}

test_child_module_resources_are_checked if {
	child := json.patch(sg([ingress(22, "0.0.0.0/0")]), [{"op": "replace", "path": "/address", "value": "module.net.aws_security_group.web"}])
	p := {"planned_values": {"root_module": {"child_modules": [{"address": "module.net", "resources": [child]}]}}}
	some f in ec2.deny with input as p
	f.resource == "module.net.aws_security_group.web"
}
