package terraform.aws.vpc_test

import data.terraform.aws.vpc
import data.test.helpers as h
import rego.v1

vpc_res := h.res("aws_vpc", "main", {"cidr_block": "10.0.0.0/16"})

test_vpc_without_flow_log_flagged if {
	h.ids(vpc.deny) == {"VPC_FLOW_LOGS_MISSING"} with input as h.plan([vpc_res])
}

test_flow_log_linked_by_reference if {
	fl := h.res("aws_flow_log", "main", {"traffic_type": "ALL"})
	p := h.plan_with_config([vpc_res, fl], [h.ref("aws_flow_log", "main", "vpc_id", "aws_vpc.main")])
	count(vpc.deny) == 0 with input as p
}

test_flow_log_for_another_vpc_does_not_count if {
	other := h.res("aws_vpc", "other", {})
	fl := h.res("aws_flow_log", "main", {})
	p := h.plan_with_config([vpc_res, other, fl], [h.ref("aws_flow_log", "main", "vpc_id", "aws_vpc.other")])
	some f in vpc.deny with input as p
	f.resource == "aws_vpc.main"
}

test_default_vpc_flagged if {
	h.ids(vpc.deny) == {"VPC_DEFAULT_VPC_MANAGED"} with input as h.plan([h.res("aws_default_vpc", "d", {})])
}

test_default_sg_with_rules_flagged if {
	sg := h.res("aws_default_security_group", "d", {"ingress": [{"protocol": "-1", "self": true}], "egress": []})
	h.ids(vpc.deny) == {"VPC_DEFAULT_SG_ALLOWS_TRAFFIC"} with input as h.plan([sg])
}

test_empty_default_sg_allowed if {
	count(vpc.deny) == 0 with input as h.plan([h.res("aws_default_security_group", "d", {"ingress": [], "egress": []})])
}

test_nacl_ssh_from_internet_flagged if {
	acl := h.res("aws_network_acl", "a", {"ingress": [{"action": "allow", "protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_block": "0.0.0.0/0", "ipv6_cidr_block": ""}]})
	h.ids(vpc.deny) == {"VPC_NACL_ADMIN_PORT_PUBLIC"} with input as h.plan([acl])
}

test_nacl_deny_entry_ignored if {
	acl := h.res("aws_network_acl", "a", {"ingress": [{"action": "deny", "protocol": "-1", "from_port": 0, "to_port": 0, "cidr_block": "0.0.0.0/0"}]})
	count(vpc.deny) == 0 with input as h.plan([acl])
}

test_standalone_nacl_rule_flagged if {
	r := h.res("aws_network_acl_rule", "r", {"egress": false, "rule_action": "allow", "protocol": "-1", "from_port": 0, "to_port": 0, "ipv6_cidr_block": "::/0"})
	h.ids(vpc.deny) == {"VPC_NACL_ADMIN_PORT_PUBLIC"} with input as h.plan([r])
}

test_standalone_egress_nacl_rule_ignored if {
	r := h.res("aws_network_acl_rule", "r", {"egress": true, "rule_action": "allow", "protocol": "-1", "from_port": 0, "to_port": 0, "cidr_block": "0.0.0.0/0"})
	count(vpc.deny) == 0 with input as h.plan([r])
}

test_subnet_public_ip_flagged if {
	h.ids(vpc.deny) == {"VPC_SUBNET_AUTO_PUBLIC_IP"} with input as h.plan([h.res("aws_subnet", "s", {"map_public_ip_on_launch": true})])
}
