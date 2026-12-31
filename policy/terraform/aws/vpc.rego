# VPC and network ACL rules for Terraform plans.
package terraform.aws.vpc

import data.lib.terraform as tf
import rego.v1

admin_ports := {22, 3389}

has_flow_log(vpc) if {
	some fl in tf.resources_of_type("aws_flow_log")
	tf.links(fl, "vpc_id", vpc, "id")
}

deny contains tf.finding(
	"VPC_FLOW_LOGS_MISSING",
	vpc.address,
	sprintf("Plan does not establish a flow log for %s", [vpc.address]),
) if {
	some vpc in tf.resources_of_type("aws_vpc")
	not has_flow_log(vpc)
}

deny contains tf.finding(
	"VPC_DEFAULT_VPC_MANAGED",
	r.address,
	sprintf("%s brings the default VPC under management; workloads should use a purpose-built VPC", [r.address]),
) if {
	some r in tf.resources_of_type("aws_default_vpc")
}

deny contains tf.finding(
	"VPC_DEFAULT_SG_ALLOWS_TRAFFIC",
	r.address,
	sprintf("%s keeps ingress or egress rules on the default security group", [r.address]),
) if {
	some r in tf.resources_of_type("aws_default_security_group")
	count(tf.as_array(object.get(r.values, "ingress", []))) + count(tf.as_array(object.get(r.values, "egress", []))) > 0
}

# NACL ingress entries in one shape: inline blocks and aws_network_acl_rule.
nacl_ingress contains entry if {
	some acl in tf.resources_of_type("aws_network_acl")
	some e in tf.as_array(object.get(acl.values, "ingress", []))
	entry := {
		"address": acl.address,
		"action": lower(e.action),
		"protocol": e.protocol,
		"from_port": object.get(e, "from_port", 0),
		"to_port": object.get(e, "to_port", 0),
		"cidrs": {c | some k in ["cidr_block", "ipv6_cidr_block"]; c := object.get(e, k, ""); c != ""},
	}
}

nacl_ingress contains entry if {
	some r in tf.resources_of_type("aws_network_acl_rule")
	object.get(r.values, "egress", false) == false
	entry := {
		"address": r.address,
		"action": lower(r.values.rule_action),
		"protocol": r.values.protocol,
		"from_port": object.get(r.values, "from_port", 0),
		"to_port": object.get(r.values, "to_port", 0),
		"cidrs": {c | some k in ["cidr_block", "ipv6_cidr_block"]; c := object.get(r.values, k, ""); c != null; c != ""},
	}
}

deny contains tf.finding(
	"VPC_NACL_ADMIN_PORT_PUBLIC",
	entry.address,
	sprintf("%s allows port %d from the internet", [entry.address, port]),
) if {
	some entry in nacl_ingress
	entry.action == "allow"
	some port in admin_ports
	tf.covers_port(entry.protocol, entry.from_port, entry.to_port, port)
	some cidr in entry.cidrs
	cidr in tf.public_cidrs
}

deny contains tf.finding(
	"VPC_SUBNET_AUTO_PUBLIC_IP",
	r.address,
	sprintf("%s gives every instance a public IP at launch", [r.address]),
) if {
	some r in tf.resources_of_type("aws_subnet")
	object.get(r.values, "map_public_ip_on_launch", false) == true
}
