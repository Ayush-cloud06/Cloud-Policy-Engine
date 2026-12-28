# EC2 and security group rules for Terraform plans.
package terraform.aws.ec2

import data.lib.terraform as tf
import rego.v1

admin_ports := {22, 3389}

default_required_tags := {"Environment", "Owner", "CostCenter"}

# Override with a data file: {"config": {"required_tags": ["Owner", ...]}}
required_tags := {t | some t in data.config.required_tags} if {
	count(data.config.required_tags) > 0
} else := default_required_tags

small_instance_types := {"t2.nano", "t2.micro", "t3.nano", "t3.micro", "t3a.nano", "t3a.micro", "t4g.nano", "t4g.micro"}

# --- ingress rules, normalised from the three ways Terraform declares them ---

# Inline ingress blocks on aws_security_group.
ingress_rules contains rule if {
	some sg in tf.resources_of_type("aws_security_group")
	some block in tf.as_array(object.get(sg.values, "ingress", []))
	rule := {
		"address": sg.address,
		"protocol": block.protocol,
		"from_port": object.get(block, "from_port", 0),
		"to_port": object.get(block, "to_port", 0),
		"cidrs": cidrs(block, "cidr_blocks", "ipv6_cidr_blocks"),
	}
}

# Standalone aws_security_group_rule with type = "ingress".
ingress_rules contains rule if {
	some r in tf.resources_of_type("aws_security_group_rule")
	r.values.type == "ingress"
	rule := {
		"address": r.address,
		"protocol": r.values.protocol,
		"from_port": object.get(r.values, "from_port", 0),
		"to_port": object.get(r.values, "to_port", 0),
		"cidrs": cidrs(r.values, "cidr_blocks", "ipv6_cidr_blocks"),
	}
}

# Current aws_vpc_security_group_ingress_rule (one CIDR per rule).
ingress_rules contains rule if {
	some r in tf.resources_of_type("aws_vpc_security_group_ingress_rule")
	rule := {
		"address": r.address,
		"protocol": r.values.ip_protocol,
		"from_port": object.get(r.values, "from_port", 0),
		"to_port": object.get(r.values, "to_port", 0),
		"cidrs": {c | some k in ["cidr_ipv4", "cidr_ipv6"]; c := object.get(r.values, k, null); c != null},
	}
}

cidrs(obj, v4, v6) := {c |
	some k in [v4, v6]
	some c in tf.as_array(object.get(obj, k, []))
	c != null
}

public_rule_on_port(port) := {rule |
	some rule in ingress_rules
	tf.covers_port(rule.protocol, rule.from_port, rule.to_port, port)
	some cidr in rule.cidrs
	cidr in tf.public_cidrs
}

# --- rules -----------------------------------------------------------------

deny contains tf.finding(
	"EC2_SG_ADMIN_PORT_PUBLIC",
	rule.address,
	sprintf("Security group rule %s opens admin port %d to the internet", [rule.address, port]),
) if {
	some port in admin_ports
	some rule in public_rule_on_port(port)
}

deny contains tf.finding(
	"EC2_SG_HTTP_PUBLIC",
	rule.address,
	sprintf("Security group rule %s opens plaintext HTTP (80) to the internet", [rule.address]),
) if {
	some rule in public_rule_on_port(80)
}

deny contains tf.finding(
	"EC2_IMDSV2_NOT_REQUIRED",
	r.address,
	sprintf("%s does not require IMDSv2 (metadata_options.http_tokens must be \"required\")", [r.address]),
) if {
	some r in tf.resources
	r.type in {"aws_instance", "aws_launch_template"}
	not imdsv2_required(r.values)
}

imdsv2_required(values) if {
	some m in tf.as_array(object.get(values, "metadata_options", []))
	m.http_tokens == "required"
}

deny contains tf.finding(
	"EC2_ROOT_VOLUME_UNENCRYPTED",
	r.address,
	sprintf("%s root volume is not encrypted and the plan sets no EBS default encryption", [r.address]),
) if {
	some r in tf.resources_of_type("aws_instance")
	not root_volume_encrypted(r.values)
	not tf.ebs_default_encryption
}

root_volume_encrypted(values) if {
	some d in tf.as_array(object.get(values, "root_block_device", []))
	d.encrypted == true
}

deny contains tf.finding(
	"EC2_REQUIRED_TAGS_MISSING",
	r.address,
	sprintf("%s is missing required tags: %v", [r.address, sort(missing)]),
) if {
	some r in tf.resources_of_type("aws_instance")
	present := {k | some k, v in tf.tags(r); v != ""}
	missing := required_tags - present
	count(missing) > 0
}

deny contains tf.finding(
	"EC2_PROD_UNDERSIZED",
	r.address,
	sprintf("%s uses burstable size %s in production", [r.address, r.values.instance_type]),
) if {
	some r in tf.resources_of_type("aws_instance")
	is_production(r)
	r.values.instance_type in small_instance_types
}

deny contains tf.finding(
	"EC2_PROD_SPOT",
	r.address,
	sprintf("%s uses Spot capacity in production, which AWS can reclaim at two minutes' notice", [r.address]),
) if {
	some r in tf.resources_of_type("aws_instance")
	is_production(r)
	some m in tf.as_array(object.get(r.values, "instance_market_options", []))
	m.market_type == "spot"
}

is_production(r) if lower(object.get(tf.tags(r), "Environment", "")) in {"prod", "production"}
