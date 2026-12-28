package main_test

import data.main
import data.test.helpers as h
import rego.v1

# 2027-01-01T00:00:00Z
jan_2027 := 1798761600000000000

open_ssh := h.plan([h.res("aws_security_group", "web", {"ingress": [{"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]}]})])

open_http := h.plan([h.res("aws_security_group", "web", {"ingress": [{"protocol": "tcp", "from_port": 80, "to_port": 80, "cidr_blocks": ["0.0.0.0/0"]}]})])

controls := {
	"EC2_SG_ADMIN_PORT_PUBLIC": {"severity": "HIGH", "frameworks": {"iso27001": ["A.8.20"]}},
	"EC2_SG_HTTP_PUBLIC": {"severity": "MEDIUM", "frameworks": {"iso27001": ["A.8.20"]}},
}

exception(rule, expires) := {"rule_id": rule, "resource": "aws_security_group.web", "reason": "reviewed", "owner": "me", "expires": expires}

test_high_finding_fails if {
	main.decision == "fail" with input as open_ssh with data.controls as controls with data.exceptions as []
}

test_medium_finding_warns if {
	main.decision == "warn" with input as open_http with data.controls as controls with data.exceptions as []
}

test_empty_plan_passes if {
	main.decision == "pass" with input as h.plan([]) with data.controls as controls with data.exceptions as []
}

test_finding_carries_control_metadata if {
	some f in main.findings with input as open_ssh with data.controls as controls with data.exceptions as []
	f.severity == "HIGH"
	f.iso27001 == ["A.8.20"]
	f.mapped == true
}

test_unmapped_rule_counts_as_medium if {
	some f in main.findings with input as open_ssh with data.controls as {} with data.exceptions as []
	f.severity == "MEDIUM"
	f.mapped == false
}

test_invalid_severity_counts_as_medium if {
	bad := {"EC2_SG_ADMIN_PORT_PUBLIC": {"severity": "CRITICAL!"}}
	some f in main.findings with input as open_ssh with data.controls as bad with data.exceptions as []
	f.severity == "MEDIUM"
}

test_active_exception_removes_finding_from_decision if {
	exc := [exception("EC2_SG_ADMIN_PORT_PUBLIC", "2027-06-30")]
	main.decision == "pass" with input as open_ssh with data.controls as controls with data.exceptions as exc with time.now_ns as jan_2027
	count(main.excepted) == 1 with input as open_ssh with data.controls as controls with data.exceptions as exc with time.now_ns as jan_2027
}

test_expired_exception_stops_matching if {
	exc := [exception("EC2_SG_ADMIN_PORT_PUBLIC", "2026-12-31")]
	main.decision == "fail" with input as open_ssh with data.controls as controls with data.exceptions as exc with time.now_ns as jan_2027
	count(main.expired_exceptions) == 1 with input as open_ssh with data.controls as controls with data.exceptions as exc with time.now_ns as jan_2027
}

test_exception_without_reason_is_denied if {
	exc := [json.patch(exception("EC2_SG_ADMIN_PORT_PUBLIC", "2027-06-30"), [{"op": "replace", "path": "/reason", "value": " "}])]
	main.decision == "fail" with input as open_ssh with data.controls as controls with data.exceptions as exc with time.now_ns as jan_2027
	some msg in main.deny with input as open_ssh with data.controls as controls with data.exceptions as exc with time.now_ns as jan_2027
	contains(msg, "missing a reason")
}

test_exception_for_other_resource_does_not_match if {
	exc := [json.patch(exception("EC2_SG_ADMIN_PORT_PUBLIC", "2027-06-30"), [{"op": "replace", "path": "/resource", "value": "aws_security_group.other"}])]
	main.decision == "fail" with input as open_ssh with data.controls as controls with data.exceptions as exc with time.now_ns as jan_2027
}

test_conftest_messages if {
	some d in main.deny with input as open_ssh with data.controls as controls with data.exceptions as []
	startswith(d, "[EC2_SG_ADMIN_PORT_PUBLIC]")
	some w in main.warn with input as open_http with data.controls as controls with data.exceptions as []
	startswith(w, "[EC2_SG_HTTP_PUBLIC]")
}

test_runtime_findings_are_included if {
	inv := {"instances": [{"id": "i-1", "http_tokens": "optional"}]}
	main.report.counts.MEDIUM == 1 with input as inv with data.controls as {} with data.exceptions as []
}
