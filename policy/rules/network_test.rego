package rules.network_test

import rego.v1

import data.lib.mock
import data.rules.network

sg(ingress) := mock.resource("aws_security_group", "sg", {"ingress": [ingress]})

rule(after) := mock.resource("aws_security_group_rule", "r", object.union({"type": "ingress"}, after))

vpc_rule(after) := mock.resource("aws_vpc_security_group_ingress_rule", "r", after)

ids(findings) := {f.id | some f in findings}

test_ssh_from_private_range_passes if {
	r := sg({"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["10.0.0.0/8"], "ipv6_cidr_blocks": []})
	count(network.findings) == 0 with input as mock.plan([r])
}

test_public_https_passes if {
	r := vpc_rule({"from_port": 443, "to_port": 443, "ip_protocol": "tcp", "cidr_ipv4": "0.0.0.0/0"})
	count(network.findings) == 0 with input as mock.plan([r])
}

test_ssh_from_anywhere_fails if {
	r := sg({"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"], "ipv6_cidr_blocks": []})
	mock.fired(network.findings, "NET_001", "aws_security_group.sg") with input as mock.plan([r])
}

test_port_range_covering_rdp_from_ipv6_fails if {
	r := rule({"from_port": 3000, "to_port": 4000, "protocol": "tcp", "cidr_blocks": null, "ipv6_cidr_blocks": ["::/0"]})
	mock.fired(network.findings, "NET_001", "aws_security_group_rule.r") with input as mock.plan([r])
}

test_vpc_ingress_rule_ssh_fails if {
	r := vpc_rule({"from_port": 22, "to_port": 22, "ip_protocol": "tcp", "cidr_ipv4": "0.0.0.0/0", "cidr_ipv6": null})
	mock.fired(network.findings, "NET_001", "aws_vpc_security_group_ingress_rule.r") with input as mock.plan([r])
}

test_all_traffic_fails if {
	r := vpc_rule({"from_port": null, "to_port": null, "ip_protocol": "-1", "cidr_ipv6": "::/0"})
	ids(network.findings) == {"NET_002"} with input as mock.plan([r])
}

test_full_tcp_range_fails if {
	r := rule({"from_port": 0, "to_port": 65535, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]})
	ids(network.findings) == {"NET_002"} with input as mock.plan([r])
}

test_egress_is_ignored if {
	r := rule({"type": "egress", "from_port": 0, "to_port": 0, "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"]})
	count(network.findings) == 0 with input as mock.plan([r])
}
