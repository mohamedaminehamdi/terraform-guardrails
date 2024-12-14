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

