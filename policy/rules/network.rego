# Security group ingress open to the whole internet.
package rules.network

import rego.v1

import data.lib.terraform as tf

admin_ports := {22: "SSH", 3389: "RDP"}

# Ingress rules from the three ways Terraform can express them. Each "rule" is
# the raw attribute object; the attribute names differ per resource type.
ingress contains {"address": rc.address, "rule": r} if {
	some rc in tf.resources("aws_security_group")
	some r in rc.change.after.ingress
}

ingress contains {"address": rc.address, "rule": rc.change.after} if {
	some rc in tf.resources("aws_security_group_rule")
	rc.change.after.type == "ingress"
}

ingress contains {"address": rc.address, "rule": rc.change.after} if {
	some rc in tf.resources("aws_vpc_security_group_ingress_rule")
}

findings contains {
	"id": "NET_001",
	"severity": "HIGH",
	"address": i.address,
	"msg": sprintf("ingress from %s allows port %d (%s)", [source, port, name]),
	"fix": "restrict the source CIDR to a VPN or bastion range, or use SSM Session Manager instead of opening the port",
} if {
	some i in ingress
	some source in world_sources(i.rule)
	not all_traffic(i.rule)
	some port, name in admin_ports
	tcp_port_open(i.rule, port)
}

findings contains {
	"id": "NET_002",
	"severity": "CRITICAL",
	"address": i.address,
	"msg": sprintf("ingress from %s allows all ports", [source]),
	"fix": "allow only the specific ports and source ranges the service needs",
} if {
	some i in ingress
	some source in world_sources(i.rule)
	all_traffic(i.rule)
}

world := {"0.0.0.0/0", "::/0"}

# aws_security_group / aws_security_group_rule use list attributes,
# aws_vpc_security_group_ingress_rule uses one CIDR per rule.
world_sources(r) := {c |
	some attr in ["cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6"]
	some c in tf.as_array(object.get(r, attr, []))
	c in world
}

protocol(r) := lower(object.get(r, "protocol", object.get(r, "ip_protocol", "")))

all_traffic(r) if protocol(r) in {"-1", "all"}

all_traffic(r) if {
	protocol(r) in {"tcp", "6", "udp", "17"}
	r.from_port <= 0
	r.to_port >= 65535
}

tcp_port_open(r, port) if {
	protocol(r) in {"tcp", "6"}
	r.from_port <= port
	port <= r.to_port
}
