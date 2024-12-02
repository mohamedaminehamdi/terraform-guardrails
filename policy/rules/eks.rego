# EKS API endpoint exposure.
package rules.eks

import rego.v1

import data.lib.terraform as tf

# public_access_cidrs defaults to ["0.0.0.0/0"] and shows up as unknown in the
# plan when unset, so "public and not explicitly restricted" is the failure.
findings contains {
	"id": "EKS_001",
	"severity": "HIGH",
	"address": rc.address,
	"msg": "cluster API endpoint is public and not restricted by public_access_cidrs",
	"fix": "set vpc_config.endpoint_public_access = false, or set public_access_cidrs to known ranges (never 0.0.0.0/0)",
} if {
	some rc in tf.resources("aws_eks_cluster")
	some vpc in rc.change.after.vpc_config
	vpc.endpoint_public_access == true
	not restricted(vpc)
}

restricted(vpc) if {
	count(vpc.public_access_cidrs) > 0
	not "0.0.0.0/0" in vpc.public_access_cidrs
}
