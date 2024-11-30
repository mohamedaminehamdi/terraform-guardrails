package rules.eks_test

import rego.v1

import data.lib.mock
import data.rules.eks

cluster(vpc_config) := mock.resource("aws_eks_cluster", "main", {"vpc_config": [vpc_config]})

test_private_endpoint_passes if {
	c := cluster({"endpoint_public_access": false, "endpoint_private_access": true})
	count(eks.findings) == 0 with input as mock.plan([c])
}

test_restricted_public_endpoint_passes if {
	c := cluster({"endpoint_public_access": true, "public_access_cidrs": ["203.0.113.0/24"]})
	count(eks.findings) == 0 with input as mock.plan([c])
}

test_public_endpoint_open_to_world_fails if {
	c := cluster({"endpoint_public_access": true, "public_access_cidrs": ["203.0.113.0/24", "0.0.0.0/0"]})
	mock.fired(eks.findings, "EKS_001", "aws_eks_cluster.main") with input as mock.plan([c])
}

# Unset public_access_cidrs defaults to 0.0.0.0/0 (and is unknown in the plan).
test_public_endpoint_with_default_cidrs_fails if {
	c := cluster({"endpoint_public_access": true})
	mock.fired(eks.findings, "EKS_001", "aws_eks_cluster.main") with input as mock.plan([c])
}
