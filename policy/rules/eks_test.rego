package rules.eks_test

import rego.v1

import data.lib.mock
import data.rules.eks

cluster(vpc_config) := mock.resource("aws_eks_cluster", "main", {"vpc_config": [vpc_config]})

test_private_endpoint_passes if {
	c := cluster({"endpoint_public_access": false, "endpoint_private_access": true})
	count(eks.findings) == 0 with input as mock.plan([c])
}

