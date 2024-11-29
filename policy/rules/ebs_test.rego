package rules.ebs_test

import rego.v1

import data.lib.mock
import data.rules.ebs

test_encrypted_volume_passes if {
	v := mock.resource("aws_ebs_volume", "v", {"encrypted": true})
	count(ebs.findings) == 0 with input as mock.plan([v])
}

test_unencrypted_volume_fails if {
	v := mock.resource("aws_ebs_volume", "v", {"encrypted": false})
	mock.fired(ebs.findings, "EBS_001", "aws_ebs_volume.v") with input as mock.plan([v])
}

test_unencrypted_instance_device_fails if {
	i := mock.resource("aws_instance", "i", {
		"root_block_device": [{"encrypted": true}],
		"ebs_block_device": [{"device_name": "/dev/sdf", "encrypted": false}],
	})
	findings := ebs.findings with input as mock.plan([i])
	count(findings) == 1
	some f in findings
	f.msg == "/dev/sdf is not encrypted"
}

