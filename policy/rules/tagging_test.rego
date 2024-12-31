package rules.tagging_test

import rego.v1

import data.lib.mock
import data.rules.tagging

topic(tags_all) := mock.resource("aws_sns_topic", "t", {"tags": null, "tags_all": tags_all})

test_all_required_tags_pass if {
	t := topic({"Owner": "team@example.com", "Environment": "dev", "CostCenter": "cc-1", "Extra": "x"})
	count(tagging.findings) == 0 with input as mock.plan([t])
}

test_missing_tags_fail if {
	findings := tagging.findings with input as mock.plan([topic({"Owner": "team@example.com"})])
	some f in findings
	f.id == "TAG_001"
	f.address == "aws_sns_topic.t"
	f.msg == "missing required tags: CostCenter, Environment"
}

test_blank_tag_value_fails if {
	t := topic({"Owner": "team@example.com", "Environment": " ", "CostCenter": "cc-1"})
	mock.fired(tagging.findings, "TAG_001", "aws_sns_topic.t") with input as mock.plan([t])
}

test_untaggable_resource_is_ignored if {
	pab := mock.resource("aws_s3_bucket_public_access_block", "b", {"block_public_acls": true})
	count(tagging.findings) == 0 with input as mock.plan([pab])
}
