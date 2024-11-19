package lib.terraform_test

import rego.v1

import data.lib.mock
import data.lib.terraform as tf

test_managed_skips_deletes_and_data_sources if {
	deleted := object.union(mock.resource("aws_s3_bucket", "old", {}), {"change": {"actions": ["delete"], "after": null}})
	lookup := object.union(mock.resource("aws_iam_policy_document", "x", {}), {"mode": "data"})
	kept := mock.resource("aws_s3_bucket", "new", {})
	{rc.address | some rc in tf.managed} == {"aws_s3_bucket.new"} with input as mock.plan([deleted, lookup, kept])
}

test_config_address_strips_instance_keys if {
	rc := object.union(mock.resource("aws_s3_bucket", "this", {}), {"module_address": `module.logs[0].module.store["eu"]`})
	tf.config_address(rc) == "module.logs.module.store.aws_s3_bucket.this"
}

in_module(rc) := object.union(rc, {"module_address": "module.logs", "address": concat("", ["module.logs.", rc.address])})

# References inside a module are module-relative; refers_to must resolve them.
test_refers_to_resolves_module_references if {
	bucket := in_module(mock.resource("aws_s3_bucket", "this", {}))
	root_bucket := mock.resource("aws_s3_bucket", "this", {})
	pab := in_module(mock.resource("aws_s3_bucket_public_access_block", "this", {}))
	config := {"root_module": {"module_calls": {"logs": {"module": {"resources": [{
		"address": "aws_s3_bucket_public_access_block.this",
		"expressions": {"bucket": {"references": ["aws_s3_bucket.this.id", "aws_s3_bucket.this"]}},
	}]}}}}}

	tf.refers_to(pab, "bucket", bucket) with input.configuration as config
	not tf.refers_to(pab, "bucket", root_bucket) with input.configuration as config
}

test_ref_matches_needs_a_boundary if {
	tf.ref_matches("aws_s3_bucket.logs[0].id", "aws_s3_bucket.logs")
	not tf.ref_matches("aws_s3_bucket.logs_archive.id", "aws_s3_bucket.logs")
}

test_tags_prefers_tags_all if {
	rc := mock.resource("aws_sns_topic", "t", {"tags": {"Owner": "a"}, "tags_all": {"Owner": "a", "Environment": "prod"}})
	tf.tags(rc) == {"Owner": "a", "Environment": "prod"}
	tf.is_prod(rc)
}

test_tags_falls_back_when_tags_all_unknown if {
	rc := object.union(mock.resource("aws_sns_topic", "t", {"tags": {"Environment": "dev"}}), {"change": {"after_unknown": {"tags_all": true}}})
	tf.taggable(rc)
	tf.tags(rc) == {"Environment": "dev"}
	not tf.is_prod(rc)
}
