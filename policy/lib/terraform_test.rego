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

