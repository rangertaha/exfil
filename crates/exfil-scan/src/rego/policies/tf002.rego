# METADATA
# title: S3 public access block left open
# description: Each of the four public access block settings is off unless set to true, and a setting that is off lets a public ACL or policy through.
# custom:
#   id: TF-0002
#   severity: HIGH
#   recommended_action: Set block_public_acls, block_public_policy, ignore_public_acls and restrict_public_buckets to true.
#   input:
#     selector:
#     - type: terraform
package exfil.terraform.TF0002

import data.exfil.lib.tf
import rego.v1

settings := ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]

deny contains res if {
	some name, b in input.resource.aws_s3_bucket_public_access_block
	some s in settings
	not b[s]
	msg := sprintf("Public access block %q does not set %s to true", [name, s])
	res := result.new(msg, tf.attr(b, s))
}
