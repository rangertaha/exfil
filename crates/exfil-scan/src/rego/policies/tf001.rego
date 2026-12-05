# METADATA
# title: S3 bucket with a public ACL
# description: A public-read, public-read-write or authenticated-read ACL lets anyone (or any AWS account) read the bucket, and with public-read-write, write to it.
# custom:
#   id: TF-0001
#   severity: HIGH
#   recommended_action: Use a private ACL, or none, and grant access through bucket policies.
#   input:
#     selector:
#     - type: terraform
package exfil.terraform.TF0001

import data.exfil.lib.tf
import rego.v1

public := {"public-read", "public-read-write", "authenticated-read"}

deny contains res if {
	some type in ["aws_s3_bucket", "aws_s3_bucket_acl"]
	some name, b in input.resource[type]
	b.acl in public
	msg := sprintf("%s %q has the %q ACL, so it is readable outside the account", [type, name, b.acl])
	res := result.new(msg, tf.attr(b, "acl"))
}
