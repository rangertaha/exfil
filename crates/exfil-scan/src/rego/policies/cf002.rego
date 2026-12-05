# METADATA
# title: S3 public access block left open
# description: Each of the four public access block settings must be true; one left out or false lets a public ACL or policy through.
# custom:
#   id: CF-0002
#   severity: HIGH
#   recommended_action: Set BlockPublicAcls, BlockPublicPolicy, IgnorePublicAcls and RestrictPublicBuckets to true in PublicAccessBlockConfiguration.
#   input:
#     selector:
#     - type: cloudformation
package exfil.cloudformation.CF0002

import data.exfil.lib.cfn
import rego.v1

settings := ["BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets"]

deny contains res if {
	some id, r in cfn.by_type("AWS::S3::Bucket")
	block := cfn.props(r).PublicAccessBlockConfiguration
	some s in settings
	object.get(block, s, false) == false
	msg := sprintf("S3 bucket %q public access block does not set %s to true", [id, s])
	res := result.new(msg, r)
}
