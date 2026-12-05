# METADATA
# title: S3 bucket with a public ACL
# description: A canned ACL of PublicRead, PublicReadWrite or AuthenticatedRead lets anyone (or any AWS account) read the bucket, and with PublicReadWrite, write to it.
# custom:
#   id: CF-0001
#   severity: HIGH
#   recommended_action: Remove AccessControl, or set it to Private, and grant access through bucket policies.
#   input:
#     selector:
#     - type: cloudformation
package exfil.cloudformation.CF0001

import data.exfil.lib.cfn
import rego.v1

public := {"PublicRead", "PublicReadWrite", "AuthenticatedRead"}

deny contains res if {
	some id, r in cfn.by_type("AWS::S3::Bucket")
	cfn.props(r).AccessControl in public
	msg := sprintf("S3 bucket %q has the %q ACL, so it is readable outside the account", [id, cfn.props(r).AccessControl])
	res := result.new(msg, r)
}
