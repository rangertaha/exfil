# METADATA
# title: Cloud Storage bucket open to everyone
# description: Granting a role on a bucket to allUsers or allAuthenticatedUsers makes it public, to anyone at all or to anyone with a Google account.
# custom:
#   id: TF-0007
#   severity: HIGH
#   recommended_action: Grant bucket roles to specific users, groups or service accounts.
#   input:
#     selector:
#     - type: terraform
package exfil.terraform.TF0007

import data.exfil.lib.tf
import rego.v1

public := {"allUsers", "allAuthenticatedUsers"}

deny contains res if {
	some name, m in input.resource.google_storage_bucket_iam_member
	m.member in public
	msg := sprintf("Bucket IAM member %q grants %s to %s", [name, m.role, m.member])
	res := result.new(msg, tf.attr(m, "member"))
}

deny contains res if {
	some name, b in input.resource.google_storage_bucket_iam_binding
	some who in b.members
	who in public
	msg := sprintf("Bucket IAM binding %q grants %s to %s", [name, b.role, who])
	res := result.new(msg, tf.attr(b, "members"))
}
