# METADATA
# title: IAM policy allows every action on every resource
# description: An Allow statement with action * and resource * grants full administrator rights to whoever holds the policy.
# custom:
#   id: TF-0006
#   severity: HIGH
#   recommended_action: List the actions and resources the role needs instead of *.
#   input:
#     selector:
#     - type: terraform
package exfil.terraform.TF0006

import data.exfil.lib.tf
import rego.v1

policy_types := ["aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"]

# A policy written with jsonencode is already an object; a heredoc or string
# is parsed.
document(p) := p if is_object(p)

document(p) := json.unmarshal(p) if {
	is_string(p)
	json.is_valid(p)
}

statements(doc) := doc.Statement if is_array(doc.Statement)

statements(doc) := [doc.Statement] if is_object(doc.Statement)

as_list(x) := x if is_array(x)

as_list(x) := [x] if not is_array(x)

wildcard(s) if {
	object.get(s, "Effect", "Allow") == "Allow"
	some a in as_list(object.get(s, "Action", []))
	a in {"*", "*:*"}
	"*" in as_list(object.get(s, "Resource", []))
}

deny contains res if {
	some type in policy_types
	some name, r in input.resource[type]
	some s in statements(document(r.policy))
	wildcard(s)
	msg := sprintf("%s %q allows every action on every resource", [type, name])
	res := result.new(msg, tf.attr(r, "policy"))
}

deny contains res if {
	some name, d in input.data.aws_iam_policy_document
	some s in d.statement
	object.get(s, "effect", "Allow") == "Allow"
	some a in object.get(s, "actions", [])
	a in {"*", "*:*"}
	"*" in object.get(s, "resources", [])
	msg := sprintf("Policy document %q allows every action on every resource", [name])
	res := result.new(msg, s)
}
