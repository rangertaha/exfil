# METADATA
# title: IAM policy allows every action on every resource
# description: An Allow statement with action * and resource * grants full administrator rights to whoever holds the policy.
# custom:
#   id: CF-0006
#   severity: HIGH
#   recommended_action: List the actions and resources the role needs instead of *.
#   input:
#     selector:
#     - type: cloudformation
package exfil.cloudformation.CF0006

import data.exfil.lib.cfn
import rego.v1

as_list(x) := x if is_array(x)

as_list(x) := [x] if not is_array(x)

statements(doc) := as_list(object.get(doc, "Statement", []))

wildcard(s) if {
	object.get(s, "Effect", "Allow") == "Allow"
	some a in as_list(object.get(s, "Action", []))
	a in {"*", "*:*"}
	"*" in as_list(object.get(s, "Resource", []))
}

# Inline policies on roles, users and groups, and managed policies.
inline_types := {"AWS::IAM::Role", "AWS::IAM::User", "AWS::IAM::Group"}

deny contains res if {
	some type in inline_types
	some id, r in cfn.by_type(type)
	some policy in object.get(cfn.props(r), "Policies", [])
	some s in statements(object.get(policy, "PolicyDocument", {}))
	wildcard(s)
	msg := sprintf("%s %q has an inline policy allowing every action on every resource", [type, id])
	res := result.new(msg, r)
}

deny contains res if {
	some type in {"AWS::IAM::ManagedPolicy", "AWS::IAM::Policy"}
	some id, r in cfn.by_type(type)
	some s in statements(object.get(cfn.props(r), "PolicyDocument", {}))
	wildcard(s)
	msg := sprintf("%s %q allows every action on every resource", [type, id])
	res := result.new(msg, r)
}
