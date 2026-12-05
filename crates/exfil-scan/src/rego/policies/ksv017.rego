# METADATA
# title: Privileged container
# description: A privileged container has every capability and the node's devices, which makes it root on the node.
# custom:
#   id: KSV-0017
#   aliases:
#     - KSV017
#   severity: HIGH
#   recommended_action: Set securityContext.privileged to false.
#   input:
#     selector:
#     - type: kubernetes
package exfil.kubernetes.KSV017

import data.exfil.lib.k8s
import rego.v1

deny contains res if {
	some c in k8s.containers
	c.securityContext.privileged == true
	msg := sprintf("Container %q of %s %q runs privileged", [c.name, input.kind, k8s.name])
	res := result.new(msg, c)
}
