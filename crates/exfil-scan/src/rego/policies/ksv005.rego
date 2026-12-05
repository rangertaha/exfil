# METADATA
# title: Container has the SYS_ADMIN capability
# description: SYS_ADMIN is close to root on the node; a container that adds it can mount filesystems and escape.
# custom:
#   id: KSV-0005
#   aliases:
#     - KSV005
#   severity: HIGH
#   recommended_action: Remove SYS_ADMIN from securityContext.capabilities.add.
#   input:
#     selector:
#     - type: kubernetes
package exfil.kubernetes.KSV005

import data.exfil.lib.k8s
import rego.v1

deny contains res if {
	some c in k8s.containers
	some cap in c.securityContext.capabilities.add
	upper(cap) in {"SYS_ADMIN", "CAP_SYS_ADMIN"}
	msg := sprintf("Container %q of %s %q adds the SYS_ADMIN capability", [c.name, input.kind, k8s.name])
	res := result.new(msg, c)
}
