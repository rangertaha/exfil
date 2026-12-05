# METADATA
# title: Container can gain privileges
# description: A container whose securityContext does not set allowPrivilegeEscalation to false can gain more privileges than its parent process, through setuid binaries for one.
# custom:
#   id: KSV-0001
#   aliases:
#     - KSV001
#   severity: MEDIUM
#   recommended_action: Set securityContext.allowPrivilegeEscalation to false.
#   input:
#     selector:
#     - type: kubernetes
package exfil.kubernetes.KSV001

import data.exfil.lib.k8s
import rego.v1

deny contains res if {
	some c in k8s.containers
	not c.securityContext.allowPrivilegeEscalation == false
	msg := sprintf("Container %q of %s %q should set securityContext.allowPrivilegeEscalation to false", [c.name, input.kind, k8s.name])
	res := result.new(msg, c)
}
