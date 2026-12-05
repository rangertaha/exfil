# METADATA
# title: Pod shares the host network
# description: A pod on the host network sees every interface of the node and can reach services bound to localhost there.
# custom:
#   id: KSV-0009
#   aliases:
#     - KSV009
#   severity: HIGH
#   recommended_action: Remove hostNetwork, or set it to false.
#   input:
#     selector:
#     - type: kubernetes
package exfil.kubernetes.KSV009

import data.exfil.lib.k8s
import rego.v1

deny contains res if {
	k8s.pod_spec.hostNetwork == true
	res := result.new(sprintf("%s %q shares the host network (hostNetwork: true)", [input.kind, k8s.name]), k8s.pod_spec)
}
