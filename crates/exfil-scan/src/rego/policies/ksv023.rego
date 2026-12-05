# METADATA
# title: Pod mounts a host path
# description: A hostPath volume gives the pod the node's files; a writable one lets it change them.
# custom:
#   id: KSV-0023
#   aliases:
#     - KSV023
#   severity: MEDIUM
#   recommended_action: Use another volume type than hostPath.
#   input:
#     selector:
#     - type: kubernetes
package exfil.kubernetes.KSV023

import data.exfil.lib.k8s
import rego.v1

deny contains res if {
	some v in k8s.pod_spec.volumes
	v.hostPath
	msg := sprintf("%s %q mounts the host path %q (volume %q)", [input.kind, k8s.name, object.get(v.hostPath, "path", ""), v.name])
	res := result.new(msg, v)
}
