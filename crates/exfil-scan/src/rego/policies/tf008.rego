# METADATA
# title: Azure storage open to anonymous reads
# description: A storage account that allows public nested items, or a container with blob or container access, lets anyone read its blobs without credentials.
# custom:
#   id: TF-0008
#   severity: HIGH
#   recommended_action: Set allow_nested_items_to_be_public to false and container_access_type to private.
#   input:
#     selector:
#     - type: terraform
package exfil.terraform.TF0008

import data.exfil.lib.tf
import rego.v1

deny contains res if {
	some name, a in input.resource.azurerm_storage_account
	a.allow_nested_items_to_be_public == true
	msg := sprintf("Storage account %q allows public access to its blobs", [name])
	res := result.new(msg, tf.attr(a, "allow_nested_items_to_be_public"))
}

deny contains res if {
	some name, c in input.resource.azurerm_storage_container
	c.container_access_type in {"blob", "container"}
	msg := sprintf("Storage container %q allows anonymous %s access", [name, c.container_access_type])
	res := result.new(msg, tf.attr(c, "container_access_type"))
}
