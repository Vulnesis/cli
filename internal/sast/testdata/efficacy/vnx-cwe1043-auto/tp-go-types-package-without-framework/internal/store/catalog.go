package store

import "example.com/shop/internal/types"

// A project's own types package is not the Terraform plugin framework:
// without its import these are domain objects.
~>type Catalog struct {
	Title      types.String
	Owner      types.Object
	Items      types.List
	Tags       types.Set
	Prices     types.Map
	Stock      types.Number
	Categories types.List
	Vendors    types.Set
	Discounts  types.Map
	Warehouse  types.Object
	Shipping   types.Object
}
