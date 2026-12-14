package provider

import (
	"github.com/hashicorp/terraform-plugin-framework-jsontypes/jsontypes"
	"github.com/hashicorp/terraform-plugin-framework-timetypes/timetypes"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
)

// The model mirrors the data source schema one attribute to one field, so
// every field is a framework value type.
type feedModel struct {
	UUID          types.String          `tfsdk:"uuid"`
	Name          types.String          `tfsdk:"name"`
	Description   types.String          `tfsdk:"description"`
	SchemaVersion types.Int64           `tfsdk:"schema_version"`
	RuleCount     types.Int32           `tfsdk:"rule_count"`
	Score         types.Float64         `tfsdk:"score"`
	Weight        types.Number          `tfsdk:"weight"`
	Enabled       types.Bool            `tfsdk:"enabled"`
	Tags          types.List            `tfsdk:"tags"`
	Owners        types.Set             `tfsdk:"owners"`
	Labels        types.Map             `tfsdk:"labels"`
	Settings      types.Object          `tfsdk:"settings"`
	Extra         types.Dynamic         `tfsdk:"extra"`
	Region        basetypes.StringValue `tfsdk:"region"`
	Document      jsontypes.Normalized  `tfsdk:"document"`
	PublishedAt   timetypes.RFC3339     `tfsdk:"published_at"`
}
