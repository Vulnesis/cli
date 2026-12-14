package provider

import (
	"github.com/hashicorp/terraform-plugin-framework/types"

	"example.com/resolve/internal/api"
)

// Framework value types are primitive, but the domain objects beside them
// still count.
~>type providerState struct {
	Endpoint  types.String
	Client    *api.Client
	Feeds     *api.FeedService
	Rules     *api.RuleService
	Patches   *api.PatchService
	Orgs      *api.OrgService
	Users     *api.UserService
	Tokens    *api.TokenService
	Audit     *api.AuditService
	Billing   *api.BillingService
	Exports   *api.ExportService
	Webhooks  *api.WebhookService
	RateLimit types.Int64
}
