package vulnetix.rules.snyk_github_branch_protection

import rego.v1

# snyk_default_branch_rules lists the rules this policy checks.
snyk_default_branch_rules := {"require_reviews", "require_status_checks"}

deny contains msg if {
	some rule in snyk_default_branch_rules
	not input.settings[rule]
	msg := sprintf("branch protection is missing %s", [rule])
}
