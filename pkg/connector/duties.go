package connector

import (
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/duty"
)

// Separation-of-duties IDs. The names are not frozen upstream: keep every
// duty ID in this one block so a rename is a one-file edit.
const (
	dutyUserAccountCreate    = "user_account.create"
	dutyUserSecretReset      = "user_credential.reset" //nolint:gosec // duty ID, not a credential
	dutyGroupMembershipEdit  = "group_membership.change"
	dutyUserAccessAssign     = "user_access.assign"
	dutyAdminRoleAssign      = "admin_role.assign"
	dutySecurityPolicyChange = "security_policy.change"
	dutyAppIntegrationChange = "app_integration.change"
	dutyAuditLogConfigure    = "audit_log.configure"
)

// Duties are mapped for standard (built-in) Okta admin roles only, from the
// role type the connector already syncs. Not mapped: custom roles and
// resource-set bindings (their permissions are not read), the Access Requests,
// Access Certifications and Workflows admin roles, and the read-only, report
// and mobile admin roles. Role targets (the groups or apps a role is limited
// to) are not read, so scoped roles carry a condition in the description.
//
// Super Administrator holds every duty; the SDK has no full-access marker, so
// it is given the duties the source names for it plus those of the
// Organizational, Application and API Access Management administrator roles.

// roleDutyMapping maps a duty onto an Okta standard role type.
type roleDutyMapping struct {
	Duty      string
	Inclusive bool
	// Description optionally states a condition on the duty; empty for none.
	Description string
}

const (
	condGroupTargets = "Applies only to the groups this role is targeted at, and never to groups holding an admin role; role targets are not read."
	condAppTargets   = "Applies only to the apps this role is targeted at; role targets are not read."
)

var roleDutyMappings = map[string][]roleDutyMapping{
	"SUPER_ADMIN": {
		{dutyAdminRoleAssign, false, ""},
		{dutyAuditLogConfigure, false, ""},
		{dutyUserAccountCreate, true, ""},
		{dutyUserSecretReset, true, ""},
		{dutyGroupMembershipEdit, true, ""},
		{dutyUserAccessAssign, true, ""},
		{dutySecurityPolicyChange, true, ""},
		{dutyAppIntegrationChange, true, ""},
	},
	"ORG_ADMIN": {
		{dutyUserAccountCreate, true, ""},
		{dutyUserSecretReset, true, ""},
		{dutyGroupMembershipEdit, true, ""},
		{dutySecurityPolicyChange, true, ""},
		{dutyUserAccessAssign, true, "Applies only to adding users to groups that are assigned to apps; this role cannot assign apps directly."},
	},
	"USER_ADMIN": { // Group Administrator
		{dutyUserAccountCreate, false, condGroupTargets},
		{dutyUserSecretReset, false, condGroupTargets},
		{dutyGroupMembershipEdit, false, condGroupTargets},
	},
	"GROUP_MEMBERSHIP_ADMIN": {
		{dutyGroupMembershipEdit, false, "Applies only to the groups this role is targeted at, when it is targeted; role targets are not read."},
	},
	"HELP_DESK_ADMIN": {
		{dutyUserSecretReset, false, condGroupTargets},
	},
	"APP_ADMIN": {
		{dutyAppIntegrationChange, false, condAppTargets},
		{dutyUserAccessAssign, false, condAppTargets},
		{dutySecurityPolicyChange, true, "Applies only to app sign-on policies of the apps this role is targeted at; role targets are not read."},
		{dutyUserAccountCreate, true, "Applies only to staged users created through an app import, for the apps this role is targeted at; role targets are not read."},
	},
	"API_ACCESS_MANAGEMENT_ADMIN": {
		{dutyAppIntegrationChange, false, ""},
		{dutyUserAccessAssign, false, "Applies only to OIDC apps."},
	},
}

// dutyMappingsForRole returns the duty mappings for a standard role type, in
// table order, or nil when the role carries none.
func dutyMappingsForRole(roleType string) []*v2.DutyMapping {
	var rv []*v2.DutyMapping
	for _, m := range roleDutyMappings[roleType] {
		var desc []string
		if m.Description != "" {
			desc = []string{m.Description}
		}
		if m.Inclusive {
			rv = append(rv, duty.Inclusive(m.Duty, desc...))
		} else {
			rv = append(rv, duty.Exact(m.Duty, desc...))
		}
	}
	return rv
}
