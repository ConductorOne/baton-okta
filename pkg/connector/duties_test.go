package connector

import (
	"context"
	"testing"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/duty"
	"github.com/conductorone/baton-sdk/pkg/duty/dutytest"
	sdkResource "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/stretchr/testify/require"
)

func roleEntitlements(t *testing.T, roleType, displayName string) []*v2.Entitlement {
	t.Helper()
	res := &v2.Resource{
		Id:          &v2.ResourceId{ResourceType: resourceTypeRole.Id, Resource: roleType},
		DisplayName: displayName,
	}
	o := &roleResourceType{resourceType: resourceTypeRole}
	ents, _, err := o.Entitlements(context.Background(), res, sdkResource.SyncOpAttrs{})
	require.NoError(t, err)
	return ents
}

func dutiesOf(t *testing.T, e *v2.Entitlement) []*v2.DutyMapping {
	t.Helper()
	var found []*v2.DutyMappingsAnnotation
	for _, a := range e.GetAnnotations() {
		if a.MessageIs(&v2.DutyMappingsAnnotation{}) {
			ann := &v2.DutyMappingsAnnotation{}
			require.NoError(t, a.UnmarshalTo(ann))
			found = append(found, ann)
		}
	}
	require.LessOrEqual(t, len(found), 1)
	if len(found) == 0 {
		return nil
	}
	return found[0].GetMappings()
}

func TestRoleDutyMappingTable(t *testing.T) {
	for roleType, maps := range roleDutyMappings {
		require.NotNil(t, standardRoleFromType(roleType), "%s must be a synced standard role", roleType)
		require.NotEmpty(t, maps)
		require.LessOrEqual(t, len(maps), 16)
		seen := map[string]bool{}
		for _, m := range maps {
			require.False(t, seen[m.Duty], "duplicate duty %s on %s", m.Duty, roleType)
			seen[m.Duty] = true
		}
		ann := &v2.DutyMappingsAnnotation{}
		ann.SetMappings(dutyMappingsForRole(roleType))
		require.NoError(t, duty.Validate(ann), roleType)
	}
}

func TestRoleEntitlements_MappedRoles(t *testing.T) {
	for roleType, maps := range roleDutyMappings {
		ents := roleEntitlements(t, roleType, "ignored")
		require.Len(t, ents, 1)
		e := ents[0]
		dutytest.AssertEntitlement(t, e)
		// Entitlement identity is unchanged by the annotation.
		require.Equal(t, "role:"+roleType+":assigned", e.GetId())
		require.Equal(t, "assigned", e.GetSlug())
		role := standardRoleFromType(roleType)
		require.Equal(t, role.Label+" Role Member", e.GetDisplayName())
		require.Equal(t, "Has the "+role.Label+" role in Okta", e.GetDescription())

		ms := dutiesOf(t, e)
		require.Len(t, ms, len(maps))
		for i, m := range maps {
			require.Equal(t, m.Duty, ms[i].GetDutyId())
			want := v2.DutyMappingPrecision_DUTY_MAPPING_PRECISION_EXACT
			if m.Inclusive {
				want = v2.DutyMappingPrecision_DUTY_MAPPING_PRECISION_INCLUSIVE
			}
			require.Equal(t, want, ms[i].GetPrecision())
			require.Equal(t, m.Description, ms[i].GetDescription())
		}
	}
}

func TestRoleEntitlements_UnmappedRolesCarryNoDuties(t *testing.T) {
	for _, roleType := range []string{"READ_ONLY_ADMIN", "REPORT_ADMIN", "MOBILE_ADMIN"} {
		for _, e := range roleEntitlements(t, roleType, "x") {
			require.Nil(t, dutiesOf(t, e), roleType)
		}
	}
	// A custom role (not in the standard list) carries none either.
	for _, e := range roleEntitlements(t, "cr0abc123", "My Custom Role") {
		require.Nil(t, dutiesOf(t, e))
		require.Equal(t, "role:cr0abc123:assigned", e.GetId())
	}
}

func TestRoleEntitlements_SpecificMappings(t *testing.T) {
	exact := v2.DutyMappingPrecision_DUTY_MAPPING_PRECISION_EXACT
	incl := v2.DutyMappingPrecision_DUTY_MAPPING_PRECISION_INCLUSIVE

	ms := dutiesOf(t, roleEntitlements(t, "SUPER_ADMIN", "")[0])
	byID := map[string]*v2.DutyMapping{}
	for _, m := range ms {
		byID[m.GetDutyId()] = m
	}
	require.Equal(t, exact, byID["admin_role.assign"].GetPrecision())
	require.Equal(t, exact, byID["audit_log.configure"].GetPrecision())
	require.Equal(t, incl, byID["security_policy.change"].GetPrecision())

	ms = dutiesOf(t, roleEntitlements(t, "HELP_DESK_ADMIN", "")[0])
	require.Len(t, ms, 1)
	require.Equal(t, "user_credential.reset", ms[0].GetDutyId())
	require.Equal(t, exact, ms[0].GetPrecision())
	require.NotEmpty(t, ms[0].GetDescription())

	ms = dutiesOf(t, roleEntitlements(t, "ORG_ADMIN", "")[0])
	require.Empty(t, ms[0].GetDescription(), "unscoped role: unconditional")
}
