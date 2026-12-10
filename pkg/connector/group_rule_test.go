package connector

import (
	"context"
	"testing"

	"github.com/conductorone/baton-okta/pkg/okta"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/cli"
	"github.com/stretchr/testify/require"
)

func TestGroupMembershipSourceGroups(t *testing.T) {
	cases := []struct {
		name string
		expr string
		want []string
		ok   bool
	}{
		{"single group", `isMemberOfGroup("00gA1")`, []string{"00gA1"}, true},
		{"any group", `isMemberOfAnyGroup("00gA1","00gB2", "00gC3")`, []string{"00gA1", "00gB2", "00gC3"}, true},
		{"single quotes", `isMemberOfAnyGroup('00gA1')`, []string{"00gA1"}, true},
		{"or chain", `isMemberOfGroup("00gA1") || isMemberOfAnyGroup("00gB2") OR isMemberOfGroup("00gA1")`, []string{"00gA1", "00gB2"}, true},
		{"parenthesized", `(isMemberOfGroup("00gA1")) or (isMemberOfGroup("00gB2"))`, []string{"00gA1", "00gB2"}, true},
		{"and is not a pure membership test", `isMemberOfGroup("00gA1") AND isMemberOfGroup("00gB2")`, nil, false},
		{"attribute", `user.department == "Engineering"`, nil, false},
		{"mixed", `isMemberOfGroup("00gA1") || user.title == "x"`, nil, false},
		{"negated", `!isMemberOfGroup("00gA1")`, nil, false},
		{"by name", `isMemberOfGroupName("Engineering")`, nil, false},
		{"name prefix", `isMemberOfGroupNameStartsWith("Eng")`, nil, false},
		{"empty", ``, nil, false},
		{"no args", `isMemberOfAnyGroup()`, nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := groupMembershipSourceGroups(tc.expr)
			require.Equal(t, tc.ok, ok)
			require.Equal(t, tc.want, got)
		})
	}
}

func testRule(status, expr string, targets []string) *okta.GroupRule {
	return &okta.GroupRule{
		Id:     "0prRULE1",
		Name:   "Engineers to VPN",
		Status: status,
		Type:   "group_rule",
		Conditions: &okta.GroupRuleConditions{
			Expression: &okta.GroupRuleExpression{Type: "urn:okta:expression:1.0", Value: expr},
		},
		Actions: &okta.GroupRuleActions{AssignUserToGroups: &okta.GroupRuleGroupAssignment{GroupIDs: targets}},
	}
}

type grantEdge struct {
	entitlement string
	principal   string
	expandFrom  []string
	shallow     bool
}

func edges(t *testing.T, grants []*v2.Grant) []grantEdge {
	t.Helper()
	var rv []grantEdge
	for _, g := range grants {
		e := grantEdge{
			entitlement: g.GetEntitlement().GetId(),
			principal:   g.GetPrincipal().GetId().GetResourceType() + ":" + g.GetPrincipal().GetId().GetResource(),
		}
		exp := &v2.GrantExpandable{}
		annos := annotations.Annotations(g.GetAnnotations())
		ok, err := annos.Pick(exp)
		require.NoError(t, err)
		if ok {
			require.Equal(t, []string{"user"}, exp.GetResourceTypeIds())
			e.expandFrom = exp.GetEntitlementIds()
			e.shallow = exp.GetShallow()
		}
		rv = append(rv, e)
	}
	return rv
}

func TestGroupRuleGrants(t *testing.T) {
	ctx := context.Background()

	t.Run("group membership rule attributes members", func(t *testing.T) {
		rule := testRule("ACTIVE", `isMemberOfAnyGroup("00gENG","00gSRE")`, []string{"00gVPN", "00gWIKI"})
		res, err := groupRuleResource(rule)
		require.NoError(t, err)
		require.Equal(t, []grantEdge{
			{"group:00gVPN:member", "group_rule:0prRULE1", []string{"group_rule:0prRULE1:member"}, false},
			{"group:00gWIKI:member", "group_rule:0prRULE1", []string{"group_rule:0prRULE1:member"}, false},
			{"group_rule:0prRULE1:member", "group:00gENG", []string{"group:00gENG:member"}, true},
			{"group_rule:0prRULE1:member", "group:00gSRE", []string{"group:00gSRE:member"}, true},
		}, edges(t, groupRuleGrants(ctx, res, rule)))
	})

	t.Run("attribute rule only links the target group", func(t *testing.T) {
		rule := testRule("ACTIVE", `user.department=="Engineering"`, []string{"00gVPN"})
		res, err := groupRuleResource(rule)
		require.NoError(t, err)
		require.Equal(t, []grantEdge{
			{"group:00gVPN:member", "group_rule:0prRULE1", []string{"group_rule:0prRULE1:member"}, false},
		}, edges(t, groupRuleGrants(ctx, res, rule)))
	})

	t.Run("exclusions suppress member attribution", func(t *testing.T) {
		rule := testRule("ACTIVE", `isMemberOfGroup("00gENG")`, []string{"00gVPN"})
		rule.Conditions.People = &okta.GroupRulePeopleConditions{
			Users: &okta.GroupRuleIDExclusions{Exclude: []string{"00uEXCLUDED"}},
		}
		res, err := groupRuleResource(rule)
		require.NoError(t, err)
		require.Equal(t, []grantEdge{
			{"group:00gVPN:member", "group_rule:0prRULE1", []string{"group_rule:0prRULE1:member"}, false},
		}, edges(t, groupRuleGrants(ctx, res, rule)))
	})

	for _, status := range []string{"INACTIVE", "INVALID"} {
		t.Run(status+" rule grants nothing", func(t *testing.T) {
			rule := testRule(status, `isMemberOfGroup("00gENG")`, []string{"00gVPN"})
			res, err := groupRuleResource(rule)
			require.NoError(t, err)
			require.Empty(t, groupRuleGrants(ctx, res, rule))
		})
	}
}

func TestGroupRuleResource(t *testing.T) {
	rule := testRule("ACTIVE", `isMemberOfGroup("00gENG")`, []string{"00gVPN"})
	res, err := groupRuleResource(rule)
	require.NoError(t, err)
	require.Equal(t, "group_rule", res.GetId().GetResourceType())
	require.Equal(t, "0prRULE1", res.GetId().GetResource())
	require.Equal(t, "Engineers to VPN", res.GetDisplayName())
	require.Equal(t, `Okta group rule (active): isMemberOfGroup("00gENG")`, res.GetDescription())

	long := testRule("ACTIVE", `user.x=="`+string(repeatRune('é', 3000))+`"`, nil)
	res, err = groupRuleResource(long)
	require.NoError(t, err)
	require.LessOrEqual(t, len(res.GetDescription()), maxDescriptionBytes)
}

func repeatRune(r rune, n int) []rune {
	rs := make([]rune, n)
	for i := range rs {
		rs[i] = r
	}
	return rs
}

func TestShouldSyncGroupRules(t *testing.T) {
	require.True(t, (&Okta{}).shouldSyncGroupRules(), "nil opts is metadata generation")
	require.False(t, (&Okta{opts: &cli.ConnectorOpts{}}).shouldSyncGroupRules(), "unfiltered sync skips opt-in type")
	require.False(t, (&Okta{opts: &cli.ConnectorOpts{SyncResourceTypeIDs: []string{"group"}}}).shouldSyncGroupRules())
	require.True(t, (&Okta{opts: &cli.ConnectorOpts{SyncResourceTypeIDs: []string{"group", "group_rule"}}}).shouldSyncGroupRules())
}
