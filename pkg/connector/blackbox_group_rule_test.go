package connector_test

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"testing"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/cli"
	"github.com/stretchr/testify/require"
)

const (
	grRuleEng    = "0prENGACCESS0000001"
	grRuleDept   = "0prDEPTWIKI00000002"
	grRuleOld    = "0prOLDRULE000000003"
	grRuleGone   = "0prDELETED000000004"
	grGroupEng   = "00gENG0000000000001"
	grGroupSRE   = "00gSRE0000000000002"
	grGroupVPN   = "00gVPN0000000000003"
	grGroupWiki  = "00gWIKI000000000004"
	grGroupContr = "00gCONTRACTORS00005"
)

func grUser(id string) string {
	login := strings.ToLower(id) + "@example.com"
	return fmt.Sprintf(`{"id":%q,"status":"ACTIVE","profile":{"login":%q,"email":%q,"firstName":"Test","lastName":%q}}`, id, login, login, id)
}

func grUsers(ids ...string) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = grUser(id)
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func grRule(id, name, status, expr string, targets []string, people string) string {
	quoted := make([]string, len(targets))
	for i, t := range targets {
		quoted[i] = fmt.Sprintf("%q", t)
	}
	if people != "" {
		people = `,"people":` + people
	}
	return fmt.Sprintf(`{"id":%q,"type":"group_rule","name":%q,"status":%q,`+
		`"conditions":{"expression":{"type":"urn:okta:expression:1.0","value":%q}%s},`+
		`"actions":{"assignUserToGroups":{"groupIds":[%s]}}}`,
		id, name, status, expr, people, strings.Join(quoted, ","))
}

// grFake serves three rules over two pages and the members of every group the
// group-membership rule reads. Users are 00uALICE ... 00uFRANK:
//   - alice, carol: in a source group and both targets: match.
//   - bob: in a source group and VPN, but not yet in Wiki: no match.
//   - dan: in a source group but also in the excluded Contractors group.
//   - eve: in a source group and both targets, but excluded by user ID.
//   - frank: in both targets by hand, in no source group.
func grFake(t *testing.T) *fakeOkta {
	t.Helper()
	f := newFakeOkta(t)
	f.Pages("/api/v1/groups/rules",
		"["+grRule(grRuleEng, "Engineering access", "ACTIVE",
			`isMemberOfAnyGroup("`+grGroupEng+`","`+grGroupSRE+`")`,
			[]string{grGroupVPN, grGroupWiki},
			`{"users":{"exclude":["00uEVE"]},"groups":{"exclude":["`+grGroupContr+`"]}}`)+","+
			grRule(grRuleDept, "Support gets Wiki", "ACTIVE", `user.department=="Support"`, []string{grGroupWiki}, "")+"]",
		"["+grRule(grRuleOld, "Old rule", "INACTIVE", `isMemberOfGroup("`+grGroupEng+`")`, []string{grGroupWiki}, "")+"]",
	)
	f.Pages("/api/v1/groups/"+grGroupContr+"/users", grUsers("00uDAN"))
	f.Pages("/api/v1/groups/"+grGroupEng+"/users", grUsers("00uALICE", "00uBOB"), grUsers("00uEVE"))
	f.Pages("/api/v1/groups/"+grGroupSRE+"/users", grUsers("00uCAROL", "00uDAN"))
	f.Pages("/api/v1/groups/"+grGroupVPN+"/users", grUsers("00uALICE", "00uBOB", "00uCAROL"), grUsers("00uDAN", "00uEVE", "00uFRANK"))
	f.Pages("/api/v1/groups/"+grGroupWiki+"/users", grUsers("00uALICE", "00uCAROL", "00uDAN"), grUsers("00uEVE", "00uFRANK"))
	return f
}

func grOptIn() connOpt {
	return withCLIOpts(&cli.ConnectorOpts{SyncResourceTypeIDs: []string{"user", "group", "group-rule"}})
}

func grEdges(grants []*v2.Grant) []string {
	var rv []string
	for _, g := range grants {
		p := g.GetPrincipal().GetId()
		rv = append(rv, g.GetEntitlement().GetId()+" <- "+p.GetResourceType()+":"+p.GetResource())
	}
	sort.Strings(rv)
	return rv
}

func TestBlackboxGroupRules(t *testing.T) {
	t.Run("sync attributes only users Okta already placed in every target", func(t *testing.T) {
		f := grFake(t)
		srv := newServer(t, f, grOptIn())
		g := newGolden(t, f)

		rules := listAllResources(t, g, srv, "group-rule", nil, 0)
		require.Len(t, rules, 3)

		byID := map[string]*v2.Resource{}
		for _, r := range rules {
			byID[r.GetId().GetResource()] = r
		}
		ents := listAllEntitlements(t, g, srv, byID[grRuleEng])
		require.Len(t, ents, 1)
		require.Equal(t, "group-rule:"+grRuleEng+":member", ents[0].GetId())

		// Page size 3 makes Grants walk every group listing across pages.
		require.Equal(t, []string{
			"group-rule:" + grRuleEng + ":member <- user:00uALICE",
			"group-rule:" + grRuleEng + ":member <- user:00uCAROL",
			"group:" + grGroupVPN + ":member <- group-rule:" + grRuleEng,
			"group:" + grGroupWiki + ":member <- group-rule:" + grRuleEng,
		}, grEdges(listAllGrants(t, g, srv, byID[grRuleEng], 3)))

		require.Equal(t, []string{
			"group:" + grGroupWiki + ":member <- group-rule:" + grRuleDept,
		}, grEdges(listAllGrants(t, g, srv, byID[grRuleDept], 3)))

		require.Empty(t, listAllGrants(t, g, srv, byID[grRuleOld], 3))

		// List cached every rule, so Grants never read a rule back from Okta.
		for _, r := range f.Requests() {
			require.NotRegexp(t, `^/api/v1/groups/rules/`, r.Path)
		}
		g.Check()
	})

	t.Run("rule deleted since listing has no grants", func(t *testing.T) {
		f := newFakeOkta(t)
		f.JSON(http.MethodGet, "/api/v1/groups/rules/"+grRuleGone, http.StatusNotFound,
			`{"errorCode":"E0000007","errorSummary":"Not found: Resource not found: `+grRuleGone+` (GroupRule)","errorLink":"E0000007","errorId":"oaeGone","errorCauses":[]}`)
		srv := newServer(t, f, grOptIn())
		g := newGolden(t, f)
		rule := &v2.Resource{Id: &v2.ResourceId{ResourceType: "group-rule", Resource: grRuleGone}, DisplayName: "Deleted"}
		require.Empty(t, listAllGrants(t, g, srv, rule, 0))
		g.Check()
	})

	t.Run("forbidden rule read fails the sync", func(t *testing.T) {
		f := newFakeOkta(t)
		f.JSON(http.MethodGet, "/api/v1/groups/rules", http.StatusForbidden,
			`{"errorCode":"E0000006","errorSummary":"You do not have permission to perform the requested action","errorLink":"E0000006","errorId":"oaeDenied","errorCauses":[]}`)
		srv := newServer(t, f, grOptIn())
		_, err := srv.ListResources(context.Background(), &v2.ResourcesServiceListResourcesRequest{
			ResourceTypeId: "group-rule", ActiveSyncId: testSyncID,
		})
		require.Error(t, err)
	})

	t.Run("lists rules when the connector has no sync filter of its own", func(t *testing.T) {
		// Self-hosted service mode: C1 applies the sync filter in the syncer and
		// the connector's opts stay empty, so List must still read rules.
		f := grFake(t)
		srv := newServer(t, f, withCLIOpts(&cli.ConnectorOpts{}))
		resp, err := srv.ListResources(context.Background(), &v2.ResourcesServiceListResourcesRequest{
			ResourceTypeId: "group-rule", ActiveSyncId: testSyncID,
		})
		require.NoError(t, err)
		require.Len(t, resp.GetList(), 2)
	})
}
