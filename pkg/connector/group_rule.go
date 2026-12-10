package connector

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/conductorone/baton-okta/pkg/okta"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	sdkEntitlement "github.com/conductorone/baton-sdk/pkg/types/entitlement"
	sdkGrant "github.com/conductorone/baton-sdk/pkg/types/grant"
	sdkResource "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
)

// groupRuleListLimit is Okta's maximum page size for GET /api/v1/groups/rules.
const groupRuleListLimit = 200

const (
	groupRuleStatusActive     = "ACTIVE"
	groupRuleMatchEntitlement = "member"
)

// Okta has no public API that says which group members a rule added: the
// rule's assignments show up as ordinary members of the target group. The
// connector therefore attributes membership through grant expansion:
//
//  1. Each target group's member entitlement is granted to the rule, expandable
//     from the rule's own member entitlement. The rule shows as a member of the
//     group, and any user holding the rule's member entitlement gets the rule
//     attached as a source on their group membership grant.
//  2. When the rule's expression only tests group membership (the rules Okta's
//     "member of group" builder writes), the rule's member entitlement is
//     granted to each source group, expandable from that group's members. That
//     is what puts users on the rule, and from it on the target group with the
//     rule as source.
//
// Step 2 is skipped for expressions on user attributes (the connector does
// not evaluate Okta Expression Language) and for rules with exclusions, since
// expansion cannot subtract an excluded user and would grant them the target
// group. Those rules still show as members of their target groups.

// groupMembershipTerm matches a single isMemberOfGroup("id") or
// isMemberOfAnyGroup("id", ...) call on group IDs. Name-based variants
// (isMemberOfGroupName and friends) are deliberately not matched.
const groupMembershipTerm = `isMemberOf(?:Any)?Group\(\s*(?:"[A-Za-z0-9]+"|'[A-Za-z0-9]+')(?:\s*,\s*(?:"[A-Za-z0-9]+"|'[A-Za-z0-9]+'))*\s*\)`

var (
	groupMembershipExpressionRe = regexp.MustCompile(
		`^\s*\(?\s*` + groupMembershipTerm + `\s*\)?(?:\s*(?:\|\||(?i:\bor\b))\s*\(?\s*` + groupMembershipTerm + `\s*\)?)*\s*$`,
	)
	quotedGroupIDRe = regexp.MustCompile(`["']([A-Za-z0-9]+)["']`)
)

// groupMembershipSourceGroups returns the group IDs an expression tests
// membership of, and false unless the expression is nothing but an OR of
// group-ID membership tests: a user matches it exactly when they are a member
// of one of the returned groups.
func groupMembershipSourceGroups(expression string) ([]string, bool) {
	if !groupMembershipExpressionRe.MatchString(expression) {
		return nil, false
	}
	seen := map[string]struct{}{}
	var ids []string
	for _, m := range quotedGroupIDRe.FindAllStringSubmatch(expression, -1) {
		if _, dup := seen[m[1]]; dup {
			continue
		}
		seen[m[1]] = struct{}{}
		ids = append(ids, m[1])
	}
	return ids, len(ids) > 0
}

func groupRuleTargetGroups(rule *okta.GroupRule) []string {
	if rule.Actions == nil || rule.Actions.AssignUserToGroups == nil {
		return nil
	}
	return rule.Actions.AssignUserToGroups.GroupIDs
}

func groupRuleExpression(rule *okta.GroupRule) string {
	if rule.Conditions == nil || rule.Conditions.Expression == nil {
		return ""
	}
	return rule.Conditions.Expression.Value
}

func groupRuleHasExclusions(rule *okta.GroupRule) bool {
	if rule.Conditions == nil || rule.Conditions.People == nil {
		return false
	}
	p := rule.Conditions.People
	return (p.Users != nil && len(p.Users.Exclude) > 0) || (p.Groups != nil && len(p.Groups.Exclude) > 0)
}

type groupRuleResourceType struct {
	resourceType *v2.ResourceType
	connector    *Okta
}

func groupRuleBuilder(connector *Okta) *groupRuleResourceType {
	return &groupRuleResourceType{
		resourceType: resourceTypeGroupRule,
		connector:    connector,
	}
}

func (o *groupRuleResourceType) ResourceType(_ context.Context) *v2.ResourceType {
	return o.resourceType
}

func groupRuleResource(rule *okta.GroupRule) (*v2.Resource, error) {
	description := fmt.Sprintf("Okta group rule (%s)", strings.ToLower(rule.Status))
	if expr := groupRuleExpression(rule); expr != "" {
		description = fmt.Sprintf("Okta group rule (%s): %s", strings.ToLower(rule.Status), expr)
	}
	description = clampDescription(description)

	name := rule.Name
	if name == "" {
		name = rule.Id
	}
	return sdkResource.NewResource(name, resourceTypeGroupRule, rule.Id,
		sdkResource.WithDescription(description),
	)
}

// clampDescription shortens s to the description budget without splitting a
// character.
func clampDescription(s string) string {
	if len(s) <= maxDescriptionBytes {
		return s
	}
	truncated := s[:maxDescriptionBytes]
	for !utf8.ValidString(truncated) {
		truncated = truncated[:len(truncated)-1]
	}
	return truncated
}

func (o *groupRuleResourceType) List(
	ctx context.Context,
	_ *v2.ResourceId,
	attrs sdkResource.SyncOpAttrs,
) ([]*v2.Resource, *sdkResource.SyncOpResults, error) {
	if !o.connector.shouldSyncGroupRules() {
		return nil, nil, nil
	}

	token := &attrs.PageToken
	bag, page, err := parsePageToken(token.Token, &v2.ResourceId{ResourceType: resourceTypeGroupRule.Id})
	if err != nil {
		return nil, nil, fmt.Errorf("okta-connectorv2: failed to parse page token: %w", err)
	}

	size := token.Size
	if size <= 0 || size > groupRuleListLimit {
		size = groupRuleListLimit
	}
	qp := queryParams(size, page)

	rules, resp, err := o.connector.client.ListGroupRules(ctx, qp)
	if err != nil {
		return nil, nil, fmt.Errorf("okta-connectorv2: failed to list group rules: %w", handleOktaResponseError(resp, err))
	}

	nextPage, annos, err := parseResp(resp)
	if err != nil {
		return nil, nil, fmt.Errorf("okta-connectorv2: failed to parse response: %w", err)
	}
	if err := bag.Next(nextPage); err != nil {
		return nil, nil, fmt.Errorf("okta-connectorv2: failed to fetch bag.Next: %w", err)
	}

	rv := make([]*v2.Resource, 0, len(rules))
	for _, rule := range rules {
		if rule == nil || rule.Id == "" {
			continue
		}
		r, err := groupRuleResource(rule)
		if err != nil {
			return nil, nil, err
		}
		rv = append(rv, r)
	}

	pageToken, err := bag.Marshal()
	if err != nil {
		return nil, nil, err
	}
	return rv, &sdkResource.SyncOpResults{NextPageToken: pageToken, Annotations: annos}, nil
}

func (o *groupRuleResourceType) Entitlements(
	_ context.Context,
	resource *v2.Resource,
	_ sdkResource.SyncOpAttrs,
) ([]*v2.Entitlement, *sdkResource.SyncOpResults, error) {
	return []*v2.Entitlement{groupRuleEntitlement(resource)}, nil, nil
}

func groupRuleEntitlement(resource *v2.Resource) *v2.Entitlement {
	return sdkEntitlement.NewAssignmentEntitlement(resource, groupRuleMatchEntitlement,
		sdkEntitlement.WithGrantableTo(resourceTypeUser, resourceTypeGroup),
		sdkEntitlement.WithDisplayName(fmt.Sprintf("%s Rule Match", resource.GetDisplayName())),
		sdkEntitlement.WithDescription(fmt.Sprintf("Matched by the %s group rule in Okta", resource.GetDisplayName())),
	)
}

func (o *groupRuleResourceType) Grants(
	ctx context.Context,
	resource *v2.Resource,
	_ sdkResource.SyncOpAttrs,
) ([]*v2.Grant, *sdkResource.SyncOpResults, error) {
	l := ctxzap.Extract(ctx)
	ruleID := resource.GetId().GetResource()

	rule, resp, err := o.connector.client.GetGroupRule(ctx, ruleID)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			l.Debug("okta-connectorv2: group rule deleted since listing", zap.String("group_rule_id", ruleID))
			return nil, nil, nil
		}
		return nil, nil, fmt.Errorf("okta-connectorv2: failed to get group rule: %w", handleOktaResponseError(resp, err))
	}
	annos := rateLimitAnnotations(resp)

	return groupRuleGrants(ctx, resource, rule), &sdkResource.SyncOpResults{Annotations: annos}, nil
}

func groupRuleGrants(ctx context.Context, ruleResource *v2.Resource, rule *okta.GroupRule) []*v2.Grant {
	l := ctxzap.Extract(ctx)
	if rule == nil || rule.Status != groupRuleStatusActive {
		// An inactive or invalid rule assigns nobody, and Okta removes nobody
		// when deactivating one, so it is not a source of anyone's membership.
		return nil
	}

	ruleEntitlementID := sdkEntitlement.NewEntitlementID(ruleResource, groupRuleMatchEntitlement)
	var rv []*v2.Grant

	// 1. The rule is a member of every group it assigns users to.
	for _, groupID := range groupRuleTargetGroups(rule) {
		if groupID == "" {
			continue
		}
		groupRes := &v2.Resource{Id: &v2.ResourceId{ResourceType: resourceTypeGroup.Id, Resource: groupID}}
		rv = append(rv, sdkGrant.NewGrant(groupRes, "member", ruleResource.GetId(),
			// Not shallow: users hold the rule's member entitlement only
			// through expansion (step 2), so a shallow edge would carry nobody.
			sdkGrant.WithAnnotation(&v2.GrantExpandable{
				EntitlementIds:  []string{ruleEntitlementID},
				ResourceTypeIds: []string{resourceTypeUser.Id},
			}),
		))
	}

	// 2. Members of the source groups match the rule.
	expression := groupRuleExpression(rule)
	sourceGroups, ok := groupMembershipSourceGroups(expression)
	switch {
	case !ok:
		l.Debug("okta-connectorv2: group rule expression is not group-membership only; not attributing members",
			zap.String("group_rule_id", rule.Id))
		return rv
	case groupRuleHasExclusions(rule):
		l.Debug("okta-connectorv2: group rule has exclusions; not attributing members",
			zap.String("group_rule_id", rule.Id))
		return rv
	}

	for _, groupID := range sourceGroups {
		groupPrincipal := &v2.ResourceId{ResourceType: resourceTypeGroup.Id, Resource: groupID}
		rv = append(rv, sdkGrant.NewGrant(ruleResource, groupRuleMatchEntitlement, groupPrincipal,
			// Shallow: Okta lists every member of the source group directly,
			// rule-assigned ones included, so nothing further needs following.
			sdkGrant.WithAnnotation(&v2.GrantExpandable{
				EntitlementIds:  []string{fmt.Sprintf("group:%s:member", groupID)},
				Shallow:         true,
				ResourceTypeIds: []string{resourceTypeUser.Id},
			}),
		))
	}
	return rv
}

// shouldSyncGroupRules reports whether group rules are synced. group_rule is
// OptInRequired, so an unfiltered sync skips it; nil opts means capabilities
// or metadata generation.
func (o *Okta) shouldSyncGroupRules() bool {
	if o.opts == nil {
		return true
	}
	return o.opts.SyncFilterIsExplicit() && o.opts.WillSyncResourceType(resourceTypeGroupRule.Id)
}
