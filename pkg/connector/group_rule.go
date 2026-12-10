package connector

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/conductorone/baton-okta/pkg/okta"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	"github.com/conductorone/baton-sdk/pkg/session"
	sdkEntitlement "github.com/conductorone/baton-sdk/pkg/types/entitlement"
	sdkGrant "github.com/conductorone/baton-sdk/pkg/types/grant"
	sdkResource "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/conductorone/baton-sdk/pkg/types/sessions"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// groupRuleListLimit is Okta's maximum page size for GET /api/v1/groups/rules.
const groupRuleListLimit = 200

// groupRulePrefix namespaces the rules List caches for Grants, so Grants does
// not read each rule from Okta a second time.
var groupRulePrefix = sessions.WithPrefix("groupRule")

// groupRuleMatchPrefix namespaces per-user match progress while Grants walks a
// rule's groups.
var groupRuleMatchPrefix = sessions.WithPrefix("groupRuleMatch")

const (
	groupRuleStatusActive     = "ACTIVE"
	groupRuleMatchEntitlement = "member"
)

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
	toCache := make(map[string]*okta.GroupRule, len(rules))
	for _, rule := range rules {
		if rule == nil || rule.Id == "" {
			continue
		}
		r, err := groupRuleResource(rule)
		if err != nil {
			return nil, nil, err
		}
		rv = append(rv, r)
		toCache[rule.Id] = rule
	}

	// Best effort: Grants falls back to reading the rule from Okta.
	if attrs.Session != nil && len(toCache) > 0 {
		if err := session.SetManyJSON(ctx, attrs.Session, toCache, groupRulePrefix); err != nil {
			ctxzap.Extract(ctx).Debug("okta-connectorv2: failed to cache group rules", zap.Error(err))
		}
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
		sdkEntitlement.WithDisplayName(fmt.Sprintf("%s Rule Match", resource.GetDisplayName())),
		sdkEntitlement.WithDescription(fmt.Sprintf("Matched by the %s group rule in Okta", resource.GetDisplayName())),
	)
}

// Okta has no public API that says which group members a rule added: the
// rule's assignments show up as ordinary members of the target group. The
// connector attributes them in two steps:
//
//  1. Each target group's member entitlement is granted to the rule, shallowly
//     expandable from the rule's own member entitlement. The rule shows as a
//     member of the group, and every user holding the rule's entitlement gets
//     the rule attached as a source on their membership of the group.
//  2. When the rule's expression only tests group membership (what Okta's
//     "member of group" builder writes), the rule's member entitlement is
//     granted directly to each user who is a member of a source group and
//     already a member of every target group, minus the rule's excluded users
//     and members of its excluded groups.
//
// Requiring target membership in step 2 is what keeps step 1 from inventing
// access: expansion would otherwise grant the target group to source-group
// members Okta has not assigned, such as users rules do not evaluate or
// assignments still being processed. Expansion only ever adds a source to a
// membership Okta already reports.
//
// Rules on user attributes get only step 1: the connector does not evaluate
// Okta Expression Language. A source group that is also a target of the same
// rule is ignored, since the rule assigns nobody new through it.
//
// Every grant here is GrantImmutable: none is an Okta membership that can be
// granted or revoked directly.
func (o *groupRuleResourceType) Grants(
	ctx context.Context,
	resource *v2.Resource,
	attrs sdkResource.SyncOpAttrs,
) ([]*v2.Grant, *sdkResource.SyncOpResults, error) {
	l := ctxzap.Extract(ctx)
	ruleID := resource.GetId().GetResource()

	bag := &pagination.Bag{}
	if err := bag.Unmarshal(attrs.PageToken.Token); err != nil {
		return nil, nil, err
	}

	rule, annos, err := o.getRule(ctx, attrs.Session, ruleID)
	if err != nil {
		return nil, nil, err
	}
	if rule == nil || rule.Status != groupRuleStatusActive {
		// An inactive or invalid rule assigns nobody, and Okta removes nobody
		// when deactivating one, so it is not a source of anyone's membership.
		return nil, &sdkResource.SyncOpResults{Annotations: annos}, nil
	}

	var rv []*v2.Grant
	if bag.Current() == nil {
		rv = append(rv, groupRuleTargetGrants(resource, rule)...)

		plan, ok := groupRuleMatchPlan(rule)
		switch {
		case !ok:
			l.Debug("okta-connectorv2: group rule expression is not group-membership only; not attributing members",
				zap.String("group_rule_id", ruleID))
			return rv, &sdkResource.SyncOpResults{Annotations: annos}, nil
		case attrs.Session == nil:
			l.Debug("okta-connectorv2: no session store; not attributing group rule members",
				zap.String("group_rule_id", ruleID))
			return rv, &sdkResource.SyncOpResults{Annotations: annos}, nil
		}
		// The bag is a stack: push the last phase first.
		for i := len(plan) - 1; i >= 0; i-- {
			bag.Push(plan[i])
		}
	}

	state := bag.Current()
	qp := queryParams(attrs.PageToken.Size, state.Token)
	users, resp, err := o.connector.client.ListGroupUsers(ctx, state.ResourceID, qp)
	if err != nil {
		return nil, nil, fmt.Errorf("okta-connectorv2: failed to list group users for group rule: %w", handleOktaResponseError(resp, err))
	}
	nextPage, pageAnnos, err := parseResp(resp)
	if err != nil {
		return nil, nil, fmt.Errorf("okta-connectorv2: failed to parse response: %w", err)
	}
	annos.Merge(pageAnnos...)

	matched, err := o.advanceMatches(ctx, attrs.Session, rule, state, users)
	if err != nil {
		return nil, nil, err
	}
	for _, user := range matched {
		if !o.connector.shouldIncludeUserAndSetCache(ctx, attrs.Session, user) {
			continue
		}
		rv = append(rv, groupRuleMatchGrant(resource, user.Id))
	}

	if err := bag.Next(nextPage); err != nil {
		return nil, nil, fmt.Errorf("okta-connectorv2: failed to fetch bag.Next: %w", err)
	}
	pageToken, err := bag.Marshal()
	if err != nil {
		return nil, nil, err
	}
	return rv, &sdkResource.SyncOpResults{NextPageToken: pageToken, Annotations: annos}, nil
}

// Phases of matching a rule's users, carried in the page state's
// ResourceTypeID. ResourceID is the group being listed.
const (
	groupRulePhaseExclude = "exclude"
	groupRulePhaseSource  = "source"
	// groupRulePhaseTargetPrefix is followed by the target's index.
	groupRulePhaseTargetPrefix = "target-"
)

// groupRuleExcludedMark records, per user, that the rule never matches them.
const groupRuleExcludedMark = -1

// groupRuleMatchPlan returns the group listings that decide who matches a
// group-membership rule: excluded groups, then source groups, then each
// target. It reports false when the rule cannot be attributed to users.
func groupRuleMatchPlan(rule *okta.GroupRule) ([]pagination.PageState, bool) {
	sources, ok := groupMembershipSourceGroups(groupRuleExpression(rule))
	targets := groupRuleTargetGroups(rule)
	if !ok || len(targets) == 0 {
		return nil, false
	}

	isTarget := make(map[string]struct{}, len(targets))
	for _, id := range targets {
		isTarget[id] = struct{}{}
	}

	var plan []pagination.PageState
	if rule.Conditions != nil && rule.Conditions.People != nil && rule.Conditions.People.Groups != nil {
		for _, id := range rule.Conditions.People.Groups.Exclude {
			plan = append(plan, pagination.PageState{ResourceTypeID: groupRulePhaseExclude, ResourceID: id})
		}
	}
	hasSource := false
	for _, id := range sources {
		if _, self := isTarget[id]; self {
			continue
		}
		hasSource = true
		plan = append(plan, pagination.PageState{ResourceTypeID: groupRulePhaseSource, ResourceID: id})
	}
	if !hasSource {
		return nil, false
	}
	for i, id := range targets {
		plan = append(plan, pagination.PageState{ResourceTypeID: fmt.Sprintf("%s%d", groupRulePhaseTargetPrefix, i), ResourceID: id})
	}
	return plan, true
}

// advanceMatches records one page of a phase's group members in the session
// store and returns the users the page completes a match for: those found in
// a source group and in every target, excluded neither by user nor by group.
//
// Each user's value counts how far they got: groupRuleExcludedMark when
// excluded, 0 once seen in a source group, i+1 once also seen in target i.
func (o *groupRuleResourceType) advanceMatches(
	ctx context.Context,
	ss sessions.SessionStore,
	rule *okta.GroupRule,
	state *pagination.PageState,
	users []*okta.User,
) ([]*okta.User, error) {
	if len(users) == 0 {
		return nil, nil
	}
	keyOf := func(userID string) string { return rule.Id + "/" + userID }
	keys := make([]string, 0, len(users))
	for _, u := range users {
		keys = append(keys, keyOf(u.Id))
	}
	progress, err := session.GetManyJSON[int](ctx, ss, keys, groupRuleMatchPrefix)
	if err != nil {
		return nil, fmt.Errorf("okta-connectorv2: failed to read group rule matches: %w", err)
	}

	updates := make(map[string]int)
	var matched []*okta.User
	switch {
	case state.ResourceTypeID == groupRulePhaseExclude:
		for _, u := range users {
			updates[keyOf(u.Id)] = groupRuleExcludedMark
		}
	case state.ResourceTypeID == groupRulePhaseSource:
		for _, u := range users {
			if _, seen := progress[keyOf(u.Id)]; !seen {
				updates[keyOf(u.Id)] = 0
			}
		}
	case strings.HasPrefix(state.ResourceTypeID, groupRulePhaseTargetPrefix):
		index, err := strconv.Atoi(strings.TrimPrefix(state.ResourceTypeID, groupRulePhaseTargetPrefix))
		if err != nil {
			return nil, fmt.Errorf("okta-connectorv2: invalid group rule page state %q: %w", state.ResourceTypeID, err)
		}
		excludedUsers := map[string]struct{}{}
		if rule.Conditions != nil && rule.Conditions.People != nil && rule.Conditions.People.Users != nil {
			p := rule.Conditions.People
			for _, id := range p.Users.Exclude {
				excludedUsers[id] = struct{}{}
			}
		}
		last := len(groupRuleTargetGroups(rule)) - 1
		for _, u := range users {
			got, seen := progress[keyOf(u.Id)]
			if !seen || got != index {
				continue
			}
			if index < last {
				updates[keyOf(u.Id)] = index + 1
				continue
			}
			if _, excluded := excludedUsers[u.Id]; !excluded {
				matched = append(matched, u)
			}
		}
	default:
		return nil, fmt.Errorf("okta-connectorv2: invalid group rule page state %q", state.ResourceTypeID)
	}

	if len(updates) > 0 {
		if err := session.SetManyJSON(ctx, ss, updates, groupRuleMatchPrefix); err != nil {
			return nil, fmt.Errorf("okta-connectorv2: failed to record group rule matches: %w", err)
		}
	}
	return matched, nil
}

// getRule returns the rule List cached for this sync, or reads it from Okta
// when the cache has no entry. A rule deleted since listing returns nil.
//
// Unlike the group roles listing, a 403 is not skipped: group_rule is opt-in,
// so a token that cannot read rules is a configuration error worth surfacing.
func (o *groupRuleResourceType) getRule(ctx context.Context, ss sessions.SessionStore, ruleID string) (*okta.GroupRule, annotations.Annotations, error) {
	l := ctxzap.Extract(ctx)
	if ss != nil {
		rule, found, err := session.GetJSON[*okta.GroupRule](ctx, ss, ruleID, groupRulePrefix)
		if err != nil {
			l.Debug("okta-connectorv2: failed to read cached group rule", zap.String("group_rule_id", ruleID), zap.Error(err))
		} else if found && rule != nil {
			return rule, nil, nil
		}
	}

	rule, resp, err := o.connector.client.GetGroupRule(ctx, ruleID)
	if err != nil {
		err = handleOktaResponseError(resp, err)
		if status.Code(err) == codes.NotFound {
			l.Info("okta-connectorv2: group rule deleted since listing", zap.String("group_rule_id", ruleID))
			return nil, rateLimitAnnotations(resp), nil
		}
		return nil, nil, fmt.Errorf("okta-connectorv2: failed to get group rule: %w", err)
	}
	return rule, rateLimitAnnotations(resp), nil
}

// groupRuleTargetGrants makes the rule a member of every group it assigns
// users to, expanding to the users that match the rule.
func groupRuleTargetGrants(ruleResource *v2.Resource, rule *okta.GroupRule) []*v2.Grant {
	ruleEntitlementID := sdkEntitlement.NewEntitlementID(ruleResource, groupRuleMatchEntitlement)
	var rv []*v2.Grant
	for _, groupID := range groupRuleTargetGroups(rule) {
		if groupID == "" {
			continue
		}
		groupRes := &v2.Resource{Id: &v2.ResourceId{ResourceType: resourceTypeGroup.Id, Resource: groupID}}
		rv = append(rv, sdkGrant.NewGrant(groupRes, "member", ruleResource.GetId(),
			sdkGrant.WithAnnotation(&v2.GrantExpandable{
				EntitlementIds:  []string{ruleEntitlementID},
				Shallow:         true,
				ResourceTypeIds: []string{resourceTypeUser.Id},
			}),
			sdkGrant.WithAnnotation(&v2.GrantImmutable{}),
		))
	}
	return rv
}

// groupRuleMatchGrant records that a user matches the rule.
func groupRuleMatchGrant(ruleResource *v2.Resource, userID string) *v2.Grant {
	principal := &v2.ResourceId{ResourceType: resourceTypeUser.Id, Resource: userID}
	return sdkGrant.NewGrant(ruleResource, groupRuleMatchEntitlement, principal,
		sdkGrant.WithAnnotation(&v2.GrantImmutable{}),
	)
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
