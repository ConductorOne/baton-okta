package connector

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/conductorone/baton-okta/pkg/okta"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	sdkEntitlement "github.com/conductorone/baton-sdk/pkg/types/entitlement"
	sdkGrant "github.com/conductorone/baton-sdk/pkg/types/grant"
	sdkResource "github.com/conductorone/baton-sdk/pkg/types/resource"
	mapset "github.com/deckarep/golang-set/v2"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
)

var alreadyAssignedRole = "E0000090"

// Roles that can only be assigned at the org-wide scope.
// For full list of roles see: https://developer.okta.com/docs/reference/api/roles/#role-types
// Label is what's already synced to C1 as this role's resource/entitlement text --
// don't correct it here even if it drifts from Okta's wording. See oktaSystemLogLabels.
var standardRoleTypes = []*okta.Role{
	{Type: "API_ACCESS_MANAGEMENT_ADMIN", Label: "API Access Management Administrator"},
	{Type: "MOBILE_ADMIN", Label: "Mobile Administrator"},
	{Type: "ORG_ADMIN", Label: "Organizational Administrator"},
	{Type: "READ_ONLY_ADMIN", Label: "Read-Only Administrator"},
	{Type: "REPORT_ADMIN", Label: "Report Administrator"},
	{Type: "SUPER_ADMIN", Label: "Super Administrator"},
	// The type name is strange, but it is what Okta uses for the Group Administrator standard role
	{Type: "USER_ADMIN", Label: "Group Administrator"},
	{Type: "HELP_DESK_ADMIN", Label: "Help Desk Administrator"},
	{Type: "APP_ADMIN", Label: "Application Administrator"},
	{Type: "GROUP_MEMBERSHIP_ADMIN", Label: "Group Membership Administrator"},
}

type roleResourceType struct {
	resourceType *v2.ResourceType
	client       *okta.Client
	connector    *Okta
}

type CustomRoles struct {
	Roles []*okta.Role `json:"roles,omitempty"`
	Links interface{}  `json:"_links,omitempty"`
}

type RoleAssignment struct {
	Id    string      `json:"id,omitempty"`
	Orn   string      `json:"orn,omitempty"`
	Links interface{} `json:"_links,omitempty"`
}

type RoleAssignments struct {
	RoleAssignments []*RoleAssignment `json:"value,omitempty"`
	Links           interface{}       `json:"_links,omitempty"`
}

const (
	apiPathListIamCustomRoles              = "/api/v1/iam/roles"
	apiPathListAllUsersWithRoleAssignments = "/api/v1/iam/assignees/users"
	NF                                     = -1
)

func (o *roleResourceType) ResourceType(_ context.Context) *v2.ResourceType {
	return o.resourceType
}

func (o *roleResourceType) List(
	ctx context.Context,
	resourceID *v2.ResourceId,
	attrs sdkResource.SyncOpAttrs,
) ([]*v2.Resource, *sdkResource.SyncOpResults, error) {
	token := &attrs.PageToken
	var (
		nextPageToken string
		rv            []*v2.Resource
	)
	bag, _, err := parsePageToken(token.Token, &v2.ResourceId{ResourceType: resourceTypeRole.Id})
	if err != nil {
		return nil, nil, fmt.Errorf("okta-connectorv2: failed to parse page token: %w", err)
	}

	rv, err = o.listSystemRoles(resourceID, token)
	if err != nil {
		return nil, nil, fmt.Errorf("okta-connectorv2: failed to list system roles: %w", err)
	}

	err = bag.Next(nextPageToken)
	if err != nil {
		return nil, nil, err
	}

	nextPageToken, err = bag.Marshal()
	if err != nil {
		return nil, nil, err
	}

	return rv, &sdkResource.SyncOpResults{NextPageToken: nextPageToken}, nil
}

func (o *roleResourceType) Entitlements(
	ctx context.Context,
	resource *v2.Resource,
	attrs sdkResource.SyncOpAttrs,
) ([]*v2.Entitlement, *sdkResource.SyncOpResults, error) {
	var (
		rv   []*v2.Entitlement
		role *okta.Role
	)
	role = standardRoleFromType(resource.Id.GetResource())
	if role == nil {
		role = &okta.Role{
			Label: resource.DisplayName,
			Type:  resource.Id.Resource,
		}
	}

	en := sdkEntitlement.NewAssignmentEntitlement(resource, "assigned",
		sdkEntitlement.WithDisplayName(fmt.Sprintf("%s Role Member", role.Label)),
		sdkEntitlement.WithDescription(fmt.Sprintf("Has the %s role in Okta", role.Label)),
		sdkEntitlement.WithAnnotation(&v2.V1Identifier{
			Id: V1RoleEntitlementID(role.Type),
		}),
		sdkEntitlement.WithGrantableTo(resourceTypeUser, resourceTypeGroup),
		// Only standard roles map to duties; custom roles get no annotation.
		sdkEntitlement.WithDuties(dutyMappingsForRole(resource.Id.GetResource())...),
	)
	rv = append(rv, en)

	return rv, nil, nil
}

func (o *roleResourceType) Grants(
	ctx context.Context,
	resource *v2.Resource,
	attrs sdkResource.SyncOpAttrs,
) ([]*v2.Grant, *sdkResource.SyncOpResults, error) {
	l := ctxzap.Extract(ctx)
	token := &attrs.PageToken
	var rv []*v2.Grant

	bag, page, err := parsePageToken(token.Token, &v2.ResourceId{ResourceType: resourceTypeRole.Id})
	if err != nil {
		return nil, nil, fmt.Errorf("okta-connectorv2: failed to parse page token: %w", err)
	}

	qp := queryParams(token.Size, page)

	usersWithRoleAssignments, respCtx, err := listAllUsersWithRoleAssignments(ctx, o.connector.client, token, qp)
	if err != nil {
		if skipRoleGrantsOnAccessDenied(ctx, resource, err) {
			return nil, &sdkResource.SyncOpResults{}, nil
		}
		return nil, nil, fmt.Errorf("okta-connectorv2: failed to list all users with role assignments: %w", err)
	}

	nextPage, annos, err := parseResp(respCtx.OktaResponse)
	if err != nil {
		return nil, nil, fmt.Errorf("okta-connectorv2: failed to parse response: %w", err)
	}

	err = bag.Next(nextPage)
	if err != nil {
		return nil, nil, fmt.Errorf("okta-connectorv2: failed to fetch bag.Next: %w", err)
	}

	// Filter users by email domain first to avoid fetching roles for users we'll skip anyway.
	filteredUserIDs := make([]string, 0, len(usersWithRoleAssignments))
	for _, user := range usersWithRoleAssignments {
		userId := user.Id

		// Check if the user should be included after filtering by email domains.
		shouldInclude, ok := o.connector.shouldIncludeUserFromCache(ctx, attrs.Session, userId)
		if !ok {
			user, resp, err := o.connector.client.GetUser(ctx, userId)
			if err != nil {
				return nil, nil, fmt.Errorf("okta-connectorv2: failed to get role assignee: %w", handleOktaResponseError(resp, err))
			}
			shouldInclude = o.connector.shouldIncludeUserAndSetCache(ctx, attrs.Session, user)
		}
		if !shouldInclude {
			continue
		}

		filteredUserIDs = append(filteredUserIDs, userId)
	}

	// Get all cached roles at once (this will only return roles that were found).
	userRoles, err := o.connector.getBatchUserRolesFromCache(ctx, attrs.Session, filteredUserIDs)
	if err != nil {
		l.Debug("failed to batch fetch user roles from cache", zap.Error(err))

		userRoles = make(map[string]mapset.Set[string])
	}

	// Now, get any remaining user roles (those that aren't in cache)
	// and keep track of them so that we can try to cache them later.
	toCache := make(map[string]mapset.Set[string])
	for _, userId := range filteredUserIDs {
		// If this user's roles are already cached, keep moving.
		if _, found := userRoles[userId]; found {
			continue
		}

		newUserRoles := mapset.NewSet[string]()
		roles, _, err := listAssignedRolesForUser(ctx, o.connector.client, userId)
		if err != nil {
			if skipRoleGrantsOnAccessDenied(ctx, resource, err) {
				return nil, &sdkResource.SyncOpResults{}, nil
			}
			return nil, nil, err
		}
		for _, role := range roles {
			if role.Status == roleStatusInactive {
				continue
			}

			if role.AssignmentType != "USER" {
				continue
			}

			if !o.connector.SyncCustomRoles && role.Type == roleTypeCustom {
				continue
			}

			if role.Type == roleTypeCustom {
				newUserRoles.Add(role.Role)
			} else {
				newUserRoles.Add(role.Type)
			}
		}

		userRoles[userId] = newUserRoles
		toCache[userId] = newUserRoles
	}

	// Attempt to add any non-cached roles to the cache now.
	if len(toCache) > 0 {
		if err := o.connector.setBatchUserRolesInCache(ctx, attrs.Session, toCache); err != nil {
			l.Debug("failed to batch set user roles in cache", zap.Error(err))
			// Continue, either way, the cache is best-effort.
		}
	}

	// Now, evaluate all role grants.
	for user, roles := range userRoles {
		if roles.ContainsOne(resource.Id.GetResource()) {
			rv = append(rv, roleGrant(user, resource))
		}
	}

	pageToken, err := bag.Marshal()
	if err != nil {
		return nil, nil, err
	}

	return rv, &sdkResource.SyncOpResults{NextPageToken: pageToken, Annotations: annos}, nil
}

func (o *roleResourceType) listSystemRoles(
	_ *v2.ResourceId,
	_ *pagination.Token,
) ([]*v2.Resource, error) {
	rv := make([]*v2.Resource, 0, len(standardRoleTypes))
	for _, role := range standardRoleTypes {
		resource, err := roleResource(role, resourceTypeRole)
		if err != nil {
			return nil, fmt.Errorf("okta-connectorv2: failed to create role resource: %w", err)
		}

		rv = append(rv, resource)
	}

	return rv, nil
}

func listOktaIamCustomRoles(
	ctx context.Context,
	client *okta.Client,
	token *pagination.Token,
	qp *okta.QueryParams,
) ([]*okta.Role, *responseContext, error) {
	url := apiPathListIamCustomRoles
	if qp != nil {
		url += qp.String()
	}

	var role *CustomRoles
	resp, err := client.Do(ctx, http.MethodGet, url, nil, &role)
	if err != nil {
		return nil, nil, fmt.Errorf("okta-connectorv2: failed to list custom roles: %w", handleOktaResponseError(resp, err))
	}

	respCtx, err := responseToContext(token, resp)
	if err != nil {
		return nil, nil, err
	}

	return role.Roles, respCtx, nil
}

func listAllUsersWithRoleAssignments(
	ctx context.Context,
	client *okta.Client,
	token *pagination.Token,
	qp *okta.QueryParams,
) ([]*RoleAssignment, *responseContext, error) {
	url := apiPathListAllUsersWithRoleAssignments
	if qp != nil {
		url += qp.String()
	}

	var role *RoleAssignments
	resp, err := client.Do(ctx, http.MethodGet, url, nil, &role)
	if err != nil {
		return nil, nil, fmt.Errorf("okta-connectorv2: failed to list users with role assignments: %w", handleOktaResponseError(resp, err))
	}

	respCtx, err := responseToContext(token, resp)
	if err != nil {
		return nil, nil, err
	}

	return role.RoleAssignments, respCtx, nil
}

func getOrgSettings(ctx context.Context, client *okta.Client, token *pagination.Token) (*okta.OrgSetting, *responseContext, error) {
	orgSettings, resp, err := client.GetOrgSettings(ctx)
	if err != nil {
		return nil, nil, handleOktaResponseError(resp, err)
	}

	respCtx, err := responseToContext(token, resp)
	if err != nil {
		return nil, nil, err
	}

	return orgSettings, respCtx, nil
}

func standardRoleFromType(roleType string) *okta.Role {
	for _, standardRoleType := range standardRoleTypes {
		if standardRoleType.Type == roleType {
			return standardRoleType
		}
	}

	return nil
}

// oktaSystemLogLabels lists every displayName Okta's System Log reports for a
// standard role -- verified live, one role at a time, against a real org. This
// is the only thing StandardRoleTypeFromLabel matches against. Label (above) is
// what's already synced to C1 as the role's resource/entitlement text; the two
// are intentionally decoupled so correcting one never changes the other.
var oktaSystemLogLabels = map[string][]string{
	"API_ACCESS_MANAGEMENT_ADMIN": {"API Access Management Administrator"},
	"MOBILE_ADMIN":                {"Mobile Administrator"},
	"ORG_ADMIN":                   {"Organization Administrator"},
	"READ_ONLY_ADMIN":             {"Read-only Administrator"},
	"REPORT_ADMIN":                {"Report Administrator"},
	// The role-assignment API reports "Super Administrator", but the System Log's
	// ROLE target has been observed as "Super Organization Administrator" instead.
	"SUPER_ADMIN":            {"Super Administrator", "Super Organization Administrator"},
	"USER_ADMIN":             {"Group Administrator"},
	"HELP_DESK_ADMIN":        {"Help Desk Administrator"},
	"APP_ADMIN":              {"Application Administrator"},
	"GROUP_MEMBERSHIP_ADMIN": {"Group Membership Administrator"},
}

func StandardRoleTypeFromLabel(label string) *okta.Role {
	label = strings.TrimSpace(label)
	for _, role := range standardRoleTypes {
		for _, want := range oktaSystemLogLabels[role.Type] {
			if strings.EqualFold(want, label) {
				return role
			}
		}
	}
	return nil
}

func roleResource(role *okta.Role, ctype *v2.ResourceType) (*v2.Resource, error) {
	var objectID = role.Type
	if role.Type == "" && role.Id != "" {
		objectID = role.Id
	}

	profile := map[string]interface{}{
		"id":              role.Id,
		profileFieldLabel: role.Label,
		"type":            role.Type,
	}

	return sdkResource.NewRoleResource(
		role.Label,
		ctype,
		objectID,
		[]sdkResource.RoleTraitOption{},
		sdkResource.WithResourceProfile(profile),
		sdkResource.WithAnnotation(&v2.V1Identifier{
			Id: V1RoleEntitlementID(objectID),
		}),
	)
}

func roleGrant(userID string, resource *v2.Resource) *v2.Grant {
	ur := &v2.Resource{Id: &v2.ResourceId{ResourceType: resourceTypeUser.Id, Resource: userID}}

	return sdkGrant.NewGrant(resource, "assigned", ur,
		sdkGrant.WithAnnotation(&v2.V1Identifier{
			Id: fmtGrantIdV1(V1RoleEntitlementID(resource.Id.Resource), userID),
		}),
	)
}

func roleGroupGrant(groupID string, resource *v2.Resource, shouldExpand bool) *v2.Grant {
	gr := &v2.Resource{Id: &v2.ResourceId{ResourceType: resourceTypeGroup.Id, Resource: groupID}}

	grantOpts := []sdkGrant.GrantOption{
		sdkGrant.WithAnnotation(&v2.V1Identifier{
			Id: fmtGrantIdV1(V1RoleEntitlementID(resource.Id.Resource), groupID),
		}),
	}

	if shouldExpand {
		grantOpts = append(grantOpts, sdkGrant.WithAnnotation(&v2.GrantExpandable{
			EntitlementIds: []string{fmt.Sprintf("group:%s:member", groupID)},
			Shallow:        true,
		}))
	}

	return sdkGrant.NewGrant(resource, "assigned", gr, grantOpts...)
}

func (g *roleResourceType) Grant(ctx context.Context, principal *v2.Resource, entitlement *v2.Entitlement) (annotations.Annotations, error) {
	l := ctxzap.Extract(ctx)
	if principal.Id.ResourceType != resourceTypeUser.Id && principal.Id.ResourceType != resourceTypeGroup.Id {
		l.Warn(
			"okta-connector: only users or groups can be granted role membership",
			zap.String("principal_type", principal.Id.ResourceType),
			zap.String("principal_id", principal.Id.Resource),
		)
		return nil, fmt.Errorf("okta-connector: only users or groups can be granted role membership")
	}

	roleId := entitlement.Resource.Id.Resource
	switch principal.Id.ResourceType {
	case resourceTypeUser.Id:
		userId := principal.Id.Resource
		role := okta.AssignRoleRequest{
			Type: roleId,
		}
		createdRole, response, err := g.client.AssignRoleToUser(ctx, userId, role)
		if err != nil {
			if response == nil {
				l.Warn("okta-connector: failed to assign role to user, nil response",
					zap.String("user_id", userId), zap.String("role_id", roleId), zap.Error(err))
				return nil, fmt.Errorf("okta-connector: failed to assign role to user: %w", handleOktaResponseError(response, err))
			}
			defer response.Body.Close()
			errOkta, parseErr := getError(response)
			if parseErr != nil {
				return nil, fmt.Errorf("okta-connector: failed to assign role to user: %w", handleOktaResponseError(response, errors.Join(err, parseErr)))
			}

			if errOkta.ErrorCode == alreadyAssignedRole {
				l.Debug(
					"okta-connector: The role specified is already assigned to the user",
					zap.String("principal_id", principal.Id.String()),
					zap.String("principal_type", principal.Id.ResourceType),
					zap.String("ErrorCode", errOkta.ErrorCode),
					zap.String("ErrorSummary", errOkta.ErrorSummary),
				)

				annos := rateLimitAnnotations(response)
				annos.Append(&v2.GrantAlreadyExists{})
				return annos, nil
			}

			return nil, fmt.Errorf("okta-connector: failed to assign role to user: %w", handleOktaResponseError(response, errors.Join(&errOkta, err)))
		}

		l.Debug("Role Membership has been created.",
			zap.String("ID", createdRole.Id),
			zap.String("Description", createdRole.Description),
			zap.String("Label", createdRole.Label),
			zap.String("Status", createdRole.Status),
			zap.String("Type", createdRole.Type),
		)

		return rateLimitAnnotations(response), nil
	case resourceTypeGroup.Id:
		groupId := principal.Id.Resource
		role := okta.AssignRoleRequest{
			Type: roleId,
		}
		createdRole, response, err := g.client.AssignRoleToGroup(ctx, groupId, role)
		if err != nil {
			if response == nil {
				l.Warn("okta-connector: failed to assign role to group, nil response",
					zap.String("group_id", groupId), zap.String("role_id", roleId), zap.Error(err))
				return nil, fmt.Errorf("okta-connector: failed to assign role to group: %w", handleOktaResponseError(response, err))
			}
			defer response.Body.Close()
			errOkta, parseErr := getError(response)
			if parseErr != nil {
				return nil, fmt.Errorf("okta-connector: failed to assign role to group: %w", handleOktaResponseError(response, errors.Join(err, parseErr)))
			}

			if errOkta.ErrorCode == alreadyAssignedRole {
				l.Debug(
					"okta-connector: The role specified is already assigned to the group",
					zap.String("principal_id", principal.Id.String()),
					zap.String("principal_type", principal.Id.ResourceType),
					zap.String("ErrorCode", errOkta.ErrorCode),
					zap.String("ErrorSummary", errOkta.ErrorSummary),
				)

				annos := rateLimitAnnotations(response)
				annos.Append(&v2.GrantAlreadyExists{})
				return annos, nil
			}

			return nil, fmt.Errorf("okta-connector: failed to assign role to group: %w", handleOktaResponseError(response, errors.Join(&errOkta, err)))
		}

		if createdRole != nil {
			l.Debug("Role Membership has been created.",
				zap.String("ID", createdRole.Id),
				zap.String("Description", createdRole.Description),
				zap.String("Label", createdRole.Label),
				zap.String("Status", createdRole.Status),
				zap.String("Type", createdRole.Type),
			)
		}

		return rateLimitAnnotations(response), nil
	default:
		return nil, fmt.Errorf("okta-connector: invalid grant resource type: %s", principal.Id.ResourceType)
	}
}

func (g *roleResourceType) Revoke(ctx context.Context, grant *v2.Grant) (annotations.Annotations, error) {
	l := ctxzap.Extract(ctx)
	entitlement := grant.Entitlement
	principal := grant.Principal
	roleId := ""
	if principal.Id.ResourceType != resourceTypeUser.Id && principal.Id.ResourceType != resourceTypeGroup.Id {
		l.Warn(
			"okta-connector: only users or groups can have role membership revoked",
			zap.String("principal_type", principal.Id.ResourceType),
			zap.String("principal_id", principal.Id.Resource),
		)
		return nil, fmt.Errorf("okta-connector: only users or groups can have role membership revoked")
	}

	roleType := entitlement.Resource.Id.Resource
	switch principal.Id.ResourceType {
	case resourceTypeUser.Id:
		userId := principal.Id.Resource
		roles, resp, err := g.client.ListUserRoles(ctx, userId)
		if err != nil {
			return nil, fmt.Errorf("okta-connector: failed to get roles: %w", handleOktaResponseError(resp, err))
		}

		rolePos := slices.IndexFunc(roles, func(r *okta.Role) bool {
			return r.Type == roleType && r.Status == userStatusActive
		})
		if rolePos == NF {
			l.Debug(
				"okta-connector: user does not have role membership",
				zap.String("principal_id", principal.Id.String()),
				zap.String("principal_type", principal.Id.ResourceType),
				zap.String("role_type", entitlement.Resource.Id.Resource),
			)
			return annotations.New(&v2.GrantAlreadyRevoked{}), nil
		}

		roleId = roles[rolePos].Id
		response, err := g.client.RemoveRoleFromUser(ctx, userId, roleId)
		if err != nil {
			return revokeNotFoundOrError(ctx, principal, response, err,
				"okta-connector: revoke: user role assignment already removed",
				"failed to remove role")
		}

		if response != nil && response.StatusCode == http.StatusNoContent {
			l.Debug("Membership has been revoked",
				zap.String("Status", response.Status),
			)
		}

		return rateLimitAnnotations(response), nil
	case resourceTypeGroup.Id:
		groupId := principal.Id.Resource
		roles, resp, err := g.client.ListGroupRoles(ctx, groupId)
		if err != nil {
			return revokeNotFoundOrError(ctx, principal, resp, err,
				"okta-connector: revoke: group no longer exists",
				"failed to get group roles")
		}

		rolePos := slices.IndexFunc(roles, func(r *okta.Role) bool {
			return r.Type == roleType && r.Status == userStatusActive
		})
		if rolePos == NF {
			l.Debug(
				"okta-connector: group does not have role membership",
				zap.String("principal_id", principal.Id.String()),
				zap.String("principal_type", principal.Id.ResourceType),
				zap.String("role_type", entitlement.Resource.Id.Resource),
			)
			return annotations.New(&v2.GrantAlreadyRevoked{}), nil
		}

		roleId = roles[rolePos].Id
		response, err := g.client.RemoveRoleFromGroup(ctx, groupId, roleId)
		if err != nil {
			return revokeNotFoundOrError(ctx, principal, response, err,
				"okta-connector: revoke: group role assignment already removed",
				"failed to remove role")
		}

		if response != nil && response.StatusCode == http.StatusNoContent {
			l.Debug("Membership has been revoked",
				zap.String("Status", response.Status),
			)
		}

		return rateLimitAnnotations(response), nil
	default:
		return nil, fmt.Errorf("okta-connector: invalid grant resource type: %s", principal.Id.ResourceType)
	}
}

func (o *roleResourceType) Get(ctx context.Context, resourceId *v2.ResourceId, parentResourceId *v2.ResourceId) (*v2.Resource, annotations.Annotations, error) {
	l := ctxzap.Extract(ctx)
	l.Debug("getting role", zap.String("role_id", resourceId.Resource))

	for _, role := range standardRoleTypes {
		if role.Type == resourceId.Resource {
			resource, err := roleResource(role, resourceTypeRole)
			if err != nil {
				return nil, nil, err
			}
			return resource, nil, nil
		}
	}

	return nil, nil, nil
}

func roleBuilder(client *okta.Client, connector *Okta) *roleResourceType {
	return &roleResourceType{
		resourceType: resourceTypeRole,
		client:       client,
		connector:    connector,
	}
}
