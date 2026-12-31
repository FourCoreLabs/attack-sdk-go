// Package adusers manages Active Directory users through the v2 API.
package adusers

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fourcorelabs/attack-sdk-go/pkg/api"
	"github.com/fourcorelabs/attack-sdk-go/pkg/asset"
	"github.com/fourcorelabs/attack-sdk-go/pkg/models"
	model "github.com/fourcorelabs/attack-sdk-go/pkg/models/adusers"
)

// ADUsersV2URI is the AD users API base path.
const ADUsersV2URI = "/api/v2/ad_users"

// validateTimeout exceeds the 2 minutes the server waits for the agent.
const validateTimeout = 150 * time.Second

// List retrieves the organization's AD users and the assets they are assigned to.
//
// Required permission: adUsers.read.
// Required feature: ad_users.
func List(ctx context.Context, h *api.HTTPAPI) ([]model.ADUser, error) {
	var result []model.ADUser

	_, err := h.GetJSON(ctx, ADUsersV2URI, &result)
	if err != nil {
		return nil, fmt.Errorf("list AD users: %w", err)
	}

	return result, nil
}

// Get retrieves an AD user by ID.
//
// Required permission: adUsers.read.
// Required feature: ad_users.
func Get(ctx context.Context, h *api.HTTPAPI, id string) (model.ADUser, error) {
	var result model.ADUser

	endpoint, err := adUserEndpoint(id)
	if err != nil {
		return result, err
	}

	_, err = h.GetJSON(ctx, endpoint, &result)
	if err != nil {
		return result, fmt.Errorf("get AD user: %w", err)
	}

	return result, nil
}

// Create stores a new AD user for the organization.
//
// Required permission: adUsers.create.
// Required feature: ad_users.
func Create(ctx context.Context, h *api.HTTPAPI, credentials model.Credentials) (model.ADUser, error) {
	var result model.ADUser

	_, err := h.PostJSON(ctx, ADUsersV2URI, credentials, &result)
	if err != nil {
		return result, fmt.Errorf("create AD user: %w", err)
	}

	return result, nil
}

// Update replaces the username, password and domain of an AD user.
// The API rejects an empty password, and an empty domain clears the stored one.
//
// Required permission: adUsers.update.
// Required feature: ad_users.
func Update(ctx context.Context, h *api.HTTPAPI, id string, credentials model.Credentials) (models.SuccessIDResponse, error) {
	var result models.SuccessIDResponse

	endpoint, err := adUserEndpoint(id)
	if err != nil {
		return result, err
	}

	_, err = h.PutJSON(ctx, endpoint, credentials, &result)
	if err != nil {
		return result, fmt.Errorf("update AD user: %w", err)
	}

	return result, nil
}

// Delete permanently deletes an AD user and unassigns it from all assets.
//
// Required permission: adUsers.delete.
// Required feature: ad_users.
func Delete(ctx context.Context, h *api.HTTPAPI, id string) (models.SuccessIDResponse, error) {
	var result models.SuccessIDResponse

	endpoint, err := adUserEndpoint(id)
	if err != nil {
		return result, err
	}

	_, err = h.DeleteJSON(ctx, endpoint, nil, &result)
	if err != nil {
		return result, fmt.Errorf("delete AD user: %w", err)
	}

	return result, nil
}

// Validate tests an AD user's stored credentials on a connected endpoint asset.
// It can block for more than 2 minutes while the agent responds; use ctx to stop sooner.
//
// Required permission: adUsers.update.
// Required feature: ad_users.
func Validate(ctx context.Context, h *api.HTTPAPI, id, assetID string) (model.ValidationResult, error) {
	var result model.ValidationResult

	endpoint, err := adUserEndpoint(id)
	if err != nil {
		return result, err
	}

	var options api.ReqOptions

	options.MinTimeout = validateTimeout

	_, err = h.PostJSON(ctx, endpoint+"/validate", model.ValidateRequest{AssetID: assetID}, &result, options)
	if err != nil {
		return result, fmt.Errorf("validate AD user: %w", err)
	}

	return result, nil
}

// AssignToAsset assigns an AD user to an endpoint asset, replacing any AD user
// already assigned to it. The response contains the asset ID.
//
// Required permission: adUsers.update.
// Required feature: ad_users.
func AssignToAsset(ctx context.Context, h *api.HTTPAPI, assetID, id string) (models.SuccessIDResponse, error) {
	var result models.SuccessIDResponse

	endpoint, err := assetEndpoint(assetID)
	if err != nil {
		return result, err
	}

	_, err = h.PutJSON(ctx, endpoint, model.AssignRequest{ADUserID: id}, &result)
	if err != nil {
		return result, fmt.Errorf("assign AD user to asset: %w", err)
	}

	return result, nil
}

// RemoveFromAsset clears the AD user assigned to an endpoint asset.
// The response contains the asset ID.
//
// Required permission: adUsers.delete.
// Required feature: ad_users.
func RemoveFromAsset(ctx context.Context, h *api.HTTPAPI, assetID string) (models.SuccessIDResponse, error) {
	var result models.SuccessIDResponse

	endpoint, err := assetEndpoint(assetID)
	if err != nil {
		return result, err
	}

	_, err = h.DeleteJSON(ctx, endpoint, nil, &result)
	if err != nil {
		return result, fmt.Errorf("remove AD user from asset: %w", err)
	}

	return result, nil
}

func adUserEndpoint(id string) (string, error) {
	if !isPathSegment(id) {
		return "", errors.New("AD user ID must be a nonempty path segment")
	}

	return ADUsersV2URI + "/" + id, nil
}

func assetEndpoint(assetID string) (string, error) {
	if !isPathSegment(assetID) {
		return "", errors.New("asset ID must be a nonempty path segment")
	}

	return asset.AssetsV2URI + "/" + assetID + "/ad_user_id", nil
}

func isPathSegment(id string) bool {
	return strings.TrimSpace(id) != "" && id != "." && id != ".." && !strings.ContainsAny(id, "/\\?#\x00")
}
