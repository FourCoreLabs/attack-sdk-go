// Package adusers defines Active Directory user request and response models.
package adusers

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"time"
)

// ADUser is an Active Directory user stored for an organization.
// The API never returns its password.
type ADUser struct {
	ID string `json:"id"`
	// UserID is the ATTACK user who created the AD user, or nil if that user was deleted.
	UserID    *uint         `json:"user_id"`
	OrgID     uint          `json:"org_id"`
	Username  string        `json:"ad_username"`
	Domain    string        `json:"ad_domain"`
	Assets    []LinkedAsset `json:"assets"`
	CreatedAt *time.Time    `json:"created_at,omitempty"`
	UpdatedAt *time.Time    `json:"updated_at,omitempty"`
	DeletedAt *time.Time    `json:"deleted_at"`
}

// UnmarshalJSON accepts user_id as a number, as null, or as the
// {"Int64": 7, "Valid": true} object that the API currently sends.
//
// Required permission: none (local operation).
func (u *ADUser) UnmarshalJSON(data []byte) error {
	type plain ADUser

	var wire struct {
		plain

		UserID jsontext.Value `json:"user_id"`
	}

	err := json.Unmarshal(data, &wire)
	if err != nil {
		return fmt.Errorf("decode AD user: %w", err)
	}

	userID, err := decodeUserID(wire.UserID)
	if err != nil {
		return fmt.Errorf("decode AD user user_id: %w", err)
	}

	*u = ADUser(wire.plain)
	u.UserID = userID

	return nil
}

func decodeUserID(value jsontext.Value) (*uint, error) {
	if value.Kind() != jsontext.KindBeginObject {
		var id *uint

		// An absent user_id means the same as null.
		if len(value) == 0 {
			return id, nil
		}

		err := json.Unmarshal(value, &id)

		return id, err
	}

	var nullable struct {
		Int64 uint
		Valid bool
	}

	err := json.Unmarshal(value, &nullable)
	if err != nil || !nullable.Valid {
		return nil, err
	}

	return &nullable.Int64, nil
}

// LinkedAsset is an endpoint asset that an AD user is assigned to.
type LinkedAsset struct {
	AssetID  string `json:"asset_id"`
	Hostname string `json:"hostname"`
}

// Credentials creates an AD user or replaces an existing one.
// Username and Password are always required, including for updates.
type Credentials struct {
	Username string `json:"ad_username"`
	Password string `json:"ad_password"`
	Domain   string `json:"ad_domain"`
}

// ValidateRequest selects the endpoint asset that tests an AD user's credentials.
type ValidateRequest struct {
	AssetID string `json:"asset_id"`
}

// AssignRequest selects the AD user to assign to an endpoint asset.
type AssignRequest struct {
	ADUserID string `json:"ad_user_id"`
}

// ValidationResult reports the tokens an endpoint asset obtained with an AD
// user's credentials. Success means that the test ran, not that a token is
// usable: check Usable on each token.
type ValidationResult struct {
	Success bool             `json:"success"`
	Tokens  []ValidatedToken `json:"users"`
}

// ValidatedToken is a token the agent obtained, or failed to obtain.
type ValidatedToken struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	State  string `json:"state"`
	Usable bool   `json:"usable"`
	Error  string `json:"error"`
}
