package adusers_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fourcorelabs/attack-sdk-go/pkg/adusers"
	"github.com/fourcorelabs/attack-sdk-go/pkg/api"
	"github.com/fourcorelabs/attack-sdk-go/pkg/models"
	model "github.com/fourcorelabs/attack-sdk-go/pkg/models/adusers"
)

const (
	adUserID    = "ad-user-id"
	assetID     = "asset-id"
	itemPath    = "/api/v2/ad_users/" + adUserID
	assetPath   = "/api/v2/assets/" + assetID + "/ad_user_id"
	adUserJSON  = `{"id":"ad-user-id","user_id":{"Int64":7,"Valid":true},"org_id":42,"ad_username":"alice","ad_domain":"corp.local","assets":[{"asset_id":"asset-id","hostname":"host-1"}],"created_at":"2026-12-30T10:00:00Z","deleted_at":null}`
	requestJSON = `{"ad_username":"alice","ad_password":"secret","ad_domain":"corp.local"}`
)

func newClient(t *testing.T, handler http.HandlerFunc, client ...*http.Client) *api.HTTPAPI {
	t.Helper()

	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	h, err := api.NewHTTPAPI(server.URL, "test-key", client...)
	if err != nil {
		t.Fatalf("NewHTTPAPI(%q) = %v, want nil", server.URL, err)
	}

	return h
}

func testCredentials() model.Credentials {
	return model.Credentials{Username: "alice", Password: "secret", Domain: "corp.local"}
}

func testADUser() model.ADUser {
	return model.ADUser{
		ID:        adUserID,
		UserID:    new(uint(7)),
		OrgID:     42,
		Username:  "alice",
		Domain:    "corp.local",
		Assets:    []model.LinkedAsset{{AssetID: assetID, Hostname: "host-1"}},
		CreatedAt: new(time.Date(2026, time.December, 30, 10, 0, 0, 0, time.UTC)),
		UpdatedAt: nil,
		DeletedAt: nil,
	}
}

type endpointTest struct {
	name     string
	method   string
	path     string
	body     string
	response string
	want     any
	call     func(context.Context, *api.HTTPAPI) (any, error)
}

func readTests() []endpointTest {
	return []endpointTest{
		{
			name: "List", method: http.MethodGet, path: "/api/v2/ad_users", body: "",
			response: "[" + adUserJSON + "]", want: []model.ADUser{testADUser()},
			call: func(ctx context.Context, h *api.HTTPAPI) (any, error) { return adusers.List(ctx, h) },
		},
		{
			name: "Get", method: http.MethodGet, path: itemPath, body: "",
			response: adUserJSON, want: testADUser(),
			call: func(ctx context.Context, h *api.HTTPAPI) (any, error) { return adusers.Get(ctx, h, adUserID) },
		},
	}
}

func writeTests() []endpointTest {
	return []endpointTest{
		{
			name: "Create", method: http.MethodPost, path: "/api/v2/ad_users", body: requestJSON,
			response: adUserJSON, want: testADUser(),
			call: func(ctx context.Context, h *api.HTTPAPI) (any, error) {
				return adusers.Create(ctx, h, testCredentials())
			},
		},
		{
			name: "Update", method: http.MethodPut, path: itemPath, body: requestJSON,
			response: `{"success":true,"id":"ad-user-id"}`, want: models.SuccessIDResponse{Success: true, ID: adUserID},
			call: func(ctx context.Context, h *api.HTTPAPI) (any, error) {
				return adusers.Update(ctx, h, adUserID, testCredentials())
			},
		},
		{
			name: "Delete", method: http.MethodDelete, path: itemPath, body: "",
			response: `{"success":true,"id":"ad-user-id"}`, want: models.SuccessIDResponse{Success: true, ID: adUserID},
			call: func(ctx context.Context, h *api.HTTPAPI) (any, error) { return adusers.Delete(ctx, h, adUserID) },
		},
	}
}

func assetTests() []endpointTest {
	return []endpointTest{
		{
			name: "Validate", method: http.MethodPost, path: itemPath + "/validate", body: `{"asset_id":"asset-id"}`,
			response: `{"success":true,"users":[{"name":"CORP\\alice","type":"ELEVATED","state":"active","usable":true,"error":""}]}`,
			want: model.ValidationResult{Success: true, Tokens: []model.ValidatedToken{
				{Name: `CORP\alice`, Type: "ELEVATED", State: "active", Usable: true, Error: ""},
			}},
			call: func(ctx context.Context, h *api.HTTPAPI) (any, error) {
				return adusers.Validate(ctx, h, adUserID, assetID)
			},
		},
		{
			name: "AssignToAsset", method: http.MethodPut, path: assetPath, body: `{"ad_user_id":"ad-user-id"}`,
			response: `{"success":true,"id":"asset-id"}`, want: models.SuccessIDResponse{Success: true, ID: assetID},
			call: func(ctx context.Context, h *api.HTTPAPI) (any, error) {
				return adusers.AssignToAsset(ctx, h, assetID, adUserID)
			},
		},
		{
			name: "RemoveFromAsset", method: http.MethodDelete, path: assetPath, body: "",
			response: `{"success":true,"id":"asset-id"}`, want: models.SuccessIDResponse{Success: true, ID: assetID},
			call: func(ctx context.Context, h *api.HTTPAPI) (any, error) {
				return adusers.RemoveFromAsset(ctx, h, assetID)
			},
		},
	}
}

func endpointTests() []endpointTest {
	return append(append(readTests(), writeTests()...), assetTests()...)
}

func TestEndpoints(t *testing.T) {
	t.Parallel()

	for _, test := range endpointTests() {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			h := newClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != test.method || r.URL.Path != test.path {
					t.Errorf("%s request = %s %s, want %s %s", test.name, r.Method, r.URL.Path, test.method, test.path)
				}

				body, err := io.ReadAll(r.Body)
				if err != nil || string(body) != test.body {
					t.Errorf("%s body = %q, %v, want %q", test.name, body, err, test.body)
				}

				_, err = io.WriteString(w, test.response)
				if err != nil {
					t.Errorf("write %s response = %v, want nil", test.name, err)
				}
			})

			got, err := test.call(t.Context(), h)
			if err != nil || !reflect.DeepEqual(got, test.want) {
				t.Errorf("%s = %+v, %v, want %+v", test.name, got, err, test.want)
			}
		})
	}
}

func TestEndpointsReturnAPIErrors(t *testing.T) {
	t.Parallel()

	for _, test := range endpointTests() {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			h := newClient(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNotFound)

				_, err := io.WriteString(w, `{"status":404,"title":"ad user not found"}`)
				if err != nil {
					t.Errorf("write %s error = %v, want nil", test.name, err)
				}
			})

			_, err := test.call(t.Context(), h)

			problem, ok := errors.AsType[*api.APIError](err)
			if !ok || problem.Title != "ad user not found" || !errors.Is(err, api.ErrNotFound) {
				t.Errorf("%s error = %v, want APIError matching ErrNotFound", test.name, err)
			}
		})
	}
}

func TestInvalidIDsAreNotSent(t *testing.T) {
	t.Parallel()

	var requests atomic.Int64

	h := newClient(t, func(http.ResponseWriter, *http.Request) { requests.Add(1) })

	for _, id := range []string{"", " ", ".", "..", "../assets", "a/b", `a\b`, "a?b", "a#b"} {
		_, getErr := adusers.Get(t.Context(), h, id)
		_, updateErr := adusers.Update(t.Context(), h, id, testCredentials())
		_, deleteErr := adusers.Delete(t.Context(), h, id)
		_, validateErr := adusers.Validate(t.Context(), h, id, assetID)
		_, assignErr := adusers.AssignToAsset(t.Context(), h, id, adUserID)
		_, removeErr := adusers.RemoveFromAsset(t.Context(), h, id)

		for name, err := range map[string]error{
			"Get": getErr, "Update": updateErr, "Delete": deleteErr,
			"Validate": validateErr, "AssignToAsset": assignErr, "RemoveFromAsset": removeErr,
		} {
			if err == nil {
				t.Errorf("%s(id=%q) error = nil, want validation error", name, id)
			}
		}
	}

	if requests.Load() != 0 {
		t.Errorf("requests with invalid IDs = %d, want 0", requests.Load())
	}
}

func TestValidateOutlastsClientTimeout(t *testing.T) {
	t.Parallel()

	const clientTimeout = 50 * time.Millisecond

	client := new(http.Client)
	client.Timeout = clientTimeout

	h := newClient(t, func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(4 * clientTimeout)

		_, err := io.WriteString(w, `{"success":true,"users":[]}`)
		if err != nil {
			t.Logf("write delayed response: %v", err)
		}
	}, client)

	result, err := adusers.Validate(t.Context(), h, adUserID, assetID)
	if err != nil || !result.Success {
		t.Errorf("Validate(slow agent) = %+v, %v, want success", result, err)
	}

	_, err = adusers.Get(t.Context(), h, adUserID)
	if err == nil || !strings.Contains(err.Error(), "Client.Timeout") {
		t.Errorf("Get(slow server) = %v, want the client's own timeout", err)
	}
}
