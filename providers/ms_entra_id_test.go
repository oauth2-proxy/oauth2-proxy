package providers

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/golang-jwt/jwt/v5"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/options"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/sessions"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/util/ptr"
	"github.com/stretchr/testify/assert"

	. "github.com/onsi/gomega"
)

func TestAzureEntraOIDCProviderNewMultiTenant(t *testing.T) {
	g := NewWithT(t)

	provider := NewMicrosoftEntraIDProvider(&ProviderData{},
		options.Provider{OIDCConfig: options.OIDCOptions{
			IssuerURL:                      "https://login.microsoftonline.com/common/v2.0",
			InsecureSkipIssuerVerification: ptr.To(true),
		}},
	)
	g.Expect(provider.Data().ProviderName).To(Equal("Microsoft Entra ID"))
}

func TestAzureEntraOIDCProviderNewSingleTenant(t *testing.T) {
	g := NewWithT(t)

	provider := NewMicrosoftEntraIDProvider(&ProviderData{},
		options.Provider{OIDCConfig: options.OIDCOptions{
			IssuerURL: "https://login.microsoftonline.com/18014347-dd57-41a1-8191-7a1f734ea457/v2.0",
		}},
	)
	g.Expect(provider.Data().ProviderName).To(Equal("Microsoft Entra ID"))
}

func TestAzureEntraOIDCProviderEnrichSessionGroupOverage(t *testing.T) {
	// Create ID Token that indicates group overage with _claim_names
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	claimsWithGroupOverage := &claimsWithGroupOverage{
		jwt.RegisteredClaims{
			Issuer: "https://login.microsoftonline.com/18014347-dd57-41a1-8191-7a1f734ea457/v2.0",
		},
		map[string]string{"groups": "src1"},
	}

	jwtWithClaims := jwt.NewWithClaims(jwt.SigningMethodRS256, claimsWithGroupOverage)
	signedJWT, err := jwtWithClaims.SignedString(key)

	assert.NoError(t, err)

	session := CreateAuthorizedSession()
	session.IDToken = signedJWT
	session.Email = "mock@example.com"

	// Create provider
	provider := NewMicrosoftEntraIDProvider(&ProviderData{},
		options.Provider{OIDCConfig: options.OIDCOptions{
			IssuerURL: "https://login.microsoftonline.com/18014347-dd57-41a1-8191-7a1f734ea457/v2.0",
		}},
	)

	// Create mocked Azure Graph server and override Graph URL
	mockedGraph := mockGraphAPI(false)
	mockedGraphURL, _ := url.Parse(mockedGraph.URL)
	updateURL(provider.microsoftGraphURL, mockedGraphURL.Host)

	// Test EnrichSession
	err = provider.EnrichSession(context.Background(), session)

	assert.NoError(t, err)
	assert.Contains(t, session.Groups, "85d7d600-7804-4d92-8d43-9c33c21c130c")
	assert.Contains(t, session.Groups, "916f0604-8a3b-4a69-bda9-06db11a8f0cd")
	assert.Contains(t, session.Groups, "b1aef995-6b55-4ac6-bbfe-e829810e9352", "Pagination using $skiptoken failed")
}

func TestAzureEntraOIDCProviderEnrichSessionGraphError(t *testing.T) {
	// Create ID Token that indicates group overage with _claim_names
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	claimsWithGroupOverage := &claimsWithGroupOverage{
		jwt.RegisteredClaims{
			Issuer: "https://login.microsoftonline.com/18014347-dd57-41a1-8191-7a1f734ea457/v2.0",
		},
		map[string]string{"groups": "src1"},
	}

	jwtWithClaims := jwt.NewWithClaims(jwt.SigningMethodRS256, claimsWithGroupOverage)
	signedJWT, err := jwtWithClaims.SignedString(key)
	assert.NoError(t, err)

	session := CreateAuthorizedSession()
	session.IDToken = signedJWT
	session.Email = "mock@example.com"

	provider := NewMicrosoftEntraIDProvider(&ProviderData{},
		options.Provider{OIDCConfig: options.OIDCOptions{
			IssuerURL: "https://login.microsoftonline.com/18014347-dd57-41a1-8191-7a1f734ea457/v2.0",
		}},
	)

	// Mock a Graph server that rejects the groups request
	mockedGraph := mockGraphAPI(true)
	mockedGraphURL, _ := url.Parse(mockedGraph.URL)
	updateURL(provider.microsoftGraphURL, mockedGraphURL.Host)

	// A failed Graph lookup during overage must surface as an error, not a
	// silently under-populated session.
	groupsBefore := session.Groups
	err = provider.EnrichSession(context.Background(), session)
	assert.ErrorContains(t, err, "invalid response from microsoft graph")
	// The session must be left exactly as it was, not half-populated.
	assert.Equal(t, groupsBefore, session.Groups)
}

func TestAzureEntraOIDCProviderValidateSessionAllowedTenants(t *testing.T) {
	// Create multi-tenant Azure Entra provider with allowed tenants
	provider := NewMicrosoftEntraIDProvider(
		&ProviderData{
			Verifier: &mockedVerifier{},
		},
		options.Provider{
			OIDCConfig: options.OIDCOptions{
				IssuerURL:                      "https://login.microsoftonline.com/common/v2.0",
				InsecureSkipIssuerVerification: ptr.To(true),
				InsecureSkipNonce:              ptr.To(true),
			},
			MicrosoftEntraIDConfig: options.MicrosoftEntraIDOptions{
				AllowedTenants: []string{"85d7d600-7804-4d92-8d43-9c33c21c130c"},
			},
		},
	)

	// Check for invalid tenant
	key, _ := rsa.GenerateKey(rand.Reader, 2048)

	idToken := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.RegisteredClaims{
		Issuer: "https://login.microsoftonline.com/invalid_tenant/v2.0",
	})
	invalidJWT, err := idToken.SignedString(key)
	assert.NoError(t, err)

	session := CreateAuthorizedSession()
	session.IDToken = invalidJWT

	valid := provider.ValidateSession(context.Background(), session)
	assert.False(t, valid)

	// Check for valid tenant
	idToken = jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.RegisteredClaims{
		Issuer: "https://login.microsoftonline.com/85d7d600-7804-4d92-8d43-9c33c21c130c/v2.0",
	})
	validJWT, err := idToken.SignedString(key)
	assert.NoError(t, err)

	session = CreateAuthorizedSession()
	session.IDToken = validJWT

	valid = provider.ValidateSession(context.Background(), session)
	assert.True(t, valid)
}

func TestAzureEntraOIDCProviderValidateSessionTenantFromTidClaim(t *testing.T) {
	const tenant = "85d7d600-7804-4d92-8d43-9c33c21c130c"
	const otherTenant = "f1c2a8e4-7b3d-4c6e-9a1f-2d5b8e0c3a47"
	key, _ := rsa.GenerateKey(rand.Reader, 2048)

	testCases := []struct {
		name           string
		allowedTenants []string
		claims         jwt.MapClaims
		valid          bool
	}{
		{
			name:   "single-tenant app in Azure US Government",
			claims: jwt.MapClaims{"iss": "https://login.microsoftonline.us/" + tenant + "/v2.0", "tid": tenant},
			valid:  true,
		},
		{
			name:   "single-tenant app in Azure China",
			claims: jwt.MapClaims{"iss": "https://login.chinacloudapi.cn/" + tenant + "/v2.0", "tid": tenant},
			valid:  true,
		},
		{
			name:           "allowed tenant in Azure US Government",
			allowedTenants: []string{tenant},
			claims:         jwt.MapClaims{"iss": "https://login.microsoftonline.us/" + tenant + "/v2.0", "tid": tenant},
			valid:          true,
		},
		{
			name:           "tenant not allowed in Azure US Government",
			allowedTenants: []string{tenant},
			claims:         jwt.MapClaims{"iss": "https://login.microsoftonline.us/" + otherTenant + "/v2.0", "tid": otherTenant},
			valid:          false,
		},
		{
			name:           "tid takes precedence over the issuer",
			allowedTenants: []string{tenant},
			claims:         jwt.MapClaims{"iss": "https://login.microsoftonline.com/" + tenant + "/v2.0", "tid": otherTenant},
			valid:          false,
		},
		{
			name:   "no tid and a national cloud issuer",
			claims: jwt.MapClaims{"iss": "https://login.microsoftonline.us/" + tenant + "/v2.0"},
			valid:  false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := NewMicrosoftEntraIDProvider(
				&ProviderData{
					Verifier: &mockedVerifier{},
				},
				options.Provider{
					OIDCConfig: options.OIDCOptions{
						IssuerURL:         "https://login.microsoftonline.us/" + tenant + "/v2.0",
						InsecureSkipNonce: ptr.To(true),
					},
					MicrosoftEntraIDConfig: options.MicrosoftEntraIDOptions{
						AllowedTenants: tc.allowedTenants,
					},
				},
			)

			idToken, err := jwt.NewWithClaims(jwt.SigningMethodRS256, tc.claims).SignedString(key)
			assert.NoError(t, err)

			session := CreateAuthorizedSession()
			session.IDToken = idToken

			assert.Equal(t, tc.valid, provider.ValidateSession(context.Background(), session))
		})
	}
}

func TestAzureEntraOIDCProviderRefreshSessionFederatedTokenError(t *testing.T) {
	testCases := []struct {
		name        string
		statusCode  int
		body        string
		errContains string
	}{
		{
			name:        "refresh token revoked",
			statusCode:  http.StatusBadRequest,
			body:        `{"error":"invalid_grant","error_description":"The refresh token has been revoked."}`,
			errContains: "invalid_grant",
		},
		{
			name:        "client assertion rejected",
			statusCode:  http.StatusUnauthorized,
			body:        `{"error":"invalid_client","error_description":"The client assertion is invalid."}`,
			errContains: "invalid_client",
		},
		{
			name:        "throttled",
			statusCode:  http.StatusTooManyRequests,
			body:        `{"error":"temporarily_unavailable"}`,
			errContains: "429",
		},
		{
			name:        "service unavailable",
			statusCode:  http.StatusServiceUnavailable,
			body:        `{"error":"temporarily_unavailable"}`,
			errContains: "503",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := newFederatedTokenEntraIDProvider(t, tc.statusCode, tc.body)

			session := &sessions.SessionState{
				AccessToken:  "old-access-token",
				IDToken:      "old-id-token",
				RefreshToken: "old-refresh-token",
			}

			refreshed, err := provider.RefreshSession(context.Background(), session)
			assert.ErrorContains(t, err, tc.errContains)
			assert.False(t, refreshed)

			// A failed refresh must leave the session as it was, so that a
			// transient error doesn't discard the refresh token.
			assert.Equal(t, "old-access-token", session.AccessToken)
			assert.Equal(t, "old-id-token", session.IDToken)
			assert.Equal(t, "old-refresh-token", session.RefreshToken)
		})
	}
}

func TestAzureEntraOIDCProviderRedeemFederatedTokenError(t *testing.T) {
	provider := newFederatedTokenEntraIDProvider(t, http.StatusUnauthorized,
		`{"error":"invalid_client","error_description":"The client assertion is invalid."}`)

	session, err := provider.Redeem(context.Background(), "https://example.com/oauth2/callback", "code1234", "")
	assert.ErrorContains(t, err, "invalid_client")
	assert.Nil(t, session)
}

// newFederatedTokenEntraIDProvider creates a provider that uses federated token
// authentication against a mock token endpoint, which answers every request
// with the given status code and body.
func newFederatedTokenEntraIDProvider(t *testing.T, statusCode int, body string) *MicrosoftEntraIDProvider {
	t.Helper()

	federatedTokenFile := filepath.Join(t.TempDir(), "federated-token")
	assert.NoError(t, os.WriteFile(federatedTokenFile, []byte("federated-token"), 0600))
	t.Setenv("AZURE_FEDERATED_TOKEN_FILE", federatedTokenFile)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.NoError(t, r.ParseForm())
		assert.Equal(t, "federated-token", r.PostForm.Get("client_assertion"))

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(statusCode)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)

	redeemURL, err := url.Parse(server.URL)
	assert.NoError(t, err)

	return NewMicrosoftEntraIDProvider(
		&ProviderData{RedeemURL: redeemURL},
		options.Provider{
			MicrosoftEntraIDConfig: options.MicrosoftEntraIDOptions{
				FederatedTokenAuth: ptr.To(true),
			},
		},
	)
}

func mockGraphAPI(noGroupMemberPermissions bool) *httptest.Server {
	groupsPath := "/v1.0/me/transitiveMemberOf"

	return httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			if noGroupMemberPermissions {
				w.WriteHeader(401)
			} else if r.URL.Path == groupsPath && r.Method == http.MethodGet && len(r.URL.Query()["$skiptoken"]) > 0 {
				// Second page (pagination)
				w.Write([]byte(`{
					"@odata.context": "https://graph.microsoft.com/v1.0/$metadata#directoryObjects(id)",
					"value": [
						{
							"@odata.type": "#microsoft.graph.group",
							"id": "b1aef995-6b55-4ac6-bbfe-e829810e9352"
						}
					]
				}`))

			} else if r.URL.Path == groupsPath && r.Method == http.MethodGet {
				// First page (pagination)
				fmt.Fprintf(w, `{
					"@odata.context": "https://graph.microsoft.com/v1.0/$metadata#directoryObjects(id)",
					"@odata.nextLink": "http://%s/v1.0/me/transitiveMemberOf?$select=id&$top=2&$skiptoken=TEST_TOKEN",
					"value": [
						{
							"@odata.type": "#microsoft.graph.group",
							"id": "85d7d600-7804-4d92-8d43-9c33c21c130c"
						  },
						  {
							"@odata.type": "#microsoft.graph.group",
							"id": "916f0604-8a3b-4a69-bda9-06db11a8f0cd"
						  }
					]
				}`, r.Host)
			}
		},
	))
}

type claimsWithGroupOverage struct {
	jwt.RegisteredClaims
	ClaimNames interface{} `json:"_claim_names,omitempty"`
}

func (c *claimsWithGroupOverage) Valid() error {
	return nil
}

type mockedVerifier struct {
}

func (v *mockedVerifier) Verify(ctx context.Context, rawIDToken string) (*oidc.IDToken, error) {
	return nil, nil
}
