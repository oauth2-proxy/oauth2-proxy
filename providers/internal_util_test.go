package providers

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/sessions"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/logger"
	"github.com/onsi/ginkgo/v2"
	"github.com/stretchr/testify/assert"
)

func updateURL(url *url.URL, hostname string) {
	if url == nil {
		return
	}
	url.Scheme = "http"
	url.Host = hostname
}

type ValidateSessionTestProvider struct {
	*ProviderData
}

var _ Provider = (*ValidateSessionTestProvider)(nil)

func (tp *ValidateSessionTestProvider) GetEmailAddress(_ context.Context, _ *sessions.SessionState) (string, error) {
	return "", errors.New("not implemented")
}

// Note that we're testing the internal validateToken() used to implement
// several Provider's ValidateSession() implementations
func (tp *ValidateSessionTestProvider) ValidateSession(_ context.Context, _ *sessions.SessionState) bool {
	return false
}

type ValidateSessionStateTest struct {
	backend      *httptest.Server
	responseCode int
	provider     *ValidateSessionTestProvider
	header       http.Header
}

func NewValidateSessionTest() *ValidateSessionStateTest {
	var vtTest ValidateSessionStateTest

	vtTest.backend = httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/oauth/tokeninfo" {
				w.WriteHeader(500)
				w.Write([]byte("unknown URL"))
			}
			tokenParam := r.FormValue("access_token")
			if tokenParam == "" {
				missing := false
				receivedHeaders := r.Header
				for k := range vtTest.header {
					received := receivedHeaders.Get(k)
					expected := vtTest.header.Get(k)
					if received == "" || received != expected {
						missing = true
					}
				}
				if missing {
					w.WriteHeader(500)
					w.Write([]byte("no token param and missing or incorrect headers"))
				}
			}
			w.WriteHeader(vtTest.responseCode)
			w.Write([]byte("only code matters; contents disregarded"))

		}))
	backendURL, _ := url.Parse(vtTest.backend.URL)
	vtTest.provider = &ValidateSessionTestProvider{
		ProviderData: &ProviderData{
			ValidateURL: &url.URL{
				Scheme: "http",
				Host:   backendURL.Host,
				Path:   "/oauth/tokeninfo",
			},
		},
	}
	vtTest.responseCode = 200
	return &vtTest
}

func (vtTest *ValidateSessionStateTest) Close() {
	vtTest.backend.Close()
}

func TestValidateSessionValidToken(t *testing.T) {
	vtTest := NewValidateSessionTest()
	defer vtTest.Close()
	assert.Equal(t, true, validateToken(context.Background(), vtTest.provider, "foobar", nil))
}

func TestValidateSessionValidTokenWithHeaders(t *testing.T) {
	vtTest := NewValidateSessionTest()
	defer vtTest.Close()
	vtTest.header = make(http.Header)
	vtTest.header.Set("Authorization", "Bearer foobar")
	assert.Equal(t, true,
		validateToken(context.Background(), vtTest.provider, "foobar", vtTest.header))
}

func TestValidateSessionEmptyToken(t *testing.T) {
	vtTest := NewValidateSessionTest()
	defer vtTest.Close()
	assert.Equal(t, false, validateToken(context.Background(), vtTest.provider, "", nil))
}

func TestValidateSessionEmptyValidateURL(t *testing.T) {
	vtTest := NewValidateSessionTest()
	defer vtTest.Close()
	vtTest.provider.Data().ValidateURL = nil
	assert.Equal(t, false, validateToken(context.Background(), vtTest.provider, "foobar", nil))
}

func TestValidateSessionRequestNetworkFailure(t *testing.T) {
	vtTest := NewValidateSessionTest()
	// Close immediately to simulate a network failure
	vtTest.Close()
	assert.Equal(t, false, validateToken(context.Background(), vtTest.provider, "foobar", nil))
}

func TestValidateSessionExpiredToken(t *testing.T) {
	vtTest := NewValidateSessionTest()
	defer vtTest.Close()
	vtTest.responseCode = 401
	assert.Equal(t, false, validateToken(context.Background(), vtTest.provider, "foobar", nil))
}

func TestValidateSessionValidateURLWithQueryParams(t *testing.T) {
	vtTest := NewValidateSessionTest()
	defer vtTest.Close()
	vtTest.provider.Data().ValidateURL, _ = url.Parse(vtTest.provider.Data().ValidateURL.String() + "?query_param1=true&query_param2=test")
	assert.Equal(t, true, validateToken(context.Background(), vtTest.provider, "foobar", nil))
}

func TestStripTokenNotPresent(t *testing.T) {
	test := "http://local.test/api/test?a=1&b=2"
	assert.Equal(t, test, stripToken(test))
}

func TestStripToken(t *testing.T) {
	test := "http://local.test/api/test?access_token=deadbeef&b=1&c=2"
	expected := "http://local.test/api/test?access_token=dead...&b=1&c=2"
	assert.Equal(t, expected, stripToken(test))
}

func TestStripLongToken(t *testing.T) {
	test := "http://local.test/api/test?access_token=deadbeefwithsupersecret&b=1&c=2"
	expected := "http://local.test/api/test?access_token=deadb...&b=1&c=2"
	assert.Equal(t, expected, stripToken(test))
}

func TestStripTokenMultipleParams(t *testing.T) {
	test := "http://local.test/api/test?access_token=&access_token=deadbeefwithsupersecret&b=1"
	expected := "http://local.test/api/test?access_token=&access_token=deadb...&b=1"
	assert.Equal(t, expected, stripToken(test))
}

func TestStripTokenMalformedQueryAndURL(t *testing.T) {
	var errBuf bytes.Buffer
	logger.SetErrOutput(&errBuf)
	t.Cleanup(func() { logger.SetErrOutput(ginkgo.GinkgoWriter) })

	const secret = "deadbeefwithsupersecret"

	semicolonURL := "http://local.test/api/test?a=1;b=2&access_token=" + secret
	strippedSemicolon := stripToken(semicolonURL)
	assert.NotContains(t, strippedSemicolon, secret)
	assert.Contains(t, strippedSemicolon, "access_token=...")

	badEscapeURL := "http://local.test/api/test?bad=%ZZ&access_token=" + secret
	strippedBadEscape := stripToken(badEscapeURL)
	assert.NotContains(t, strippedBadEscape, secret)
	assert.Contains(t, strippedBadEscape, "access_token=...")

	invalidURL := "http://bad\x7fhost/api/test?access_token=" + secret
	strippedInvalid := stripToken(invalidURL)
	assert.NotContains(t, strippedInvalid, secret)
	assert.Contains(t, strippedInvalid, "access_token=...")
	assert.NotContains(t, errBuf.String(), secret)
}

func TestValidateSessionRequestErrorRedactsAccessTokenInLogs(t *testing.T) {
	t.Run("cancelled context", func(t *testing.T) {
		vtTest := NewValidateSessionTest()
		defer vtTest.Close()

		var outBuf, errBuf bytes.Buffer
		logger.SetOutput(&outBuf)
		logger.SetErrOutput(&errBuf)
		t.Cleanup(func() {
			logger.SetOutput(ginkgo.GinkgoWriter)
			logger.SetErrOutput(ginkgo.GinkgoWriter)
		})

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		const token = "ya29.supersecretaccesstoken12345"
		assert.False(t, validateToken(ctx, vtTest.provider, token, nil))

		logs := outBuf.String() + errBuf.String()
		assert.NotContains(t, logs, token)
		assert.NotContains(t, logs, "supersecretaccesstoken12345")
		assert.Contains(t, logs, "access_token=ya29....")
		assert.Contains(t, logs, "context canceled")
	})

	t.Run("network failure with url-encoded token", func(t *testing.T) {
		vtTest := NewValidateSessionTest()
		// Close immediately to simulate a network failure
		vtTest.Close()

		var outBuf, errBuf bytes.Buffer
		logger.SetOutput(&outBuf)
		logger.SetErrOutput(&errBuf)
		t.Cleanup(func() {
			logger.SetOutput(ginkgo.GinkgoWriter)
			logger.SetErrOutput(ginkgo.GinkgoWriter)
		})

		const token = "ya29.secret+token/with=chars"
		assert.False(t, validateToken(context.Background(), vtTest.provider, token, nil))

		logs := outBuf.String() + errBuf.String()
		assert.NotContains(t, logs, token)
		assert.NotContains(t, logs, url.QueryEscape(token))
		assert.Contains(t, logs, "access_token=ya29....")
	})

	t.Run("request creation failure with invalid URL", func(t *testing.T) {
		vtTest := NewValidateSessionTest()
		defer vtTest.Close()
		vtTest.provider.Data().ValidateURL = &url.URL{
			Scheme: "http",
			Host:   "bad\x7fhost",
			Path:   "/oauth/tokeninfo",
		}

		var outBuf, errBuf bytes.Buffer
		logger.SetOutput(&outBuf)
		logger.SetErrOutput(&errBuf)
		t.Cleanup(func() {
			logger.SetOutput(ginkgo.GinkgoWriter)
			logger.SetErrOutput(ginkgo.GinkgoWriter)
		})

		const token = "ya29.supersecretaccesstoken12345"
		assert.False(t, validateToken(context.Background(), vtTest.provider, token, nil))

		logs := outBuf.String() + errBuf.String()
		assert.NotContains(t, logs, token)
		assert.NotContains(t, logs, "supersecretaccesstoken12345")
		assert.Contains(t, logs, "token validation request failed:")
	})

	t.Run("redirect target failure redacts token in redirected URL", func(t *testing.T) {
		closedBackend := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {}))
		closedURL := closedBackend.URL
		closedBackend.Close()

		const token = "ya29.supersecretaccesstoken12345"
		redirectServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, closedURL+"/redirected?access_token="+url.QueryEscape(token), http.StatusFound)
		}))
		defer redirectServer.Close()

		redirectURL, err := url.Parse(redirectServer.URL + "/oauth/tokeninfo")
		assert.NoError(t, err)

		provider := &ValidateSessionTestProvider{
			ProviderData: &ProviderData{ValidateURL: redirectURL},
		}

		var outBuf, errBuf bytes.Buffer
		logger.SetOutput(&outBuf)
		logger.SetErrOutput(&errBuf)
		t.Cleanup(func() {
			logger.SetOutput(ginkgo.GinkgoWriter)
			logger.SetErrOutput(ginkgo.GinkgoWriter)
		})

		assert.False(t, validateToken(context.Background(), provider, token, nil))

		logs := outBuf.String() + errBuf.String()
		assert.NotContains(t, logs, token)
		assert.NotContains(t, logs, "supersecretaccesstoken12345")
		assert.Contains(t, logs, "/redirected?access_token=ya29....")
	})
}

func TestStripTokenFromError(t *testing.T) {
	assert.NoError(t, stripTokenFromError(nil))

	plainErr := errors.New("unexpected EOF")
	assert.Equal(t, plainErr, stripTokenFromError(plainErr))

	const secret = "ya29.supersecretaccesstoken12345"
	origURL := "https://www.googleapis.com/oauth2/v1/tokeninfo?access_token=" + secret
	urlErr := &url.Error{
		Op:  "Get",
		URL: origURL,
		Err: context.Canceled,
	}
	wrapped := fmt.Errorf("error performing request: %w", urlErr)

	sanitized := stripTokenFromError(wrapped)
	assert.True(t, errors.Is(sanitized, context.Canceled))
	assert.Equal(t, `error performing request: Get "https://www.googleapis.com/oauth2/v1/tokeninfo?access_token=ya29....": context canceled`, sanitized.Error())
	// Original *url.Error must not be mutated.
	assert.Equal(t, origURL, urlErr.URL)

	nested := fmt.Errorf("outer: %w", &url.Error{
		Op:  "Get",
		URL: "https://a.example/check?access_token=" + secret,
		Err: fmt.Errorf("inner: %w", &url.Error{
			Op:  "proxy",
			URL: "https://b.example/check?access_token=" + secret,
			Err: context.DeadlineExceeded,
		}),
	})
	sanitizedNested := stripTokenFromError(nested)
	assert.True(t, errors.Is(sanitizedNested, context.DeadlineExceeded))
	assert.NotContains(t, sanitizedNested.Error(), secret)
	assert.Contains(t, sanitizedNested.Error(), `https://a.example/check?access_token=ya29....`)
	assert.Contains(t, sanitizedNested.Error(), `https://b.example/check?access_token=ya29....`)
}
