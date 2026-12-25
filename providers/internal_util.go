package providers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/logger"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/requests"
)

// stripToken is a helper function to obfuscate "access_token"
// query parameters
func stripToken(endpoint string) string {
	return stripParam("access_token", endpoint)
}

// stripTokenFromError returns an error with any "access_token" query parameter
// obfuscated in wrapped *url.Error values so full tokens are not leaked in logs.
func stripTokenFromError(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		sanitized := &url.Error{
			Op:  urlErr.Op,
			URL: stripToken(urlErr.URL),
			Err: stripTokenFromError(urlErr.Err),
		}
		if prefix, ok := strings.CutSuffix(err.Error(), urlErr.Error()); ok && prefix != "" {
			return fmt.Errorf("%s%w", prefix, sanitized)
		}
		return sanitized
	}
	return err
}

// stripParam generalizes the obfuscation of a particular
// query parameter - typically 'access_token' or 'client_secret'.
// Each non-empty parameter value is truncated by at least half (up to 5 chars)
// followed by '...' and returned as part of the encoded query parameters.
// If the target parameter isn't found, the endpoint is returned
// unmodified.
func stripParam(param, endpoint string) string {
	u, err := url.Parse(endpoint)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		logger.Errorf("error attempting to strip %s: %s", param, err)
		return stripRawEndpointParam(param, endpoint)
	}

	if u.RawQuery != "" {
		values, err := url.ParseQuery(u.RawQuery)
		if err != nil {
			logger.Errorf("error attempting to strip %s: %s", param, err)
			u.RawQuery = stripRawQueryParam(param, u.RawQuery)
			return u.String()
		}

		if vals, ok := values[param]; ok {
			modified := false
			for i, val := range vals {
				if val != "" {
					// Truncate by at least half and allow for a maximum of 5 characters
					vals[i] = val[:min(len(val)/2, 5)] + "..."
					modified = true
				}
			}
			if modified {
				u.RawQuery = values.Encode()
				return u.String()
			}
		}
	}

	return endpoint
}

func stripRawEndpointParam(param, endpoint string) string {
	base, rest, hasQuery := strings.Cut(endpoint, "?")
	if !hasQuery {
		return endpoint
	}
	query, frag, hasFrag := strings.Cut(rest, "#")
	redacted := base + "?" + stripRawQueryParam(param, query)
	if hasFrag {
		return redacted + "#" + frag
	}
	return redacted
}

func stripRawQueryParam(param, rawQuery string) string {
	var b strings.Builder
	b.Grow(len(rawQuery))
	for len(rawQuery) > 0 {
		var part, sep string
		if sepIdx := strings.IndexAny(rawQuery, "&;"); sepIdx == -1 {
			part = rawQuery
			rawQuery = ""
		} else {
			part = rawQuery[:sepIdx]
			sep = rawQuery[sepIdx : sepIdx+1]
			rawQuery = rawQuery[sepIdx+1:]
		}
		if key, val, ok := strings.Cut(part, "="); ok && val != "" {
			unescapedKey, err := url.QueryUnescape(key)
			if key == param || (err == nil && unescapedKey == param) {
				b.WriteString(key)
				b.WriteString("=...")
				b.WriteString(sep)
				continue
			}
		}
		b.WriteString(part)
		b.WriteString(sep)
	}
	return b.String()
}

// validateToken returns true if token is valid
func validateToken(ctx context.Context, p Provider, accessToken string, header http.Header) bool {
	if accessToken == "" || p.Data().ValidateURL == nil || p.Data().ValidateURL.String() == "" {
		return false
	}
	endpoint := p.Data().ValidateURL.String()
	if len(header) == 0 {
		params := url.Values{"access_token": {accessToken}}
		if hasQueryParams(endpoint) {
			endpoint = endpoint + "&" + params.Encode()
		} else {
			endpoint = endpoint + "?" + params.Encode()
		}
	}

	result := requests.New(endpoint).
		WithContext(ctx).
		WithHeaders(header).
		Do()
	if result.Error() != nil {
		logger.Errorf("GET %s", stripToken(endpoint))
		logger.Errorf("token validation request failed: %s", stripTokenFromError(result.Error()))
		return false
	}

	logger.Printf("%d GET %s %s", result.StatusCode(), stripToken(endpoint), result.Body())

	if result.StatusCode() == 200 {
		return true
	}
	logger.Errorf("token validation request failed: status %d - %s", result.StatusCode(), result.Body())
	return false
}

// hasQueryParams check if URL has query parameters
func hasQueryParams(endpoint string) bool {
	endpointURL, err := url.Parse(endpoint)
	if err != nil {
		return false
	}

	return len(endpointURL.RawQuery) != 0
}
