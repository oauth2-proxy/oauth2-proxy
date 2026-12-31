package cookies

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/options"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/logger"
	requestutil "github.com/oauth2-proxy/oauth2-proxy/v7/pkg/requests/util"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/util/ptr"
)

// MakeCookieFromOptions constructs a cookie based on the given *options.CookieOptions,
// value and creation time
func MakeCookieFromOptions(req *http.Request, value string, opts *options.Cookie) *http.Cookie {
	domain := GetCookieDomain(req, opts.Domains)
	// If nothing matches, create the cookie with the shortest domain
	if domain == "" && len(opts.Domains) > 0 {
		logger.Errorf("Warning: request host %q did not match any of the specific cookie domains of %q",
			requestutil.GetRequestHost(req),
			strings.Join(opts.Domains, ","),
		)
		domain = opts.Domains[len(opts.Domains)-1]
	}

	var httpOnly bool
	if opts.ScriptAccess == options.ScriptAccessAllowed {
		httpOnly = false
	} else {
		httpOnly = true
	}

	c := &http.Cookie{
		Name:     opts.Name,
		Value:    value,
		Path:     opts.Path,
		Domain:   domain,
		HttpOnly: httpOnly,
		Secure:   !ptr.Deref(opts.Insecure, options.DefaultCookieInsecure),
		SameSite: ParseSameSite(opts.SameSite),
	}

	if opts.Expire > time.Duration(0) {
		c.MaxAge = int(opts.Expire.Seconds())
	} else if opts.Expire < time.Duration(0) {
		c.MaxAge = -1
	}

	warnInvalidDomain(c, req)

	return c
}

// GetCookieDomain returns the correct cookie domain given a list of domains
// by checking the X-Fowarded-Host and host header of an an http request
func GetCookieDomain(req *http.Request, cookieDomains []string) string {
	host := requestutil.GetRequestHost(req)
	// Strip any port before matching. A reverse proxy that rewrites the Host
	// header to the upstream's address (for example Traefik's Errors
	// middleware pointing at a Service on port 443) sends "host:port", which
	// would never suffix-match a configured domain. warnInvalidDomain below
	// already normalises the host this way.
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	for _, domain := range cookieDomains {
		if strings.HasSuffix(host, domain) {
			return domain
		}
	}
	return ""
}

// Parse a valid http.SameSite value from a user supplied string for use of making cookies.
func ParseSameSite(v options.SameSiteMode) http.SameSite {
	switch v {
	case options.SameSiteLax:
		return http.SameSiteLaxMode
	case options.SameSiteStrict:
		return http.SameSiteStrictMode
	case options.SameSiteNone:
		return http.SameSiteNoneMode
	case options.SameSiteDefault:
		// Default to Lax if not specified, as per https://web.dev/samesite-cookies-explained/#samesite-by-default
		return http.SameSiteLaxMode
	default:
		panic(fmt.Sprintf("Invalid value for SameSite: %s", v))
	}
}

// warnInvalidDomain logs a warning if the request host and cookie domain are
// mismatched.
func warnInvalidDomain(c *http.Cookie, req *http.Request) {
	if c.Domain == "" {
		return
	}

	host := requestutil.GetRequestHost(req)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if !strings.HasSuffix(host, c.Domain) {
		logger.Errorf("Warning: request host is %q but using configured cookie domain of %q", host, c.Domain)
	}
}
