package main

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/options"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/spf13/pflag"
)

// TODO(v8): Remove this suite and testdata/alpha-config-compat together with
// the legacy configuration.
//
// This suite guards the alpha configuration against changes in behaviour
// while legacy options and the alpha configuration can be used together.
// Each case in testdata/alpha-config-compat is a configuration that is valid
// for v7.15.6, with the alpha options that v7.15.6 loads it into stored in
// expected.json. Do not regenerate expected.json from newer code: a case that
// fails means that existing deployments would behave differently.
// The only exception is SecretSource.FromEnv, which was removed on purpose.
var _ = Describe("Alpha configuration compatibility with v7.15.6 (remove with v8)", func() {
	const testdata = "testdata/alpha-config-compat"

	// alphaSections holds the parts of the options that the alpha config
	// configures in v7.15.6
	type alphaSections struct {
		UpstreamConfig        options.UpstreamConfig
		InjectRequestHeaders  []options.Header
		InjectResponseHeaders []options.Header
		Server                options.Server
		MetricsServer         options.Server
		Providers             options.Providers
	}

	DescribeTable("loads the configuration as v7.15.6 does",
		func(name string, env map[string]string) {
			for key, value := range env {
				GinkgoT().Setenv(key, value)
			}

			opts, err := loadConfiguration(
				filepath.Join(testdata, name, "config.cfg"),
				filepath.Join(testdata, name, "alpha.yaml"),
				pflag.NewFlagSet("test-flagset", pflag.ContinueOnError),
				nil,
			)
			Expect(err).ToNot(HaveOccurred())

			actual, err := json.MarshalIndent(alphaSections{
				UpstreamConfig:        opts.UpstreamServers,
				InjectRequestHeaders:  opts.InjectRequestHeaders,
				InjectResponseHeaders: opts.InjectResponseHeaders,
				Server:                opts.Server,
				MetricsServer:         opts.MetricsServer,
				Providers:             opts.Providers,
			}, "", "  ")
			Expect(err).ToNot(HaveOccurred())

			expectedFile := filepath.Join(testdata, name, "expected.json")
			if out := os.Getenv("ALPHA_CONFIG_COMPAT_OUT"); out != "" {
				// Only for creating the expected output of a new case with v7.15.6
				expectedFile = filepath.Join(out, name, "expected.json")
				Expect(os.WriteFile(expectedFile, append(actual, '\n'), 0o600)).To(Succeed())
			}

			expected, err := os.ReadFile(expectedFile)
			Expect(err).ToNot(HaveOccurred())
			Expect(string(actual) + "\n").To(Equal(string(expected)))
		},
		Entry("all sections", "full", nil),
		Entry("a header with a static value and no legacy options", "static-header", nil),
		Entry("multiple providers", "two-providers", nil),
		// The alpha config defines the upstreams and the provider, but no
		// headers, server or metrics server
		Entry("legacy environment variables for sections in and missing from the alpha config", "ignored-env", map[string]string{
			"OAUTH2_PROXY_CLIENT_ID":         "env-client",
			"OAUTH2_PROXY_SCOPE":             "openid",
			"OAUTH2_PROXY_PASS_ACCESS_TOKEN": "true",
			"OAUTH2_PROXY_UPSTREAMS":         "http://other",
			"OAUTH2_PROXY_HTTP_ADDRESS":      "127.0.0.1:9999",
			"OAUTH2_PROXY_METRICS_ADDRESS":   "127.0.0.1:9998",
		}),
	)
})
