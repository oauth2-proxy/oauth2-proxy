package main

import (
	"bytes"
	"os"

	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/options"
	. "github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/options/testutil"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/spf13/pflag"
)

var _ = Describe("Alpha configuration with legacy options", func() {
	const coreConfig = `
cookie_secret="OQINaROshtE9TcZkNAm-5Zs2Pv3xaWytBmc5W7sPX7w="
email_domains="example.com"
`

	const staticHeader = `
injectRequestHeaders:
- name: X-Static
  values:
  - secretSource:
      value: c3RhdGlj
`

	const yamlProvider = `
providers:
- id: yaml
  provider: oidc
  clientID: yaml-client
  clientSecret: yaml-secret
`

	writeTemp := func(pattern, content string) string {
		file, err := os.CreateTemp("", pattern)
		Expect(err).ToNot(HaveOccurred())
		defer file.Close()
		DeferCleanup(os.Remove, file.Name())

		_, err = file.WriteString(content)
		Expect(err).ToNot(HaveOccurred())
		return file.Name()
	}

	type input struct {
		legacyConfig string
		alphaConfig  string
		args         []string
		env          map[string]string
	}

	load := func(in input) (*options.Options, error) {
		for name, value := range in.env {
			GinkgoT().Setenv(name, value)
		}

		// An alpha config is always used, even when it has no content
		alphaConfig := in.alphaConfig
		if alphaConfig == "" {
			alphaConfig = "{}\n"
		}

		return loadConfiguration(
			writeTemp("oauth2-proxy-test-config-XXXX.cfg", coreConfig+in.legacyConfig),
			writeTemp("oauth2-proxy-test-alpha-config-XXXX.yaml", alphaConfig),
			pflag.NewFlagSet("test-flagset", pflag.ContinueOnError),
			in.args,
		)
	}

	mustLoad := func(in input) *options.Options {
		opts, err := load(in)
		Expect(err).ToNot(HaveOccurred())
		return opts
	}

	headerNames := func(headers []options.Header) []string {
		names := []string{}
		for _, header := range headers {
			names = append(names, header.Name)
		}
		return names
	}

	legacyUserHeaders := []string{
		"X-Forwarded-Groups",
		"X-Forwarded-User",
		"X-Forwarded-Email",
		"X-Forwarded-Preferred-Username",
	}

	Context("when no legacy option of a section is set", func() {
		It("does not apply the legacy defaults", func() {
			opts := mustLoad(input{})

			Expect(opts.InjectRequestHeaders).To(BeEmpty())
			Expect(opts.InjectResponseHeaders).To(BeEmpty())
			Expect(opts.UpstreamServers.Upstreams).To(BeEmpty())
			Expect(opts.Server.BindAddress).To(BeEmpty())
			Expect(opts.MetricsServer.BindAddress).To(BeEmpty())
			Expect(opts.Providers).To(HaveLen(1))
			Expect(opts.Providers[0].LoginURLParameters).To(BeEmpty())
		})

		It("does not merge legacy default headers into the alpha headers", func() {
			opts := mustLoad(input{alphaConfig: staticHeader})

			Expect(headerNames(opts.InjectRequestHeaders)).To(Equal([]string{"X-Static"}))
			values := opts.InjectRequestHeaders[0].Values
			Expect(values).To(HaveLen(1))
			Expect(values[0].SecretSource).ToNot(BeNil())
			Expect(values[0].ClaimSource).To(BeNil())
		})
	})

	Context("when the alpha config does not define a section", func() {
		expectedHeaders := append(append([]string{}, legacyUserHeaders...), "X-Forwarded-Access-Token")

		DescribeTable("the headers are configured by the legacy options, including their defaults",
			func(in input) {
				opts := mustLoad(in)
				Expect(headerNames(opts.InjectRequestHeaders)).To(Equal(expectedHeaders))
			},
			Entry("set in the config file", input{legacyConfig: "pass_access_token=true\n"}),
			Entry("set by flag", input{args: []string{"--pass-access-token=true"}}),
			Entry("set in the config file and by environment variable", input{
				legacyConfig: "pass_user_headers=true\n",
				env:          map[string]string{"OAUTH2_PROXY_PASS_ACCESS_TOKEN": "true"},
			}),
		)

		It("ignores legacy environment variables on their own", func() {
			opts := mustLoad(input{env: map[string]string{
				"OAUTH2_PROXY_PASS_ACCESS_TOKEN": "true",
				"OAUTH2_PROXY_UPSTREAMS":         "http://httpbin",
				"OAUTH2_PROXY_HTTP_ADDRESS":      "0.0.0.0:4180",
				"OAUTH2_PROXY_CLIENT_ID":         "env-client",
			}})

			Expect(opts.InjectRequestHeaders).To(BeEmpty())
			Expect(opts.UpstreamServers.Upstreams).To(BeEmpty())
			Expect(opts.Server.BindAddress).To(BeEmpty())
			Expect(opts.Providers[0].ClientID).To(BeEmpty())
		})

		It("applies a legacy option that is explicitly set to its default", func() {
			opts := mustLoad(input{legacyConfig: "pass_user_headers=true\n"})
			Expect(headerNames(opts.InjectRequestHeaders)).To(Equal(legacyUserHeaders))
		})

		It("keeps the legacy preference of email over user", func() {
			opts := mustLoad(input{legacyConfig: "prefer_email_to_user=true\n"})
			Expect(opts.LegacyPreferEmailToUser).To(BeTrue())
		})

		It("configures the upstreams from the legacy options", func() {
			opts := mustLoad(input{legacyConfig: "upstreams=\"http://httpbin\"\n"})

			Expect(opts.UpstreamServers.Upstreams).To(HaveLen(1))
			Expect(opts.UpstreamServers.Upstreams[0].URI).To(Equal("http://httpbin"))
		})

		It("configures the server from the legacy options", func() {
			opts := mustLoad(input{args: []string{"--http-address=0.0.0.0:4180"}})
			Expect(opts.Server.BindAddress).To(Equal("0.0.0.0:4180"))
		})

		It("configures the provider from the legacy options", func() {
			opts := mustLoad(input{legacyConfig: "client_id=\"legacy-client\"\nscope=\"openid email\"\n"})

			Expect(opts.Providers).To(HaveLen(1))
			Expect(opts.Providers[0].ClientID).To(Equal("legacy-client"))
			Expect(opts.Providers[0].Scope).To(Equal("openid email"))
			Expect(opts.Providers[0].LoginURLParameters).ToNot(BeEmpty())
		})

		It("configures other sections from the alpha config", func() {
			opts := mustLoad(input{
				legacyConfig: "http_address=\"0.0.0.0:4180\"\n",
				alphaConfig:  "metricsServer:\n  bindAddress: 0.0.0.0:9100\n" + staticHeader + yamlProvider,
			})

			Expect(opts.Server.BindAddress).To(Equal("0.0.0.0:4180"))
			Expect(opts.MetricsServer.BindAddress).To(Equal("0.0.0.0:9100"))
			Expect(headerNames(opts.InjectRequestHeaders)).To(Equal([]string{"X-Static"}))
			Expect(opts.Providers[0].ClientID).To(Equal("yaml-client"))
		})
	})

	Context("when the alpha config defines a section", func() {
		DescribeTable("legacy options for the section are rejected",
			func(in input, expectedErr string) {
				_, err := load(in)
				Expect(err).To(MatchError(ContainSubstring("legacy options conflict with the alpha config")))
				Expect(err).To(MatchError(ContainSubstring(expectedErr)))
			},
			Entry("header option in the config file",
				input{legacyConfig: "pass_access_token=true\n", alphaConfig: staticHeader},
				"config file option pass_access_token (alpha config defines injectRequestHeaders)",
			),
			Entry("header option by flag",
				input{args: []string{"--pass-access-token=true"}, alphaConfig: staticHeader},
				"flag --pass-access-token (alpha config defines injectRequestHeaders)",
			),
			Entry("response header option with only request headers in the alpha config",
				input{legacyConfig: "set_xauthrequest=true\n", alphaConfig: staticHeader},
				"config file option set_xauthrequest (alpha config defines injectRequestHeaders)",
			),
			Entry("header option with an empty list in the alpha config",
				input{legacyConfig: "pass_access_token=true\n", alphaConfig: "injectResponseHeaders: []\n"},
				"config file option pass_access_token (alpha config defines injectResponseHeaders)",
			),
			Entry("upstream option",
				input{legacyConfig: "upstreams=\"http://httpbin\"\n", alphaConfig: "upstreamConfig:\n  upstreams: []\n"},
				"config file option upstreams (alpha config defines upstreamConfig)",
			),
			Entry("server option",
				input{args: []string{"--http-address=0.0.0.0:4180"}, alphaConfig: "server:\n  bindAddress: 127.0.0.1:4180\n"},
				"flag --http-address (alpha config defines server)",
			),
			Entry("metrics server option",
				input{legacyConfig: "metrics_address=\":9100\"\n", alphaConfig: "metricsServer:\n  bindAddress: 127.0.0.1:9100\n"},
				"config file option metrics_address (alpha config defines metricsServer)",
			),
			Entry("provider option",
				input{legacyConfig: "scope=\"openid email\"\n", alphaConfig: yamlProvider},
				"config file option scope (alpha config defines providers)",
			),
			Entry("section key in a different case",
				input{legacyConfig: "scope=\"openid email\"\n", alphaConfig: "Providers: []\n"},
				"config file option scope (alpha config defines providers)",
			),
		)

		It("reports all conflicting legacy options", func() {
			_, err := load(input{
				legacyConfig: "scope=\"openid email\"\n",
				args:         []string{"--pass-access-token=true"},
				alphaConfig:  staticHeader + yamlProvider,
			})

			Expect(err).To(MatchError(ContainSubstring("flag --pass-access-token")))
			Expect(err).To(MatchError(ContainSubstring("config file option scope")))
		})

		It("ignores legacy environment variables for the section", func() {
			opts := mustLoad(input{
				env: map[string]string{
					"OAUTH2_PROXY_PASS_ACCESS_TOKEN": "true",
					"OAUTH2_PROXY_CLIENT_ID":         "env-client",
					"OAUTH2_PROXY_SCOPE":             "openid email",
				},
				alphaConfig: staticHeader + yamlProvider,
			})

			Expect(headerNames(opts.InjectRequestHeaders)).To(Equal([]string{"X-Static"}))
			Expect(opts.Providers).To(HaveLen(1))
			Expect(opts.Providers[0].ClientID).To(Equal("yaml-client"))
			Expect(opts.Providers[0].Scope).To(BeEmpty())
		})

		It("uses an empty section over legacy environment variables", func() {
			opts := mustLoad(input{
				env:         map[string]string{"OAUTH2_PROXY_PASS_ACCESS_TOKEN": "true"},
				alphaConfig: "injectRequestHeaders: []\n",
			})

			Expect(opts.InjectRequestHeaders).To(BeEmpty())
			Expect(opts.LegacyPreferEmailToUser).To(BeFalse())
		})

		It("does not apply changes to one upstream to other upstreams", func() {
			opts := mustLoad(input{alphaConfig: `
upstreamConfig:
  upstreams:
  - id: first
    path: /first
    uri: http://first
    passHostHeader: false
  - id: second
    path: /second
    uri: http://second
`})

			Expect(opts.UpstreamServers.Upstreams).To(HaveLen(2))
			Expect(*opts.UpstreamServers.Upstreams[0].PassHostHeader).To(BeFalse())
			Expect(*opts.UpstreamServers.Upstreams[1].PassHostHeader).To(BeTrue())
		})
	})

	Context("when converting to alpha config", func() {
		convert := func(in input) string {
			out := &bytes.Buffer{}
			Expect(printConvertedConfig(mustLoad(in), out)).To(Succeed())
			return out.String()
		}

		It("prints a config that is loaded into the same options without the legacy options", func() {
			in := input{
				legacyConfig: "pass_access_token=true\nupstreams=\"http://httpbin\"\n",
				args:         []string{"--http-address=0.0.0.0:4180"},
				alphaConfig:  yamlProvider,
			}
			expected := mustLoad(in)

			Expect(mustLoad(input{alphaConfig: convert(in)})).To(EqualOpts(expected))
		})

		It("leaves out defaults of the alpha config", func() {
			converted := convert(input{legacyConfig: `
http_address="0.0.0.0:4180"
upstreams="http://httpbin"
pass_user_headers="false"
pass_basic_auth="false"
provider="github"
provider_display_name="Gitea"
client_id="legacy-client"
client_secret="legacy-secret"
login_url="http://gitea.localtest.me:3000/login/oauth/authorize"
`})

			Expect(converted).To(Equal(`injectRequestHeaders: []
injectResponseHeaders: []
metricsServer: {}
providers:
    - clientID: legacy-client
      clientSecret: legacy-secret
      id: Gitea
      loginURL: http://gitea.localtest.me:3000/login/oauth/authorize
      loginURLParameters:
        - default:
            - force
          name: approval_prompt
      name: Gitea
      oidcConfig:
        insecureSkipIssuerVerification: false
      provider: github
server:
    bindAddress: 0.0.0.0:4180
upstreamConfig:
    upstreams:
        - id: /
          path: /
          uri: http://httpbin
version: v1alpha1
`))
		})

		DescribeTable("keeps values that the config is not loaded into the same options without",
			func(alphaConfig string, expected ...string) {
				in := input{alphaConfig: alphaConfig}
				converted := convert(in)

				for _, value := range expected {
					Expect(converted).To(ContainSubstring(value))
				}
				Expect(mustLoad(input{alphaConfig: converted})).To(EqualOpts(mustLoad(in)))
			},
			Entry("options set to another value than the default", `
upstreamConfig:
  upstreams:
  - id: httpbin
    path: /
    uri: http://httpbin
    passHostHeader: false
    timeout: 10s
injectRequestHeaders:
- name: X-Forwarded-User
  preserveRequestValue: true
  values:
  - claimSource:
      claim: user
`, "passHostHeader: false", "timeout: 10s", "preserveRequestValue: true"),
			Entry("audience claims of the first provider", `
providers:
- id: first
  provider: oidc
  clientID: first
  oidcConfig:
    audienceClaims:
    - custom
- id: second
  provider: github
  clientID: second
`, "- custom"),
			Entry("defaults that only apply to the first provider", `
providers:
- id: first
  provider: google
  clientID: first
- id: second
  provider: google
  clientID: second
  azureConfig:
    tenant: common
`, "tenant: common"),
			Entry("the type of a provider", `
providers:
- id: first
  provider: google
  clientID: first
`, "provider: google"),
		)

		DescribeTable("prints dollar signs so that they are not substituted when loading the config",
			func(in input) {
				GinkgoT().Setenv("ROUNDTRIP_SUFFIX", "changed")
				const secret = "prefix$ROUNDTRIP_SUFFIX${ROUNDTRIP_SUFFIX}$1$"

				expected := mustLoad(in)
				Expect(expected.Providers[0].ClientSecret).To(Equal(secret))

				reloaded := mustLoad(input{alphaConfig: convert(in)})
				Expect(reloaded.Providers[0].ClientSecret).To(Equal(secret))
				Expect(reloaded).To(EqualOpts(expected))
			},
			Entry("from legacy options", input{
				legacyConfig: "client_id=\"legacy-client\"\nclient_secret=\"prefix$ROUNDTRIP_SUFFIX${ROUNDTRIP_SUFFIX}$1$\"\n",
			}),
			Entry("from an alpha config", input{
				alphaConfig: "providers:\n- id: yaml\n  clientID: yaml-client\n  clientSecret: prefix$$ROUNDTRIP_SUFFIX$${ROUNDTRIP_SUFFIX}$1$$\n",
			}),
		)

		It("prints empty sections", func() {
			converted := convert(input{alphaConfig: "injectRequestHeaders: []\n"})

			Expect(converted).To(ContainSubstring("injectRequestHeaders: []\n"))
			Expect(converted).To(ContainSubstring("injectResponseHeaders: []\n"))

			// Legacy options for the headers are a conflict as the converted
			// config contains the section
			_, err := load(input{legacyConfig: "pass_access_token=true\n", alphaConfig: converted})
			Expect(err).To(MatchError(ContainSubstring("config file option pass_access_token (alpha config defines injectRequestHeaders and injectResponseHeaders)")))
		})
	})

	Context("with a version in the alpha config", func() {
		It("loads the current version", func() {
			opts := mustLoad(input{alphaConfig: "version: v1alpha1\n" + staticHeader})
			Expect(headerNames(opts.InjectRequestHeaders)).To(Equal([]string{"X-Static"}))
		})

		It("rejects a version it does not know", func() {
			_, err := load(input{alphaConfig: "version: v1beta1\n" + staticHeader})
			Expect(err).To(MatchError(ContainSubstring(`unsupported alpha config version "v1beta1": this version of oauth2-proxy supports v1alpha1`)))
		})
	})
})
