package options

import (
	"os"
	"reflect"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("LoadAlphaConfig", func() {
	loadAlphaConfig := func(content string, sources LegacySources) ([]string, error) {
		file, err := os.CreateTemp("", "oauth2-proxy-test-alpha-config-XXXX.yaml")
		Expect(err).ToNot(HaveOccurred())
		defer file.Close()
		DeferCleanup(os.Remove, file.Name())

		_, err = file.WriteString(content)
		Expect(err).ToNot(HaveOccurred())

		opts, err := NewLegacyOptions().ToOptions()
		Expect(err).ToNot(HaveOccurred())

		return LoadAlphaConfig(file.Name(), opts, sources)
	}

	It("warns about sections configured by legacy options", func() {
		warnings, err := loadAlphaConfig("{}", LegacySources{
			"pass_access_token": {
				{Kind: LegacySourceFlag, Name: "--pass-access-token"},
				{Kind: LegacySourceEnv, Name: "OAUTH2_PROXY_PASS_ACCESS_TOKEN"},
			},
			"set_xauthrequest": {{Kind: LegacySourceConfigFile, Name: "set_xauthrequest"}},
		})

		Expect(err).ToNot(HaveOccurred())
		Expect(warnings).To(ConsistOf(
			"the alpha config does not define injectRequestHeaders or injectResponseHeaders, using legacy options instead: " +
				"flag --pass-access-token, environment variable OAUTH2_PROXY_PASS_ACCESS_TOKEN, config file option set_xauthrequest. " +
				"Legacy options will be removed in a future major release, please move them to the alpha config.",
		))
	})

	It("warns about ignored environment variables", func() {
		warnings, err := loadAlphaConfig("providers: []\n", LegacySources{
			"client_id": {{Kind: LegacySourceEnv, Name: "OAUTH2_PROXY_CLIENT_ID"}},
		})

		Expect(err).ToNot(HaveOccurred())
		Expect(warnings).To(ConsistOf(
			"environment variable OAUTH2_PROXY_CLIENT_ID is ignored because the alpha config defines providers",
		))
	})

	It("warns about environment variables that do not configure a section", func() {
		warnings, err := loadAlphaConfig("{}", LegacySources{
			"pass_access_token": {{Kind: LegacySourceEnv, Name: "OAUTH2_PROXY_PASS_ACCESS_TOKEN"}},
		})

		Expect(err).ToNot(HaveOccurred())
		Expect(warnings).To(ConsistOf(
			"environment variable OAUTH2_PROXY_PASS_ACCESS_TOKEN is ignored: when using an alpha config, " +
				"configure injectRequestHeaders or injectResponseHeaders in the alpha config instead",
		))
	})

	It("reports a flag shared by multiple options once", func() {
		_, err := loadAlphaConfig("providers: []\n", LegacySources{
			"google_group":  {{Kind: LegacySourceFlag, Name: "--google-group"}},
			"google_groups": {{Kind: LegacySourceFlag, Name: "--google-group"}},
		})

		Expect(err).To(MatchError(
			"legacy options conflict with the alpha config, remove them or move them to the alpha config: " +
				"flag --google-group (alpha config defines providers)",
		))
	})

	It("does not warn without legacy options", func() {
		warnings, err := loadAlphaConfig("", LegacySources{})

		Expect(err).ToNot(HaveOccurred())
		Expect(warnings).To(BeEmpty())
	})

	It("assigns every alpha option and legacy option to exactly one section", func() {
		yamlKeys := map[string]int{}
		legacyKeys := map[string]int{}
		for _, section := range alphaSections() {
			for _, key := range section.yamlKeys {
				yamlKeys[key]++
			}
			for _, key := range section.legacyKeys {
				legacyKeys[key]++
			}
		}

		alphaType := reflect.TypeOf(AlphaOptions{})
		for i := 0; i < alphaType.NumField(); i++ {
			key := strings.Split(alphaType.Field(i).Tag.Get("yaml"), ",")[0]
			if key == alphaConfigVersionKey {
				continue
			}
			Expect(yamlKeys).To(HaveKeyWithValue(key, 1))
		}
		Expect(yamlKeys).To(HaveLen(alphaType.NumField() - 1))

		// Options that are not part of the core options are legacy options
		// for a section of the alpha config
		coreKeys := map[string]struct{}{}
		for _, binding := range legacyBindings(reflect.TypeOf(Options{})) {
			coreKeys[binding.cfgName] = struct{}{}
		}
		for _, binding := range legacyBindings(reflect.TypeOf(LegacyOptions{})) {
			if _, ok := coreKeys[binding.cfgName]; ok {
				Expect(legacyKeys).ToNot(HaveKey(binding.cfgName))
				continue
			}
			Expect(legacyKeys).To(HaveKeyWithValue(binding.cfgName, 1))
		}
	})
})
