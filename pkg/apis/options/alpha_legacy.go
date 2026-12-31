package options

import (
	"fmt"
	"reflect"
	"strings"
)

// alphaSection is a part of the alpha configuration that is configured as a
// whole, either by the alpha config or by a group of legacy options.
// Sections are never merged: when the alpha config defines any of the keys
// of a section, the legacy options of that section must not be used.
type alphaSection struct {
	// yamlKeys are the top level keys of the alpha config that make up the section.
	yamlKeys []string
	// legacyKeys are the config names (`cfg` tag) of the legacy options that
	// are converted into this section.
	legacyKeys []string
	// legacyEnv is set for sections that were added to the alpha config after
	// its introduction. Before, their legacy environment variables were used
	// together with an alpha config, so they have to keep configuring the
	// section when the alpha config does not define it.
	legacyEnv bool
	// useAlpha replaces the section in the options with the alpha options.
	useAlpha func(opts *Options, alpha *AlphaOptions)
}

// alphaSections returns all sections of the alpha configuration together
// with the legacy options they replace.
func alphaSections() []alphaSection {
	serverKeys, metricsKeys := []string{}, []string{}
	for _, key := range legacyKeysOf(LegacyServer{}) {
		if strings.HasPrefix(key, "metrics_") {
			metricsKeys = append(metricsKeys, key)
		} else {
			serverKeys = append(serverKeys, key)
		}
	}

	// The refresh period is a legacy cookie option, but part of the session
	cookieKeys, sessionKeys := []string{}, legacyKeysOf(LegacySessionOptions{})
	for _, key := range legacyKeysOf(LegacyCookie{}) {
		if key == "cookie_refresh" {
			sessionKeys = append(sessionKeys, key)
		} else {
			cookieKeys = append(cookieKeys, key)
		}
	}

	return []alphaSection{
		{
			yamlKeys:   []string{"upstreamConfig"},
			legacyKeys: legacyKeysOf(LegacyUpstreams{}),
			useAlpha: func(opts *Options, alpha *AlphaOptions) {
				opts.UpstreamServers = alpha.UpstreamConfig
			},
		},
		{
			// A number of legacy header options affect both the request and
			// the response headers, so they can only be replaced together.
			yamlKeys:   []string{"injectRequestHeaders", "injectResponseHeaders"},
			legacyKeys: legacyKeysOf(LegacyHeaders{}),
			useAlpha: func(opts *Options, alpha *AlphaOptions) {
				opts.InjectRequestHeaders = alpha.InjectRequestHeaders
				opts.InjectResponseHeaders = alpha.InjectResponseHeaders
				opts.LegacyPreferEmailToUser = false
			},
		},
		{
			yamlKeys:   []string{"server"},
			legacyKeys: serverKeys,
			useAlpha: func(opts *Options, alpha *AlphaOptions) {
				opts.Server = alpha.Server
			},
		},
		{
			yamlKeys:   []string{"metricsServer"},
			legacyKeys: metricsKeys,
			useAlpha: func(opts *Options, alpha *AlphaOptions) {
				opts.MetricsServer = alpha.MetricsServer
			},
		},
		{
			yamlKeys:   []string{"providers"},
			legacyKeys: legacyKeysOf(LegacyProvider{}),
			useAlpha: func(opts *Options, alpha *AlphaOptions) {
				opts.Providers = alpha.Providers
			},
		},
		{
			yamlKeys:   []string{"cookie"},
			legacyKeys: cookieKeys,
			legacyEnv:  true,
			useAlpha: func(opts *Options, alpha *AlphaOptions) {
				opts.Cookie = alpha.Cookie
			},
		},
		{
			yamlKeys:   []string{"session"},
			legacyKeys: sessionKeys,
			legacyEnv:  true,
			useAlpha: func(opts *Options, alpha *AlphaOptions) {
				opts.Session = alpha.Session
			},
		},
	}
}

// legacyKeysOf lists the config names of the options in a legacy options struct.
func legacyKeysOf(legacyOptions any) []string {
	bindings := legacyBindings(reflect.TypeOf(legacyOptions))
	keys := make([]string, 0, len(bindings))
	for _, binding := range bindings {
		keys = append(keys, binding.cfgName)
	}
	return keys
}

// LoadAlphaConfig loads the alpha configuration from the YAML file given and
// applies it to the options.
//
// The options must hold the fully converted legacy configuration and
// legacySources the legacy options that were explicitly set by the user.
// Each section of the alpha configuration is then taken from exactly one place:
//   - If the alpha config defines the section, the alpha config is used.
//     Legacy options for the section set by flag or config file are an error.
//   - Otherwise, if any legacy option for the section was explicitly set by
//     flag or config file, the section is configured by the legacy options,
//     exactly as it would be without an alpha config.
//   - Otherwise the defaults of the alpha configuration are used.
//
// Legacy environment variables never conflict with the alpha config, they are
// ignored with a warning when it defines the section. On their own they only
// configure the cookie and session, which were not part of the alpha config
// from the beginning. For the other sections they have always been ignored
// when using an alpha config, and environments may still carry variables that
// must not start to take effect. They only apply to these sections when
// flags or the config file configure the section anyway.
//
// The warnings returned are meant to be logged for the user.
func LoadAlphaConfig(configFileName string, opts *Options, legacySources LegacySources) ([]string, error) {
	config, err := loadYAMLMap(configFileName)
	if err != nil {
		return nil, err
	}
	if config == nil {
		config = map[string]any{}
	}

	alpha, err := decodeAlphaConfig(config)
	if err != nil {
		return nil, err
	}

	warnings := []string{}
	conflicts := []string{}

	for _, section := range alphaSections() {
		definedKeys := definedYAMLKeys(config, section.yamlKeys)
		sources := legacySources.of(section.legacyKeys)
		envSources, claimingSources := []LegacySource{}, []LegacySource{}
		for _, source := range sources {
			if source.Kind == LegacySourceEnv {
				envSources = append(envSources, source)
			} else {
				claimingSources = append(claimingSources, source)
			}
		}

		legacyConfigured := len(claimingSources) > 0 || (section.legacyEnv && len(envSources) > 0)
		if len(definedKeys) == 0 && legacyConfigured {
			// The section stays as converted from the legacy options.
			warnings = append(warnings, fmt.Sprintf(
				"the alpha config does not define %s, using legacy options instead: %s. Legacy options will be removed in a future major release, please move them to the alpha config.",
				strings.Join(section.yamlKeys, " or "), joinSources(sources),
			))
			continue
		}

		section.useAlpha(opts, alpha)

		for _, source := range envSources {
			if len(definedKeys) > 0 {
				warnings = append(warnings, fmt.Sprintf(
					"%s is ignored because the alpha config defines %s",
					source, strings.Join(definedKeys, " and "),
				))
				continue
			}
			warnings = append(warnings, fmt.Sprintf(
				"%s is ignored: when using an alpha config, configure %s in the alpha config instead",
				source, strings.Join(section.yamlKeys, " or "),
			))
		}
		for _, source := range claimingSources {
			conflicts = append(conflicts, fmt.Sprintf("%s (alpha config defines %s)", source, strings.Join(definedKeys, " and ")))
		}
	}

	if len(conflicts) > 0 {
		return warnings, fmt.Errorf(
			"legacy options conflict with the alpha config, remove them or move them to the alpha config: %s",
			strings.Join(conflicts, "; "),
		)
	}

	return warnings, nil
}

// of returns the sources of all of the given options that were explicitly
// set, in the order of the keys.
func (s LegacySources) of(keys []string) []LegacySource {
	sources := []LegacySource{}
	seen := map[LegacySource]struct{}{}
	for _, key := range keys {
		for _, source := range s[key] {
			// Options sharing a flag would otherwise report it more than once
			if _, ok := seen[source]; ok {
				continue
			}
			seen[source] = struct{}{}
			sources = append(sources, source)
		}
	}
	return sources
}

// definedYAMLKeys returns those of the keys that are present at the top
// level of the config, even when their value is empty.
// The decoder matches keys case insensitively, so does this.
func definedYAMLKeys(config map[string]any, keys []string) []string {
	defined := []string{}
	for _, key := range keys {
		for configKey := range config {
			if strings.EqualFold(configKey, key) {
				defined = append(defined, key)
				break
			}
		}
	}
	return defined
}

func joinSources(sources []LegacySource) string {
	names := make([]string, 0, len(sources))
	for _, source := range sources {
		names = append(names, source.String())
	}
	return strings.Join(names, ", ")
}

// decodeAlphaConfig migrates the content of an alpha config to the current
// version and decodes it into alpha options.
func decodeAlphaConfig(config map[string]any) (*AlphaOptions, error) {
	if _, err := alphaConfigMigrations.migrate(config); err != nil {
		return nil, err
	}

	// The alpha config is decoded on top of the defaults only, never on top
	// of converted legacy options.
	// Decoding merges with the existing values instead of overwriting them.
	// This matters for options that default to true: with plain YAML
	// unmarshalling, an option missing from the file could not be told apart
	// from an option explicitly set to false.
	alpha := NewAlphaOptions(NewOptions())
	if err := Decode(config, alpha); err != nil {
		return nil, err
	}
	return alpha, nil
}
