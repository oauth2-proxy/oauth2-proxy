package options

import (
	"bytes"
	"fmt"
	"sort"

	"go.yaml.in/yaml/v4"
)

// MarshalAlphaConfig renders the sections of the alpha configuration that
// are contained in the options as an alpha config in YAML format.
//
// Every section is part of the output, as a section that is missing from an
// alpha config may be configured by legacy options. Within the sections,
// values are left out when loading the output results in the same
// configuration without them, which is the case for all defaults of the
// alpha configuration.
func MarshalAlphaConfig(opts *Options) ([]byte, error) {
	config, err := alphaConfigMap(NewAlphaOptions(opts))
	if err != nil {
		return nil, err
	}

	expected, err := resolveAlphaConfig(config)
	if err != nil {
		return nil, err
	}

	// Sections and the version are always kept, only their content is reduced
	for _, key := range sortedKeys(config) {
		if err := omitDefaults(config, key, config[key], expected); err != nil {
			return nil, err
		}
	}

	data, err := yaml.Marshal(config)
	if err != nil {
		return nil, fmt.Errorf("unable to marshal config: %w", err)
	}

	// Dollar signs in the configuration are not references to environment
	// variables, loading the output must not substitute them
	return EscapeSubstitution(data), nil
}

// alwaysConverted lists the options that are part of a converted alpha config
// even when they are a default.
var alwaysConverted = map[string]struct{}{
	// Only the first provider has a default type. A provider without a type
	// is hard to read, and would change with that default.
	"providers.provider": {},
}

// omitDefaults removes all values below the node of the config that have no
// effect on the configuration that the config is loaded into.
// The loader itself decides this: a value is removed when the config still
// resolves to the expected configuration without it. This keeps values that
// only look like defaults, such as options that are only defaulted for the
// first provider. The path is the keys leading to the node, joined by dots.
func omitDefaults(config map[string]any, path string, node any, expected []byte) error {
	switch node := node.(type) {
	case []any:
		// Removing an item changes the meaning of a list, look into the items
		for _, item := range node {
			if err := omitDefaults(config, path, item, expected); err != nil {
				return err
			}
		}
	case map[string]any:
		for _, key := range sortedKeys(node) {
			if _, ok := alwaysConverted[path+"."+key]; ok {
				continue
			}

			value := node[key]
			delete(node, key)

			resolved, err := resolveAlphaConfig(config)
			if err == nil && bytes.Equal(resolved, expected) {
				continue
			}

			node[key] = value
			if err := omitDefaults(config, path+"."+key, value, expected); err != nil {
				return err
			}
		}
	}

	return nil
}

// resolveAlphaConfig returns the configuration that an alpha config is
// loaded into, in a form that can be compared.
func resolveAlphaConfig(config map[string]any) ([]byte, error) {
	alpha, err := decodeAlphaConfig(config)
	if err != nil {
		return nil, err
	}

	// Defaults are ensured on the options after loading a configuration
	opts := NewOptions()
	for _, section := range alphaSections() {
		section.useAlpha(opts, alpha)
	}
	opts.EnsureDefaults()

	resolved, err := alphaConfigMap(NewAlphaOptions(opts))
	if err != nil {
		return nil, err
	}
	return yaml.Marshal(resolved)
}

// alphaConfigMap converts alpha options to the generic structure of an
// alpha config file.
func alphaConfigMap(alpha *AlphaOptions) (map[string]any, error) {
	var buffer map[string]any
	if err := Decode(alpha, &buffer); err != nil {
		return nil, fmt.Errorf("unable to decode alpha config into interface: %w", err)
	}

	// Marshalling turns all nested options into generic maps and lists
	data, err := yaml.Marshal(buffer)
	if err != nil {
		return nil, fmt.Errorf("unable to marshal config: %w", err)
	}

	var config map[string]any
	if err := yaml.Unmarshal(data, &config); err != nil {
		return nil, fmt.Errorf("unable to unmarshal config: %w", err)
	}
	return config, nil
}

func sortedKeys(values map[string]any) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
