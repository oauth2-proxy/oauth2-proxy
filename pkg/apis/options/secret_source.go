package options

import (
	"fmt"
	"os"
)

// SecretSource references an individual secret value.
// Only one source within the struct should be defined at any time.
type SecretSource struct {
	// Value expects a base64 encoded string value.
	Value []byte `yaml:"value,omitempty"`

	// FromFile expects a path to a file containing the secret value.
	FromFile string `yaml:"fromFile,omitempty"`
}

// GetRawSecretValue returns the value of the secret from its source, as it is.
// It returns nil if no source is defined.
func (ss *SecretSource) GetRawSecretValue() ([]byte, error) {
	if len(ss.Value) > 0 {
		return ss.Value, nil
	}

	if ss.FromFile != "" {
		fileData, err := os.ReadFile(ss.FromFile)
		if err != nil {
			return nil, fmt.Errorf("error reading secret from file %q: %w", ss.FromFile, err)
		}
		return fileData, nil
	}

	return nil, nil
}

// MarshalYAML implements the yaml.Marshaler interface for SecretSource.
// This is only necessary for the conversion workflow from toml to yaml
func (ss *SecretSource) MarshalYAML() (interface{}, error) {
	if ss == nil {
		return nil, nil
	}

	if ss.FromFile != "" {
		return map[string]string{
			"fromFile": ss.FromFile,
		}, nil
	}

	if len(ss.Value) == 0 {
		return map[string]string{}, nil
	}

	return map[string]string{
		"value": string(ss.Value),
	}, nil
}

// EnsureDefaults sets any default values for SecretSource fields.
func (ss *SecretSource) EnsureDefaults() {
	// No defaults to set currently
}
