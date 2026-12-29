package options

import (
	"fmt"
	"strings"
)

const (
	// AlphaConfigVersionV1Alpha1 is the first versioned structure of the alpha
	// configuration. Configuration files without a version are treated as
	// this version.
	AlphaConfigVersionV1Alpha1 = "v1alpha1"

	// AlphaConfigVersion is the version of the alpha configuration structure
	// that this version of OAuth2 Proxy works with.
	AlphaConfigVersion = AlphaConfigVersionV1Alpha1

	alphaConfigVersionKey = "version"
)

// alphaConfigMigration converts the raw content of an alpha configuration
// file from one version of the structure to the next version.
// Migrations must only depend on the content given to them.
type alphaConfigMigration func(config map[string]any) error

// alphaConfigMigrator upgrades the raw content of alpha configuration files
// to the newest version of the structure.
type alphaConfigMigrator struct {
	// versions lists all known versions from oldest to newest.
	versions []string
	// migrations holds, per version, the migration to the following version.
	// Every version but the newest requires a migration.
	migrations map[string]alphaConfigMigration
}

// alphaConfigMigrations is the migrator for the alpha configuration.
// When introducing a breaking change to the structure, append the new version
// and register the migration from the previous version.
var alphaConfigMigrations = alphaConfigMigrator{
	versions:   []string{AlphaConfigVersionV1Alpha1},
	migrations: map[string]alphaConfigMigration{},
}

// migrate upgrades the config in place to the newest known version and sets
// its version. It returns the version the config was written in.
// A config without a version is treated as the oldest known version.
func (m alphaConfigMigrator) migrate(config map[string]any) (string, error) {
	newest := m.versions[len(m.versions)-1]

	version, err := m.versionOf(config)
	if err != nil {
		return "", err
	}

	start := -1
	for i, known := range m.versions {
		if known == version {
			start = i
			break
		}
	}
	if start == -1 {
		return "", fmt.Errorf("unsupported alpha config version %q: this version of oauth2-proxy supports %s", version, strings.Join(m.versions, ", "))
	}

	for i := start; i < len(m.versions)-1; i++ {
		from, to := m.versions[i], m.versions[i+1]
		migration, ok := m.migrations[from]
		if !ok {
			// This should only happen if there is a programming error
			return "", fmt.Errorf("no migration registered for alpha config version %q", from)
		}
		if err := migration(config); err != nil {
			return "", fmt.Errorf("could not migrate alpha config from version %q to %q: %w", from, to, err)
		}
	}

	// Drop the key as written by the user, the decoder matches keys case
	// insensitively and would otherwise see two version keys.
	for key := range config {
		if strings.EqualFold(key, alphaConfigVersionKey) {
			delete(config, key)
		}
	}
	config[alphaConfigVersionKey] = newest

	return version, nil
}

// versionOf reads the version from the raw config.
// Keys are matched case insensitively, as the decoder does.
func (m alphaConfigMigrator) versionOf(config map[string]any) (string, error) {
	version, found := m.versions[0], false
	for key, value := range config {
		if !strings.EqualFold(key, alphaConfigVersionKey) {
			continue
		}
		if found {
			return "", fmt.Errorf("alpha config version is set more than once")
		}

		stringValue, ok := value.(string)
		if !ok || stringValue == "" {
			return "", fmt.Errorf("invalid alpha config version %v: must be one of %s", value, strings.Join(m.versions, ", "))
		}
		version, found = stringValue, true
	}

	return version, nil
}
