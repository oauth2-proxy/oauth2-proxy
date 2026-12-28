package options

import (
	"os"
	"reflect"
	"strings"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

const legacyEnvPrefix = "OAUTH2_PROXY"

// LegacySourceKind describes the kind of source a legacy option was set from.
type LegacySourceKind string

const (
	// LegacySourceFlag is a command line flag.
	LegacySourceFlag LegacySourceKind = "flag"
	// LegacySourceEnv is an environment variable.
	LegacySourceEnv LegacySourceKind = "environment variable"
	// LegacySourceConfigFile is the TOML config file.
	LegacySourceConfigFile LegacySourceKind = "config file option"
)

// LegacySource is a single place in which a legacy option was explicitly set.
type LegacySource struct {
	// Kind is the kind of source.
	Kind LegacySourceKind
	// Name is the name of the option as the user wrote it in that source,
	// eg. `--pass-access-token`, `OAUTH2_PROXY_PASS_ACCESS_TOKEN` or
	// `pass_access_token`.
	Name string
}

func (s LegacySource) String() string {
	return string(s.Kind) + " " + s.Name
}

// LegacySources maps the config name (`cfg` tag) of a legacy option to all of
// the places in which it was explicitly set. Options that were not set by the
// user, and so only carry their default, have no entry.
type LegacySources map[string][]LegacySource

// collectLegacySources determines for every option of the given options type
// whether it was explicitly set by a flag, an environment variable or the
// config file.
func collectLegacySources(v *viper.Viper, flagSet *pflag.FlagSet, typ reflect.Type) LegacySources {
	sources := LegacySources{}

	for _, binding := range legacyBindings(typ) {
		var found []LegacySource

		if f := flagSet.Lookup(binding.flagName); f != nil && f.Changed {
			found = append(found, LegacySource{Kind: LegacySourceFlag, Name: "--" + binding.flagName})
		}

		// Viper does not treat empty environment variables as set
		envName := legacyEnvPrefix + "_" + strings.ToUpper(binding.cfgName)
		if value, ok := os.LookupEnv(envName); ok && value != "" {
			found = append(found, LegacySource{Kind: LegacySourceEnv, Name: envName})
		}

		if v.InConfig(binding.cfgName) {
			found = append(found, LegacySource{Kind: LegacySourceConfigFile, Name: binding.cfgName})
		}

		if len(found) > 0 {
			sources[binding.cfgName] = found
		}
	}

	return sources
}

// legacyBinding associates the config name of an option with its flag name.
type legacyBinding struct {
	cfgName  string
	flagName string
}

// legacyBindings lists the user facing options of an options type. It follows
// the same rules for `cfg` and `flag` tags as registerFlags.
func legacyBindings(typ reflect.Type) []legacyBinding {
	if typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}

	bindings := []legacyBinding{}
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		cfgName := field.Tag.Get("cfg")
		if cfgName == ",internal" || isUnexported(field.Name) {
			continue
		}

		if field.Type.Kind() == reflect.Struct {
			bindings = append(bindings, legacyBindings(field.Type)...)
			continue
		}

		bindings = append(bindings, legacyBinding{cfgName: cfgName, flagName: field.Tag.Get("flag")})
	}

	return bindings
}
