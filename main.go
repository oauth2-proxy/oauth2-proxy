package main

import (
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/options"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/logger"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/validation"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/version"
	"github.com/spf13/pflag"
)

func main() {
	logger.SetFlags(logger.Lshortfile)

	configFlagSet := pflag.NewFlagSet("oauth2-proxy", pflag.ContinueOnError)

	// Because we parse early to determine alpha vs legacy config, we have to
	// ignore any unknown flags for now
	configFlagSet.ParseErrorsAllowlist.UnknownFlags = true

	config := configFlagSet.String("config", "", "path to config file")
	alphaConfig := configFlagSet.String("alpha-config", "", "path to alpha config file (use at your own risk - the structure in this config file may change between minor releases)")
	convertConfig := configFlagSet.Bool("convert-config-to-alpha", false, "if true, the proxy will load configuration as normal and print all options that are part of the alpha config structure to stdout.")
	showVersion := configFlagSet.Bool("version", false, "print version string")
	configTest := configFlagSet.Bool("config-test", false, "test the configuration and exit")
	configFlagSet.Parse(os.Args[1:])

	if *showVersion {
		fmt.Printf("oauth2-proxy %s (built with %s)\n", version.VERSION, runtime.Version())
		return
	}

	if *configTest && *convertConfig {
		logger.Fatal("cannot use config-test and convert-config-to-alpha together")
	}

	if *convertConfig {
		// Only the converted configuration may be written to stdout
		logger.SetOutput(os.Stderr)
	}

	opts, err := loadConfiguration(*config, *alphaConfig, configFlagSet, os.Args[1:])
	if err != nil {
		logger.Fatalf("ERROR: %v", err)
	}

	if *configTest {
		if err = validation.Validate(opts); err != nil {
			logger.Errorf("%s", err)
			os.Exit(1)
		}
		fmt.Println("configuration is valid")
		return
	}

	if *convertConfig {
		if opts.LegacyPreferEmailToUser {
			logger.Printf("WARNING: prefer-email-to-user also uses the user name of htpasswd users as their email. The alpha config has no option for this, it is lost when the headers are configured by the alpha config.")
		}
		if err := printConvertedConfig(opts, os.Stdout); err != nil {
			logger.Fatalf("ERROR: could not convert config: %v", err)
		}
		return
	}

	if err = validation.Validate(opts); err != nil {
		logger.Fatalf("%s", err)
	}

	validator := NewValidator(opts.EmailDomains, opts.AuthenticatedEmailsFile)
	oauthproxy, err := NewOAuthProxy(opts, validator)
	if err != nil {
		logger.Fatalf("ERROR: Failed to initialise OAuth2 Proxy: %v", err)
	}

	if err := oauthproxy.Start(); err != nil {
		logger.Fatalf("ERROR: Failed to start OAuth2 Proxy: %v", err)
	}
}

// loadConfiguration will load in the user's configuration.
// The legacy configuration is always loaded. If an alpha configuration is
// given, each of its sections replaces the legacy options for that section.
func loadConfiguration(config, yamlConfig string, extraFlags *pflag.FlagSet, args []string) (*options.Options, error) {
	opts, legacySources, err := loadLegacyOptions(config, extraFlags, args)
	if err != nil {
		return nil, fmt.Errorf("failed to load legacy options: %w", err)
	}

	if yamlConfig != "" {
		logger.Printf("WARNING: You are using alpha configuration. The structure in this configuration file may change without notice.")
		warnings, err := options.LoadAlphaConfig(yamlConfig, opts, legacySources)
		for _, warning := range warnings {
			logger.Printf("WARNING: %s", warning)
		}
		if err != nil {
			return nil, fmt.Errorf("failed to load alpha options: %w", err)
		}
	}

	// Ensure defaults after loading configuration
	opts.EnsureDefaults()
	return opts, nil
}

// loadLegacyOptions loads the old toml options using the legacy flagset
// and legacy options struct. Alongside the converted options it returns the
// legacy options that were explicitly set by the user.
func loadLegacyOptions(config string, extraFlags *pflag.FlagSet, args []string) (*options.Options, options.LegacySources, error) {
	optionsFlagSet := options.NewLegacyFlagSet()
	optionsFlagSet.AddFlagSet(extraFlags)
	if err := optionsFlagSet.Parse(args); err != nil {
		return nil, nil, fmt.Errorf("failed to parse flags: %v", err)
	}

	legacyOpts := options.NewLegacyOptions()
	legacySources, err := options.Load(config, optionsFlagSet, legacyOpts)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load legacy config: %v", err)
	}

	opts, err := legacyOpts.ToOptions()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to convert config: %v", err)
	}

	return opts, legacySources, nil
}

// printConvertedConfig extracts alpha options from the loaded configuration
// and renders these to the writer in YAML format.
func printConvertedConfig(opts *options.Options, out io.Writer) error {
	data, err := options.MarshalAlphaConfig(opts)
	if err != nil {
		return err
	}

	if _, err := out.Write(data); err != nil {
		return fmt.Errorf("unable to write output: %v", err)
	}

	return nil
}
