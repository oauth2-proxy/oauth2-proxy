package options

// RedeemURLParameter is the configuration for a single query parameter that
// will be appended to the IdP token redemption and refresh URL (redeemURL).
//
// Examples:
//
// # A parameter with a single value
//
// ```
// name: resource
// values:
// - IdentityProvider
// ```
//
// # A parameter with multiple values
//
// ```
// name: resource
// values:
// - https://api1.example.com
// - https://api2.example.com
// ```
type RedeemURLParameter struct {
	// Name specifies the name of the query parameter.
	Name string `yaml:"name"`

	// Values specifies the value or values that will be appended to the
	// IdP redeemURL for this parameter.
	Values []string `yaml:"values"`
}
