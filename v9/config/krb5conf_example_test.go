package config_test

import (
	"fmt"

	"github.com/otuschhoff/gokrb5/v9/config"
)

func ExampleParse() {
	const input = `[realms]
EXAMPLE.COM = {
	kdc = kdc.example.com
	v4_instance_convert = {
		legacy = ignored
	}
}
[libdefaults]
	default_realm = EXAMPLE.COM
`

	cfg, warnings, err := config.Parse(input)
	if err != nil {
		fmt.Println("Cannot load config:", err)
		return
	}

	for _, warning := range warnings {
		fmt.Println("Warning:", warning)
	}

	fmt.Println("Default realm:", cfg.LibDefaults.DefaultRealm)

	// Output:
	// Warning: v4 configurations are not supported
	// Default realm: EXAMPLE.COM
}
