package app

import (
	"fmt"

	"github.com/RavenOfTime/proxkey/internal/config"
)

// ResolveEndpointFor picks the endpoint to operate on. When endpointName is
// given it is used directly. Otherwise, with a single configured endpoint that
// one is used; with several, every endpoint is searched for identifier and the
// unique match wins.
func ResolveEndpointFor(cfg *config.Config, endpointName, identifier string) (config.Endpoint, error) {
	if endpointName != "" {
		ep, ok := cfg.Find(endpointName)
		if !ok {
			return config.Endpoint{}, fmt.Errorf("unknown endpoint %q", endpointName)
		}
		return ep, nil
	}
	switch len(cfg.Endpoints) {
	case 0:
		return config.Endpoint{}, fmt.Errorf("no endpoints configured; run 'proxkey setup'")
	case 1:
		return cfg.Endpoints[0], nil
	}

	var matches []config.Endpoint
	for _, ep := range cfg.Endpoints {
		client, err := ClientFor(ep)
		if err != nil {
			continue
		}
		if _, err := resolveResource(client, identifier); err == nil {
			matches = append(matches, ep)
		}
	}
	switch len(matches) {
	case 0:
		return config.Endpoint{}, fmt.Errorf("%q not found on any configured endpoint", identifier)
	case 1:
		return matches[0], nil
	default:
		return config.Endpoint{}, fmt.Errorf("%q exists on multiple endpoints; pass --endpoint", identifier)
	}
}
