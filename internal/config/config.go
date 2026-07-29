// Package config loads and saves the proxkey configuration file, stored at
// ~/.config/proxkey/config.json. Secrets (API token values) are NEVER stored
// here — they live in the macOS Keychain (see internal/keychain).
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// Endpoint describes a single Proxmox API endpoint.
type Endpoint struct {
	Name    string `json:"name"`
	APIURL  string `json:"api_url"`
	TokenID string `json:"token_id"`
	SSHUser string `json:"ssh_user"`

	// CertSHA256 pins the server's leaf certificate by its SHA-256 fingerprint
	// (lowercase hex, no separators). Proxmox ships a self-signed certificate
	// that no system trust store accepts, so `proxkey setup` offers to pin it
	// after showing you the fingerprint to verify out-of-band. A pinned
	// endpoint is authenticated: a MITM cannot present a different certificate
	// without failing the check.
	CertSHA256 string `json:"cert_sha256,omitempty"`

	// InsecureTLS disables certificate verification entirely. This is an escape
	// hatch, not a default: with it set, anyone able to intercept the
	// connection can read the API token out of the Authorization header. Prefer
	// CertSHA256.
	InsecureTLS bool `json:"insecure_tls,omitempty"`

	// TrustNewHosts allows SSH to the PVE node to accept an unknown host key on
	// first connection (StrictHostKeyChecking=accept-new). Default false, which
	// fails closed and asks you to verify the host key yourself. Only relevant
	// for keying *running LXC containers*, which requires `pct exec` over SSH.
	TrustNewHosts bool `json:"trust_new_hosts,omitempty"`
}

// TLSMode summarizes how this endpoint's certificate is validated, for display.
func (e Endpoint) TLSMode() string {
	switch {
	case e.InsecureTLS:
		return "INSECURE (verification disabled)"
	case e.CertSHA256 != "":
		return "pinned " + ShortFingerprint(e.CertSHA256)
	default:
		return "system trust store"
	}
}

// ShortFingerprint abbreviates a hex fingerprint for display.
func ShortFingerprint(hexFP string) string {
	if len(hexFP) < 12 {
		return hexFP
	}
	return hexFP[:6] + "…" + hexFP[len(hexFP)-6:]
}

// User returns the SSH user for this endpoint, defaulting to "root".
func (e Endpoint) User() string {
	if e.SSHUser == "" {
		return "root"
	}
	return e.SSHUser
}

// Config is the top-level configuration document.
type Config struct {
	Endpoints []Endpoint `json:"endpoints"`
}

// Dir returns the configuration directory (~/.config/proxkey).
func Dir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "proxkey"), nil
}

// Path returns the full path to config.json.
func Path() (string, error) {
	dir, err := Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "config.json"), nil
}

// Load reads config.json. A missing file yields an empty Config (not an error).
func Load() (*Config, error) {
	path, err := Path()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &Config{}, nil
		}
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &c, nil
}

// Save writes config.json (0600), creating the directory (0700) if needed.
func Save(c *Config) error {
	dir, err := Dir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, "config.json")
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o600)
}

// Find returns the endpoint with the given name.
func (c *Config) Find(name string) (Endpoint, bool) {
	for _, e := range c.Endpoints {
		if e.Name == name {
			return e, true
		}
	}
	return Endpoint{}, false
}

// AddOrUpdate inserts ep, replacing any existing endpoint with the same name.
func (c *Config) AddOrUpdate(ep Endpoint) {
	for i, e := range c.Endpoints {
		if e.Name == ep.Name {
			c.Endpoints[i] = ep
			return
		}
	}
	c.Endpoints = append(c.Endpoints, ep)
}
