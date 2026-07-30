// Package config loads and saves the proxkey configuration file, stored at
// ~/.config/proxkey/config.json. Secrets (API token values) are NEVER stored
// here — they live in the macOS Keychain (see internal/keychain).
package config

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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

// Nebula describes an EXISTING Nebula overlay network that proxkey can enrol
// spawned guests into. proxkey never creates the network or the CA: the
// lighthouse and the signing CA are pre-existing infrastructure the operator
// already runs, and this section is only how proxkey is told where they are.
//
// It is optional. Without it, `proxkey k8s create --nebula` refuses with
// instructions rather than guessing at somebody's overlay.
//
// No secret is stored here. CADir is a *path* to the directory holding ca.crt
// and ca.key; the key itself stays on disk under the operator's own permissions
// and is only ever handed to `nebula-cert sign` as a file path.
type Nebula struct {
	// LighthouseHost is the lighthouse's UNDERLAY (real internet) address as
	// host:port, e.g. "203.0.113.9:4242". This is what every node dials to find
	// the lighthouse; it is not an overlay address.
	LighthouseHost string `json:"lighthouse_host"`

	// LighthouseIP is the lighthouse's OVERLAY address, e.g. "10.42.0.1".
	// static_host_map maps this to LighthouseHost, and lighthouse.hosts lists it.
	LighthouseIP string `json:"lighthouse_ip"`

	// OverlayCIDR is the whole overlay network, e.g. "10.42.0.0/24". Its
	// prefix length is what every signed node certificate carries.
	OverlayCIDR string `json:"overlay_cidr"`

	// CADir is the directory holding ca.crt, ca.key, and the per-host
	// <name>.crt/<name>.key pairs. It doubles as the allocation ledger: the
	// certificates already in it are what proxkey reads to learn which overlay
	// addresses are taken. A leading ~ is expanded.
	CADir string `json:"ca_dir"`

	// RangeStart / RangeEnd bound the block of overlay addresses proxkey may hand
	// to nodes it creates, e.g. "10.42.0.50" .. "10.42.0.99". Keeping
	// proxkey inside a reserved block is what stops it from ever colliding with
	// addresses assigned by hand elsewhere on the overlay.
	RangeStart string `json:"range_start"`
	RangeEnd   string `json:"range_end"`

	// Version pins the Nebula release installed on nodes (e.g. "1.10.3"). Empty
	// means the version proxkey was built against.
	Version string `json:"version,omitempty"`

	// ListenPort is the UDP port each node's Nebula binds. Zero — the default,
	// and what you want — means every node asks the kernel for a free port.
	//
	// Do not set this to make nodes "tidy". proxkey's nodes share a LAN and a NAT,
	// and a fixed port gives them a single translation slot to contend for: they
	// evict each other's mappings and no handshake ever completes, leaving an
	// overlay that has addresses but carries nothing. It exists for the one case
	// that genuinely needs it — a node you have deliberately port-forwarded from
	// the internet — and applies to every node in the cluster, so it is only
	// sensible on a single-node build.
	ListenPort int `json:"listen_port,omitempty"`
}

// Configured reports whether a usable nebula section is present.
func (c *Config) NebulaConfigured() bool { return c.Nebula != nil }

// Dir returns CADir with a leading ~ expanded to the user's home directory.
func (n Nebula) CADirPath() (string, error) {
	dir := strings.TrimSpace(n.CADir)
	if dir == "" {
		return "", fmt.Errorf("nebula.ca_dir is empty")
	}
	if dir == "~" || strings.HasPrefix(dir, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(home, strings.TrimPrefix(strings.TrimPrefix(dir, "~"), "/"))
	}
	return dir, nil
}

// Prefix parses OverlayCIDR.
func (n Nebula) Prefix() (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(n.OverlayCIDR))
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("nebula.overlay_cidr %q is not a CIDR like 10.42.0.0/24: %w", n.OverlayCIDR, err)
	}
	return p, nil
}

// Range returns the inclusive allocation bounds.
func (n Nebula) Range() (start, end netip.Addr, err error) {
	start, err = netip.ParseAddr(strings.TrimSpace(n.RangeStart))
	if err != nil {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("nebula.range_start %q is not an IP address: %w", n.RangeStart, err)
	}
	end, err = netip.ParseAddr(strings.TrimSpace(n.RangeEnd))
	if err != nil {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("nebula.range_end %q is not an IP address: %w", n.RangeEnd, err)
	}
	return start, end, nil
}

// Validate checks the section is internally consistent. It is deliberately
// strict: every one of these values ends up either in a signed certificate or in
// a config file on a machine proxkey will not be able to reach again if it is
// wrong, so a typo must fail here rather than halfway through a cluster build.
func (n Nebula) Validate() error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(n.LighthouseHost))
	if err != nil {
		return fmt.Errorf("nebula.lighthouse_host %q must be host:port (e.g. 203.0.113.9:4242): %w", n.LighthouseHost, err)
	}
	if host == "" {
		return fmt.Errorf("nebula.lighthouse_host %q has no host part", n.LighthouseHost)
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("nebula.lighthouse_host %q has an invalid port %q", n.LighthouseHost, port)
	}

	prefix, err := n.Prefix()
	if err != nil {
		return err
	}
	if prefix.Masked() != prefix {
		return fmt.Errorf("nebula.overlay_cidr %q must be a network address (did you mean %s?)", n.OverlayCIDR, prefix.Masked())
	}

	lh, err := netip.ParseAddr(strings.TrimSpace(n.LighthouseIP))
	if err != nil {
		return fmt.Errorf("nebula.lighthouse_ip %q is not an IP address: %w", n.LighthouseIP, err)
	}
	if !prefix.Contains(lh) {
		return fmt.Errorf("nebula.lighthouse_ip %s is outside the overlay %s", lh, prefix)
	}

	start, end, err := n.Range()
	if err != nil {
		return err
	}
	if !prefix.Contains(start) || !prefix.Contains(end) {
		return fmt.Errorf("the allocation range %s-%s must sit inside the overlay %s", start, end, prefix)
	}
	if end.Less(start) {
		return fmt.Errorf("nebula.range_end %s is below nebula.range_start %s", end, start)
	}
	if start.Compare(lh) <= 0 && lh.Compare(end) <= 0 {
		return fmt.Errorf("the allocation range %s-%s contains the lighthouse address %s; reserve a block that excludes it", start, end, lh)
	}

	if n.ListenPort < 0 || n.ListenPort > 65535 {
		return fmt.Errorf("nebula.listen_port %d is not a UDP port; use 0 (the default, and the right answer "+
			"unless you have deliberately port-forwarded a node) or 1-65535", n.ListenPort)
	}

	dir, err := n.CADirPath()
	if err != nil {
		return err
	}
	for _, f := range []string{"ca.crt", "ca.key"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			return fmt.Errorf("nebula.ca_dir %s does not contain %s: %w", dir, f, err)
		}
	}
	return nil
}

// TailscaleKeychainAccount is the Keychain account holding the tailnet auth
// key. It is namespaced with a colon so it can never collide with an endpoint
// name, which is what every other proxkey secret is keyed by.
const TailscaleKeychainAccount = "overlay:tailscale:auth_key"

// TailscaleAuthKeyEnv overrides the Keychain lookup. It exists for machines
// without a login Keychain (CI, a Linux contributor) and for operators who
// prefer to inject the key from their own secret store.
const TailscaleAuthKeyEnv = "PROXKEY_TAILSCALE_AUTHKEY"

// Tailscale describes the tailnet that spawned guests are joined to.
//
// As with Nebula, proxkey is a client: the tailnet and its auth key are yours,
// and proxkey only runs `tailscale up` on the guests it builds. Unlike Nebula
// there is nothing to allocate — the control plane assigns every address — so
// this section carries no ranges and no CA.
//
// The auth key is NOT stored here. It is a live credential that can add
// machines to your tailnet, so it lives in the macOS Keychain under
// TailscaleKeychainAccount, exactly like a Proxmox API token. config.json holds
// only the non-secret settings below.
type Tailscale struct {
	// LoginServer is the control server URL, for Headscale or another
	// self-hosted control plane. Empty means Tailscale's own coordination
	// server.
	LoginServer string `json:"login_server,omitempty"`

	// Tags are applied to every node proxkey enrols, e.g. ["tag:k8s"]. Tagging
	// is what lets one ACL cover the machines proxkey creates without naming
	// them, and it is what a pre-authorized auth key is scoped to.
	Tags []string `json:"tags,omitempty"`

	// AcceptRoutes makes nodes accept subnet routes advertised on the tailnet.
	// Off by default: a Kubernetes node already has opinions about its routing
	// table, and an advertised subnet that overlaps the pod or service CIDR
	// would break the cluster rather than the tailnet.
	AcceptRoutes bool `json:"accept_routes,omitempty"`
}

// Validate checks the non-secret settings. The auth key is checked separately,
// when it is fetched, because its absence is a different problem with a
// different fix.
func (t Tailscale) Validate() error {
	if s := strings.TrimSpace(t.LoginServer); s != "" {
		u, err := url.Parse(s)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return fmt.Errorf("tailscale.login_server %q must be an absolute URL like https://headscale.example.com", t.LoginServer)
		}
		if u.Scheme != "https" && u.Scheme != "http" {
			return fmt.Errorf("tailscale.login_server %q must be http or https", t.LoginServer)
		}
	}
	for _, tag := range t.Tags {
		tag = strings.TrimSpace(tag)
		if !strings.HasPrefix(tag, "tag:") || len(tag) <= len("tag:") {
			return fmt.Errorf("tailscale tag %q must be of the form tag:name", tag)
		}
	}
	return nil
}

// StaticIPs describes a block of fixed LAN addresses proxkey may assign to the
// guests it creates, through cloud-init, before they boot.
//
// This is the simplest way to stop a guest's address moving and the only one
// that needs nothing installed on the guest — but it only works while everything
// is on one LAN, and it carries one caveat that has to be understood before it
// is used: proxkey can see addresses that were assigned statically (they are in
// the guests' cloud-init configuration) and CANNOT see addresses handed out by
// DHCP. The range must therefore be one your DHCP server will never hand out.
type StaticIPs struct {
	// CIDR is the LAN, e.g. "10.0.0.0/24". Its prefix length is what every
	// guest's address carries.
	CIDR string `json:"cidr"`

	// Gateway is the LAN's default route, e.g. "10.0.0.1".
	Gateway string `json:"gateway"`

	// Nameservers are the resolvers written into cloud-init. Empty leaves the
	// image's own resolver configuration alone.
	Nameservers []string `json:"nameservers,omitempty"`

	// RangeStart / RangeEnd bound the addresses proxkey may allocate. This must
	// sit OUTSIDE the DHCP pool: proxkey cannot see a DHCP lease, so an overlap
	// is a collision it has no way to detect.
	RangeStart string `json:"range_start"`
	RangeEnd   string `json:"range_end"`
}

// Prefix parses CIDR.
func (s StaticIPs) Prefix() (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(s.CIDR))
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("static_ips.cidr %q is not a CIDR like 10.0.0.0/24: %w", s.CIDR, err)
	}
	return p, nil
}

// Range returns the inclusive allocation bounds.
func (s StaticIPs) Range() (start, end netip.Addr, err error) {
	start, err = netip.ParseAddr(strings.TrimSpace(s.RangeStart))
	if err != nil {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("static_ips.range_start %q is not an IP address: %w", s.RangeStart, err)
	}
	end, err = netip.ParseAddr(strings.TrimSpace(s.RangeEnd))
	if err != nil {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("static_ips.range_end %q is not an IP address: %w", s.RangeEnd, err)
	}
	return start, end, nil
}

// Validate checks the section is internally consistent.
func (s StaticIPs) Validate() error {
	prefix, err := s.Prefix()
	if err != nil {
		return err
	}
	if prefix.Masked() != prefix {
		return fmt.Errorf("static_ips.cidr %q must be a network address (did you mean %s?)", s.CIDR, prefix.Masked())
	}
	gw, err := netip.ParseAddr(strings.TrimSpace(s.Gateway))
	if err != nil {
		return fmt.Errorf("static_ips.gateway %q is not an IP address: %w", s.Gateway, err)
	}
	if !prefix.Contains(gw) {
		return fmt.Errorf("static_ips.gateway %s is outside the LAN %s", gw, prefix)
	}
	start, end, err := s.Range()
	if err != nil {
		return err
	}
	if !prefix.Contains(start) || !prefix.Contains(end) {
		return fmt.Errorf("the allocation range %s-%s must sit inside the LAN %s", start, end, prefix)
	}
	if end.Less(start) {
		return fmt.Errorf("static_ips.range_end %s is below static_ips.range_start %s", end, start)
	}
	// Handing a guest the gateway's address takes the LAN down, so it is caught
	// at configuration time rather than at the third node of a cluster build.
	if start.Compare(gw) <= 0 && gw.Compare(end) <= 0 {
		return fmt.Errorf("the allocation range %s-%s contains the gateway %s; reserve a block that excludes it", start, end, gw)
	}
	if prefix.Addr() == start {
		return fmt.Errorf("the allocation range starts at the network address %s; start at least one address higher", start)
	}
	for _, ns := range s.Nameservers {
		if _, err := netip.ParseAddr(strings.TrimSpace(ns)); err != nil {
			return fmt.Errorf("static_ips.nameservers entry %q is not an IP address: %w", ns, err)
		}
	}
	return nil
}

// Config is the top-level configuration document.
type Config struct {
	Endpoints []Endpoint `json:"endpoints"`

	// StaticIPs, Nebula and Tailscale are the optional networking sections, nil
	// when the corresponding backend is unconfigured. Any combination may be
	// present; `--net <mode>` picks between them at create time.
	StaticIPs *StaticIPs `json:"static_ips,omitempty"`
	Nebula    *Nebula    `json:"nebula,omitempty"`
	Tailscale *Tailscale `json:"tailscale,omitempty"`
}

// TailscaleConfigured reports whether a tailscale section is present.
func (c *Config) TailscaleConfigured() bool { return c.Tailscale != nil }

// StaticIPsConfigured reports whether a static_ips section is present.
func (c *Config) StaticIPsConfigured() bool { return c.StaticIPs != nil }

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
