package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestLoadMissingFileReturnsEmptyConfig(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load on a missing file must not error, got %v", err)
	}
	if len(cfg.Endpoints) != 0 {
		t.Errorf("expected no endpoints, got %d", len(cfg.Endpoints))
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	want := &Config{Endpoints: []Endpoint{
		{Name: "home", APIURL: "https://pve1.local:8006", TokenID: "root@pam!proxkey", SSHUser: "root", InsecureTLS: true},
		{Name: "lab", APIURL: "https://pve2.local:8006", TokenID: "auto@pve!key", SSHUser: "debian", InsecureTLS: false},
	}}
	if err := Save(want); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(got.Endpoints) != 2 {
		t.Fatalf("got %d endpoints, want 2", len(got.Endpoints))
	}
	for i := range want.Endpoints {
		if got.Endpoints[i] != want.Endpoints[i] {
			t.Errorf("endpoint %d = %+v, want %+v", i, got.Endpoints[i], want.Endpoints[i])
		}
	}
}

// TestSaveNeverWritesSecrets guards the security invariant: token secrets live
// in the Keychain, never in config.json.
func TestSaveNeverWritesSecrets(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	if err := Save(&Config{Endpoints: []Endpoint{
		{Name: "home", APIURL: "https://pve1:8006", TokenID: "root@pam!k", SSHUser: "root"},
	}}); err != nil {
		t.Fatal(err)
	}
	path, _ := Path()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]any
	if err := json.Unmarshal(data, &generic); err != nil {
		t.Fatalf("config.json is not valid JSON: %v", err)
	}
	for _, banned := range []string{"secret", "password", "token_secret"} {
		if strings.Contains(strings.ToLower(string(data)), `"`+banned+`"`) {
			t.Errorf("config.json must not contain a %q field:\n%s", banned, data)
		}
	}
}

func TestSavePermissions(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	if err := Save(&Config{}); err != nil {
		t.Fatal(err)
	}
	path, _ := Path()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Errorf("config.json perm = %o, want 600", perm)
	}
	di, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if perm := di.Mode().Perm(); perm != 0o700 {
		t.Errorf("config dir perm = %o, want 700", perm)
	}
}

func TestAddOrUpdateReplacesByName(t *testing.T) {
	cfg := &Config{}
	cfg.AddOrUpdate(Endpoint{Name: "home", APIURL: "https://old:8006"})
	cfg.AddOrUpdate(Endpoint{Name: "lab", APIURL: "https://lab:8006"})
	cfg.AddOrUpdate(Endpoint{Name: "home", APIURL: "https://new:8006"})

	if len(cfg.Endpoints) != 2 {
		t.Fatalf("got %d endpoints, want 2 (update must not append)", len(cfg.Endpoints))
	}
	ep, ok := cfg.Find("home")
	if !ok {
		t.Fatal("home endpoint missing")
	}
	if ep.APIURL != "https://new:8006" {
		t.Errorf("APIURL = %q, want the updated value", ep.APIURL)
	}
	// Order must be stable: home stays at index 0.
	if cfg.Endpoints[0].Name != "home" {
		t.Errorf("endpoint order changed: %+v", cfg.Endpoints)
	}
}

func TestFindMissing(t *testing.T) {
	cfg := &Config{Endpoints: []Endpoint{{Name: "home"}}}
	if _, ok := cfg.Find("nope"); ok {
		t.Error("Find should report false for an unknown endpoint")
	}
}

func TestEndpointUserDefaultsToRoot(t *testing.T) {
	if got := (Endpoint{}).User(); got != "root" {
		t.Errorf("User() = %q, want root", got)
	}
	if got := (Endpoint{SSHUser: "debian"}).User(); got != "debian" {
		t.Errorf("User() = %q, want debian", got)
	}
}

func TestLoadCorruptFileErrors(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir, _ := Dir()
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "config.json"), []byte("{not json"), 0o600)

	if _, err := Load(); err == nil {
		t.Fatal("expected an error for a corrupt config file")
	}
}

// --- nebula section ----------------------------------------------------------

// caFixture makes a directory that looks enough like a Nebula CA directory for
// Validate: it checks for the presence of ca.crt/ca.key, never their contents.
func caFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, f := range []string{"ca.crt", "ca.key"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func validNebula(t *testing.T) Nebula {
	t.Helper()
	return Nebula{
		LighthouseHost: "203.0.113.9:4242",
		LighthouseIP:   "10.42.0.1",
		OverlayCIDR:    "10.42.0.0/24",
		CADir:          caFixture(t),
		RangeStart:     "10.42.0.50",
		RangeEnd:       "10.42.0.99",
	}
}

func TestNebulaValidate(t *testing.T) {
	if err := validNebula(t).Validate(); err != nil {
		t.Fatalf("a well-formed section must validate: %v", err)
	}
}

func TestNebulaValidateRejectsBadValues(t *testing.T) {
	cases := []struct {
		name  string
		mutut func(*Nebula)
	}{
		{"no port on the lighthouse", func(n *Nebula) { n.LighthouseHost = "203.0.113.9" }},
		{"port out of range", func(n *Nebula) { n.LighthouseHost = "203.0.113.9:99999" }},
		{"overlay is not a CIDR", func(n *Nebula) { n.OverlayCIDR = "10.42.0.0" }},
		// A host address where a network address belongs would silently sign every
		// node with the wrong network.
		{"overlay is a host address", func(n *Nebula) { n.OverlayCIDR = "10.42.0.7/24" }},
		{"lighthouse IP is not an IP", func(n *Nebula) { n.LighthouseIP = "lighthouse" }},
		{"lighthouse is outside the overlay", func(n *Nebula) { n.LighthouseIP = "10.9.9.1" }},
		{"range start is not an IP", func(n *Nebula) { n.RangeStart = "fifty" }},
		{"range is outside the overlay", func(n *Nebula) { n.RangeStart, n.RangeEnd = "10.0.0.1", "10.0.0.9" }},
		{"range is inverted", func(n *Nebula) { n.RangeStart, n.RangeEnd = "10.42.0.99", "10.42.0.50" }},
		// Allocating the lighthouse's own address to a node would take the overlay
		// down for everybody, so it must be caught at configuration time.
		{"range swallows the lighthouse", func(n *Nebula) { n.RangeStart, n.RangeEnd = "10.42.0.1", "10.42.0.99" }},
		{"ca dir is empty", func(n *Nebula) { n.CADir = "" }},
		{"ca dir has no CA", func(n *Nebula) { n.CADir = t.TempDir() }},
		{"listen port is negative", func(n *Nebula) { n.ListenPort = -1 }},
		{"listen port is above the UDP range", func(n *Nebula) { n.ListenPort = 70000 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := validNebula(t)
			tc.mutut(&n)
			if err := n.Validate(); err == nil {
				t.Errorf("%s must be rejected", tc.name)
			}
		})
	}
}

func TestNebulaCADirPathExpandsTilde(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	got, err := Nebula{CADir: "~/nebula/ca"}.CADirPath()
	if err != nil {
		t.Fatalf("CADirPath: %v", err)
	}
	if got != filepath.Join(home, "nebula/ca") {
		t.Errorf("CADirPath = %q, want %q", got, filepath.Join(home, "nebula/ca"))
	}
	if _, err := (Nebula{CADir: "  "}).CADirPath(); err == nil {
		t.Error("an empty ca_dir must be an error")
	}
}

func TestNebulaRangeAndPrefix(t *testing.T) {
	n := Nebula{OverlayCIDR: "10.42.0.0/24", RangeStart: "10.42.0.50", RangeEnd: "10.42.0.99"}
	p, err := n.Prefix()
	if err != nil {
		t.Fatalf("Prefix: %v", err)
	}
	if p.Bits() != 24 {
		t.Errorf("Bits = %d, want 24 (this is what every signed certificate carries)", p.Bits())
	}
	start, end, err := n.Range()
	if err != nil {
		t.Fatalf("Range: %v", err)
	}
	if start.String() != "10.42.0.50" || end.String() != "10.42.0.99" {
		t.Errorf("Range = %s-%s", start, end)
	}
}

// The nebula section must round-trip through config.json, and stay absent (not
// an empty object) when it was never configured.
func TestNebulaRoundTrip(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	cfg := &Config{Endpoints: []Endpoint{{Name: "home", APIURL: "https://pve:8006"}}}
	if cfg.NebulaConfigured() {
		t.Error("a fresh config must report nebula as unconfigured")
	}
	if err := Save(cfg); err != nil {
		t.Fatal(err)
	}
	path, _ := Path()
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "nebula") {
		t.Errorf("an unconfigured nebula section must be omitted from the file:\n%s", raw)
	}

	want := Nebula{
		LighthouseHost: "203.0.113.9:4242",
		LighthouseIP:   "10.42.0.1",
		OverlayCIDR:    "10.42.0.0/24",
		CADir:          "~/nebula/ca",
		RangeStart:     "10.42.0.50",
		RangeEnd:       "10.42.0.99",
		Version:        "1.10.3",
	}
	cfg.Nebula = &want
	if err := Save(cfg); err != nil {
		t.Fatal(err)
	}
	got, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !got.NebulaConfigured() {
		t.Fatal("nebula section did not survive the round trip")
	}
	if *got.Nebula != want {
		t.Errorf("nebula = %+v, want %+v", *got.Nebula, want)
	}

	// The CA *key* is referenced by directory path only — no key material may
	// ever reach config.json.
	if strings.Contains(string(mustRead(t, path)), "BEGIN") {
		t.Error("config.json must never contain PEM material")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// --- static_ips section ------------------------------------------------------

func validStatic() StaticIPs {
	return StaticIPs{
		CIDR:        "10.0.0.0/24",
		Gateway:     "10.0.0.1",
		Nameservers: []string{"10.0.0.1"},
		RangeStart:  "10.0.0.50",
		RangeEnd:    "10.0.0.99",
	}
}

func TestStaticIPsValidate(t *testing.T) {
	if err := validStatic().Validate(); err != nil {
		t.Fatalf("a well-formed section must validate: %v", err)
	}
}

func TestStaticIPsValidateRejectsBadValues(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*StaticIPs)
	}{
		{"cidr is not a CIDR", func(s *StaticIPs) { s.CIDR = "10.0.0.0" }},
		{"cidr is a host address", func(s *StaticIPs) { s.CIDR = "10.0.0.7/24" }},
		{"gateway is not an IP", func(s *StaticIPs) { s.Gateway = "router" }},
		{"gateway is off-LAN", func(s *StaticIPs) { s.Gateway = "192.168.1.1" }},
		{"range is off-LAN", func(s *StaticIPs) { s.RangeStart, s.RangeEnd = "192.168.1.5", "192.168.1.9" }},
		{"range is inverted", func(s *StaticIPs) { s.RangeStart, s.RangeEnd = "10.0.0.99", "10.0.0.50" }},
		// Handing a guest the gateway's address takes the LAN down.
		{"range swallows the gateway", func(s *StaticIPs) { s.RangeStart = "10.0.0.1" }},
		{"range starts at the network address", func(s *StaticIPs) { s.RangeStart, s.RangeEnd = "10.0.0.0", "10.0.0.9" }},
		{"nameserver is not an IP", func(s *StaticIPs) { s.Nameservers = []string{"dns.example.com"} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := validStatic()
			tc.mutate(&s)
			if err := s.Validate(); err == nil {
				t.Errorf("%s must be rejected", tc.name)
			}
		})
	}
}

func TestStaticIPsPrefixAndRange(t *testing.T) {
	s := validStatic()
	p, err := s.Prefix()
	if err != nil {
		t.Fatalf("Prefix: %v", err)
	}
	if p.Bits() != 24 {
		t.Errorf("Bits = %d, want 24 (this is what every guest's address carries)", p.Bits())
	}
	start, end, err := s.Range()
	if err != nil {
		t.Fatalf("Range: %v", err)
	}
	if start.String() != "10.0.0.50" || end.String() != "10.0.0.99" {
		t.Errorf("Range = %s-%s", start, end)
	}
}

// --- tailscale section -------------------------------------------------------

func TestTailscaleValidate(t *testing.T) {
	ok := []Tailscale{
		{},
		{Tags: []string{"tag:k8s", "tag:prod"}},
		{LoginServer: "https://headscale.example.com"},
		{LoginServer: "http://10.0.0.5:8080", Tags: []string{"tag:k8s"}, AcceptRoutes: true},
	}
	for _, tc := range ok {
		if err := tc.Validate(); err != nil {
			t.Errorf("%+v should validate: %v", tc, err)
		}
	}
	bad := []Tailscale{
		{Tags: []string{"k8s"}},          // missing the tag: prefix
		{Tags: []string{"tag:"}},         // prefix with no name
		{LoginServer: "headscale"},       // not an absolute URL
		{LoginServer: "ftp://host/path"}, // wrong scheme
	}
	for _, tc := range bad {
		if err := tc.Validate(); err == nil {
			t.Errorf("%+v should be rejected", tc)
		}
	}
}

// The auth key is a live credential. It must never be a config field at all —
// this test is what stops one being added back.
func TestTailscaleStructHasNoAuthKeyField(t *testing.T) {
	ty := reflect.TypeOf(Tailscale{})
	for i := 0; i < ty.NumField(); i++ {
		name := strings.ToLower(ty.Field(i).Name)
		if strings.Contains(name, "key") || strings.Contains(name, "secret") || strings.Contains(name, "token") {
			t.Errorf("Tailscale.%s looks like a secret; secrets belong in the Keychain, not config.json", ty.Field(i).Name)
		}
	}
	if TailscaleKeychainAccount == "" {
		t.Error("a Keychain account name is required for the auth key")
	}
	// Namespaced so it can never collide with an endpoint name, which is what
	// every other proxkey secret is keyed by.
	if !strings.Contains(TailscaleKeychainAccount, ":") {
		t.Errorf("TailscaleKeychainAccount %q should be namespaced", TailscaleKeychainAccount)
	}
}

// All three sections must round-trip, and each must stay absent from the file
// when unconfigured.
func TestAllNetSectionsRoundTrip(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	static := validStatic()
	ts := Tailscale{Tags: []string{"tag:k8s"}, LoginServer: "https://hs.example.com", AcceptRoutes: true}
	cfg := &Config{
		Endpoints: []Endpoint{{Name: "home", APIURL: "https://pve:8006"}},
		StaticIPs: &static,
		Tailscale: &ts,
	}
	if err := Save(cfg); err != nil {
		t.Fatal(err)
	}
	got, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !got.StaticIPsConfigured() || !got.TailscaleConfigured() {
		t.Fatal("sections did not survive the round trip")
	}
	if got.NebulaConfigured() {
		t.Error("an unconfigured nebula section must stay nil")
	}
	if got.StaticIPs.RangeEnd != "10.0.0.99" || got.Tailscale.LoginServer != "https://hs.example.com" {
		t.Errorf("values changed: %+v / %+v", *got.StaticIPs, *got.Tailscale)
	}
	if !got.Tailscale.AcceptRoutes {
		t.Error("accept_routes did not round trip")
	}

	path, _ := Path()
	raw := string(mustRead(t, path))
	if strings.Contains(raw, "nebula") {
		t.Errorf("an unconfigured section must be omitted from the file:\n%s", raw)
	}
	// Nothing key-shaped may ever reach this file.
	for _, forbidden := range []string{"tskey-", "auth_key", "authkey"} {
		if strings.Contains(raw, forbidden) {
			t.Errorf("config.json must not contain %q:\n%s", forbidden, raw)
		}
	}
}

// listen_port is optional and defaults to 0, which is the value that actually
// works: it tells every node to ask the kernel for its own port instead of
// contending for one NAT mapping with its siblings.
func TestNebulaListenPortDefaultsToZeroAndAcceptsAPin(t *testing.T) {
	n := validNebula(t)
	if n.ListenPort != 0 {
		t.Errorf("an omitted listen_port must be 0, got %d", n.ListenPort)
	}
	if err := n.Validate(); err != nil {
		t.Fatalf("the default must validate: %v", err)
	}
	for _, p := range []int{1, 4242, 65535} {
		n.ListenPort = p
		if err := n.Validate(); err != nil {
			t.Errorf("listen_port %d must be accepted: %v", p, err)
		}
	}
}

// The error has to steer the operator, because the tempting value (a tidy fixed
// port) is the one that breaks multi-node clusters.
func TestNebulaListenPortErrorExplainsTheDefault(t *testing.T) {
	n := validNebula(t)
	n.ListenPort = -5
	err := n.Validate()
	if err == nil {
		t.Fatal("a negative listen_port must be rejected")
	}
	for _, want := range []string{"listen_port", "0"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error must mention %q: %v", want, err)
		}
	}
}

// listen_port must survive a config round trip, and stay absent from the file
// when it is the default rather than writing a value that looks deliberate.
func TestNebulaListenPortRoundTrip(t *testing.T) {
	n := Nebula{
		LighthouseHost: "203.0.113.9:4242",
		LighthouseIP:   "10.42.0.1",
		OverlayCIDR:    "10.42.0.0/24",
		CADir:          "~/nebula/ca",
		RangeStart:     "10.42.0.50",
		RangeEnd:       "10.42.0.99",
		ListenPort:     4242,
	}
	data, err := json.Marshal(n)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"listen_port":4242`) {
		t.Errorf("a pinned port must be persisted: %s", data)
	}
	var back Nebula
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if back.ListenPort != 4242 {
		t.Errorf("listen_port did not survive the round trip: %d", back.ListenPort)
	}

	n.ListenPort = 0
	data, err = json.Marshal(n)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "listen_port") {
		t.Errorf("the default must be omitted rather than written out: %s", data)
	}
}
