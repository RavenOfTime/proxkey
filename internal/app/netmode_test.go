package app

import (
	"strings"
	"testing"

	"github.com/RavenOfTime/proxkey/internal/config"
)

func TestParseNetMode(t *testing.T) {
	// An omitted mode is the default, so existing behaviour is unchanged.
	if m, err := ParseNetMode(""); err != nil || m != NetDHCP {
		t.Errorf("empty --net = %q (%v), want dhcp", m, err)
	}
	for in, want := range map[string]NetMode{
		"dhcp":      NetDHCP,
		"static":    NetStatic,
		"nebula":    NetNebula,
		"tailscale": NetTailscale,
		" Static ":  NetStatic,
		"TAILSCALE": NetTailscale,
	} {
		got, err := ParseNetMode(in)
		if err != nil || got != want {
			t.Errorf("ParseNetMode(%q) = %q (%v), want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"wireguard", "zerotier", "overlay", "yes"} {
		_, err := ParseNetMode(bad)
		if err == nil {
			t.Errorf("ParseNetMode(%q) should be rejected", bad)
		} else if !strings.Contains(err.Error(), "static") {
			// The error has to list what IS accepted.
			t.Errorf("the error should name the valid modes: %v", err)
		}
	}
}

func TestNetModeIsOverlay(t *testing.T) {
	for _, m := range []NetMode{NetNebula, NetTailscale} {
		if !m.IsOverlay() {
			t.Errorf("%q adds a second address and is an overlay", m)
		}
	}
	for _, m := range []NetMode{NetDHCP, NetStatic} {
		if m.IsOverlay() {
			t.Errorf("%q sets the guest's own address and is not an overlay", m)
		}
	}
}

// Every mode except dhcp needs its config section, and the failure must arrive
// before anything is created.
func TestNewNetBackendRequiresConfiguration(t *testing.T) {
	empty := &config.Config{}
	ep := config.Endpoint{Name: "home"}

	b, err := newNetBackend(empty, ep, NetDHCP)
	if err != nil || b != nil {
		t.Errorf("dhcp needs no backend and no config, got %v / %v", b, err)
	}
	b, err = newNetBackend(empty, ep, "")
	if err != nil || b != nil {
		t.Errorf("an unset mode is dhcp, got %v / %v", b, err)
	}

	for _, m := range []NetMode{NetStatic, NetNebula, NetTailscale} {
		if _, err := newNetBackend(empty, ep, m); err == nil {
			t.Errorf("--net %s with no configuration must fail", m)
		}
	}
	if _, err := newNetBackend(empty, ep, NetMode("bogus")); err == nil {
		t.Error("an unknown mode must fail")
	}
}

// A validation failure in a section must surface as an error from the factory,
// not as a half-built backend.
func TestNewNetBackendValidatesSections(t *testing.T) {
	cfg := &config.Config{Tailscale: &config.Tailscale{Tags: []string{"k8s"}}} // missing tag: prefix
	if _, err := newNetBackend(cfg, config.Endpoint{Name: "home"}, NetTailscale); err == nil {
		t.Error("a malformed tag must be rejected when the backend is built")
	}
}

func TestOverlayPeerCheckScript(t *testing.T) {
	got := overlayPeerCheckScript("100.64.0.7")
	if !strings.Contains(got, "ping -c 1 -W 2 100.64.0.7") {
		t.Errorf("the check must actually reach the peer:\n%s", got)
	}
	// It must retry: two nodes have to establish a path before they can talk.
	if !strings.Contains(got, "seq 1") || !strings.Contains(got, "sleep") {
		t.Errorf("the check must retry:\n%s", got)
	}
	if !strings.Contains(got, "exit 1") {
		t.Errorf("an unreachable peer must fail:\n%s", got)
	}
}

func TestSortedNamesIsStable(t *testing.T) {
	in := []string{"lab-3", "lab-1", "lab-2"}
	got := sortedNames(in)
	if strings.Join(got, ",") != "lab-1,lab-2,lab-3" {
		t.Errorf("sortedNames = %v", got)
	}
	// The caller's slice must not be reordered underneath it.
	if in[0] != "lab-3" {
		t.Errorf("sortedNames mutated its input: %v", in)
	}
}

// --- allowlist (untrusted callers) -------------------------------------------

// ValidNetMode is what the native-messaging host checks a popup-supplied value
// against, so it must accept exactly the four modes and nothing else.
func TestValidNetMode(t *testing.T) {
	for _, ok := range []string{"dhcp", "static", "nebula", "tailscale", " Static ", "TAILSCALE"} {
		if !ValidNetMode(ok) {
			t.Errorf("%q should be accepted", ok)
		}
	}
	for _, bad := range []string{"", "wireguard", "zerotier", "dhcp; rm -rf /", "overlay", "1", "net"} {
		if ValidNetMode(bad) {
			t.Errorf("%q must be rejected by the allowlist", bad)
		}
	}
}

// --- configuration gate ------------------------------------------------------

// A caller that cannot prompt (the extension, over a pipe) needs the exact
// command to run rather than an interactive setup.
func TestCheckNetConfigured(t *testing.T) {
	empty := &config.Config{}
	if err := CheckNetConfigured(empty, NetDHCP); err != nil {
		t.Errorf("dhcp needs no configuration: %v", err)
	}
	if err := CheckNetConfigured(empty, ""); err != nil {
		t.Errorf("an unset mode is dhcp: %v", err)
	}
	if err := CheckNetConfigured(nil, NetDHCP); err != nil {
		t.Errorf("a nil config is fine for dhcp: %v", err)
	}

	for mode, want := range map[NetMode]string{
		NetStatic:    "proxkey net static setup",
		NetNebula:    "proxkey net nebula setup",
		NetTailscale: "proxkey net tailscale setup",
	} {
		err := CheckNetConfigured(empty, mode)
		if err == nil {
			t.Errorf("%s with no section must fail", mode)
			continue
		}
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%s error must name %q, got: %v", mode, want, err)
		}
	}
	if err := CheckNetConfigured(empty, NetMode("bogus")); err == nil {
		t.Error("an unknown mode must fail")
	}

	// A present section satisfies the gate without any API call.
	withStatic := &config.Config{StaticIPs: &config.StaticIPs{}}
	if err := CheckNetConfigured(withStatic, NetStatic); err != nil {
		t.Errorf("a present section must pass the gate: %v", err)
	}
}

// --- selector data -----------------------------------------------------------

func TestNetStatus(t *testing.T) {
	cfg := &config.Config{Nebula: &config.Nebula{}}
	got := NetStatus(cfg)
	if len(got) != len(NetModes) {
		t.Fatalf("got %d modes, want %d", len(got), len(NetModes))
	}
	byMode := map[string]NetModeStatus{}
	for _, st := range got {
		byMode[st.Mode] = st
		if st.Label == "" {
			t.Errorf("%s has no label for a selector", st.Mode)
		}
	}
	if !byMode["dhcp"].Configured {
		t.Error("dhcp needs no configuration and must always be available")
	}
	if !byMode["nebula"].Configured {
		t.Error("a present nebula section must report configured")
	}
	if byMode["nebula"].Hint != "" {
		t.Errorf("a configured mode needs no hint, got %q", byMode["nebula"].Hint)
	}
	// An unconfigured mode is still listed, so a UI can show it disabled with the
	// reason rather than silently omitting it.
	if byMode["tailscale"].Configured {
		t.Error("tailscale has no section and must report unconfigured")
	}
	if !strings.Contains(byMode["tailscale"].Hint, "proxkey net tailscale setup") {
		t.Errorf("hint must name the setup command, got %q", byMode["tailscale"].Hint)
	}
	// Order is the declared one (simplest first), which the selector relies on.
	if got[0].Mode != "dhcp" {
		t.Errorf("dhcp must be first (it is the default), got %q", got[0].Mode)
	}
}
