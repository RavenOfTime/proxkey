package app

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/RavenOfTime/proxkey/internal/config"
)

// Giving a spawned guest an address that does not change.
//
// The problem, in one sentence: proxkey's guests take DHCP leases, and a
// microk8s cluster records its members' addresses permanently, so a lease change
// breaks a cluster that was working yesterday. There are three honest answers to
// that, and this package implements all three behind one interface so K8sCreate
// has a single code path.
//
//	dhcp       what proxkey has always done. The lease is treated as stable and
//	           usually is; nothing is installed and nothing is configured.
//	static     the guest is given a fixed LAN address through cloud-init before
//	           it boots. Simplest and fastest — there is no address to discover,
//	           so the multi-minute DHCP wait disappears — but everything must sit
//	           on one LAN, and the range must be reserved by hand.
//	nebula     the guest joins a Nebula overlay you already run. Stable address
//	           anywhere in the world, at the cost of running a lighthouse and a
//	           CA yourself.
//	tailscale  the guest joins a tailnet. Same benefit as nebula with no
//	           certificate management, at the cost of an auth key and a control
//	           plane you do not host (unless you run Headscale).
//
// The two overlay modes leave DHCP in place for the underlay and add a SECOND
// address; static mode replaces the primary address. That difference is the
// reason the interface has both SpawnNet (before boot) and Enroll (after boot):
// a backend implements whichever half applies to it.

// NetMode selects how a spawned guest gets an address that does not change.
type NetMode string

const (
	// NetDHCP is the default: take a lease and treat it as stable.
	NetDHCP NetMode = "dhcp"

	// NetStatic assigns a fixed LAN address through cloud-init.
	NetStatic NetMode = "static"

	// NetNebula enrols the guest in a self-hosted Nebula overlay.
	NetNebula NetMode = "nebula"

	// NetTailscale enrols the guest in a tailnet.
	NetTailscale NetMode = "tailscale"
)

// NetModes are the accepted --net values, in the order they are listed to the
// operator (simplest first).
var NetModes = []NetMode{NetDHCP, NetStatic, NetNebula, NetTailscale}

// ParseNetMode validates a --net value. An empty value is the default.
func ParseNetMode(s string) (NetMode, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return NetDHCP, nil
	}
	for _, m := range NetModes {
		if NetMode(s) == m {
			return m, nil
		}
	}
	names := make([]string, 0, len(NetModes))
	for _, m := range NetModes {
		names = append(names, string(m))
	}
	return "", fmt.Errorf("unknown --net mode %q; choose one of: %s", s, strings.Join(names, ", "))
}

// IsOverlay reports whether the mode adds a second address on an overlay
// network, as opposed to setting the guest's own LAN address.
func (m NetMode) IsOverlay() bool { return m == NetNebula || m == NetTailscale }

// guestScriptRunner runs a script on a guest. Backends take one rather than
// calling the SSH layer directly, so enrolment can be tested for what it does
// and in what order without an SSH server.
type guestScriptRunner func(script string, timeout time.Duration) (string, error)

// spawnNet is the cloud-init networking a backend wants for a guest, plus the
// address that guest will therefore boot with.
type spawnNet struct {
	// IPConfig is the ipconfig0 value, e.g. "ip=10.0.0.50/24,gw=10.0.0.1".
	IPConfig string

	// Nameserver is the cloud-init nameserver value (space-separated addresses),
	// or empty to leave the image's default resolver alone.
	Nameserver string

	// KnownIP is the address the guest will have on boot. Its presence is what
	// lets Spawn skip discovery entirely: there is nothing to find out.
	KnownIP string
}

// overlayTuning is what an overlay backend needs microk8s to be told about
// itself. A nil value means "this mode adds no overlay; leave microk8s alone".
type overlayTuning struct {
	// TunDev is the overlay interface on the node, which is what Calico's
	// address autodetection is pinned to.
	TunDev string

	// CNIMTU is the pod MTU that still fits inside the overlay once the CNI's
	// own encapsulation is added.
	CNIMTU int
}

// netBackend gives a node an address that does not change.
//
// A backend implements the halves that apply to it: static answers SpawnNet and
// no-ops Enroll; the overlays no-op SpawnNet and do their work in Enroll.
type netBackend interface {
	// Mode is which of the four modes this is.
	Mode() NetMode

	// Describe is one line for the operator and the result record.
	Describe() string

	// Plan does everything that can be done before a single VM exists —
	// allocating addresses, signing certificates, reading the auth key. It runs
	// first so a misconfiguration fails in the first second rather than twenty
	// minutes in with three VMs already built.
	Plan(names []string) error

	// SpawnNet returns the cloud-init networking for a node. ok=false means the
	// backend does not set the guest's own address (the overlays ride on DHCP).
	SpawnNet(name string) (net spawnNet, ok bool)

	// Enroll runs once the guest is up and returns the node's stable address, or
	// "" when the backend's address is already the guest's primary one.
	Enroll(run guestScriptRunner, name string) (stableIP string, err error)

	// Overlay returns the microk8s tuning for an overlay mode, or nil.
	Overlay() *overlayTuning
}

// newNetBackend builds the backend for a mode, or nil for plain DHCP.
//
// Every configuration error surfaces here, before anything is created.
func newNetBackend(cfg *config.Config, ep config.Endpoint, mode NetMode) (netBackend, error) {
	switch mode {
	case "", NetDHCP:
		return nil, nil
	case NetStatic:
		if cfg == nil || cfg.StaticIPs == nil {
			return nil, StaticIPsNotConfiguredError()
		}
		return newStaticBackend(*cfg.StaticIPs, cfg, ep)
	case NetNebula:
		if cfg == nil || cfg.Nebula == nil {
			return nil, NebulaNotConfiguredError()
		}
		return newNebulaBackend(*cfg.Nebula)
	case NetTailscale:
		if cfg == nil || cfg.Tailscale == nil {
			return nil, TailscaleNotConfiguredError()
		}
		return newTailscaleBackend(*cfg.Tailscale)
	default:
		return nil, fmt.Errorf("unknown network mode %q", mode)
	}
}

// overlayPeerCheckScript proves this node can reach a PEER's stable address.
//
// It is shared by both overlay backends because the question is the same one:
// reaching a coordination server only proves the node found the network, while
// two nodes still have to establish a path to each other before they can talk —
// and that is the connectivity a cluster actually runs on. Checking it before a
// join turns a mysteriously hanging join into an immediate, specific error.
func overlayPeerCheckScript(peerIP string) string {
	return fmt.Sprintf(`for i in $(seq 1 15); do
  if ping -c 1 -W 2 %[1]s >/dev/null 2>&1; then
    echo "peer reachable"
    exit 0
  fi
  sleep 2
done
exit 1
`, peerIP)
}

// sortedNames returns names sorted, for deterministic allocation regardless of
// the order a caller supplied them in.
func sortedNames(names []string) []string {
	out := append([]string{}, names...)
	sort.Strings(out)
	return out
}

// SpawnWithNet spawns a single guest using a networking mode.
//
// It is the standalone-spawn counterpart to what K8sCreate does per node, and it
// exists so `proxkey spawn --net static` is not a second, subtly different
// implementation of the same idea: the same backends, planned the same way,
// applied at the same two points (cloud-init before boot, enrolment after).
//
// ipOverride, when set, pins a static spawn to an operator-chosen address
// instead of allocating one. It is only meaningful for --net static.
func SpawnWithNet(cfg *config.Config, ep config.Endpoint, opts SpawnOptions, mode NetMode, ipOverride string) (SpawnResult, error) {
	backend, err := newNetBackend(cfg, ep, mode)
	if err != nil {
		return SpawnResult{}, err
	}
	if backend == nil {
		if strings.TrimSpace(ipOverride) != "" {
			return SpawnResult{}, fmt.Errorf("--ip needs --net static, which is what decides the guest's address; " +
				"without it the guest takes a DHCP lease and proxkey cannot choose its address")
		}
		return Spawn(cfg, ep, opts)
	}
	if sb, ok := backend.(*staticBackend); ok {
		if err := sb.withExplicitIP(ipOverride); err != nil {
			return SpawnResult{}, err
		}
	} else if strings.TrimSpace(ipOverride) != "" {
		return SpawnResult{}, fmt.Errorf("--ip only applies to --net static; %s addresses are assigned by the network itself", mode)
	}

	if err := backend.Plan([]string{opts.Name}); err != nil {
		return SpawnResult{}, err
	}
	if sn, ok := backend.SpawnNet(opts.Name); ok {
		opts.IPConfig = sn.IPConfig
		opts.Nameserver = sn.Nameserver
		opts.KnownIP = sn.KnownIP
	}

	res, err := Spawn(cfg, ep, opts)
	if err != nil {
		return res, err
	}
	// An overlay is joined after the guest is up. A failure here leaves a
	// perfectly good VM behind, so it is reported as a warning on a successful
	// spawn rather than as a failed spawn that already created something.
	if backend.Overlay() != nil {
		if res.Host == "" {
			res.Warning = joinWarnings(res.Warning, fmt.Sprintf(
				"the VM is up but its IP is not known yet, so it could not be enrolled in the %s overlay; "+
					"once it is reachable, re-run with the address known", mode))
			return res, nil
		}
		run := func(script string, timeout time.Duration) (string, error) {
			return guestRunTimeout(ep, res.User, res.Host, script, timeout)
		}
		addr, err := backend.Enroll(run, opts.Name)
		if err != nil {
			res.Warning = joinWarnings(res.Warning, fmt.Sprintf("the VM is up but enrolling it in the %s overlay failed: %v", mode, err))
			return res, nil
		}
		res.OverlayIP = addr
	}
	return res, nil
}

// joinWarnings appends a warning to an existing (possibly empty) warning string.
func joinWarnings(existing, add string) string {
	if strings.TrimSpace(existing) == "" {
		return add
	}
	return existing + "; " + add
}

// ValidNetMode reports whether s names a network mode proxkey knows.
//
// It is the allowlist the native-messaging host checks a request against, in the
// same shape as ValidGuestAction: the extension's popup is an untrusted input
// surface, so a mode arriving over the wire is compared against a fixed set here
// rather than being trusted to be one of the values the popup offers.
func ValidNetMode(s string) bool {
	for _, m := range NetModes {
		if NetMode(strings.TrimSpace(strings.ToLower(s))) == m {
			return true
		}
	}
	return false
}

// CheckNetConfigured reports whether a mode's configuration section is present,
// returning the mode's actionable "not configured" error when it is not.
//
// It exists for callers that cannot prompt — the Chrome extension talks to the
// host over a pipe, where an interactive setup would hang forever with nobody
// able to answer. Those callers check here and surface the message, which names
// the exact CLI command to run.
//
// It is deliberately cheaper than building the backend: it only looks at the
// config, so it makes no API call and cannot fail for an unrelated reason.
func CheckNetConfigured(cfg *config.Config, mode NetMode) error {
	switch mode {
	case "", NetDHCP:
		return nil
	case NetStatic:
		if cfg == nil || cfg.StaticIPs == nil {
			return StaticIPsNotConfiguredError()
		}
	case NetNebula:
		if cfg == nil || cfg.Nebula == nil {
			return NebulaNotConfiguredError()
		}
	case NetTailscale:
		if cfg == nil || cfg.Tailscale == nil {
			return TailscaleNotConfiguredError()
		}
	default:
		return fmt.Errorf("unknown network mode %q", mode)
	}
	return nil
}

// NetModeStatus is what a UI needs to build a mode selector: which modes exist,
// and which of them are actually usable right now.
type NetModeStatus struct {
	Mode string `json:"mode"`

	// Configured reports whether this mode's config section is present. A UI
	// should offer an unconfigured mode but refuse to submit it, so the operator
	// learns the mode exists and what to run to enable it.
	Configured bool `json:"configured"`

	// Hint is the one-line reason a mode is unavailable, or "" when it is ready.
	Hint string `json:"hint,omitempty"`

	// Label is a short human-readable description of what the mode does.
	Label string `json:"label"`
}

// netModeLabels are the one-line descriptions a UI shows beside each mode.
var netModeLabels = map[NetMode]string{
	NetDHCP:      "DHCP lease (default)",
	NetStatic:    "Static LAN address",
	NetNebula:    "Nebula overlay address",
	NetTailscale: "Tailnet address",
}

// NetStatus reports every mode and whether it is configured, for a UI that has
// to render a selector without being able to prompt.
func NetStatus(cfg *config.Config) []NetModeStatus {
	out := make([]NetModeStatus, 0, len(NetModes))
	for _, m := range NetModes {
		st := NetModeStatus{Mode: string(m), Label: netModeLabels[m], Configured: true}
		if err := CheckNetConfigured(cfg, m); err != nil {
			st.Configured = false
			st.Hint = "not configured — run: proxkey net " + string(m) + " setup"
		}
		out = append(out, st)
	}
	return out
}
