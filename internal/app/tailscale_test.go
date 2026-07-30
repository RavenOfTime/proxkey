package app

import (
	"strings"
	"testing"
	"time"

	"github.com/RavenOfTime/proxkey/internal/config"
	"github.com/RavenOfTime/proxkey/internal/logging"
)

const fakeAuthKey = "tskey-auth-kAbCdEfGhI-1234567890abcdefFAKE"

// --- enrolment command construction ------------------------------------------

func TestTailscaleEnrollScript(t *testing.T) {
	got := tailscaleEnrollScript(fakeAuthKey, "lab-1", config.Tailscale{Tags: []string{"tag:k8s"}})

	for _, want := range []string{
		// The key is passed BY REFERENCE. This is the only form that keeps it out
		// of the node's process list.
		`--auth-key="file:` + tailscaleKeyFile + `"`,
		// Without a timeout `tailscale up` blocks forever waiting to reach
		// Running, hanging the ssh session instead of failing the step.
		"--timeout=" + tailscaleUpTimeout,
		// The default is true and would have Tailscale rewrite resolv.conf; on a
		// Kubernetes node the resolver is the cluster's business.
		"--accept-dns=false",
		"--hostname='lab-1'",
		"--advertise-tags='tag:k8s'",
		// --reset is what makes a re-run idempotent: `tailscale up` otherwise
		// refuses to change settings unless every non-default flag is restated.
		"--reset",
		"sudo systemctl enable --now tailscaled",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("enroll script missing %q:\n%s", want, got)
		}
	}

	// Taking over port 22 for tailnet traffic would silently break proxkey's own
	// access to the node it just built.
	if strings.Contains(got, "--ssh") {
		t.Errorf("--ssh must never be passed:\n%s", got)
	}
	// Not requested, so it must not appear: an accepted subnet route can shadow
	// the cluster's pod/service CIDRs.
	if strings.Contains(got, "--accept-routes") {
		t.Errorf("--accept-routes must be opt-in:\n%s", got)
	}
	// The key file must be cleaned up however the script exits.
	if !strings.Contains(got, "trap cleanup EXIT") || !strings.Contains(got, "rm -f "+tailscaleKeyFile) {
		t.Errorf("the staged key must be removed on every exit path:\n%s", got)
	}
	// It must be created 0600 and root-owned before the key is written into it.
	if !strings.Contains(got, "install -m 0600 /dev/null "+tailscaleKeyFile) {
		t.Errorf("the key file must be created 0600 before it is written:\n%s", got)
	}
	// A node that is already connected must be left alone.
	if !strings.Contains(got, "BackendState") {
		t.Errorf("an already-connected node must be detected and skipped:\n%s", got)
	}
	// Install must not pipe a remote script into a shell.
	if strings.Contains(got, "| sudo sh") || strings.Contains(got, "install.sh") {
		t.Errorf("install must use the apt repository, not curl|sh:\n%s", got)
	}
	if !strings.Contains(got, tailscalePkgBase) || !strings.Contains(got, "apt-get install") {
		t.Errorf("install must add the apt repository:\n%s", got)
	}
	// A release whose codename has no repository must fall back rather than fail.
	if !strings.Contains(got, tailscaleFallbackCodename) || !strings.Contains(got, "installer-supported") {
		t.Errorf("a codename without a repository must fall back:\n%s", got)
	}
}

func TestTailscaleEnrollScriptAcceptRoutes(t *testing.T) {
	got := tailscaleEnrollScript(fakeAuthKey, "lab-1", config.Tailscale{AcceptRoutes: true})
	if !strings.Contains(got, "--accept-routes") {
		t.Errorf("--accept-routes must be passed when configured:\n%s", got)
	}
}

// A self-hosted control server takes a node's tags from the pre-auth key itself
// and does not want them on the command line, so they must be dropped there.
func TestTailscaleEnrollScriptHeadscaleOmitsTags(t *testing.T) {
	got := tailscaleEnrollScript(fakeAuthKey, "lab-1", config.Tailscale{
		LoginServer: "https://headscale.example.com",
		Tags:        []string{"tag:k8s"},
	})
	if !strings.Contains(got, "--login-server='https://headscale.example.com'") {
		t.Errorf("--login-server missing:\n%s", got)
	}
	if strings.Contains(got, "--advertise-tags") {
		t.Errorf("a self-hosted control server takes tags from the key, not the flag:\n%s", got)
	}
}

func TestTailscaleEnrollScriptQuotesHostname(t *testing.T) {
	// A hostname is a validated guest name, but quoting is what makes that
	// guarantee irrelevant rather than load-bearing.
	got := tailscaleEnrollScript(fakeAuthKey, "lab-1; rm -rf /", config.Tailscale{})
	if strings.Contains(got, "--hostname=lab-1; rm") {
		t.Errorf("the hostname must be quoted:\n%s", got)
	}
}

// --- secret handling ---------------------------------------------------------

// The key appears exactly once in the script — inside the staged-file write —
// and never on a command line.
func TestTailscaleEnrollScriptKeepsKeyOffTheCommandLine(t *testing.T) {
	got := tailscaleEnrollScript(fakeAuthKey, "lab-1", config.Tailscale{})
	if n := strings.Count(got, fakeAuthKey); n != 1 {
		t.Errorf("the key must appear exactly once (the staged write), got %d times:\n%s", n, got)
	}
	for _, line := range strings.Split(got, "\n") {
		if strings.Contains(line, "tailscale up") && strings.Contains(line, fakeAuthKey) {
			t.Errorf("the key must never be on the `tailscale up` command line: %q", line)
		}
	}
}

// Anything logged goes through the redacting handler, so a key that reaches the
// log by any route must come out scrubbed.
func TestTailscaleKeyIsRedactedFromLogs(t *testing.T) {
	script := tailscaleEnrollScript(fakeAuthKey, "lab-1", config.Tailscale{})
	if got := logging.Redact(script); strings.Contains(got, fakeAuthKey) {
		t.Error("a tailscale auth key must not survive redaction")
	}
	// The flag-value form is what covers a self-hosted control server's opaque
	// keys, which have no recognisable shape of their own.
	for _, in := range []string{
		"tailscale up --auth-key=0123456789abcdefdeadbeef",
		"tailscale up --authkey deadbeefcafe",
		"TS_AUTHKEY=someopaquevalue tailscaled",
	} {
		got := logging.Redact(in)
		if strings.Contains(got, "deadbeef") || strings.Contains(got, "someopaquevalue") {
			t.Errorf("Redact(%q) = %q, want the value scrubbed", in, got)
		}
	}
}

// Describe reaches the terminal, the extension's progress stream and the result
// record, so it must never carry the key.
func TestTailscaleDescribeNeverLeaksTheKey(t *testing.T) {
	b := &tailscaleBackend{
		cfg:     config.Tailscale{Tags: []string{"tag:k8s"}, LoginServer: "https://hs.example.com"},
		authKey: fakeAuthKey,
	}
	got := b.Describe()
	if strings.Contains(got, fakeAuthKey) || strings.Contains(got, "tskey") {
		t.Errorf("Describe leaked the key: %q", got)
	}
	if !strings.Contains(got, "hs.example.com") || !strings.Contains(got, "tag:k8s") {
		t.Errorf("Describe should still say where and as what: %q", got)
	}
}

// --- address discovery -------------------------------------------------------

func TestParseTailscaleIP(t *testing.T) {
	// `tailscale ip -4` prints one bare address per line, no mask.
	got, err := parseTailscaleIP("100.101.102.103\n")
	if err != nil {
		t.Fatalf("parseTailscaleIP: %v", err)
	}
	if got != "100.101.102.103" {
		t.Errorf("got %q", got)
	}
	// Noise and a stray IPv6 line must not be mistaken for the address.
	got, err = parseTailscaleIP("\nfd7a:115c:a1e0::1\n100.64.0.7\n")
	if err != nil || got != "100.64.0.7" {
		t.Errorf("got %q, %v; want the IPv4 line", got, err)
	}
}

// The address becomes the node's kubelet address, its API server SAN and its
// dqlite peer address, so anything that is not an IPv4 address must fail here
// rather than be baked into a cluster.
func TestParseTailscaleIPRejectsGarbage(t *testing.T) {
	for _, in := range []string{"", "  \n\n", "no current Tailscale IPs; state: Stopped", "fd7a:115c::1"} {
		if got, err := parseTailscaleIP(in); err == nil {
			t.Errorf("parseTailscaleIP(%q) = %q, want an error", in, got)
		}
	}
}

func TestTailscaleAddressScriptRetries(t *testing.T) {
	if !strings.Contains(tailscaleAddressScript, "tailscale ip -4") {
		t.Error("the address must come from `tailscale ip -4`")
	}
	// The address is assigned by the control plane and is occasionally not
	// readable the instant `tailscale up` returns.
	if !strings.Contains(tailscaleAddressScript, "seq 1") || !strings.Contains(tailscaleAddressScript, "sleep") {
		t.Errorf("the read must retry:\n%s", tailscaleAddressScript)
	}
}

// --- backend wiring ----------------------------------------------------------

func TestTailscaleBackendShape(t *testing.T) {
	b, err := newTailscaleBackend(config.Tailscale{Tags: []string{"tag:k8s"}})
	if err != nil {
		t.Fatalf("newTailscaleBackend: %v", err)
	}
	if b.Mode() != NetTailscale {
		t.Errorf("Mode = %q", b.Mode())
	}
	// A tailnet address is additional to the DHCP lease, not a replacement.
	if _, ok := b.SpawnNet("lab-1"); ok {
		t.Error("an overlay must not set the guest's own cloud-init address")
	}
	ov := b.Overlay()
	if ov == nil || ov.TunDev != "tailscale0" {
		t.Fatalf("Overlay = %+v, want tailscale0", ov)
	}
	if ov.CNIMTU != 1230 {
		t.Errorf("CNIMTU = %d, want 1230 (1280 tun − 50 VXLAN)", ov.CNIMTU)
	}
	// Enroll before Plan is a programming error, not a silent enrolment with an
	// empty key.
	if _, err := b.Enroll(func(string, time.Duration) (string, error) { return "", nil }, "lab-1"); err == nil {
		t.Error("Enroll without Plan must fail")
	}
}

func TestTailscaleCNIMTUFitsInsideTheTunnel(t *testing.T) {
	if tailscaleCNIMTU+calicoVXLANOverhead != tailscaleTunMTU {
		t.Errorf("%d + %d != %d", tailscaleCNIMTU, calicoVXLANOverhead, tailscaleTunMTU)
	}
	if tailscaleTunMTU != 1280 {
		t.Errorf("tailscaleTunMTU = %d, want 1280", tailscaleTunMTU)
	}
}

func TestTailscaleNotConfiguredErrorIsActionable(t *testing.T) {
	err := TailscaleNotConfiguredError()
	for _, want := range []string{"proxkey net tailscale setup", "REUSABLE", "ephemeral"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the message must tell the operator what kind of key to make; missing %q:\n%v", want, err)
		}
	}
}
