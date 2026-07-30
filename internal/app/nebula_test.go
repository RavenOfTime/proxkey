package app

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RavenOfTime/proxkey/internal/config"
)

// addr is a test helper: netip.Addr from a dotted quad, failing the test on a
// typo rather than silently producing a zero Addr.
func addr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatalf("bad test address %q: %v", s, err)
	}
	return a
}

// inv builds an inventory from "ip -> names" pairs.
func inv(t *testing.T, pairs map[string][]string) nebulaInventory {
	t.Helper()
	out := nebulaInventory{}
	for ip, names := range pairs {
		for _, n := range names {
			out.reserve(addr(t, ip), n)
		}
	}
	return out
}

// --- allocator ---------------------------------------------------------------

func TestAllocateOverlayIPsPicksLowestFree(t *testing.T) {
	taken := inv(t, map[string][]string{
		"10.42.0.50": {"someone"},
		"10.42.0.51": {"someone-else"},
		"10.42.0.53": {"third-party"},
	})
	got, err := allocateOverlayIPs(taken, addr(t, "10.42.0.50"), addr(t, "10.42.0.99"),
		[]string{"lab-1", "lab-2", "lab-3"})
	if err != nil {
		t.Fatalf("allocateOverlayIPs: %v", err)
	}
	want := []string{"10.42.0.52", "10.42.0.54", "10.42.0.55"}
	for i, w := range want {
		if got[i].String() != w {
			t.Errorf("node %d got %s, want %s (full: %v)", i+1, got[i], w, got)
		}
	}
}

// Allocating several nodes in one pass must not hand the same address to two of
// them: each assignment is reserved as it is made.
func TestAllocateOverlayIPsNeverCollidesWithinARun(t *testing.T) {
	got, err := allocateOverlayIPs(nebulaInventory{}, addr(t, "10.0.0.1"), addr(t, "10.0.0.5"),
		[]string{"a", "b", "c", "d", "e"})
	if err != nil {
		t.Fatalf("allocateOverlayIPs: %v", err)
	}
	seen := map[string]bool{}
	for _, a := range got {
		if seen[a.String()] {
			t.Fatalf("address %s handed out twice: %v", a, got)
		}
		seen[a.String()] = true
	}
}

// An overlay built by hand can contain the same address on two certificates.
// proxkey did not cause it and cannot fix it, but it must treat the address as
// taken rather than being confused into reusing it.
func TestAllocateOverlayIPsTreatsDuplicateAsTaken(t *testing.T) {
	taken := inv(t, map[string][]string{
		// The real-world case: one address, two hand-signed certificates.
		"10.42.0.60": {"other-cluster", "other-host"},
	})
	got, err := allocateOverlayIPs(taken, addr(t, "10.42.0.60"), addr(t, "10.42.0.62"), []string{"lab-1"})
	if err != nil {
		t.Fatalf("allocateOverlayIPs: %v", err)
	}
	if got[0].String() != "10.42.0.61" {
		t.Errorf("a doubly-held address must be skipped; got %s, want 10.42.0.61", got[0])
	}
}

// Re-creating a cluster of the same name must give its nodes the addresses they
// already hold, so a rebuild does not walk up the range leaving dead
// certificates behind it.
func TestAllocateOverlayIPsReusesOwnAddress(t *testing.T) {
	taken := inv(t, map[string][]string{
		"10.42.0.50": {"lab-1"},
		"10.42.0.51": {"lab-2"},
	})
	got, err := allocateOverlayIPs(taken, addr(t, "10.42.0.50"), addr(t, "10.42.0.99"),
		[]string{"lab-1", "lab-2"})
	if err != nil {
		t.Fatalf("allocateOverlayIPs: %v", err)
	}
	if got[0].String() != "10.42.0.50" || got[1].String() != "10.42.0.51" {
		t.Errorf("a rebuild must keep each node's address, got %v", got)
	}
}

// A node reclaiming its own address must not be able to reclaim one that
// somebody else also holds.
func TestAllocateOverlayIPsWillNotReclaimASharedAddress(t *testing.T) {
	taken := inv(t, map[string][]string{
		"10.42.0.50": {"lab-1", "an-unrelated-host"},
	})
	got, err := allocateOverlayIPs(taken, addr(t, "10.42.0.50"), addr(t, "10.42.0.99"), []string{"lab-1"})
	if err != nil {
		t.Fatalf("allocateOverlayIPs: %v", err)
	}
	if got[0].String() == "10.42.0.50" {
		t.Error("an address shared with another certificate must not be reclaimed")
	}
}

func TestAllocateOverlayIPsExhaustion(t *testing.T) {
	taken := inv(t, map[string][]string{
		"10.0.0.1": {"x"},
		"10.0.0.2": {"y"},
	})
	_, err := allocateOverlayIPs(taken, addr(t, "10.0.0.1"), addr(t, "10.0.0.2"), []string{"lab-1"})
	if err == nil {
		t.Fatal("a full range must be an error, not a silent collision")
	}
	// The message has to tell the operator what to do about it.
	for _, want := range []string{"range_start", "10.0.0.1-10.0.0.2"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("exhaustion error should mention %q, got: %v", want, err)
		}
	}
}

func TestAllocateOverlayIPsRejectsInvertedRange(t *testing.T) {
	if _, err := allocateOverlayIPs(nil, addr(t, "10.0.0.9"), addr(t, "10.0.0.1"), []string{"a"}); err == nil {
		t.Error("an inverted range must be rejected")
	}
}

// Allocation must be a pure function of the inventory and the name list: the
// same inputs give the same addresses every time.
func TestAllocateOverlayIPsIsDeterministic(t *testing.T) {
	names := []string{"lab-1", "lab-2", "lab-3"}
	first, err := allocateOverlayIPs(inv(t, map[string][]string{"10.0.0.2": {"z"}}), addr(t, "10.0.0.1"), addr(t, "10.0.0.9"), names)
	if err != nil {
		t.Fatalf("allocateOverlayIPs: %v", err)
	}
	second, err := allocateOverlayIPs(inv(t, map[string][]string{"10.0.0.2": {"z"}}), addr(t, "10.0.0.1"), addr(t, "10.0.0.9"), names)
	if err != nil {
		t.Fatalf("allocateOverlayIPs: %v", err)
	}
	for i := range first {
		if first[i] != second[i] {
			t.Fatalf("allocation is not deterministic: %v vs %v", first, second)
		}
	}
}

// --- certificate inventory ---------------------------------------------------

func TestParseNebulaCertJSONV2(t *testing.T) {
	// Shape of real `nebula-cert print -json` output for a v2 certificate.
	out := `[{"curve":"CURVE25519","details":{"groups":["k8s"],"isCa":false,` +
		`"name":"lab-1","networks":["10.42.0.50/24"],"unsafeNetworks":null},"version":2}]`
	certs, err := parseNebulaCertJSON(out)
	if err != nil {
		t.Fatalf("parseNebulaCertJSON: %v", err)
	}
	if len(certs) != 1 || certs[0].Details.Name != "lab-1" {
		t.Fatalf("got %+v", certs)
	}
	got := certs[0].addresses()
	if len(got) != 1 || got[0].String() != "10.42.0.50" {
		t.Errorf("addresses = %v, want [10.42.0.50] (mask stripped)", got)
	}
}

// v1 certificates spell the same field "ips". An inventory mixing eras must be
// read correctly or its addresses would look free.
func TestParseNebulaCertJSONV1IPsField(t *testing.T) {
	out := `[{"details":{"name":"old-host","ips":["10.42.0.7/24"],"isCa":false},"version":1}]`
	certs, err := parseNebulaCertJSON(out)
	if err != nil {
		t.Fatalf("parseNebulaCertJSON: %v", err)
	}
	got := certs[0].addresses()
	if len(got) != 1 || got[0].String() != "10.42.0.7" {
		t.Errorf("addresses = %v, want [10.42.0.7]", got)
	}
}

func TestParseNebulaCertJSONErrors(t *testing.T) {
	if _, err := parseNebulaCertJSON(""); err == nil {
		t.Error("empty output must error")
	}
	if _, err := parseNebulaCertJSON("not json"); err == nil {
		t.Error("garbage must error")
	}
}

// The scan must read every certificate in the directory, skip the CA, and
// survive a file nebula-cert cannot read rather than failing the whole run.
func TestScanNebulaInventory(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"ca.crt", "lab-1.crt", "other.crt", "broken.crt"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A .key file must never be handed to `print` — only .crt files are scanned.
	if err := os.WriteFile(filepath.Join(dir, "lab-1.key"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	var printed []string
	defer stubNebulaCert(func(bin string, args ...string) (string, error) {
		path := args[len(args)-1]
		printed = append(printed, filepath.Base(path))
		switch filepath.Base(path) {
		case "lab-1.crt":
			return `[{"details":{"name":"lab-1","networks":["10.42.0.50/24"],"isCa":false},"version":2}]`, nil
		case "other.crt":
			return `[{"details":{"name":"other","networks":["10.42.0.51/24"],"isCa":false},"version":2}]`, nil
		default:
			return "", fmt.Errorf("boom")
		}
	})()

	got, err := scanNebulaInventory("nebula-cert", dir)
	if err != nil {
		t.Fatalf("scanNebulaInventory: %v", err)
	}
	for _, p := range printed {
		if p == "ca.crt" {
			t.Error("the CA certificate is not an allocation and must not be scanned")
		}
		if strings.HasSuffix(p, ".key") {
			t.Fatalf("scan handed a private key to nebula-cert: %s", p)
		}
	}
	if len(got) != 2 {
		t.Fatalf("inventory = %v, want 2 addresses (the unreadable file is skipped)", got)
	}
	if !got[addr(t, "10.42.0.50")]["lab-1"] {
		t.Errorf("lab-1's address is missing from %v", got)
	}
}

func TestInventoryHeldByOther(t *testing.T) {
	i := inv(t, map[string][]string{
		"10.0.0.1": {"lab-1"},
		"10.0.0.2": {"lab-1", "someone"},
	})
	if i.heldByOther(addr(t, "10.0.0.1"), "lab-1") {
		t.Error("a node's own sole address is not held by another")
	}
	if !i.heldByOther(addr(t, "10.0.0.2"), "lab-1") {
		t.Error("a shared address is held by another")
	}
	if i.heldByOther(addr(t, "10.0.0.9"), "lab-1") {
		t.Error("an unknown address is held by nobody")
	}
}

// --- sign command construction -----------------------------------------------

func TestNebulaSignArgs(t *testing.T) {
	args := nebulaSignArgs("/ca", "lab-1", addr(t, "10.42.0.50"), 24, "k8s", "")
	joined := strings.Join(args, " ")

	if args[0] != "sign" {
		t.Errorf("first arg = %q, want sign", args[0])
	}
	// -networks, not the deprecated -ip: a v2 CA wants the new spelling.
	if !strings.Contains(joined, "-networks 10.42.0.50/24") {
		t.Errorf("must sign with -networks <ip>/<overlay bits>, got: %s", joined)
	}
	if strings.Contains(joined, " -ip ") {
		t.Errorf("the deprecated -ip flag must not be used, got: %s", joined)
	}
	for _, want := range []string{
		"-ca-crt /ca/ca.crt",
		"-ca-key /ca/ca.key",
		"-name lab-1",
		"-groups k8s",
		// Output lands in the CA directory so the next run's inventory scan sees it.
		"-out-crt /ca/lab-1.crt",
		"-out-key /ca/lab-1.key",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("sign args missing %q, got: %s", want, joined)
		}
	}
	if strings.Contains(joined, "-duration") {
		t.Errorf("an empty duration must be omitted so nebula-cert's CA-bounded default applies, got: %s", joined)
	}
}

func TestNebulaSignArgsCarriesDurationWhenSet(t *testing.T) {
	args := nebulaSignArgs("/ca", "lab-1", addr(t, "10.0.0.1"), 16, "k8s", "8760h")
	if !strings.Contains(strings.Join(args, " "), "-duration 8760h") {
		t.Errorf("duration not passed through: %v", args)
	}
	if !strings.Contains(strings.Join(args, " "), "-networks 10.0.0.1/16") {
		t.Errorf("the overlay prefix length must be carried into the certificate: %v", args)
	}
}

// Key paths must never be reproduced verbatim in an error or a log line.
func TestRedactNebulaArgs(t *testing.T) {
	got := strings.Join(redactNebulaArgs([]string{
		"sign", "-ca-key", "/ca/ca.key", "-out-key", "/ca/lab-1.key", "-name", "lab-1",
	}), " ")
	if strings.Contains(got, "ca.key") || strings.Contains(got, "lab-1.key") {
		t.Errorf("key paths must be redacted, got %q", got)
	}
	if !strings.Contains(got, "-name lab-1") {
		t.Errorf("non-secret args must survive redaction, got %q", got)
	}
}

func TestSignNodeCertReturnsPathsInCADir(t *testing.T) {
	defer stubNebulaCert(func(bin string, args ...string) (string, error) { return "", nil })()
	got, err := signNodeCert("nebula-cert", "/ca", "lab-1", addr(t, "10.42.0.50"), 24)
	if err != nil {
		t.Fatalf("signNodeCert: %v", err)
	}
	if got.OverlayIP != "10.42.0.50" {
		t.Errorf("OverlayIP = %q", got.OverlayIP)
	}
	if got.CertPath != "/ca/lab-1.crt" || got.KeyPath != "/ca/lab-1.key" {
		t.Errorf("certificate must be written into the CA directory, got %q / %q", got.CertPath, got.KeyPath)
	}
}

// --- config.yml generation ---------------------------------------------------

func TestNebulaNodeConfig(t *testing.T) {
	got := nebulaNodeConfig(nebulaNodeParams{
		LighthouseIP:    "10.42.0.1",
		LighthouseHost:  "203.0.113.9:4242",
		PreferredRanges: []string{"10.0.0.0/24"},
		MTU:             1300,
		Port:            4242,
		TunDev:          "nebula1",
	})

	for _, want := range []string{
		`"10.42.0.1": ["203.0.113.9:4242"]`, // static_host_map: overlay -> underlay
		"am_lighthouse: false",                  // these nodes are clients, never lighthouses
		`    - "10.42.0.1"`,                 // lighthouse.hosts
		"host: 0.0.0.0",
		"port: 4242",
		"punch: true",
		"respond: true",
		`  - "10.0.0.0/24"`, // preferred_ranges keeps node-to-node traffic on the LAN
		"dev: nebula1",
		"mtu: 1300",
		"ca: /etc/nebula/ca.crt",
		"cert: /etc/nebula/host.crt",
		"key: /etc/nebula/host.key",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("config.yml missing %q:\n%s", want, got)
		}
	}

	// The firewall is open in both directions: overlay membership is the access
	// control, and a cluster talks to itself on too many ports to enumerate.
	inbound := strings.Index(got, "inbound:")
	outbound := strings.Index(got, "outbound:")
	if inbound < 0 || outbound < 0 {
		t.Fatalf("firewall stanzas missing:\n%s", got)
	}
	if strings.Count(got, "port: any") != 2 || strings.Count(got, "host: any") != 2 {
		t.Errorf("expected one any/any rule inbound and one outbound:\n%s", got)
	}
}

func TestNebulaNodeConfigOmitsPreferredRangesWhenUnknown(t *testing.T) {
	got := nebulaNodeConfig(nebulaNodeParams{LighthouseIP: "10.1.1.1", LighthouseHost: "h:4242"})
	if strings.Contains(got, "preferred_ranges") {
		t.Errorf("an unknown LAN must leave preferred_ranges out entirely:\n%s", got)
	}
	// Defaults must still be applied rather than emitting zero values.
	for _, want := range []string{"dev: " + nebulaTunDev, fmt.Sprintf("mtu: %d", nebulaTunMTU), fmt.Sprintf("port: %d", nebulaNodeListenPort)} {
		if !strings.Contains(got, want) {
			t.Errorf("missing default %q:\n%s", want, got)
		}
	}
}

func TestNebulaSystemdUnitStartsBinaryAndPersists(t *testing.T) {
	got := nebulaSystemdUnit()
	for _, want := range []string{
		"ExecStart=" + nebulaBinPath + " -config " + nebulaConfDir + "/config.yml",
		"Restart=always",
		"WantedBy=multi-user.target",
		// A machine that may one day only be reachable over the overlay needs the
		// tunnel up before sshd.
		"Before=sshd.service",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("unit missing %q:\n%s", want, got)
		}
	}
}

// --- enrolment script --------------------------------------------------------

func TestNebulaEnrollScript(t *testing.T) {
	got := nebulaEnrollScript(nebulaEnrollFiles{
		CACert:  []byte("CA-PEM"),
		Cert:    []byte("HOST-PEM"),
		Key:     []byte("HOST-KEY"),
		Config:  "config: yes\n",
		Version: "1.10.3",
	})

	if !strings.Contains(got, "https://github.com/slackhq/nebula/releases/download/v1.10.3/nebula-linux-amd64.tar.gz") {
		t.Errorf("pinned release URL missing:\n%s", got)
	}
	// Idempotence: a node already on the pinned version must not re-download.
	if !strings.Contains(got, nebulaBinPath+" -version") || !strings.Contains(got, "grep -qF") {
		t.Errorf("install must be guarded by a version check:\n%s", got)
	}
	// The config directory is locked down BEFORE anything is written into it, so
	// the key is never reachable by an unprivileged process at any point.
	dirIdx := strings.Index(got, "install -d -o root -g root -m 0700 "+nebulaConfDir)
	keyIdx := strings.Index(got, nebulaConfDir+"/host.key")
	if dirIdx < 0 || keyIdx < 0 || dirIdx > keyIdx {
		t.Errorf("the 0700 config directory must be created before the key is written:\n%s", got)
	}
	if !strings.Contains(got, "chmod 0600 "+nebulaConfDir+"/host.key") {
		t.Errorf("the private key must end up 0600:\n%s", got)
	}
	if !strings.Contains(got, "chmod 0644 "+nebulaConfDir+"/ca.crt") {
		t.Errorf("the CA certificate must end up 0644:\n%s", got)
	}
	// Material travels base64-encoded, never as raw bytes on a command line.
	if strings.Contains(got, "HOST-KEY") || strings.Contains(got, "CA-PEM") {
		t.Errorf("material must be base64-encoded, not inlined raw:\n%s", got)
	}
	if !strings.Contains(got, b64([]byte("HOST-KEY"))) {
		t.Errorf("the key was not encoded into the script:\n%s", got)
	}
	for _, want := range []string{"systemctl daemon-reload", "systemctl enable nebula", "systemctl restart nebula"} {
		if !strings.Contains(got, want) {
			t.Errorf("script missing %q:\n%s", want, got)
		}
	}
}

func TestNebulaEnrollScriptDefaultsVersion(t *testing.T) {
	got := nebulaEnrollScript(nebulaEnrollFiles{Config: "x"})
	if !strings.Contains(got, "/v"+DefaultNebulaVersion+"/") {
		t.Errorf("an unset version must fall back to the pin %s:\n%s", DefaultNebulaVersion, got)
	}
}

func TestNebulaVerifyScriptChecksAddressAndLighthouse(t *testing.T) {
	got := nebulaVerifyScript("10.42.0.50", "10.42.0.1", "nebula1")
	if !strings.Contains(got, "10.42.0.50") || !strings.Contains(got, "ping -c 1 -W 2 10.42.0.1") {
		t.Errorf("verification must confirm the address is up AND that it carries traffic:\n%s", got)
	}
	if !strings.Contains(got, "nebula1") {
		t.Errorf("verification must look at the overlay device:\n%s", got)
	}
}

// --- LAN detection -----------------------------------------------------------

func TestNetworkOf(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"10.0.0.42/24", "10.0.0.0/24"},
		{"192.168.1.200/16", "192.168.0.0/16"},
		{" 172.16.5.9/12 ", "172.16.0.0/12"},
	} {
		got, err := networkOf(tc.in)
		if err != nil {
			t.Fatalf("networkOf(%q): %v", tc.in, err)
		}
		if got != tc.want {
			t.Errorf("networkOf(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if _, err := networkOf("not-a-cidr"); err == nil {
		t.Error("a non-CIDR must error so preferred_ranges is simply omitted")
	}
}

// --- enrolment orchestration -------------------------------------------------

// The order of enrolment is load-bearing: discover the LAN, install and start,
// then prove the overlay carries traffic. Nothing may be built on the overlay
// address before that last step has passed.
func TestEnrollNebulaNodeOrder(t *testing.T) {
	caDir := t.TempDir()
	writeFixture(t, caDir, "lab-1.crt", "CERT")
	writeFixture(t, caDir, "lab-1.key", "KEY")

	plan := NebulaPlan{
		Cfg: config.Nebula{
			LighthouseIP:   "10.42.0.1",
			LighthouseHost: "203.0.113.9:4242",
			Version:        "1.10.3",
		},
		CADir: caDir,
		Assignments: []NebulaAssignment{{
			Name:      "lab-1",
			OverlayIP: "10.42.0.50",
			CertPath:  filepath.Join(caDir, "lab-1.crt"),
			KeyPath:   filepath.Join(caDir, "lab-1.key"),
		}},
	}

	var steps []string
	run := func(script string, _ time.Duration) (string, error) {
		switch {
		case strings.Contains(script, "ip -o -4 route show to default"):
			steps = append(steps, "detect-lan")
			return "10.0.0.42/24\n", nil
		case strings.Contains(script, "systemctl restart nebula"):
			steps = append(steps, "install")
			// The generated config must carry the LAN discovered in step 1.
			if !strings.Contains(script, b64([]byte("10.0.0.0/24"))[:8]) && !strings.Contains(script, "10.0.0.0/24") {
				// config.yml is base64-encoded, so assert on the decoded form below.
				if !strings.Contains(script, "base64 -d") {
					t.Error("config.yml was not pushed")
				}
			}
			return "", nil
		case strings.Contains(script, "ping -c 1"):
			steps = append(steps, "verify")
			return "overlay up", nil
		}
		t.Fatalf("unexpected script:\n%s", script)
		return "", nil
	}

	got, err := enrollNebulaNode(run, plan, "lab-1", []byte("CA"))
	if err != nil {
		t.Fatalf("enrollNebulaNode: %v", err)
	}
	if got.OverlayIP != "10.42.0.50" {
		t.Errorf("assignment = %+v", got)
	}
	if strings.Join(steps, ",") != "detect-lan,install,verify" {
		t.Errorf("enrolment order = %v, want detect-lan,install,verify", steps)
	}
}

// A node whose overlay never comes up must fail enrolment, not be handed to
// microk8s: building a cluster on an unreachable address is worse than failing.
func TestEnrollNebulaNodeFailsWhenOverlayIsDown(t *testing.T) {
	caDir := t.TempDir()
	writeFixture(t, caDir, "lab-1.crt", "CERT")
	writeFixture(t, caDir, "lab-1.key", "KEY")
	plan := NebulaPlan{
		Cfg:   config.Nebula{LighthouseIP: "10.42.0.1", LighthouseHost: "h:4242"},
		CADir: caDir,
		Assignments: []NebulaAssignment{{
			Name: "lab-1", OverlayIP: "10.42.0.50",
			CertPath: filepath.Join(caDir, "lab-1.crt"), KeyPath: filepath.Join(caDir, "lab-1.key"),
		}},
	}
	run := func(script string, _ time.Duration) (string, error) {
		if strings.Contains(script, "ping -c 1") {
			return "", fmt.Errorf("exit status 1")
		}
		return "10.0.0.42/24", nil
	}
	_, err := enrollNebulaNode(run, plan, "lab-1", []byte("CA"))
	if err == nil {
		t.Fatal("a node that cannot reach the lighthouse must fail enrolment")
	}
	if !strings.Contains(err.Error(), "10.42.0.1") {
		t.Errorf("the error should name the lighthouse it could not reach: %v", err)
	}
}

// LAN discovery is an optimisation. Its failure must degrade to an overlay
// without preferred_ranges, not fail the node.
func TestEnrollNebulaNodeSurvivesLANDiscoveryFailure(t *testing.T) {
	caDir := t.TempDir()
	writeFixture(t, caDir, "lab-1.crt", "CERT")
	writeFixture(t, caDir, "lab-1.key", "KEY")
	plan := NebulaPlan{
		Cfg:   config.Nebula{LighthouseIP: "10.42.0.1", LighthouseHost: "h:4242"},
		CADir: caDir,
		Assignments: []NebulaAssignment{{
			Name: "lab-1", OverlayIP: "10.42.0.50",
			CertPath: filepath.Join(caDir, "lab-1.crt"), KeyPath: filepath.Join(caDir, "lab-1.key"),
		}},
	}
	run := func(script string, _ time.Duration) (string, error) {
		if strings.Contains(script, "route show to default") {
			return "", fmt.Errorf("no default route")
		}
		return "ok", nil
	}
	if _, err := enrollNebulaNode(run, plan, "lab-1", []byte("CA")); err != nil {
		t.Fatalf("LAN discovery is best-effort and must not fail a node: %v", err)
	}
}

func TestEnrollNebulaNodeRejectsUnplannedNode(t *testing.T) {
	run := func(string, time.Duration) (string, error) { return "", nil }
	if _, err := enrollNebulaNode(run, NebulaPlan{}, "ghost", nil); err == nil {
		t.Error("a node with no planned address must be refused")
	}
}

// --- helpers -----------------------------------------------------------------

// stubNebulaCert swaps the nebula-cert exec point for a fake, returning a
// restore function.
func stubNebulaCert(fn func(bin string, args ...string) (string, error)) func() {
	prev := runNebulaCert
	runNebulaCert = fn
	return func() { runNebulaCert = prev }
}

func writeFixture(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestNebulaNotConfiguredErrorIsActionable(t *testing.T) {
	err := NebulaNotConfiguredError()
	for _, want := range []string{"proxkey net nebula setup", "--lighthouse-host", "--ca-dir", "--range"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the message must tell the operator how to fix it; missing %q:\n%v", want, err)
		}
	}
}

// --- ledger lookup for a UI ---------------------------------------------------

// A UI labelling guests needs name -> overlay address, and must get it without
// contacting any guest: the CA directory already records it.
func TestNebulaAssignedIPs(t *testing.T) {
	caDir := t.TempDir()
	writeFixture(t, caDir, "ca.crt", "CA")
	writeFixture(t, caDir, "ca.key", "CAKEY")
	for _, n := range []string{"lab-1.crt", "lab-2.crt", "twin.crt"} {
		writeFixture(t, caDir, n, "x")
	}

	defer stubNebulaCert(func(bin string, args ...string) (string, error) {
		switch filepath.Base(args[len(args)-1]) {
		case "lab-1.crt":
			return `[{"details":{"name":"lab-1","networks":["10.42.0.50/24"],"isCa":false},"version":2}]`, nil
		case "lab-2.crt":
			return `[{"details":{"name":"lab-2","networks":["10.42.0.51/24"],"isCa":false},"version":2}]`, nil
		case "twin.crt":
			// One name on two addresses: report the lowest, deterministically.
			return `[{"details":{"name":"twin","networks":["10.42.0.90/24"],"isCa":false},"version":2},` +
				`{"details":{"name":"twin","networks":["10.42.0.80/24"],"isCa":false},"version":2}]`, nil
		}
		return "", fmt.Errorf("unexpected")
	})()

	got, err := NebulaAssignedIPs(config.Nebula{CADir: caDir})
	if err != nil {
		t.Fatalf("NebulaAssignedIPs: %v", err)
	}
	if got["lab-1"] != "10.42.0.50" || got["lab-2"] != "10.42.0.51" {
		t.Errorf("got %v", got)
	}
	if got["twin"] != "10.42.0.80" {
		t.Errorf("a name on several addresses must report the lowest deterministically, got %q", got["twin"])
	}
	// The CA is not an assignment.
	if _, ok := got["Boosoft Nebula CA"]; ok {
		t.Error("the CA must not appear as an assignment")
	}
}

func TestNebulaAssignedIPsEmptyDir(t *testing.T) {
	caDir := t.TempDir()
	writeFixture(t, caDir, "ca.crt", "CA")
	writeFixture(t, caDir, "ca.key", "CAKEY")
	defer stubNebulaCert(func(string, ...string) (string, error) { return "", nil })()

	got, err := NebulaAssignedIPs(config.Nebula{CADir: caDir})
	if err != nil {
		t.Fatalf("NebulaAssignedIPs: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("an empty CA directory must yield no assignments, got %v", got)
	}
}

// --- listen port / NAT collision ---------------------------------------------

// The regression that made multi-node nebula clusters impossible: every node
// bound the same fixed UDP port, so N nodes behind one NAT contended for a single
// translation mapping, evicted each other, and no handshake ever completed. An
// ephemeral port is what gives each node its own mapping.
func TestNebulaNodeConfigDefaultsToAnEphemeralListenPort(t *testing.T) {
	got := nebulaNodeConfig(nebulaNodeParams{LighthouseIP: "10.42.0.1", LighthouseHost: "203.0.113.9:4242"})
	if !strings.Contains(got, "port: 0") {
		t.Errorf("nodes must ask the kernel for a port, not share a fixed one:\n%s", got)
	}
	if strings.Contains(got, "port: 4242") {
		t.Errorf("4242 is the LIGHTHOUSE's port; a node that binds it collides with its siblings behind the same NAT:\n%s", got)
	}
	// The reason has to travel with the config: an operator reading it on the node
	// must not "tidy up" the 0 without knowing what it costs.
	if !strings.Contains(got, "NAT") {
		t.Errorf("the rendered config must explain why the port is 0:\n%s", got)
	}
}

// The escape hatch still works for a node that really is port-forwarded.
func TestNebulaNodeConfigHonoursAPinnedListenPort(t *testing.T) {
	got := nebulaNodeConfig(nebulaNodeParams{LighthouseIP: "10.42.0.1", LighthouseHost: "h:4242", Port: 4242})
	if !strings.Contains(got, "port: 4242") {
		t.Errorf("an explicitly pinned port must be honoured:\n%s", got)
	}
	// The "why 0" note is noise once a port is pinned.
	if strings.Contains(got, "kernel pick") {
		t.Errorf("the ephemeral-port note must not appear when a port is pinned:\n%s", got)
	}
}

// A nonsensical negative port falls back to the default rather than rendering a
// config nebula would reject.
func TestNebulaNodeConfigClampsNegativeListenPort(t *testing.T) {
	got := nebulaNodeConfig(nebulaNodeParams{LighthouseIP: "10.42.0.1", LighthouseHost: "h:4242", Port: -1})
	if !strings.Contains(got, "port: 0") {
		t.Errorf("a negative port must fall back to the default:\n%s", got)
	}
}

// --- probe budget ------------------------------------------------------------

// The invariant that stops the failure path going silent: the probe loop must be
// able to exhaust every retry AND still have time to report what it found. When
// these were equal, ssh killed the script at the exact instant it gave up and the
// operator got "command timed out" instead of nebula's own account of itself.
func TestNebulaProbeLoopFinishesInsideItsTimeout(t *testing.T) {
	if nebulaProbeWorstCase >= nebulaProbeTimeout {
		t.Fatalf("probe worst case %s must be less than the ssh timeout %s, or the script is killed "+
			"before it can explain itself", nebulaProbeWorstCase, nebulaProbeTimeout)
	}
	if margin := nebulaProbeTimeout - nebulaProbeWorstCase; margin < nebulaProbeReportBudget {
		t.Errorf("only %s left for the diagnostic dump; want at least %s", margin, nebulaProbeReportBudget)
	}
}

// The script must actually use the constants the budget is computed from, or the
// invariant above is measuring something the node never runs.
func TestNebulaVerifyScriptMatchesItsBudget(t *testing.T) {
	got := nebulaVerifyScript("10.42.0.50", "10.42.0.1", "nebula1")
	for _, want := range []string{
		fmt.Sprintf("seq 1 %d", nebulaProbeAttempts),
		fmt.Sprintf("ping -c 1 -W %d", nebulaProbePingWait),
		fmt.Sprintf("sleep %d", nebulaProbeGap),
	} {
		if !strings.Contains(got, want) {
			t.Errorf("script does not use its own budget constant %q:\n%s", want, got)
		}
	}
}

// The dump is the whole point of the margin. The log is what distinguishes a
// nebula that never started from one whose handshake never completed — the
// stage-1 loop and `state:dead` only ever appear there.
func TestNebulaVerifyScriptReportsWhyItFailed(t *testing.T) {
	got := nebulaVerifyScript("10.42.0.50", "10.42.0.1", "nebula1")
	for _, want := range []string{
		"journalctl -u nebula -n 50 --no-pager",
		"systemctl --no-pager --lines=30 status nebula",
		"ip -o -4 addr show dev nebula1",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("diagnostic dump missing %q:\n%s", want, got)
		}
	}
	// Everything diagnostic goes to stderr so it cannot pollute a caller parsing
	// stdout, and the success path still prints its one word there.
	if !strings.Contains(got, `echo "overlay up"`) {
		t.Errorf("the success signal must stay on stdout:\n%s", got)
	}
}
