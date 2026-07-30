package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/RavenOfTime/proxkey/internal/config"
	"github.com/RavenOfTime/proxkey/internal/proxmox"
)

// --- allocator ---------------------------------------------------------------

func taken(t *testing.T, pairs map[string]string) map[netip.Addr]string {
	t.Helper()
	out := map[netip.Addr]string{}
	for ip, who := range pairs {
		out[addr(t, ip)] = who
	}
	return out
}

func TestAllocateStaticIPPicksLowestFree(t *testing.T) {
	held := taken(t, map[string]string{
		"10.0.0.50": "db",
		"10.0.0.51": "web",
	})
	got, ok := allocateStaticIP(held, addr(t, "10.0.0.50"), addr(t, "10.0.0.99"))
	if !ok {
		t.Fatal("expected an allocation")
	}
	if got.String() != "10.0.0.52" {
		t.Errorf("got %s, want 10.0.0.52", got)
	}
}

func TestAllocateStaticIPExhaustion(t *testing.T) {
	held := taken(t, map[string]string{"10.0.0.50": "a", "10.0.0.51": "b"})
	if _, ok := allocateStaticIP(held, addr(t, "10.0.0.50"), addr(t, "10.0.0.51")); ok {
		t.Error("a full range must not allocate")
	}
}

// Allocating for several nodes in one pass must reserve as it goes, or two nodes
// would be handed the same address and the second would never boot.
func TestStaticBackendPlanIsCollisionFreeAndDeterministic(t *testing.T) {
	b := testStaticBackend(t, nil)
	if err := b.Plan([]string{"lab-1", "lab-2", "lab-3"}); err != nil {
		t.Fatalf("Plan: %v", err)
	}
	seen := map[string]bool{}
	for name, a := range b.assigned {
		if seen[a.String()] {
			t.Fatalf("%s was handed a duplicate address %s", name, a)
		}
		seen[a.String()] = true
	}
	if b.assigned["lab-1"].String() != "10.0.0.50" ||
		b.assigned["lab-2"].String() != "10.0.0.51" ||
		b.assigned["lab-3"].String() != "10.0.0.52" {
		t.Errorf("allocation is not the expected lowest-free order: %v", b.assigned)
	}
}

// --- ipconfig0 construction --------------------------------------------------

func TestIPConfigValue(t *testing.T) {
	if got := ipConfigValue(addr(t, "10.0.0.50"), 24, "10.0.0.1"); got != "ip=10.0.0.50/24,gw=10.0.0.1" {
		t.Errorf("ipConfigValue = %q", got)
	}
	// An empty gateway must be omitted rather than emitted blank, which the
	// Proxmox API rejects.
	if got := ipConfigValue(addr(t, "10.0.0.50"), 16, "  "); got != "ip=10.0.0.50/16" {
		t.Errorf("ipConfigValue with no gateway = %q", got)
	}
}

func TestStaticBackendSpawnNet(t *testing.T) {
	b := testStaticBackend(t, nil)
	b.cfg.Nameservers = []string{"10.0.0.1", " 1.1.1.1 "}
	if err := b.Plan([]string{"web"}); err != nil {
		t.Fatalf("Plan: %v", err)
	}
	sn, ok := b.SpawnNet("web")
	if !ok {
		t.Fatal("a static backend must supply cloud-init networking")
	}
	if sn.IPConfig != "ip=10.0.0.50/24,gw=10.0.0.1" {
		t.Errorf("IPConfig = %q", sn.IPConfig)
	}
	if sn.Nameserver != "10.0.0.1 1.1.1.1" {
		t.Errorf("Nameserver = %q (must be space-separated and trimmed)", sn.Nameserver)
	}
	// The address being known in advance is what lets Spawn skip discovery.
	if sn.KnownIP != "10.0.0.50" {
		t.Errorf("KnownIP = %q, want 10.0.0.50", sn.KnownIP)
	}
	if _, ok := b.SpawnNet("never-planned"); ok {
		t.Error("a node that was never planned has no networking")
	}
}

// A static address is the guest's own, so there is nothing to enrol.
func TestStaticBackendEnrollIsANoOp(t *testing.T) {
	b := testStaticBackend(t, nil)
	got, err := b.Enroll(func(string, time.Duration) (string, error) {
		t.Fatal("static addressing must not run anything on the guest")
		return "", nil
	}, "web")
	if err != nil || got != "" {
		t.Errorf("Enroll = %q, %v; want an empty no-op", got, err)
	}
	if b.Overlay() != nil {
		t.Error("static addressing adds no overlay, so microk8s must be left alone")
	}
}

// --- explicit --ip override --------------------------------------------------

func TestStaticBackendExplicitIP(t *testing.T) {
	b := testStaticBackend(t, nil)
	if err := b.withExplicitIP("10.0.0.200/24"); err != nil {
		t.Fatalf("withExplicitIP: %v", err)
	}
	if err := b.Plan([]string{"web"}); err != nil {
		t.Fatalf("Plan: %v", err)
	}
	sn, _ := b.SpawnNet("web")
	if sn.IPConfig != "ip=10.0.0.200/24,gw=10.0.0.1" || sn.KnownIP != "10.0.0.200" {
		t.Errorf("explicit address not honoured: %+v", sn)
	}
}

// A bare address takes the LAN's prefix length, so the common case does not
// require the operator to restate it.
func TestStaticBackendExplicitIPWithoutPrefix(t *testing.T) {
	b := testStaticBackend(t, nil)
	if err := b.withExplicitIP("10.0.0.201"); err != nil {
		t.Fatalf("withExplicitIP: %v", err)
	}
	if err := b.Plan([]string{"web"}); err != nil {
		t.Fatalf("Plan: %v", err)
	}
	sn, _ := b.SpawnNet("web")
	if sn.IPConfig != "ip=10.0.0.201/24,gw=10.0.0.1" {
		t.Errorf("IPConfig = %q, want the LAN's /24 applied", sn.IPConfig)
	}
}

// An address outside the range is allowed on purpose — the operator is
// overriding proxkey's bookkeeping — but one outside the LAN, or the gateway's
// own, is a mistake with consequences and must be refused.
func TestStaticBackendExplicitIPValidation(t *testing.T) {
	b := testStaticBackend(t, nil)
	if err := b.withExplicitIP("10.0.0.240"); err != nil {
		t.Errorf("an address outside the allocation range but inside the LAN is a deliberate override: %v", err)
	}
	for _, bad := range []string{"192.168.9.9", "10.0.0.1", "not-an-ip", "10.0.0.5/notanumber"} {
		b := testStaticBackend(t, nil)
		if err := b.withExplicitIP(bad); err == nil {
			t.Errorf("--ip %q must be rejected", bad)
		}
	}
	// An empty override simply means "allocate one".
	if err := testStaticBackend(t, nil).withExplicitIP(""); err != nil {
		t.Errorf("an empty --ip must be accepted as no override: %v", err)
	}
}

func TestStaticBackendExplicitIPRefusesMultipleGuests(t *testing.T) {
	b := testStaticBackend(t, nil)
	if err := b.withExplicitIP("10.0.0.200"); err != nil {
		t.Fatal(err)
	}
	if err := b.Plan([]string{"lab-1", "lab-2"}); err == nil {
		t.Error("one explicit address cannot serve two guests")
	}
}

// --- taken-address scan (Proxmox API) ----------------------------------------

// The scan reads every QEMU guest's cloud-init configuration. This is what makes
// the allocator correct for statically-addressed guests — and, as the docs say
// loudly, blind to DHCP leases.
func TestScanTakenIPsReadsGuestCloudInit(t *testing.T) {
	resources := []proxmox.Resource{
		{Type: "qemu", VMID: 101, Name: "db", Node: "pve1"},
		{Type: "qemu", VMID: 102, Name: "web", Node: "pve1"},
		{Type: "qemu", VMID: 103, Name: "dhcp-box", Node: "pve2"},
		{Type: "qemu", VMID: 104, Name: "broken", Node: "pve2"},
		{Type: "lxc", VMID: 200, Name: "ct", Node: "pve1"}, // not a VM: not scanned
	}
	configs := map[string]map[string]string{
		"/nodes/pve1/qemu/101/config": {"ipconfig0": "ip=10.0.0.50/24,gw=10.0.0.1"},
		"/nodes/pve1/qemu/102/config": {"ipconfig0": "ip=10.0.0.53/24,gw=10.0.0.1"},
		"/nodes/pve2/qemu/103/config": {"ipconfig0": "ip=dhcp"},
	}
	var lxcScanned bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/cluster/resources") {
			body, _ := json.Marshal(map[string]any{"data": resources})
			w.Write(body)
			return
		}
		if strings.Contains(r.URL.Path, "/lxc/") {
			lxcScanned = true
		}
		for suffix, cfg := range configs {
			if strings.HasSuffix(r.URL.Path, suffix) {
				body, _ := json.Marshal(map[string]any{"data": cfg})
				w.Write(body)
				return
			}
		}
		// vmid 104 fails: an unreadable guest must be skipped, not fatal.
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()

	b := testStaticBackend(t, proxmox.New(srv.URL, "root@pam!t", "secret", proxmox.Options{Insecure: true}))
	got, err := b.scanTakenIPs()
	if err != nil {
		t.Fatalf("scanTakenIPs: %v", err)
	}
	if lxcScanned {
		t.Error("containers have no ipconfigN and must not be fetched")
	}
	if len(got) != 2 {
		t.Fatalf("taken = %v, want the two static addresses only", got)
	}
	if got[addr(t, "10.0.0.50")] != "db" || got[addr(t, "10.0.0.53")] != "web" {
		t.Errorf("taken = %v; the holder's name must be recorded for the error message", got)
	}
	// A DHCP guest carries no address proxkey can see. This is the documented
	// blind spot, asserted so it stays deliberate.
	for a := range got {
		if a.String() == "10.0.0.103" {
			t.Error("a DHCP lease must not appear in the scan")
		}
	}

	// And the allocation that follows must skip what the scan found.
	if err := b.Plan([]string{"n1", "n2", "n3"}); err != nil {
		t.Fatalf("Plan: %v", err)
	}
	want := []string{"10.0.0.51", "10.0.0.52", "10.0.0.54"}
	for i, name := range []string{"n1", "n2", "n3"} {
		if b.assigned[name].String() != want[i] {
			t.Errorf("%s = %s, want %s (full: %v)", name, b.assigned[name], want[i], b.assigned)
		}
	}
}

func TestScanTakenIPsSurfacesAListingFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusForbidden)
	}))
	defer srv.Close()
	b := testStaticBackend(t, proxmox.New(srv.URL, "root@pam!t", "secret", proxmox.Options{Insecure: true}))
	if _, err := b.scanTakenIPs(); err == nil {
		t.Error("failing to list guests must be an error: allocating blind would collide")
	}
}

// The exhaustion message has to name the blind spot, because an overlapping DHCP
// pool is the way this feature gets used wrongly.
func TestStaticExhaustionMessageWarnsAboutDHCP(t *testing.T) {
	b := testStaticBackend(t, nil)
	b.start, b.end = addr(t, "10.0.0.50"), addr(t, "10.0.0.50")
	if err := b.Plan([]string{"a", "b"}); err == nil {
		t.Fatal("expected exhaustion")
	} else if !strings.Contains(err.Error(), "DHCP") {
		t.Errorf("the message must mention the DHCP blind spot: %v", err)
	}
}

func TestStaticIPsNotConfiguredErrorIsActionable(t *testing.T) {
	err := StaticIPsNotConfiguredError()
	for _, want := range []string{"proxkey net static setup", "--cidr", "--gateway", "--range", "OUTSIDE your DHCP pool"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the message must tell the operator how to fix it; missing %q:\n%v", want, err)
		}
	}
}

// --- helpers -----------------------------------------------------------------

// testStaticBackend builds a backend against a fixed LAN, optionally with a
// client (nil when the test never scans).
func testStaticBackend(t *testing.T, client *proxmox.Client) *staticBackend {
	t.Helper()
	sc := config.StaticIPs{
		CIDR:       "10.0.0.0/24",
		Gateway:    "10.0.0.1",
		RangeStart: "10.0.0.50",
		RangeEnd:   "10.0.0.99",
	}
	prefix, err := sc.Prefix()
	if err != nil {
		t.Fatal(err)
	}
	start, end, err := sc.Range()
	if err != nil {
		t.Fatal(err)
	}
	b := &staticBackend{
		cfg: sc, client: client, prefix: prefix,
		start: start, end: end, assigned: map[string]netip.Addr{},
	}
	if client == nil {
		// Without a client the scan cannot run, so give Plan an empty inventory by
		// pointing it at a server that reports no guests.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"data":[]}`)
		}))
		t.Cleanup(srv.Close)
		b.client = proxmox.New(srv.URL, "root@pam!t", "secret", proxmox.Options{Insecure: true})
	}
	return b
}
