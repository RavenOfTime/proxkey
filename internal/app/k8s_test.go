package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/RavenOfTime/proxkey/internal/config"
	"github.com/RavenOfTime/proxkey/internal/proxmox"
)

func TestParseJoinCommandRewritesHost(t *testing.T) {
	// add-node prints one join line per interface; the token/fingerprint are the
	// same, only the host differs. We keep the suffix, substitute the reachable IP.
	out := `Join node to cluster with:

microk8s join 10.0.0.2:25000/aaaabbbbccccddddeeeeffff00001111/ffffeeeetokenfp00

Use the '--worker' flag to join a node as a worker not running the control plane.
`
	join, err := parseJoinCommand(out, "10.0.0.20")
	if err != nil {
		t.Fatalf("parseJoinCommand: %v", err)
	}
	want := "10.0.0.20:25000/aaaabbbbccccddddeeeeffff00001111/ffffeeeetokenfp00"
	if join != want {
		t.Errorf("join = %q, want %q", join, want)
	}
}

func TestParseJoinCommandDefaultsPortWhenAbsent(t *testing.T) {
	out := "microk8s join 10.0.0.5/tokenpart/fingerprintpart"
	join, err := parseJoinCommand(out, "1.2.3.4")
	if err != nil {
		t.Fatalf("parseJoinCommand: %v", err)
	}
	// No port in the source: fall back to the microk8s cluster-agent port.
	if want := "1.2.3.4:25000/tokenpart/fingerprintpart"; join != want {
		t.Errorf("join = %q, want %q", join, want)
	}
}

func TestParseJoinCommandErrors(t *testing.T) {
	if _, err := parseJoinCommand("nothing useful here", "1.2.3.4"); err == nil {
		t.Error("expected an error when no join line is present")
	}
}

func TestRewriteKubeconfigServer(t *testing.T) {
	kc := `apiVersion: v1
clusters:
- cluster:
    certificate-authority-data: QQ==
    server: https://10.9.9.9:16443
  name: microk8s-cluster
`
	got := rewriteKubeconfigServer(kc, "10.0.0.20")
	if !strings.Contains(got, "server: https://10.0.0.20:16443") {
		t.Errorf("server not rewritten:\n%s", got)
	}
	if strings.Contains(got, "10.9.9.9") {
		t.Errorf("old server IP still present:\n%s", got)
	}
	// The CA data must be untouched — only the server host changes.
	if !strings.Contains(got, "certificate-authority-data: QQ==") {
		t.Errorf("CA data was mangled:\n%s", got)
	}
}

func TestRewriteKubeconfigServerPreservesWhenNoPort(t *testing.T) {
	got := rewriteKubeconfigServer("server: https://myhost", "1.2.3.4")
	if got != "server: https://1.2.3.4" {
		t.Errorf("got %q", got)
	}
}

func TestValidateK8sMem(t *testing.T) {
	if _, err := ValidateK8sMem(512); err == nil {
		t.Error("512 MB is below the floor and must be refused")
	}
	if w, err := ValidateK8sMem(1536); err != nil || w == "" {
		t.Errorf("1536 MB should warn but proceed, got warn=%q err=%v", w, err)
	}
	if w, err := ValidateK8sMem(4096); err != nil || w != "" {
		t.Errorf("4096 MB should be clean, got warn=%q err=%v", w, err)
	}
	if w, err := ValidateK8sMem(0); err != nil || w != "" {
		t.Errorf("0 (default sentinel) must be accepted silently, got warn=%q err=%v", w, err)
	}
}

func TestValidateClusterName(t *testing.T) {
	for _, ok := range []string{"lab", "k8s-1", "my-cluster2"} {
		if err := ValidateClusterName(ok); err != nil {
			t.Errorf("%q should be valid: %v", ok, err)
		}
	}
	// Dots and uppercase break the dot-delimited kubectl config paths / DNS labels.
	for _, bad := range []string{"", "-lead", "My.Cluster", "has space", "UPPER"} {
		if err := ValidateClusterName(bad); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

func TestK8sNodeAndContextNames(t *testing.T) {
	if got := K8sNodeName("lab", 2); got != "lab-2" {
		t.Errorf("K8sNodeName = %q, want lab-2", got)
	}
	if got := K8sContextName("lab"); got != "proxkey-lab" {
		t.Errorf("K8sContextName = %q, want proxkey-lab", got)
	}
}

func TestClusterVMsFiltersAndSorts(t *testing.T) {
	resources := []proxmox.Resource{
		{Type: "qemu", VMID: 103, Name: "lab-3", Node: "pve1"},
		{Type: "qemu", VMID: 101, Name: "lab-1", Node: "pve1"},
		{Type: "qemu", VMID: 200, Name: "web-1", Node: "pve1"}, // different cluster
		{Type: "qemu", VMID: 102, Name: "lab-2", Node: "pve1"},
		{Type: "lxc", VMID: 300, Name: "lab-4", Node: "pve1"},      // not a VM
		{Type: "qemu", VMID: 400, Name: "lab-extra", Node: "pve1"}, // no numeric suffix
	}
	vms := clusterVMs(resources, "lab")
	if len(vms) != 3 {
		t.Fatalf("got %d VMs, want 3 (lab-1..3)", len(vms))
	}
	if vms[0].Name != "lab-1" || vms[1].Name != "lab-2" || vms[2].Name != "lab-3" {
		t.Errorf("VMs not sorted by index: %v", []string{vms[0].Name, vms[1].Name, vms[2].Name})
	}
}

func TestGroupClusterVMs(t *testing.T) {
	resources := []proxmox.Resource{
		{Type: "qemu", VMID: 101, Name: "lab-1"},
		{Type: "qemu", VMID: 102, Name: "lab-2"},
		{Type: "qemu", VMID: 201, Name: "web-1"},
		{Type: "qemu", VMID: 300, Name: "standalone"}, // no -N suffix, not grouped
	}
	groups := groupClusterVMs(resources)
	if len(groups["lab"]) != 2 {
		t.Errorf("lab group = %d, want 2", len(groups["lab"]))
	}
	if len(groups["web"]) != 1 {
		t.Errorf("web group = %d, want 1", len(groups["web"]))
	}
	if _, ok := groups["standalone"]; ok {
		t.Error("a VM with no -N suffix must not form a cluster group")
	}
}

func TestDedupeStrings(t *testing.T) {
	got := dedupeStrings([]string{"dns", "hostpath-storage", "dns", " ", "ingress"})
	want := []string{"dns", "hostpath-storage", "ingress"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("dedupeStrings = %v, want %v", got, want)
	}
}

// --- overlay binding ----------------------------------------------------------

// The cluster address is the overlay address whenever there is one. Every
// cluster-internal reference goes through this one method, so this test is what
// stops a DHCP lease leaking into a join record or a certificate SAN.
func TestK8sNodeClusterAddrPrefersOverlay(t *testing.T) {
	dhcpOnly := K8sNode{Host: "10.0.0.42"}
	if got := dhcpOnly.clusterAddr(); got != "10.0.0.42" {
		t.Errorf("without an overlay the DHCP lease is the cluster address, got %q", got)
	}
	onOverlay := K8sNode{Host: "10.0.0.42", OverlayIP: "10.42.0.50"}
	if got := onOverlay.clusterAddr(); got != "10.42.0.50" {
		t.Errorf("with an overlay the stable address must win, got %q", got)
	}
}

// add-node prints join lines for the seed's own interfaces — which, on an
// enrolled node, include both the overlay address and the DHCP lease. The
// rewrite must produce the overlay one regardless of which line was matched.
func TestParseJoinCommandRewritesToOverlay(t *testing.T) {
	out := `Join node to cluster with:

microk8s join 10.0.0.42:25000/aaaabbbbccccddddeeeeffff00001111/fp00
microk8s join 10.42.0.50:25000/aaaabbbbccccddddeeeeffff00001111/fp00
`
	join, err := parseJoinCommand(out, "10.42.0.50")
	if err != nil {
		t.Fatalf("parseJoinCommand: %v", err)
	}
	want := "10.42.0.50:25000/aaaabbbbccccddddeeeeffff00001111/fp00"
	if join != want {
		t.Errorf("join = %q, want %q", join, want)
	}
	if strings.Contains(join, "10.0.0.42") {
		t.Errorf("the DHCP lease must not survive into the join record: %q", join)
	}
}

func TestReachableFromHereRejectsEmptyHost(t *testing.T) {
	// No overlay address means no overlay reachability; it must not attempt a dial.
	if reachableFromHere("", "16443") {
		t.Error("an empty host is never reachable")
	}
}

// --- ssh master warm-up ------------------------------------------------------

// warmupTestEnv wires the warm-up pass to stand-ins: a reachability probe that
// answers from a set, a master attempt driven by a callback, and the retry
// seams that stop the 10s approval gaps from being real.
func warmupTestEnv(t *testing.T, reachable map[string]bool, attempt func(user, host string) error) (order *[]string) {
	t.Helper()
	muxTestEnv(t)
	withRetryTestSeams(t)

	prevProbe := warmupProbe
	warmupProbe = func(host string) bool { return reachable[host] }
	t.Cleanup(func() { warmupProbe = prevProbe })

	var seen []string
	stubMasterAttempt(t, func(_ context.Context, _ config.Endpoint, user, host string, _ bool) error {
		seen = append(seen, user+"@"+host)
		return attempt(user, host)
	})
	return &seen
}

func warmupNodes(hosts ...string) ([]K8sNode, []string) {
	nodes := make([]K8sNode, len(hosts))
	users := make([]string, len(hosts))
	for i, h := range hosts {
		nodes[i] = K8sNode{Name: fmt.Sprintf("lab-%d", i+1), Host: h}
		users[i] = "ubuntu"
	}
	return nodes, users
}

// The whole point of the pass: the PVE node then every guest, in node order, one
// after another — so the operator gets a predictable queue of prompts rather
// than a burst scattered through the build.
func TestWarmNodeMastersAuthenticatesInNodeOrder(t *testing.T) {
	reachable := map[string]bool{"10.0.0.11": true, "10.0.0.12": true, "10.0.0.13": true}
	order := warmupTestEnv(t, reachable, func(string, string) error { return nil })
	nodes, users := warmupNodes("10.0.0.11", "10.0.0.12", "10.0.0.13")

	var msgs []string
	if err := warmNodeMasters(context.Background(), muxTestEP, "10.0.0.1", nodes, users,
		func(s string) { msgs = append(msgs, s) },
		func(n, s string) { msgs = append(msgs, n+": "+s) }); err != nil {
		t.Fatalf("warmNodeMasters: %v", err)
	}

	want := []string{"root@10.0.0.1", "ubuntu@10.0.0.11", "ubuntu@10.0.0.12", "ubuntu@10.0.0.13"}
	if got := strings.Join(*order, ","); got != strings.Join(want, ",") {
		t.Errorf("authentication order = %s, want %s", got, strings.Join(want, ","))
	}
	if len(msgs) == 0 || !strings.Contains(msgs[0], "approve") {
		t.Errorf("the pass must announce what the operator is about to be asked for, got %v", msgs)
	}
}

// A key the operator never approves is worth stopping for: every later stage
// would fail the same way, slower and less clearly.
func TestWarmNodeMastersFailsFastOnUnapprovedKey(t *testing.T) {
	reachable := map[string]bool{"10.0.0.11": true, "10.0.0.12": true}
	order := warmupTestEnv(t, reachable, func(_, host string) error {
		if host == "10.0.0.11" {
			return errors.New("exit status 255: agent refused operation")
		}
		return nil
	})
	nodes, users := warmupNodes("10.0.0.11", "10.0.0.12")

	err := warmNodeMasters(context.Background(), muxTestEP, "", nodes, users, func(string) {}, func(string, string) {})
	if err == nil {
		t.Fatal("an unapproved key must stop the build")
	}
	if !errors.Is(err, errAgentApproval) {
		t.Errorf("the failure must be identifiable as an approval failure, got %v", err)
	}
	if !strings.Contains(err.Error(), "lab-1") || !strings.Contains(err.Error(), "10.0.0.11") {
		t.Errorf("the error must name the node and address, got %v", err)
	}
	// It stopped rather than carrying on to node 2, and it used all its attempts.
	for _, got := range *order {
		if got == "ubuntu@10.0.0.12" {
			t.Error("the pass must not continue past a node whose key was never approved")
		}
	}
	if n := len(*order); n != sshAgentRetryAttempts {
		t.Errorf("attempts = %d, want %d (the approval retry must apply here too)", n, sshAgentRetryAttempts)
	}
}

// Anything that is NOT an approval problem belongs to the stage that needs the
// connection, which reports it far better than a pre-flight step can. Warm-up
// must never be the thing that fails a build for a reason the real stage would
// have handled.
func TestWarmNodeMastersToleratesNonApprovalFailures(t *testing.T) {
	reachable := map[string]bool{"10.0.0.11": true, "10.0.0.12": true}
	order := warmupTestEnv(t, reachable, func(_, host string) error {
		if host == "10.0.0.11" {
			return errors.New("exit status 255: Host key verification failed.")
		}
		return nil
	})
	nodes, users := warmupNodes("10.0.0.11", "10.0.0.12")

	if err := warmNodeMasters(context.Background(), muxTestEP, "", nodes, users, func(string) {}, func(string, string) {}); err != nil {
		t.Fatalf("a host-key problem must be left to the stage that needs the node, got %v", err)
	}
	if got := strings.Join(*order, ","); got != "ubuntu@10.0.0.11,ubuntu@10.0.0.12" {
		t.Errorf("the pass must carry on to the next node, got %s", got)
	}
}

// A guest whose sshd has not come up is skipped rather than attempted: a master
// against a closed port reads as a login grace timeout and would fire a burst of
// "approve the prompt" nudges for a prompt that never appeared.
func TestWarmNodeMastersSkipsHostsNotAnsweringYet(t *testing.T) {
	reachable := map[string]bool{"10.0.0.11": false, "10.0.0.12": true}
	order := warmupTestEnv(t, reachable, func(string, string) error { return nil })
	nodes, users := warmupNodes("10.0.0.11", "10.0.0.12")

	var notes []string
	if err := warmNodeMasters(context.Background(), muxTestEP, "", nodes, users,
		func(string) {}, func(n, s string) { notes = append(notes, n+": "+s) }); err != nil {
		t.Fatalf("warmNodeMasters: %v", err)
	}
	if got := strings.Join(*order, ","); got != "ubuntu@10.0.0.12" {
		t.Errorf("only the answering host may be contacted, got %s", got)
	}
	if !strings.Contains(strings.Join(notes, "\n"), "later") {
		t.Errorf("a skipped node must say its approval is still to come, got %v", notes)
	}
}

// A node whose spawn produced no address (a warning, not a failure) has nothing
// to authenticate to and must not be dialled.
func TestWarmNodeMastersSkipsNodesWithoutAnAddress(t *testing.T) {
	order := warmupTestEnv(t, map[string]bool{"10.0.0.12": true}, func(string, string) error { return nil })
	nodes, users := warmupNodes("", "10.0.0.12")

	if err := warmNodeMasters(context.Background(), muxTestEP, "", nodes, users, func(string) {}, func(string, string) {}); err != nil {
		t.Fatalf("warmNodeMasters: %v", err)
	}
	if got := strings.Join(*order, ","); got != "ubuntu@10.0.0.12" {
		t.Errorf("a node with no address must be skipped, got %s", got)
	}
}

// With multiplexing off there is no master to warm, and the pass must not
// announce a queue of prompts that is not coming.
func TestWarmNodeMastersIsANoopWithoutMultiplexing(t *testing.T) {
	order := warmupTestEnv(t, map[string]bool{"10.0.0.11": true}, func(string, string) error { return nil })
	t.Setenv(noMuxEnv, "1")
	nodes, users := warmupNodes("10.0.0.11")

	var msgs []string
	if err := warmNodeMasters(context.Background(), muxTestEP, "10.0.0.1", nodes, users,
		func(s string) { msgs = append(msgs, s) }, func(string, string) {}); err != nil {
		t.Fatalf("warmNodeMasters: %v", err)
	}
	if len(*order) != 0 {
		t.Errorf("nothing may be contacted when multiplexing is unavailable, got %v", *order)
	}
	if len(msgs) != 0 {
		t.Errorf("no prompt queue may be announced, got %v", msgs)
	}
}

// A PVE node that cannot be warmed is not fatal — the template was already built
// over that connection, and the guests are what this pass is really for.
func TestWarmNodeMastersToleratesPVENodeFailure(t *testing.T) {
	order := warmupTestEnv(t, map[string]bool{"10.0.0.11": true}, func(user, _ string) error {
		if user == "root" {
			return errors.New("exit status 255: agent refused operation")
		}
		return nil
	})
	nodes, users := warmupNodes("10.0.0.11")

	if err := warmNodeMasters(context.Background(), muxTestEP, "10.0.0.1", nodes, users, func(string) {}, func(string, string) {}); err != nil {
		t.Fatalf("a PVE node warm-up failure must not fail the build, got %v", err)
	}
	if got := *order; len(got) == 0 || got[len(got)-1] != "ubuntu@10.0.0.11" {
		t.Errorf("the guests must still be warmed, got %v", got)
	}
}

// A cancelled build stops the queue rather than working through prompts nobody
// is waiting on.
func TestWarmNodeMastersStopsOnCancellation(t *testing.T) {
	reachable := map[string]bool{"10.0.0.11": true, "10.0.0.12": true}
	order := warmupTestEnv(t, reachable, func(string, string) error { return nil })
	nodes, users := warmupNodes("10.0.0.11", "10.0.0.12")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := warmNodeMasters(ctx, muxTestEP, "", nodes, users, func(string) {}, func(string, string) {}); !errors.Is(err, context.Canceled) {
		t.Errorf("want context.Canceled, got %v", err)
	}
	if len(*order) != 0 {
		t.Errorf("a cancelled build must not authenticate anywhere, got %v", *order)
	}
}
