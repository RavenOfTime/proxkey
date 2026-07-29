package app

import (
	"strings"
	"testing"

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
