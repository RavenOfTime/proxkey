package app

import (
	"strings"
	"testing"
)

// The MTU handed to pods has to leave room for Calico's VXLAN header inside the
// overlay. Getting this wrong does not fail loudly — small requests succeed and
// bulk transfers hang — so the arithmetic is asserted rather than trusted.
func TestNebulaCNIMTUFitsInsideTheOverlay(t *testing.T) {
	if nebulaCNIMTU+calicoVXLANOverhead != nebulaTunMTU {
		t.Errorf("a pod packet (%d) plus VXLAN overhead (%d) must exactly fill the overlay MTU (%d), got %d",
			nebulaCNIMTU, calicoVXLANOverhead, nebulaTunMTU, nebulaCNIMTU+calicoVXLANOverhead)
	}
	// microk8s ships Calico in VXLAN mode, not IP-in-IP, so the overhead is 50.
	if calicoVXLANOverhead != 50 {
		t.Errorf("calicoVXLANOverhead = %d, want 50 (IPv4 VXLAN)", calicoVXLANOverhead)
	}
	if nebulaCNIMTU != 1250 {
		t.Errorf("nebulaCNIMTU = %d, want 1250 (1300 - 50)", nebulaCNIMTU)
	}
}

func TestMicrok8sLaunchConfig(t *testing.T) {
	got := microk8sLaunchConfig("10.42.0.50", 1250)

	for _, want := range []string{
		"version: 0.1.0",
		// The API server certificate must cover the overlay address. This is not
		// redundant with microk8s's own IP collection: --advertise-address below
		// switches off the periodic re-issue that would otherwise add it.
		"extraSANs:\n  - 10.42.0.50",
		// What the `kubernetes` service Endpoints publish.
		"extraKubeAPIServerArgs:\n  --advertise-address: 10.42.0.50",
		// Becomes the node's InternalIP, and is what joining nodes inherit.
		"extraKubeletArgs:\n  --node-ip: 10.42.0.50",
		// Set before the CNI manifest is generated — the only moment it can be
		// set rather than patched afterwards.
		`extraCNIEnv:` + "\n" + `  CALICO_VETH_MTU: "1250"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("launch config missing:\n%s\n--- got ---\n%s", want, got)
		}
	}
	// The MTU is a string in the schema; an unquoted integer would not unmarshal.
	if strings.Contains(got, "CALICO_VETH_MTU: 1250") {
		t.Errorf("CALICO_VETH_MTU must be quoted:\n%s", got)
	}
}

// The launch configuration is only ever read by the snap's install hook. Writing
// it after microk8s exists produces a file that does nothing, and a node that
// silently forms the cluster on its DHCP lease — so the script refuses instead.
func TestMicrok8sLaunchConfigScriptRefusesAfterInstall(t *testing.T) {
	got := microk8sLaunchConfigScript("version: 0.1.0\n")
	if !strings.Contains(got, "snap list microk8s") || !strings.Contains(got, "exit 1") {
		t.Errorf("the script must refuse to run once microk8s is installed:\n%s", got)
	}
	if !strings.Contains(got, microk8sLaunchConfigPath) {
		t.Errorf("the script must write %s:\n%s", microk8sLaunchConfigPath, got)
	}
	// Content travels base64-encoded, like every other file proxkey pushes.
	if !strings.Contains(got, b64([]byte("version: 0.1.0\n"))) {
		t.Errorf("the launch config was not encoded into the script:\n%s", got)
	}
	// The guard has to come before the write, or it guards nothing.
	if strings.Index(got, "snap list microk8s") > strings.Index(got, "base64 -d") {
		t.Errorf("the install check must precede the write:\n%s", got)
	}
}

func TestCalicoPinScript(t *testing.T) {
	got := calicoPinScript("nebula1")

	// An explicit interface match, not the can-reach form microk8s would
	// otherwise substitute: deterministic, and it fails loudly rather than
	// resolving to whatever the routing table said at the time.
	if !strings.Contains(got, `value: "interface=nebula1"`) {
		t.Errorf("Calico must be pinned to the overlay device:\n%s", got)
	}
	if !strings.Contains(got, calicoDefaultAutodetect) {
		t.Errorf("the script must replace microk8s's shipped %q:\n%s", calicoDefaultAutodetect, got)
	}
	if !strings.Contains(got, microk8sCNIManifest) {
		t.Errorf("the script must edit %s:\n%s", microk8sCNIManifest, got)
	}
	// Idempotent: a second run must not re-apply or restart anything.
	if !strings.Contains(got, "grep -qF") {
		t.Errorf("the pin must be guarded so a re-run is a no-op:\n%s", got)
	}
	for _, want := range []string{"kubectl apply -f", "rollout restart daemonset calico-node"} {
		if !strings.Contains(got, want) {
			t.Errorf("script missing %q:\n%s", want, got)
		}
	}
}

// checkNodesOnOverlay is the end-to-end assertion that the feature worked, so
// its parsing is tested against the shape kubectl actually prints.
func TestCheckNodesOnOverlayParsing(t *testing.T) {
	nodes := []K8sNode{
		{Name: "lab-1", OverlayIP: "10.42.0.50"},
		{Name: "lab-2", OverlayIP: "10.42.0.51"},
		{Name: "lab-3", OverlayIP: "10.42.0.52"},
	}
	// One node slipped back onto its DHCP lease — precisely the failure this
	// whole feature exists to prevent.
	out := "lab-1=10.42.0.50\nlab-2=10.0.0.71\nlab-3=10.42.0.52\n"

	got := offOverlayNodes(out, nodes)
	if len(got) != 1 || got[0] != "lab-2=10.0.0.71" {
		t.Errorf("offOverlayNodes = %v, want [lab-2=10.0.0.71]", got)
	}

	allGood := "lab-1=10.42.0.50\nlab-2=10.42.0.51\nlab-3=10.42.0.52\n"
	if got := offOverlayNodes(allGood, nodes); len(got) != 0 {
		t.Errorf("a fully-bound cluster must report nothing, got %v", got)
	}
	// Blank and malformed lines must not be mistaken for a node off the overlay.
	if got := offOverlayNodes("\n\nlab-1=10.42.0.50\ngarbage\n", nodes); len(got) != 0 {
		t.Errorf("noise must be ignored, got %v", got)
	}
}
