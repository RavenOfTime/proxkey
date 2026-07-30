package app

import (
	"fmt"
	"strings"
	"time"

	"github.com/RavenOfTime/proxkey/internal/config"
)

// Binding microk8s to the overlay.
//
// microk8s decides a node's identity from the machine's addresses at very
// specific moments, and most of those moments happen exactly once. Getting this
// right is a matter of doing three things at the right time rather than doing
// many things:
//
//  1. Before `snap install`, drop a launch configuration at /etc/microk8s.yaml.
//     The snap's install hook reads it before it generates any certificate or
//     renders the CNI manifest, so the API server certificate carries the
//     overlay address from the first second of its existence, the API server
//     advertises the overlay address, the kubelet reports it as the node's
//     InternalIP, and Calico's MTU already fits inside the tunnel.
//
//  2. Before the first join, pin Calico's address autodetection to the overlay
//     interface. Left alone it picks "the first valid address on the first
//     interface", which on these guests is the DHCP lease.
//
//  3. Join over the seed's OVERLAY address. This is the step with no second
//     chance. The cluster agent takes the joining node's source address as that
//     node's identity — its dqlite peer address and its kubelet node IP — and
//     rebinds the seed's own dqlite address to the address the joiner dialled.
//     That rebind only ever happens on the first join of a fresh cluster, so a
//     cluster that forms over DHCP addresses records them permanently and has to
//     be destroyed to fix.
//
// References: microk8s snap/hooks/install (launch config is read before
// produce_certs and generate-cni.sh), microk8s-resources/actions/common/utils.sh
// (render_csr_conf, produce_certs), microk8s-cluster-agent pkg/api/v2/join.go
// and pkg/snap/util/dqlite.go (MaybeUpdateDqliteBindAddress), and
// https://canonical.com/microk8s/docs/ref-launch-config.

const (
	// calicoVXLANOverhead is what Calico's IPv4 VXLAN encapsulation adds to every
	// pod packet. microk8s ships Calico in VXLAN mode (calico_backend: "vxlan",
	// CALICO_IPV4POOL_VXLAN: Always), not IP-in-IP, so the figure is 50 rather
	// than 20. See https://docs.tigera.io/calico/latest/networking/configuring/mtu.
	calicoVXLANOverhead = 50

	// microk8sLaunchConfigPath is the well-known path the snap's install hook
	// reads before it initialises anything.
	microk8sLaunchConfigPath = "/etc/microk8s.yaml"

	// microk8sCNIManifest is the rendered Calico manifest on a node.
	microk8sCNIManifest = "/var/snap/microk8s/current/args/cni-network/cni.yaml"

	// calicoDefaultAutodetect is the value microk8s ships, which resolves to the
	// first address on the first interface — the DHCP lease on these guests.
	calicoDefaultAutodetect = `value: "first-found"`

	// microk8sOverlayTimeout bounds the launch-config write and the Calico pin.
	microk8sOverlayTimeout = 3 * time.Minute
)

// microk8sLaunchConfig renders the /etc/microk8s.yaml that binds a node to its
// overlay address before microk8s has generated a single file.
//
// Every key here exists because something reads the machine's addresses later
// and would otherwise read the wrong one:
//
//   - extraSANs puts the overlay address in the API server certificate. It is
//     not optional even though microk8s normally adds every host address
//     automatically, because --advertise-address (below) switches off the
//     periodic certificate re-issue that would have done it.
//   - extraKubeAPIServerArgs pins --advertise-address, which is what the
//     `kubernetes` service Endpoints publish. Left unset, the API server
//     advertises the default interface, i.e. the DHCP lease.
//   - extraKubeletArgs pins --node-ip, which becomes the node's InternalIP.
//     Setting it on the SEED is what makes it propagate: a joining node inherits
//     the seed's kubelet arguments and has --node-ip rewritten to its own
//     address as observed by the seed, so every node ends up correct from one
//     setting.
//   - extraCNIEnv sets Calico's MTU before the manifest is generated, which is
//     the only moment it can be set rather than patched.
func microk8sLaunchConfig(overlayIP string, cniMTU int) string {
	var b strings.Builder
	b.WriteString("# Managed by proxkey: binds this node to its nebula overlay address.\n")
	b.WriteString("# Written before `snap install microk8s` so microk8s never sees the\n")
	b.WriteString("# DHCP lease as this machine's identity.\n")
	b.WriteString("version: 0.1.0\n")
	b.WriteString("extraSANs:\n")
	fmt.Fprintf(&b, "  - %s\n", overlayIP)
	b.WriteString("extraKubeAPIServerArgs:\n")
	fmt.Fprintf(&b, "  --advertise-address: %s\n", overlayIP)
	b.WriteString("extraKubeletArgs:\n")
	fmt.Fprintf(&b, "  --node-ip: %s\n", overlayIP)
	b.WriteString("extraCNIEnv:\n")
	fmt.Fprintf(&b, "  CALICO_VETH_MTU: %q\n", fmt.Sprintf("%d", cniMTU))
	return b.String()
}

// microk8sLaunchConfigScript writes the launch configuration onto a node.
//
// It refuses to run once microk8s is installed, rather than writing a file that
// would silently do nothing: the install hook is the only reader, so a launch
// configuration that arrives late is not a partial success, it is a node that
// will quietly form the cluster on its DHCP lease.
func microk8sLaunchConfigScript(content string) string {
	return fmt.Sprintf(`set -e
if snap list microk8s >/dev/null 2>&1; then
  echo "microk8s is already installed on this node, so the launch configuration at %[2]s would never be read" >&2
  exit 1
fi
printf '%%s' %[1]q | base64 -d | sudo tee %[2]s >/dev/null
sudo chown root:root %[2]s && sudo chmod 0644 %[2]s
`, b64([]byte(content)), microk8sLaunchConfigPath)
}

// prepareMicrok8sForOverlay writes the launch configuration to a node. It must
// run after the node is on the overlay and before microk8s is installed.
func prepareMicrok8sForOverlay(ep config.Endpoint, user, host, overlayIP string, cniMTU int) error {
	script := microk8sLaunchConfigScript(microk8sLaunchConfig(overlayIP, cniMTU))
	if _, err := guestRunTimeout(ep, user, host, script, microk8sOverlayTimeout); err != nil {
		return err
	}
	return nil
}

// calicoPinScript points Calico's address autodetection at the overlay device.
//
// microk8s ships "first-found", which on these guests means the DHCP NIC, and
// that address becomes the node's VXLAN tunnel endpoint — so a lease change
// breaks pod networking even after everything else has been pinned. An explicit
// interface match is preferred over the can-reach form microk8s would otherwise
// substitute at join time, because it is deterministic and fails loudly (Calico
// will not start) rather than resolving to whatever the routing table happened
// to say.
//
// This runs on the seed only, before any join: IP_AUTODETECTION_METHOD is a
// DaemonSet-wide environment variable, and every node names its tun device
// identically. Doing it first also means microk8s's own patcher finds nothing to
// replace and leaves this value alone.
func calicoPinScript(tunDev string) string {
	return fmt.Sprintf(`set -e
CNI=%[2]s
if [ ! -f "$CNI" ]; then
  echo "the Calico manifest $CNI does not exist yet" >&2
  exit 1
fi
if grep -qF %[3]q "$CNI"; then
  sudo sed -i 's|%[3]s|value: "interface=%[1]s"|' "$CNI"
  sudo microk8s kubectl apply -f "$CNI"
  sudo microk8s kubectl -n kube-system rollout restart daemonset calico-node
  echo "pinned Calico to %[1]s"
else
  echo "Calico address autodetection is already pinned; leaving it alone"
fi
`, tunDev, microk8sCNIManifest, calicoDefaultAutodetect)
}

// pinCalicoToOverlay runs the Calico pin on the seed node.
func pinCalicoToOverlay(ep config.Endpoint, user, host, tunDev string) error {
	_, err := guestRunTimeout(ep, user, host, calicoPinScript(tunDev), microk8sOverlayTimeout)
	return err
}

// verifyNodeIPsScript prints each node's name and InternalIP, so the caller can
// confirm the cluster really did settle on the overlay rather than assuming it.
const verifyNodeIPsScript = `sudo microk8s kubectl get nodes ` +
	`-o jsonpath='{range .items[*]}{.metadata.name}{"="}{.status.addresses[?(@.type=="InternalIP")].address}{"\n"}{end}'`

// checkNodesOnOverlay reports any cluster node whose InternalIP is not one of
// the overlay addresses proxkey assigned.
//
// This is the end-to-end assertion that the whole feature worked: every earlier
// step is a means to this one fact. It is reported as a warning rather than a
// failure because by the time it runs the cluster is up and usable — the
// operator needs to know it will not survive a lease change, not to be handed a
// failed create with a working cluster behind it.
func checkNodesOnOverlay(ep config.Endpoint, user, host string, nodes []K8sNode) ([]string, error) {
	out, err := guestRunTimeout(ep, user, host, verifyNodeIPsScript, k8sInstallTimeout)
	if err != nil {
		return nil, err
	}
	return offOverlayNodes(out, nodes), nil
}

// offOverlayNodes returns "name=ip" for every reported node whose address is not
// one of the assigned overlay addresses. Lines it cannot parse are ignored
// rather than reported: a warning that the cluster is unprotected has to be
// trustworthy, so it is only raised on an address that was definitely read.
func offOverlayNodes(out string, nodes []K8sNode) []string {
	assigned := map[string]bool{}
	for _, n := range nodes {
		if n.OverlayIP != "" {
			assigned[n.OverlayIP] = true
		}
	}
	var off []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		name, ip, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || name == "" || ip == "" {
			continue
		}
		if !assigned[ip] {
			off = append(off, fmt.Sprintf("%s=%s", name, ip))
		}
	}
	return off
}
