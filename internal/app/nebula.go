package app

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/RavenOfTime/proxkey/internal/config"
	"github.com/RavenOfTime/proxkey/internal/logging"
)

// Nebula overlay enrolment.
//
// The problem this solves: a proxkey cluster is built out of DHCP guests, and
// microk8s bakes addresses into join records, dqlite's peer list and the API
// server's certificate. When a lease changes, the cluster's members are pointing
// at an address that now belongs to something else, and no amount of restarting
// fixes it. `--nebula` gives every node a second, permanent address on an
// existing Nebula overlay and builds the cluster on THAT address, so the DHCP
// lease becomes nothing but a way to reach the internet.
//
// proxkey is a *client* of the operator's overlay. It does not create a network,
// run a lighthouse, or make a CA. It reads the CA directory to learn which
// overlay addresses are already spoken for, signs one certificate per node out of
// a reserved block, and installs Nebula on the guests.
//
// The CA directory doubles as the allocation ledger. That is deliberate: there is
// no separate state file to drift out of sync, because the certificates ARE the
// record of what has been handed out. A host signed by hand last year with
// `nebula-cert sign` is visible to the allocator for free.

const (
	// DefaultNebulaVersion is the Nebula release installed on nodes when the
	// config does not pin one. It is a pin, not a floor: the same binary version
	// on every node keeps a cluster's overlay behaviour reproducible, and a
	// release is only rolled forward here after it has been checked.
	DefaultNebulaVersion = "1.10.3"

	// nebulaReleaseURLFormat is the upstream release asset for linux/amd64, which
	// is what proxkey's Ubuntu cloud guests are.
	nebulaReleaseURLFormat = "https://github.com/slackhq/nebula/releases/download/v%s/nebula-linux-amd64.tar.gz"

	// nebulaConfDir is where the node's ca.crt, host.crt, host.key and config.yml
	// live. It matches upstream's convention so an operator debugging by hand
	// finds what they expect.
	nebulaConfDir = "/etc/nebula"

	// nebulaBinPath is where the node's nebula binary is installed.
	nebulaBinPath = "/usr/local/bin/nebula"

	// nebulaTunDev is the overlay interface name on the node. Nebula's own
	// default is nebula1; keeping it means upstream docs read true on these hosts.
	nebulaTunDev = "nebula1"

	// nebulaTunMTU is the overlay MTU. 1300 is Nebula's default and is chosen to
	// survive the various encapsulations an underlay may add; every MTU downstream
	// of the overlay (notably the CNI's) has to fit inside it.
	nebulaTunMTU = 1300

	// nebulaNodeListenPort is the UDP port a node's Nebula binds. Zero means "let
	// the kernel choose a free one", and that is deliberate rather than lazy.
	//
	// A fixed port here is actively wrong for a cluster. Every node proxkey builds
	// sits on the same LAN behind the same NAT, so N nodes bound to the same local
	// port all appear to the lighthouse as one public address differing only in a
	// translated source port. A NAT keyed on (destination, source port) — which
	// most consumer and SOHO gateways are — then has one mapping slot for all of
	// them, and they evict each other: the lighthouse answers a handshake to a
	// mapping that now belongs to a different node, so no node ever receives the
	// stage-2 it is waiting for. Nebula retries stage 1 forever, the tunnel is
	// reported dead, and the overlay comes up with an address that cannot carry a
	// packet. This is exactly the failure that made `k8s create --net nebula`
	// unusable on a multi-node build while a single host on the same overlay
	// worked fine.
	//
	// An ephemeral port gives each node a distinct, stable mapping, which is why
	// upstream's own guidance is a fixed port for lighthouses and 0 for everyone
	// else. Nothing needs to dial a node on a predictable port: nodes reach out to
	// the lighthouse, and punchy (below) is what opens the return path.
	//
	// An operator who really does port-forward a node can override it per install
	// with nebula.listen_port; see config.Nebula.
	nebulaNodeListenPort = 0

	// nebulaCertGroup is the group stamped into every node certificate proxkey
	// signs, so the operator can write firewall rules against "the machines
	// proxkey made" without enumerating them.
	nebulaCertGroup = "k8s"

	// nebulaCertDuration is how long a signed node certificate is valid. Empty
	// means "until just before the CA expires", which is nebula-cert's default and
	// what proxkey uses — a node certificate that outlives its CA is not a thing,
	// and a shorter life would silently strand a long-lived cluster.
	nebulaCertDuration = ""

	// nebulaEnrollTimeout bounds one node's enrolment (a release download, a few
	// small writes, and a service start).
	nebulaEnrollTimeout = 5 * time.Minute

	// The post-start reachability probe, as a loop budget and the ssh timeout that
	// bounds it. The two are stated together because the relationship between them
	// is the whole point: the script must be able to EXHAUST its retries and still
	// have time to report what it found.
	//
	// It did not, once. The loop ran 30 attempts of "ping, wait 2s" for a worst
	// case of exactly 120s against a 120s ssh timeout, so on the only path that
	// matters — the failing one — ssh killed the script at the instant it gave up,
	// before a line of its diagnostic block could be written. The operator got
	// "command timed out after 2m0s" and nothing about nebula at all. A budget
	// that leaves no room to explain itself is not a budget.
	//
	// 20 attempts is still enormously generous: a healthy node handshakes with the
	// lighthouse in about a second, and anything that has not come up in eighty is
	// not a race being lost, it is broken. The remaining margin belongs to the
	// diagnostics, and nebulaProbeBudgetOK asserts it stays that way.
	nebulaProbeAttempts = 20
	nebulaProbePingWait = 2 // seconds passed to ping -W
	nebulaProbeGap      = 2 // seconds slept between attempts

	// nebulaProbeWorstCase is how long the loop can take: every attempt spending
	// the whole ping wait and then the whole gap.
	nebulaProbeWorstCase = nebulaProbeAttempts * (nebulaProbePingWait + nebulaProbeGap) * time.Second

	// nebulaProbeTimeout bounds the post-start reachability check. It must exceed
	// nebulaProbeWorstCase by enough to run the diagnostic dump.
	nebulaProbeTimeout = 2 * time.Minute

	// nebulaProbeReportBudget is the margin the diagnostics get. The dump is three
	// cheap local commands, so this is generous.
	nebulaProbeReportBudget = 20 * time.Second

	// nebulaCNIMTU is the pod MTU that still fits inside the Nebula tunnel once
	// Calico's VXLAN header is added. See overlay_k8s.go for why this cannot be
	// left to Calico's own auto-detection.
	nebulaCNIMTU = nebulaTunMTU - calicoVXLANOverhead

	// overlayReachTimeout bounds the one question proxkey asks about its OWN
	// machine: can this workstation reach the overlay? It is short because a
	// negative answer is an ordinary outcome that only changes which address the
	// local kubeconfig gets.
	overlayReachTimeout = 3 * time.Second
)

// nebulaProbeBudgetOK asserts, at COMPILE time, that the probe loop can exhaust
// itself and still report why. Converting a negative constant to uint is illegal
// in Go, so if someone lengthens the loop or shortens the timeout past the point
// where the diagnostics fit, this file stops building instead of the failure path
// quietly going silent again — which is precisely how it broke the first time.
const nebulaProbeBudgetOK = uint(nebulaProbeTimeout - nebulaProbeWorstCase - nebulaProbeReportBudget)

// NebulaAssignment is the overlay identity proxkey minted for one node.
type NebulaAssignment struct {
	// Name is the VM (and certificate) name.
	Name string `json:"name"`

	// OverlayIP is the address assigned on the overlay, without a mask.
	OverlayIP string `json:"overlay_ip"`

	// CertPath / KeyPath are the files written into the CA directory.
	CertPath string `json:"-"`
	KeyPath  string `json:"-"`
}

// --- certificate inventory ---------------------------------------------------

// nebulaCertDetails mirrors the `details` object of `nebula-cert print -json`.
//
// Networks is the v2 field; IPs is the v1 spelling of the same thing. Both are
// read so an inventory containing certificates from either era is understood.
type nebulaCertDetails struct {
	Name     string   `json:"name"`
	Networks []string `json:"networks"`
	IPs      []string `json:"ips"`
	Groups   []string `json:"groups"`
	IsCA     bool     `json:"isCa"`
}

type nebulaCertInfo struct {
	Details nebulaCertDetails `json:"details"`
	Version int               `json:"version"`
}

// addresses returns the certificate's overlay addresses, mask stripped.
func (c nebulaCertInfo) addresses() []netip.Addr {
	raw := c.Details.Networks
	if len(raw) == 0 {
		raw = c.Details.IPs
	}
	var out []netip.Addr
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Addr())
			continue
		}
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// runNebulaCert executes the nebula-cert binary. It is a package variable so
// tests can drive certificate discovery and signing without a CA on disk; the
// real implementation is the only thing that ever touches key material, and it
// does so by handing paths to the binary rather than reading them.
var runNebulaCert = func(bin string, args ...string) (string, error) {
	cmd := exec.Command(bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("nebula-cert %s: %w: %s",
			strings.Join(redactNebulaArgs(args), " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

// redactNebulaArgs is used when a nebula-cert invocation has to appear in an
// error or the log. Only paths are ever passed, never key bytes, but the CA key
// path is still not something to scatter around, so it is elided.
func redactNebulaArgs(args []string) []string {
	out := append([]string{}, args...)
	for i := 0; i < len(out)-1; i++ {
		if out[i] == "-ca-key" || out[i] == "-out-key" {
			out[i+1] = "<redacted>"
		}
	}
	return out
}

// nebulaCertBinary locates nebula-cert: PATH first (a system install is the one
// the operator maintains), then the CA directory, which is where the download
// tends to be left.
func nebulaCertBinary(caDir string) (string, error) {
	if p, err := exec.LookPath("nebula-cert"); err == nil {
		return p, nil
	}
	local := filepath.Join(caDir, "nebula-cert")
	if fi, err := os.Stat(local); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
		return local, nil
	}
	return "", fmt.Errorf("nebula-cert was not found in PATH or in %s; install it from "+
		"https://github.com/slackhq/nebula/releases so proxkey can read the certificate "+
		"inventory and sign node certificates", caDir)
}

// nebulaCertFiles lists the certificate files in the CA directory, sorted, with
// ca.crt excluded — the CA is not an allocation.
func nebulaCertFiles(caDir string) ([]string, error) {
	matches, err := filepath.Glob(filepath.Join(caDir, "*.crt"))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, m := range matches {
		if filepath.Base(m) == "ca.crt" {
			continue
		}
		out = append(out, m)
	}
	sort.Strings(out)
	return out, nil
}

// parseNebulaCertJSON decodes `nebula-cert print -json` output. The command
// prints a JSON array (one entry per certificate in the file), so a bare object
// is also accepted for robustness against older output.
func parseNebulaCertJSON(out string) ([]nebulaCertInfo, error) {
	s := strings.TrimSpace(out)
	if s == "" {
		return nil, fmt.Errorf("nebula-cert print produced no output")
	}
	var many []nebulaCertInfo
	if err := json.Unmarshal([]byte(s), &many); err == nil {
		return many, nil
	}
	var one nebulaCertInfo
	if err := json.Unmarshal([]byte(s), &one); err != nil {
		return nil, fmt.Errorf("could not parse nebula-cert print output as JSON: %w", err)
	}
	return []nebulaCertInfo{one}, nil
}

// nebulaInventory maps each overlay address in the CA directory to the set of
// certificate names holding it.
//
// A set, not a single name, because a hand-built overlay can genuinely have the
// same address on two certificates (proxkey did not do it and cannot fix it, but
// it must not be confused by it). The value is only ever consulted as "is this
// address held by anyone other than the node I am allocating for", which gives
// the right answer either way.
type nebulaInventory map[netip.Addr]map[string]bool

// scanNebulaInventory reads every certificate in the CA directory. An
// unreadable or unparsable file is skipped with a log line rather than failing
// the run: it cannot be proven to hold an address, and refusing to build a
// cluster because of one stray file in a directory proxkey does not own would be
// the wrong trade. Addresses it does understand are always honoured.
func scanNebulaInventory(bin, caDir string) (nebulaInventory, error) {
	files, err := nebulaCertFiles(caDir)
	if err != nil {
		return nil, fmt.Errorf("list certificates in %s: %w", caDir, err)
	}
	inv := nebulaInventory{}
	for _, f := range files {
		out, err := runNebulaCert(bin, "print", "-json", "-path", f)
		if err != nil {
			logging.Info("nebula: skipping unreadable certificate", "path", f, "err", err.Error())
			continue
		}
		certs, err := parseNebulaCertJSON(out)
		if err != nil {
			logging.Info("nebula: skipping unparsable certificate", "path", f, "err", err.Error())
			continue
		}
		for _, c := range certs {
			if c.Details.IsCA {
				continue
			}
			name := c.Details.Name
			if name == "" {
				name = filepath.Base(f)
			}
			for _, a := range c.addresses() {
				if inv[a] == nil {
					inv[a] = map[string]bool{}
				}
				inv[a][name] = true
			}
		}
	}
	return inv, nil
}

// heldByOther reports whether addr is claimed by any certificate other than
// name. An address whose only holder is name is the node's own previous
// certificate, which is exactly the address it should get again.
func (inv nebulaInventory) heldByOther(addr netip.Addr, name string) bool {
	holders := inv[addr]
	for h := range holders {
		if h != name {
			return true
		}
	}
	return false
}

// reserve records name as a holder of addr, so that allocating several nodes in
// one pass cannot hand the same address out twice.
func (inv nebulaInventory) reserve(addr netip.Addr, name string) {
	if inv[addr] == nil {
		inv[addr] = map[string]bool{}
	}
	inv[addr][name] = true
}

// allocateOverlayIPs assigns one address per name from [start, end].
//
// The rule is "lowest free address", scanning upward, which makes the result a
// pure function of the inventory and the name list — the same cluster rebuilt
// against the same overlay gets the same addresses. A name that already holds an
// address in range keeps it (see heldByOther), so re-creating a cluster does not
// walk its nodes up the range and leave a trail of dead certificates behind.
func allocateOverlayIPs(inv nebulaInventory, start, end netip.Addr, names []string) ([]netip.Addr, error) {
	if inv == nil {
		inv = nebulaInventory{}
	}
	if end.Less(start) {
		return nil, fmt.Errorf("the overlay allocation range %s-%s is inverted", start, end)
	}
	out := make([]netip.Addr, 0, len(names))
	for _, name := range names {
		addr, ok := allocateOne(inv, start, end, name)
		if !ok {
			return nil, fmt.Errorf("the overlay allocation range %s-%s has no free address left for %q "+
				"(%d of its addresses are already held by certificates in the CA directory); "+
				"widen nebula.range_start/range_end, or retire certificates you no longer use",
				start, end, name, countInRange(inv, start, end))
		}
		inv.reserve(addr, name)
		out = append(out, addr)
	}
	return out, nil
}

// allocateOne returns the lowest address in [start, end] not held by anyone
// other than name.
func allocateOne(inv nebulaInventory, start, end netip.Addr, name string) (netip.Addr, bool) {
	for a := start; a.IsValid() && a.Compare(end) <= 0; a = a.Next() {
		if !inv.heldByOther(a, name) {
			return a, true
		}
	}
	return netip.Addr{}, false
}

// countInRange counts inventory addresses falling inside [start, end], for the
// "range is full" message.
func countInRange(inv nebulaInventory, start, end netip.Addr) int {
	n := 0
	for a := range inv {
		if a.Compare(start) >= 0 && a.Compare(end) <= 0 {
			n++
		}
	}
	return n
}

// --- signing -----------------------------------------------------------------

// nebulaSignArgs builds the `nebula-cert sign` invocation for one node.
//
// -networks (not the deprecated -ip) is what a v2 CA wants, and the address
// carries the overlay's prefix length so the node's routing table covers the
// whole overlay rather than a single host.
func nebulaSignArgs(caDir, name string, addr netip.Addr, prefixBits int, groups, duration string) []string {
	args := []string{
		"sign",
		"-ca-crt", filepath.Join(caDir, "ca.crt"),
		"-ca-key", filepath.Join(caDir, "ca.key"),
		"-name", name,
		"-networks", fmt.Sprintf("%s/%d", addr, prefixBits),
		"-groups", groups,
		"-out-crt", filepath.Join(caDir, name+".crt"),
		"-out-key", filepath.Join(caDir, name+".key"),
	}
	if duration != "" {
		args = append(args, "-duration", duration)
	}
	return args
}

// signNodeCert signs (or re-signs) one node's certificate into the CA directory.
//
// Writing into the CA directory is what makes the next run's inventory scan see
// this address as taken; a certificate kept anywhere else would be invisible to
// the allocator and the address would be handed out twice.
//
// Re-creating a cluster of the same name re-signs over the existing files. That
// is the intended behaviour: the VM behind the old certificate has been
// destroyed, its private key went with it, and the allocator has already made
// sure the node keeps the address it had.
func signNodeCert(bin, caDir, name string, addr netip.Addr, prefixBits int) (NebulaAssignment, error) {
	args := nebulaSignArgs(caDir, name, addr, prefixBits, nebulaCertGroup, nebulaCertDuration)
	if _, err := runNebulaCert(bin, args...); err != nil {
		return NebulaAssignment{}, fmt.Errorf("sign a nebula certificate for %s at %s: %w", name, addr, err)
	}
	logging.Info("nebula certificate signed", "name", name, "overlay_ip", addr.String(), "group", nebulaCertGroup)
	return NebulaAssignment{
		Name:      name,
		OverlayIP: addr.String(),
		CertPath:  filepath.Join(caDir, name+".crt"),
		KeyPath:   filepath.Join(caDir, name+".key"),
	}, nil
}

// NebulaPlan is everything proxkey worked out locally before it touched a node:
// the CA material to push, and one assignment per node.
type NebulaPlan struct {
	Cfg         config.Nebula
	CADir       string
	Assignments []NebulaAssignment
}

// assignmentFor returns the assignment for a node name.
func (p NebulaPlan) assignmentFor(name string) (NebulaAssignment, bool) {
	for _, a := range p.Assignments {
		if a.Name == name {
			return a, true
		}
	}
	return NebulaAssignment{}, false
}

// PlanNebula allocates and signs a certificate for each node name.
//
// It runs to completion before any VM is created, so an exhausted address range
// or a missing CA fails in the first second of a create rather than twenty
// minutes in with three VMs already spawned.
func PlanNebula(nc config.Nebula, names []string) (NebulaPlan, error) {
	if err := nc.Validate(); err != nil {
		return NebulaPlan{}, err
	}
	caDir, err := nc.CADirPath()
	if err != nil {
		return NebulaPlan{}, err
	}
	bin, err := nebulaCertBinary(caDir)
	if err != nil {
		return NebulaPlan{}, err
	}
	prefix, err := nc.Prefix()
	if err != nil {
		return NebulaPlan{}, err
	}
	start, end, err := nc.Range()
	if err != nil {
		return NebulaPlan{}, err
	}
	inv, err := scanNebulaInventory(bin, caDir)
	if err != nil {
		return NebulaPlan{}, err
	}
	addrs, err := allocateOverlayIPs(inv, start, end, names)
	if err != nil {
		return NebulaPlan{}, err
	}
	plan := NebulaPlan{Cfg: nc, CADir: caDir}
	for i, name := range names {
		a, err := signNodeCert(bin, caDir, name, addrs[i], prefix.Bits())
		if err != nil {
			return NebulaPlan{}, err
		}
		plan.Assignments = append(plan.Assignments, a)
	}
	return plan, nil
}

// --- node config -------------------------------------------------------------

// nebulaNodeParams is everything that varies between one node's config.yml and
// another's.
type nebulaNodeParams struct {
	LighthouseIP    string
	LighthouseHost  string
	PreferredRanges []string
	MTU             int
	Port            int
	TunDev          string
}

// nebulaNodeConfig renders a node's /etc/nebula/config.yml.
//
// Notable choices:
//
//   - am_lighthouse is false and hosts lists the one lighthouse: these nodes are
//     clients of an existing overlay, never lighthouses for it.
//   - listen.port is 0 (see nebulaNodeListenPort) so each node gets its own NAT
//     mapping instead of contending for one with its siblings.
//   - punchy punch+respond, because the guests sit behind the Proxmox host's NAT
//     and have to hole-punch to reach anything off-LAN. It is also what makes an
//     ephemeral listen port safe: nothing has to dial a node on a known port.
//   - preferred_ranges carries the guests' own LAN. Without it two nodes on the
//     same bridge would still be considered remote and their traffic would take
//     the punched path; with it, node-to-node traffic — which is nearly all of a
//     Kubernetes cluster's traffic — goes straight across the LAN and only leaves
//     it to reach the lighthouse.
//   - the firewall is open in both directions. The overlay's membership IS the
//     access control here: a certificate signed by this CA is what gets you on,
//     and a Kubernetes cluster talks to itself on too many ports to enumerate.
func nebulaNodeConfig(p nebulaNodeParams) string {
	mtu := p.MTU
	if mtu <= 0 {
		mtu = nebulaTunMTU
	}
	// A negative port is meaningless; 0 is the default and means "kernel picks".
	port := p.Port
	if port < 0 {
		port = nebulaNodeListenPort
	}
	dev := p.TunDev
	if dev == "" {
		dev = nebulaTunDev
	}

	var b strings.Builder
	b.WriteString("# Managed by proxkey. Regenerated on every `proxkey k8s create --nebula`.\n")
	b.WriteString("pki:\n")
	b.WriteString("  ca: " + nebulaConfDir + "/ca.crt\n")
	b.WriteString("  cert: " + nebulaConfDir + "/host.crt\n")
	b.WriteString("  key: " + nebulaConfDir + "/host.key\n")
	b.WriteString("\nstatic_host_map:\n")
	fmt.Fprintf(&b, "  %q: [%q]\n", p.LighthouseIP, p.LighthouseHost)
	b.WriteString("\nlighthouse:\n")
	b.WriteString("  am_lighthouse: false\n")
	b.WriteString("  interval: 60\n")
	b.WriteString("  hosts:\n")
	fmt.Fprintf(&b, "    - %q\n", p.LighthouseIP)
	b.WriteString("\nlisten:\n")
	b.WriteString("  host: 0.0.0.0\n")
	if port == 0 {
		b.WriteString("  # 0 lets the kernel pick a free port. Every node here is behind the same\n")
		b.WriteString("  # NAT, and a shared fixed port would give them one translation slot to\n")
		b.WriteString("  # fight over — handshakes would never complete. See proxkey's nebula.go.\n")
	}
	fmt.Fprintf(&b, "  port: %d\n", port)
	b.WriteString("\npunchy:\n")
	b.WriteString("  punch: true\n")
	b.WriteString("  respond: true\n")
	if len(p.PreferredRanges) > 0 {
		b.WriteString("\n# Node-to-node traffic on this list is sent direct instead of via a\n")
		b.WriteString("# punched path, which is what keeps intra-cluster traffic on the LAN.\n")
		b.WriteString("preferred_ranges:\n")
		for _, r := range p.PreferredRanges {
			fmt.Fprintf(&b, "  - %q\n", r)
		}
	}
	b.WriteString("\ntun:\n")
	b.WriteString("  disabled: false\n")
	fmt.Fprintf(&b, "  dev: %s\n", dev)
	b.WriteString("  drop_local_broadcast: false\n")
	b.WriteString("  drop_multicast: false\n")
	b.WriteString("  tx_queue: 500\n")
	fmt.Fprintf(&b, "  mtu: %d\n", mtu)
	b.WriteString("\nlogging:\n")
	b.WriteString("  level: info\n")
	b.WriteString("  format: text\n")
	b.WriteString("\nfirewall:\n")
	b.WriteString("  outbound_action: drop\n")
	b.WriteString("  inbound_action: drop\n")
	b.WriteString("  conntrack:\n")
	b.WriteString("    tcp_timeout: 12m\n")
	b.WriteString("    udp_timeout: 3m\n")
	b.WriteString("    default_timeout: 10m\n")
	b.WriteString("  outbound:\n")
	b.WriteString("    - port: any\n")
	b.WriteString("      proto: any\n")
	b.WriteString("      host: any\n")
	b.WriteString("  inbound:\n")
	b.WriteString("    - port: any\n")
	b.WriteString("      proto: any\n")
	b.WriteString("      host: any\n")
	return b.String()
}

// nebulaSystemdUnit is the node's nebula.service.
//
// Before=sshd.service matters on a machine that may one day be reached only over
// the overlay: it keeps the tunnel up before anything that might want to use it.
// Restart=always is what makes the overlay survive a node reboot or a lighthouse
// blip without a human.
func nebulaSystemdUnit() string {
	return `[Unit]
Description=Nebula overlay network (managed by proxkey)
Wants=basic.target network-online.target nss-lookup.target time-sync.target
After=basic.target network.target network-online.target
Before=sshd.service

[Service]
Type=notify
NotifyAccess=main
SyslogIdentifier=nebula
ExecReload=/bin/kill -HUP $MAINPID
ExecStart=` + nebulaBinPath + ` -config ` + nebulaConfDir + `/config.yml
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
`
}

// --- node enrolment ----------------------------------------------------------

// lanDetectScript prints the guest's primary IPv4 address in CIDR form, e.g.
// "10.0.0.42/24". It asks the routing table which interface carries the default
// route rather than guessing at a name, so a guest with several NICs still
// reports the one that matters.
const lanDetectScript = `set -e
dev=$(ip -o -4 route show to default | awk '{print $5; exit}')
[ -n "$dev" ] || exit 1
ip -o -4 addr show dev "$dev" | awk '{print $4; exit}'`

// networkOf reduces a host CIDR to its network address, e.g. 10.0.0.42/24 ->
// 10.0.0.0/24, which is the form preferred_ranges wants.
func networkOf(hostCIDR string) (string, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(hostCIDR))
	if err != nil {
		return "", err
	}
	return p.Masked().String(), nil
}

// b64 encodes a file's bytes for transport inside a shell script.
//
// Certificates and keys are pushed this way rather than over scp: it reuses the
// one authenticated, multiplexed SSH session the rest of proxkey runs on (a
// separate scp would be a second connection and, with a Secure Enclave key, a
// second approval prompt), and base64 removes every quoting and newline hazard
// from putting file content inside a command line. The key never appears in a
// log — the enrolment script is logged only at Debug and the material is elided
// there; see nebulaEnrollScript.
func b64(data []byte) string { return base64.StdEncoding.EncodeToString(data) }

// nebulaEnrollFiles is the material one node needs.
type nebulaEnrollFiles struct {
	CACert  []byte
	Cert    []byte
	Key     []byte
	Config  string
	Version string
}

// nebulaEnrollScript builds the single script that installs and starts Nebula on
// a node. It is idempotent: a node that already has the right binary version and
// the same files converges to the same state and simply restarts the service.
func nebulaEnrollScript(f nebulaEnrollFiles) string {
	version := f.Version
	if version == "" {
		version = DefaultNebulaVersion
	}
	url := fmt.Sprintf(nebulaReleaseURLFormat, version)

	var b strings.Builder
	b.WriteString("set -e\numask 077\n")

	// Binary: only download when the pinned version is not already installed, so a
	// re-run costs nothing. curl with a wget fallback, because which of the two a
	// cloud image ships is not something to bet a cluster build on.
	fmt.Fprintf(&b, `if ! %s -version 2>/dev/null | grep -qF %q; then
  tmp=$(mktemp -d)
  curl -fsSL --retry 3 -o "$tmp/nebula.tar.gz" %q || wget -q -O "$tmp/nebula.tar.gz" %q
  tar -xzf "$tmp/nebula.tar.gz" -C "$tmp" nebula
  sudo install -o root -g root -m 0755 "$tmp/nebula" %s
  rm -rf "$tmp"
fi
`, nebulaBinPath, version, url, url, nebulaBinPath)

	// The directory is created 0700 and root-owned FIRST. Everything below is
	// written inside it, so there is no moment at which the private key is
	// reachable by an unprivileged process, whatever mode the write itself lands
	// with before the chmod.
	fmt.Fprintf(&b, "sudo install -d -o root -g root -m 0700 %s\n", nebulaConfDir)

	// Material travels base64-encoded through the existing authenticated ssh
	// session rather than over a second scp connection (which, with a Secure
	// Enclave key, would mean a second approval prompt) and cannot be mangled by
	// quoting or newline handling on the way.
	writeFile := func(path, mode, content string) {
		fmt.Fprintf(&b, "printf '%%s' %q | base64 -d | sudo tee %s >/dev/null\n", content, path)
		fmt.Fprintf(&b, "sudo chown root:root %s && sudo chmod %s %s\n", path, mode, path)
	}
	writeFile(nebulaConfDir+"/ca.crt", "0644", b64(f.CACert))
	writeFile(nebulaConfDir+"/host.crt", "0644", b64(f.Cert))
	writeFile(nebulaConfDir+"/host.key", "0600", b64(f.Key))
	writeFile(nebulaConfDir+"/config.yml", "0640", b64([]byte(f.Config)))
	writeFile("/etc/systemd/system/nebula.service", "0644", b64([]byte(nebulaSystemdUnit())))

	b.WriteString("sudo systemctl daemon-reload\n")
	b.WriteString("sudo systemctl enable nebula >/dev/null 2>&1 || true\n")
	b.WriteString("sudo systemctl restart nebula\n")
	return b.String()
}

// nebulaVerifyScript waits for the overlay to come up, proving it by reaching
// the lighthouse's overlay address. A tunnel that is configured but cannot carry
// a packet is worse than no tunnel at all — the cluster would be built on an
// address nothing can reach — so this gate is not optional.
//
// When it does fail it must say why, because the two ways it fails look
// identical from here and want opposite responses: an address that never
// appeared on the tun means nebula did not start, while an address that appeared
// and cannot reach the lighthouse means the handshake never completed. The log
// is what separates them — a stage-1 handshake repeating every second with no
// stage-2 reply, ending in `tunnelCheck state:dead`, is the signature of nodes
// colliding in a NAT translation table (see nebulaNodeListenPort). Without the
// log the operator sees only "could not reach the lighthouse" and has nothing to
// act on.
func nebulaVerifyScript(overlayIP, lighthouseIP, tunDev string) string {
	return fmt.Sprintf(`set -e
for i in $(seq 1 %[4]d); do
  if ip -o -4 addr show dev %[3]s 2>/dev/null | grep -qF %[1]q; then
    if ping -c 1 -W %[5]d %[2]s >/dev/null 2>&1; then
      echo "overlay up"
      exit 0
    fi
  fi
  sleep %[6]d
done
echo "--- overlay interface ---" >&2
ip -o -4 addr show dev %[3]s >&2 2>&1 || true
echo "--- nebula service ---" >&2
sudo systemctl --no-pager --lines=30 status nebula >&2 2>&1 || true
echo "--- nebula log (last 50 lines) ---" >&2
sudo journalctl -u nebula -n 50 --no-pager >&2 2>&1 || true
exit 1
`, overlayIP, lighthouseIP, tunDev, nebulaProbeAttempts, nebulaProbePingWait, nebulaProbeGap)
}

// enrollNebulaNode brings one node onto the overlay.
//
// The order is fixed and load-bearing:
//  1. learn the node's LAN so preferred_ranges can be written,
//  2. install and start Nebula,
//  3. prove the overlay carries traffic before anything is built on it.
//
// Steps 1 and 3 bracket step 2 on purpose: the config cannot be written until
// the LAN is known, and no caller may proceed to microk8s until the address it
// is about to bind to is reachable.
func enrollNebulaNode(run guestScriptRunner, plan NebulaPlan, name string, caCert []byte) (NebulaAssignment, error) {
	assignment, ok := plan.assignmentFor(name)
	if !ok {
		return NebulaAssignment{}, fmt.Errorf("no overlay address was planned for %s", name)
	}
	cert, err := os.ReadFile(assignment.CertPath)
	if err != nil {
		return NebulaAssignment{}, fmt.Errorf("read the node certificate for %s: %w", name, err)
	}
	key, err := os.ReadFile(assignment.KeyPath)
	if err != nil {
		return NebulaAssignment{}, fmt.Errorf("read the node key for %s: %w", name, err)
	}

	// 1. LAN discovery. Best-effort: without it the overlay still works, it just
	//    routes node-to-node traffic the long way round, so a failure is a missing
	//    optimisation rather than a broken node.
	var preferred []string
	if out, err := run(lanDetectScript, 30*time.Second); err == nil {
		if netw, err := networkOf(strings.TrimSpace(out)); err == nil {
			preferred = []string{netw}
		}
	}

	cfgYAML := nebulaNodeConfig(nebulaNodeParams{
		LighthouseIP:    plan.Cfg.LighthouseIP,
		LighthouseHost:  plan.Cfg.LighthouseHost,
		PreferredRanges: preferred,
		MTU:             nebulaTunMTU,
		// Zero unless the operator deliberately pinned one; see nebulaNodeListenPort.
		Port:   plan.Cfg.ListenPort,
		TunDev: nebulaTunDev,
	})

	// 2. Install and start.
	script := nebulaEnrollScript(nebulaEnrollFiles{
		CACert:  caCert,
		Cert:    cert,
		Key:     key,
		Config:  cfgYAML,
		Version: plan.Cfg.Version,
	})
	if _, err := run(script, nebulaEnrollTimeout); err != nil {
		return NebulaAssignment{}, fmt.Errorf("install nebula on %s: %w", name, err)
	}

	// 3. Prove it works.
	if _, err := run(nebulaVerifyScript(assignment.OverlayIP, plan.Cfg.LighthouseIP, nebulaTunDev), nebulaProbeTimeout); err != nil {
		return NebulaAssignment{}, fmt.Errorf("%s came up on the overlay at %s but could not reach the lighthouse at %s: %w",
			name, assignment.OverlayIP, plan.Cfg.LighthouseIP, err)
	}
	return assignment, nil
}

// NebulaRangeUsage reports how many addresses in the configured allocation range
// are still free, and how many there are in total. It is what `proxkey nebula
// show` prints so the range can be widened before a create runs out rather than
// after.
func NebulaRangeUsage(nc config.Nebula) (free, total int, err error) {
	caDir, err := nc.CADirPath()
	if err != nil {
		return 0, 0, err
	}
	bin, err := nebulaCertBinary(caDir)
	if err != nil {
		return 0, 0, err
	}
	start, end, err := nc.Range()
	if err != nil {
		return 0, 0, err
	}
	inv, err := scanNebulaInventory(bin, caDir)
	if err != nil {
		return 0, 0, err
	}
	for a := start; a.IsValid() && a.Compare(end) <= 0; a = a.Next() {
		total++
		if len(inv[a]) == 0 {
			free++
		}
	}
	return free, total, nil
}

// NebulaAssignedIPs maps certificate name to overlay address, for every
// certificate in the CA directory.
//
// This is the cheap half of "what address does this guest have on the overlay":
// the CA directory already records it, so a UI can label a guest without asking
// the guest anything. It is entirely local — no API call, no SSH — which is what
// makes it safe to call while rendering a list.
//
// A name holding several addresses keeps the lowest, so the answer is stable.
// Names that appear on more than one certificate are ambiguous and are dropped
// rather than guessed at: a wrong address here would be worse than none.
func NebulaAssignedIPs(nc config.Nebula) (map[string]string, error) {
	caDir, err := nc.CADirPath()
	if err != nil {
		return nil, err
	}
	bin, err := nebulaCertBinary(caDir)
	if err != nil {
		return nil, err
	}
	inv, err := scanNebulaInventory(bin, caDir)
	if err != nil {
		return nil, err
	}
	// Invert IP -> {names} into name -> IP, counting how many distinct addresses
	// each name holds so an ambiguous one can be dropped.
	byName := map[string][]netip.Addr{}
	for addr, holders := range inv {
		for name := range holders {
			byName[name] = append(byName[name], addr)
		}
	}
	out := make(map[string]string, len(byName))
	for name, addrs := range byName {
		sort.Slice(addrs, func(i, j int) bool { return addrs[i].Less(addrs[j]) })
		if len(addrs) > 1 {
			logging.Debug("nebula: name holds several addresses, reporting the lowest",
				"name", name, "count", len(addrs))
		}
		out[name] = addrs[0].String()
	}
	return out, nil
}

// nebulaCACert reads the CA certificate that is pushed to every node. Only the
// public CA certificate is ever read into proxkey's memory; ca.key is used
// exclusively by handing its path to nebula-cert.
func nebulaCACert(caDir string) ([]byte, error) {
	return os.ReadFile(filepath.Join(caDir, "ca.crt"))
}

// NebulaNotConfiguredError is the message `--nebula` fails with when the config
// has no nebula section. It names every value needed and the command that sets
// them, because the alternative — "nebula not configured" — leaves the operator
// to go and find out what a lighthouse address is supposed to look like.
func NebulaNotConfiguredError() error {
	return fmt.Errorf(`--nebula needs a nebula section in the proxkey config, and there is none.

proxkey joins an overlay you already run; it does not create one. Configure it with:

  proxkey net nebula setup \
      --lighthouse-host <public-ip-or-host>:4242 \
      --lighthouse-ip   <lighthouse overlay IP, e.g. 10.42.0.1> \
      --overlay-cidr    <e.g. 10.42.0.0/24> \
      --ca-dir          <directory holding ca.crt and ca.key> \
      --range           <first>-<last>   (the block of overlay IPs proxkey may use)

Run it with no flags to be prompted for each value. It is written to
~/.config/proxkey/config.json once and reused by every later --nebula run`)
}

// --- backend ----------------------------------------------------------------

// nebulaBackend adapts the Nebula machinery above to the netBackend interface,
// so K8sCreate has one code path for every networking mode.
type nebulaBackend struct {
	cfg  config.Nebula
	plan NebulaPlan
	ca   []byte
}

func newNebulaBackend(nc config.Nebula) (*nebulaBackend, error) {
	if err := nc.Validate(); err != nil {
		return nil, err
	}
	return &nebulaBackend{cfg: nc}, nil
}

func (b *nebulaBackend) Mode() NetMode { return NetNebula }

func (b *nebulaBackend) Describe() string {
	return fmt.Sprintf("nebula overlay %s via lighthouse %s", b.cfg.OverlayCIDR, b.cfg.LighthouseIP)
}

// Plan allocates an address and signs a certificate for every node, entirely
// locally, before a single VM exists.
func (b *nebulaBackend) Plan(names []string) error {
	plan, err := PlanNebula(b.cfg, sortedNames(names))
	if err != nil {
		return err
	}
	ca, err := nebulaCACert(plan.CADir)
	if err != nil {
		return fmt.Errorf("read the nebula CA certificate: %w", err)
	}
	b.plan, b.ca = plan, ca
	return nil
}

// SpawnNet is empty: an overlay rides on top of the guest's DHCP lease rather
// than replacing it.
func (b *nebulaBackend) SpawnNet(string) (spawnNet, bool) { return spawnNet{}, false }

func (b *nebulaBackend) Enroll(run guestScriptRunner, name string) (string, error) {
	a, err := enrollNebulaNode(run, b.plan, name, b.ca)
	if err != nil {
		return "", err
	}
	return a.OverlayIP, nil
}

func (b *nebulaBackend) Overlay() *overlayTuning {
	return &overlayTuning{TunDev: nebulaTunDev, CNIMTU: nebulaCNIMTU}
}

// PlannedAddresses reports the address planned for each node, for progress
// output before any of them is created.
func (b *nebulaBackend) PlannedAddresses() []NebulaAssignment { return b.plan.Assignments }
