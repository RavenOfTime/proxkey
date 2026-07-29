package app

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/RavenOfTime/proxkey/internal/config"
	"github.com/RavenOfTime/proxkey/internal/logging"
	"github.com/RavenOfTime/proxkey/internal/proxmox"
	"github.com/RavenOfTime/proxkey/internal/sshcfg"
)

// A proxkey-provisioned microk8s cluster is N spawned Ubuntu VMs named
// <cluster>-1..N. Node 1 is the seed: joins are minted there and its kubeconfig
// is the one merged locally. All the machinery below sits on top of Spawn (VM
// creation, key injection, IP discovery) and the guest SSH exec layer.

// K8s defaults. The memory default is higher than a bare spawn: microk8s wants
// headroom for the control plane, so k8s create defaults to 4 GB per node.
const (
	// DefaultK8sNodes is the cluster size when --nodes is omitted. Three gives a
	// highly-available control plane (microk8s enables HA once three joined nodes
	// run the control plane).
	DefaultK8sNodes = 3

	// DefaultK8sMemMB is the per-node memory when --mem is omitted.
	DefaultK8sMemMB = 4096

	// k8sMemFloorMB / k8sMemWarnMB gate memory: below the floor create refuses,
	// below the warn line it proceeds with a caution.
	k8sMemFloorMB = 1024
	k8sMemWarnMB  = 2048

	// microk8s network ports. The API server listens on 16443; the cluster-agent
	// that add-node/join speak listens on 25000.
	k8sAPIPort  = "16443"
	k8sJoinPort = "25000"

	// microk8s is invoked through the ubuntu login user, which cloud-init put in
	// the sudo group, so every command is prefixed with sudo.
	k8sReadyTimeout   = 6 * time.Minute
	k8sInstallTimeout = 5 * time.Minute
)

// DefaultK8sAddons are enabled on node 1 unless the caller overrides them. dns
// is required by almost everything; hostpath-storage gives a default
// StorageClass so PVCs bind out of the box on a fresh cluster.
var DefaultK8sAddons = []string{"dns", "hostpath-storage"}

// clusterNameRE constrains a cluster name to a DNS-label-ish shape. It becomes a
// VM name prefix, an ssh alias, and a kube context/cluster/user name, and the
// kubectl `config set` paths that build the context are dot-delimited — a dot or
// space in the name would split the path — so the shape is locked down here.
var clusterNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// ValidateClusterName reports whether name is usable as a cluster identifier.
func ValidateClusterName(name string) error {
	if !clusterNameRE.MatchString(name) {
		return fmt.Errorf("invalid cluster name %q: use lowercase letters, digits, and hyphens, starting with a letter or digit", name)
	}
	return nil
}

// ValidateK8sMem enforces the memory policy for a k8s node. It returns a warning
// string (non-fatal) when memory is tight, and an error when it is below the
// floor microk8s cannot realistically run under.
func ValidateK8sMem(memMB int) (warning string, err error) {
	if memMB <= 0 {
		return "", nil // caller will substitute the default
	}
	if memMB < k8sMemFloorMB {
		return "", fmt.Errorf("--mem %d MB is below the %d MB floor microk8s needs; raise it", memMB, k8sMemFloorMB)
	}
	if memMB < k8sMemWarnMB {
		return fmt.Sprintf("--mem %d MB is below the recommended %d MB; microk8s may be unstable under memory pressure", memMB, k8sMemWarnMB), nil
	}
	return "", nil
}

// K8sNodeName is the VM name (and ssh alias) of the i-th node (1-based).
func K8sNodeName(cluster string, i int) string {
	return fmt.Sprintf("%s-%d", cluster, i)
}

// K8sContextName is the kube context/cluster/user name proxkey writes for a
// cluster. Namespacing every merged entry under this prefix is what keeps the
// merge non-destructive: two proxkey clusters never collide, and nothing an
// operator created by hand is touched.
func K8sContextName(cluster string) string {
	return "proxkey-" + cluster
}

// K8sCreateOptions configures a cluster create. Zero-valued numeric fields take
// the package defaults; Node must be resolved by the caller before the call.
type K8sCreateOptions struct {
	Cluster   string
	Nodes     int
	Node      string
	OSVersion string
	Cores     int
	MemoryMB  int
	DiskGB    int
	Storage   string
	Addons    []string // extra addons on top of DefaultK8sAddons
	Worker    bool     // join nodes 2..N as workers rather than control-plane
}

// K8sNode describes one node of a created or listed cluster.
type K8sNode struct {
	VMID int    `json:"vmid"`
	Name string `json:"name"`
	Node string `json:"node"` // PVE node hosting the VM
	Host string `json:"host"` // guest IP
	Role string `json:"role"` // "control-plane" | "worker"
}

// K8sCreateResult reports a completed create.
type K8sCreateResult struct {
	Cluster string    `json:"cluster"`
	Context string    `json:"context"`
	Node1IP string    `json:"node1_ip"`
	Nodes   []K8sNode `json:"nodes"`
	Addons  []string  `json:"addons"`
	// ConfigMerged reports whether the cluster's kubeconfig was merged into the
	// local kube config. It is false when the cluster is up but the merge failed
	// (most often kubectl missing from PATH) — a state a caller wants to surface
	// distinctly, since the cluster is usable and 'proxkey k8s config' can finish
	// the merge. Warning still carries the human-readable detail.
	ConfigMerged bool   `json:"config_merged"`
	Warning      string `json:"warning,omitempty"`
}

// K8sCreate spawns an N-node microk8s cluster and merges its kubeconfig locally.
//
// progress (may be nil) receives human-readable milestones so a long-running
// create can narrate itself. Every step is sequential and observable rather than
// parallel: snap install is slow and the failure of one node should surface
// against that node, not be lost in a fan-out.
func K8sCreate(cfg *config.Config, ep config.Endpoint, opts K8sCreateOptions, progress func(string)) (K8sCreateResult, error) {
	log := func(s string) {
		logging.Info("k8s create milestone", "cluster", opts.Cluster, "milestone", s)
		if progress != nil {
			progress(s)
		}
	}
	// Route SSH agent-refusal retry nudges to this create's progress stream for
	// its whole duration — including the inner spawns, which leave their own
	// Progress nil so this sink stays in place. See agentretry.go.
	if progress != nil {
		defer setActiveProgress(progress)()
	}
	if err := ValidateClusterName(opts.Cluster); err != nil {
		return K8sCreateResult{}, err
	}
	if strings.TrimSpace(opts.Node) == "" {
		return K8sCreateResult{}, fmt.Errorf("a node is required (pass --node or pick one when prompted)")
	}
	n := opts.Nodes
	if n <= 0 {
		n = DefaultK8sNodes
	}
	memMB := opts.MemoryMB
	if memMB <= 0 {
		memMB = DefaultK8sMemMB
	}
	var warnings []string
	if w, err := ValidateK8sMem(memMB); err != nil {
		return K8sCreateResult{}, err
	} else if w != "" {
		warnings = append(warnings, w)
	}

	addons := append(append([]string{}, DefaultK8sAddons...), opts.Addons...)
	addons = dedupeStrings(addons)

	// Refuse to build over an existing cluster of the same name rather than
	// silently spawn colliding VM names.
	if existing, err := FindClusterVMs(cfg, ep, opts.Cluster); err == nil && len(existing) > 0 {
		return K8sCreateResult{}, fmt.Errorf("a cluster named %q already exists (%d VM(s) named %s-N); destroy it first with 'proxkey k8s destroy --name %s'", opts.Cluster, len(existing), opts.Cluster, opts.Cluster)
	}

	// 1. Spawn every node. Spawn injects the Secretive key at creation, so each
	//    VM is reachable over ssh as soon as its IP is known.
	nodes := make([]K8sNode, 0, n)
	users := make([]string, 0, n)
	for i := 1; i <= n; i++ {
		name := K8sNodeName(opts.Cluster, i)
		log(fmt.Sprintf("spawning %s (%d/%d)...", name, i, n))
		res, err := Spawn(cfg, ep, SpawnOptions{
			Name:      name,
			Node:      opts.Node,
			OSVersion: opts.OSVersion,
			Cores:     opts.Cores,
			MemoryMB:  memMB,
			DiskGB:    opts.DiskGB,
			Storage:   opts.Storage,
			CIUser:    defaultCIUser,
		})
		if err != nil {
			return K8sCreateResult{}, fmt.Errorf("spawn %s: %w", name, err)
		}
		if res.Warning != "" {
			warnings = append(warnings, fmt.Sprintf("%s: %s", name, res.Warning))
		}
		if res.Host == "" {
			return K8sCreateResult{}, fmt.Errorf("spawn %s: the VM is up but its IP could not be determined within the wait window, which a cluster join needs; a slow first boot can install the guest agent after the wait — retry, or if it persists check DHCP on the node", name)
		}
		role := "control-plane"
		if i > 1 && opts.Worker {
			role = "worker"
		}
		nodes = append(nodes, K8sNode{VMID: res.VMID, Name: name, Node: res.Node, Host: res.Host, Role: role})
		users = append(users, res.User)
	}

	// 2. Install microk8s on every node and wait until each is ready.
	for i, nd := range nodes {
		log(fmt.Sprintf("installing microk8s on %s (%s)...", nd.Name, nd.Host))
		if err := installMicrok8s(ep, users[i], nd.Host); err != nil {
			return K8sCreateResult{}, fmt.Errorf("install microk8s on %s: %w", nd.Name, err)
		}
		log(fmt.Sprintf("waiting for microk8s to be ready on %s...", nd.Name))
		if err := waitMicrok8sReady(ep, users[i], nd.Host, k8sReadyTimeout); err != nil {
			return K8sCreateResult{}, fmt.Errorf("microk8s did not become ready on %s: %w", nd.Name, err)
		}
	}

	// 3. Join nodes 2..N to node 1. A fresh add-node per join avoids any
	//    token-reuse ambiguity, and each join's connection string is rewritten to
	//    node 1's reachable IP.
	node1 := nodes[0]
	node1User := users[0]
	for i := 1; i < len(nodes); i++ {
		nd := nodes[i]
		log(fmt.Sprintf("joining %s to %s...", nd.Name, node1.Name))
		join, err := mintJoinCommand(ep, node1User, node1.Host)
		if err != nil {
			return K8sCreateResult{}, fmt.Errorf("mint join token on %s: %w", node1.Name, err)
		}
		if err := joinMicrok8s(ep, users[i], nd.Host, join, nd.Role == "worker"); err != nil {
			return K8sCreateResult{}, fmt.Errorf("join %s: %w", nd.Name, err)
		}
	}

	// 4. Enable addons on node 1 once the cluster is whole.
	if len(addons) > 0 {
		log(fmt.Sprintf("enabling addons: %s", strings.Join(addons, " ")))
		if out, err := guestRun(ep, node1User, node1.Host, "sudo microk8s enable "+strings.Join(addons, " ")); err != nil {
			warnings = append(warnings, fmt.Sprintf("enabling addons failed (%v); enable them by hand with 'microk8s enable %s'", err, strings.Join(addons, " ")))
		} else {
			_ = out
		}
	}

	result := K8sCreateResult{
		Cluster:      opts.Cluster,
		Context:      K8sContextName(opts.Cluster),
		Node1IP:      node1.Host,
		Nodes:        nodes,
		Addons:       addons,
		ConfigMerged: true,
	}

	// 5. Merge the kubeconfig locally so kubectl works immediately.
	log("merging kubeconfig into ~/.kube/config...")
	if err := mergeClusterConfig(ep, opts.Cluster, node1User, node1.Host); err != nil {
		result.ConfigMerged = false
		warnings = append(warnings, fmt.Sprintf("cluster is up but merging the kubeconfig failed (%v); run 'proxkey k8s config --name %s' once fixed", err, opts.Cluster))
	}

	result.Warning = strings.Join(warnings, "; ")
	return result, nil
}

// installMicrok8s installs the snap idempotently. `snap install` errors on an
// already-installed snap, so a presence check guards it, which also makes a
// re-run of create cheap.
func installMicrok8s(ep config.Endpoint, user, host string) error {
	script := "set -e; sudo snap list microk8s >/dev/null 2>&1 || sudo snap install microk8s --classic"
	_, err := guestRunTimeout(ep, user, host, script, k8sInstallTimeout)
	return err
}

// waitMicrok8sReady blocks until `microk8s status --wait-ready` reports the node
// running, or the timeout elapses. The snap needs a couple of minutes to come up
// on first boot, so the first attempts are expected to fail.
func waitMicrok8sReady(ep config.Endpoint, user, host string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		out, err := guestRun(ep, user, host, "sudo microk8s status --wait-ready --timeout 90")
		if err == nil && strings.Contains(out, "microk8s is running") {
			return nil
		}
		if err != nil {
			lastErr = err
		} else {
			lastErr = fmt.Errorf("status did not report running:\n%s", strings.TrimSpace(out))
		}
		if time.Now().After(deadline) {
			return lastErr
		}
		time.Sleep(10 * time.Second)
	}
}

// mintJoinCommand runs `microk8s add-node` on the seed node and returns a join
// connection string whose host is the seed's reachable IP.
func mintJoinCommand(ep config.Endpoint, user, node1IP string) (string, error) {
	out, err := guestRun(ep, user, node1IP, "sudo microk8s add-node --token-ttl 3600")
	if err != nil {
		return "", err
	}
	return parseJoinCommand(out, node1IP)
}

// joinMicrok8s runs the join on a follower node. Control-plane is the default;
// worker skips the control plane on that node.
func joinMicrok8s(ep config.Endpoint, user, host, joinConn string, worker bool) error {
	cmd := "sudo microk8s join " + joinConn
	if worker {
		cmd += " --worker"
	}
	// A join restarts services and re-runs the readiness gate, so give it room.
	_, err := guestRunTimeout(ep, user, host, cmd, k8sReadyTimeout)
	return err
}

// parseJoinCommand extracts the microk8s connection string from `add-node`
// output and rewrites its host to node1IP.
//
// add-node prints one `microk8s join <IP>:25000/<token>/<fingerprint>` line per
// interface it detected on the seed, and those IPs can include internal bridge
// addresses a workstation cannot reach. The token and fingerprint are identical
// across the lines, so we keep them and substitute the host we know is reachable.
func parseJoinCommand(output, node1IP string) (string, error) {
	re := regexp.MustCompile(`microk8s join (\S+)`)
	m := re.FindStringSubmatch(output)
	if m == nil {
		return "", fmt.Errorf("could not find a join command in add-node output:\n%s", strings.TrimSpace(output))
	}
	conn := m[1]
	slash := strings.IndexByte(conn, '/')
	if slash < 0 {
		return "", fmt.Errorf("unexpected join connection string %q (no token path)", conn)
	}
	hostport, rest := conn[:slash], conn[slash:]
	port := k8sJoinPort
	if _, p, err := net.SplitHostPort(hostport); err == nil && p != "" {
		port = p
	}
	return net.JoinHostPort(node1IP, port) + rest, nil
}

// rewriteKubeconfigServer rewrites every `server:` URL host in a kubeconfig to
// node1IP, preserving scheme and port. microk8s emits the node's default
// interface address, which is not necessarily the one we reach it on; the VM's
// primary IP is in the API server certificate's SANs at install time, so
// pointing at it keeps TLS verification working.
func rewriteKubeconfigServer(kubeconfig, node1IP string) string {
	re := regexp.MustCompile(`(?m)(server:\s*https://)([^\s:/]+)(:\d+)?`)
	return re.ReplaceAllString(kubeconfig, "${1}"+node1IP+"${3}")
}

// mergeClusterConfig fetches node 1's kubeconfig over ssh, points it at node 1's
// reachable IP, and merges it into the local kube config under the proxkey-<name>
// context.
func mergeClusterConfig(ep config.Endpoint, cluster, user, node1IP string) error {
	raw, err := guestRun(ep, user, node1IP, "sudo microk8s config")
	if err != nil {
		return fmt.Errorf("fetch kubeconfig: %w", err)
	}
	if !strings.Contains(raw, "apiVersion") {
		return fmt.Errorf("microk8s config returned no kubeconfig:\n%s", strings.TrimSpace(raw))
	}
	kubeconfig := rewriteKubeconfigServer(raw, node1IP)
	return mergeKubeconfig(cluster, kubeconfig)
}

// K8sConfig (re-)merges an existing cluster's kubeconfig locally. It is
// idempotent and is what create calls at the end; it can also be run on its own
// to repair the local config after an IP change. It leans on the ssh config
// block Spawn wrote for <cluster>-1 to find the seed, avoiding live IP discovery.
func K8sConfig(cfg *config.Config, ep config.Endpoint, cluster string) (string, error) {
	if err := ValidateClusterName(cluster); err != nil {
		return "", err
	}
	host, user, err := seedNodeAddress(cfg, ep, cluster)
	if err != nil {
		return "", err
	}
	if err := mergeClusterConfig(ep, cluster, user, host); err != nil {
		return "", err
	}
	return K8sContextName(cluster), nil
}

// seedNodeAddress returns the ssh host and user of <cluster>-1, from the managed
// ssh config block first (how Spawn recorded it), falling back to live discovery.
func seedNodeAddress(cfg *config.Config, ep config.Endpoint, cluster string) (host, user string, err error) {
	seedName := K8sNodeName(cluster, 1)
	blocks, _ := sshcfg.AllBlocks()
	for _, b := range blocks {
		if b.Endpoint == ep.Name && b.Name == seedName {
			u := b.User
			if u == "" {
				u = defaultCIUser
			}
			return b.HostName, u, nil
		}
	}
	// Fall back to the cluster resources + live discovery.
	client, err := ClientFor(ep)
	if err != nil {
		return "", "", err
	}
	resources, err := client.ClusterResources()
	if err != nil {
		return "", "", err
	}
	for _, r := range clusterVMs(resources, cluster) {
		if r.Name != seedName {
			continue
		}
		ip, err := discoverIP(client, ep, r)
		if err != nil {
			return "", "", fmt.Errorf("found seed node %s but could not determine its IP: %w", seedName, err)
		}
		return ip, defaultCIUser, nil
	}
	return "", "", fmt.Errorf("no seed node %s found for cluster %q; was it created with 'proxkey k8s create'?", seedName, cluster)
}

// --- destroy ----------------------------------------------------------------

// K8sDestroyResult reports a teardown.
type K8sDestroyResult struct {
	Cluster   string
	Cancelled bool
	Deleted   []K8sNode
	Warning   string
}

// K8sDestroy stops and deletes every VM of a cluster, then removes the local
// kube context and ssh config blocks. confirm is shown the VMs about to be
// destroyed and must return true to proceed; returning false cancels without
// deleting anything. progress (may be nil) narrates the teardown.
func K8sDestroy(cfg *config.Config, ep config.Endpoint, cluster string, confirm func([]K8sNode) (bool, error), progress func(string)) (K8sDestroyResult, error) {
	log := func(s string) {
		logging.Info("k8s destroy milestone", "cluster", cluster, "milestone", s)
		if progress != nil {
			progress(s)
		}
	}
	if err := ValidateClusterName(cluster); err != nil {
		return K8sDestroyResult{}, err
	}
	client, err := ClientFor(ep)
	if err != nil {
		return K8sDestroyResult{}, err
	}
	vms, err := FindClusterVMs(cfg, ep, cluster)
	if err != nil {
		return K8sDestroyResult{}, err
	}
	if len(vms) == 0 {
		return K8sDestroyResult{}, fmt.Errorf("no VMs named %s-N found for cluster %q", cluster, cluster)
	}

	planned := make([]K8sNode, 0, len(vms))
	for _, r := range vms {
		planned = append(planned, K8sNode{VMID: r.VMID, Name: r.Name, Node: r.Node, Host: "", Role: ""})
	}
	if confirm != nil {
		ok, err := confirm(planned)
		if err != nil {
			return K8sDestroyResult{}, err
		}
		if !ok {
			return K8sDestroyResult{Cluster: cluster, Cancelled: true}, nil
		}
	}

	var warnings []string
	var deleted []K8sNode
	for _, r := range vms {
		log(fmt.Sprintf("destroying %s (vmid %d) on %s...", r.Name, r.VMID, r.Node))
		if r.Status == "running" {
			upid, err := client.StopQemu(r.Node, r.VMID)
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("stop %s: %v", r.Name, err))
			} else if err := client.WaitTask(r.Node, upid, 3*time.Minute); err != nil {
				warnings = append(warnings, fmt.Sprintf("stop %s: %v", r.Name, err))
			}
		}
		upid, err := client.DeleteQemu(r.Node, r.VMID)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("delete %s: %v", r.Name, err))
			continue
		}
		if err := client.WaitTask(r.Node, upid, 5*time.Minute); err != nil {
			warnings = append(warnings, fmt.Sprintf("delete %s: %v", r.Name, err))
			continue
		}
		if _, err := sshcfg.RemoveBlock(ep.Name, r.VMID); err != nil {
			warnings = append(warnings, fmt.Sprintf("remove ssh block for %s: %v", r.Name, err))
		}
		deleted = append(deleted, K8sNode{VMID: r.VMID, Name: r.Name, Node: r.Node})
	}

	log("removing kube context...")
	if err := removeKubeContext(cluster); err != nil {
		warnings = append(warnings, err.Error())
	}

	return K8sDestroyResult{
		Cluster: cluster,
		Deleted: deleted,
		Warning: strings.Join(warnings, "; "),
	}, nil
}

// --- list -------------------------------------------------------------------

// K8sCluster is one derived cluster in a list.
type K8sCluster struct {
	Name       string    `json:"name"`
	Context    string    `json:"context"`
	HasContext bool      `json:"has_context"`
	Nodes      []K8sNode `json:"nodes"`
}

// K8sList returns the clusters proxkey can see, derived from the <name>-N VM
// naming convention and cross-referenced against local kube contexts. Live IP
// discovery is best-effort so a slow or agentless node never fails the listing.
func K8sList(cfg *config.Config, endpointName string) ([]K8sCluster, error) {
	eps, err := endpointsToUse(cfg, endpointName)
	if err != nil {
		return nil, err
	}
	contexts := kubeContexts()

	var clusters []K8sCluster
	for _, ep := range eps {
		client, err := ClientFor(ep)
		if err != nil {
			continue
		}
		resources, err := client.ClusterResources()
		if err != nil {
			continue
		}
		for name, vms := range groupClusterVMs(resources) {
			c := K8sCluster{
				Name:       name,
				Context:    K8sContextName(name),
				HasContext: contexts[K8sContextName(name)],
			}
			for _, r := range vms {
				nd := K8sNode{VMID: r.VMID, Name: r.Name, Node: r.Node}
				if ip, err := discoverIP(client, ep, r); err == nil {
					nd.Host = ip
				}
				nd.Role = r.Status
				c.Nodes = append(c.Nodes, nd)
			}
			clusters = append(clusters, c)
		}
	}
	sort.Slice(clusters, func(i, j int) bool { return clusters[i].Name < clusters[j].Name })
	return clusters, nil
}

// FindClusterVMs returns the VMs of a named cluster (<cluster>-N), sorted by
// node index, across the endpoint's cluster resources.
func FindClusterVMs(cfg *config.Config, ep config.Endpoint, cluster string) ([]proxmox.Resource, error) {
	client, err := ClientFor(ep)
	if err != nil {
		return nil, err
	}
	resources, err := client.ClusterResources()
	if err != nil {
		return nil, err
	}
	return clusterVMs(resources, cluster), nil
}

// clusterVMs filters resources to the VMs named <cluster>-N, sorted by N.
func clusterVMs(resources []proxmox.Resource, cluster string) []proxmox.Resource {
	re := regexp.MustCompile(`^` + regexp.QuoteMeta(cluster) + `-(\d+)$`)
	type indexed struct {
		idx int
		r   proxmox.Resource
	}
	var found []indexed
	for _, r := range resources {
		if r.Type != "qemu" {
			continue
		}
		m := re.FindStringSubmatch(r.Name)
		if m == nil {
			continue
		}
		idx, _ := strconv.Atoi(m[1])
		found = append(found, indexed{idx: idx, r: r})
	}
	sort.Slice(found, func(i, j int) bool { return found[i].idx < found[j].idx })
	out := make([]proxmox.Resource, 0, len(found))
	for _, f := range found {
		out = append(out, f.r)
	}
	return out
}

// groupClusterVMs buckets VMs into candidate clusters by the <name>-N naming
// convention. A group needs at least one member; single stray VMs like "web-1"
// are still surfaced (the list marks whether a kube context exists so the
// operator can tell a real cluster from a coincidence).
func groupClusterVMs(resources []proxmox.Resource) map[string][]proxmox.Resource {
	re := regexp.MustCompile(`^(.*)-(\d+)$`)
	groups := map[string][]proxmox.Resource{}
	for _, r := range resources {
		if r.Type != "qemu" {
			continue
		}
		m := re.FindStringSubmatch(r.Name)
		if m == nil || m[1] == "" {
			continue
		}
		groups[m[1]] = append(groups[m[1]], r)
	}
	for name := range groups {
		vms := groups[name]
		sort.Slice(vms, func(i, j int) bool {
			return clusterIndex(name, vms[i].Name) < clusterIndex(name, vms[j].Name)
		})
		groups[name] = vms
	}
	return groups
}

// clusterIndex extracts the trailing N of a <cluster>-N name, or a large number
// when it does not parse (so it sorts last).
func clusterIndex(cluster, name string) int {
	suffix := strings.TrimPrefix(name, cluster+"-")
	if n, err := strconv.Atoi(suffix); err == nil {
		return n
	}
	return 1 << 30
}

// --- guest exec -------------------------------------------------------------

// guestRun executes a shell command on a spawned guest over ssh and returns its
// stdout. The Secretive key is authorized on the guest (Spawn injected it at
// creation), so this is the automation path: pinned agent, BatchMode, no
// prompts. stdout and stderr are captured separately so callers parsing stdout
// (kubeconfig, join tokens) are not polluted by warnings on stderr.
func guestRun(ep config.Endpoint, user, host, command string) (string, error) {
	return guestRunTimeout(ep, user, host, command, 0)
}

// guestRunTimeout is guestRun with an optional wall-clock timeout (0 = none).
// It retries on an SSH agent (Secretive) refusal so a missed approval prompt
// during a long cluster build does not kill the whole run; see agentretry.go.
func guestRunTimeout(ep config.Endpoint, user, host, command string, timeout time.Duration) (string, error) {
	return withAgentRetry(func() (string, error) {
		return guestRunTimeoutOnce(ep, user, host, command, timeout)
	})
}

// guestRunTimeoutOnce performs a single guest exec attempt.
func guestRunTimeoutOnce(ep config.Endpoint, user, host, command string, timeout time.Duration) (string, error) {
	establishMaster(ep, user, host, false)
	cmd, err := sshCommand(ep, user, host, false, command)
	if err != nil {
		return "", err
	}
	logging.Debug("guest ssh exec", "endpoint", ep.Name, "user", user, "host", host, "command", command)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		return "", err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	var runErr error
	if timeout > 0 {
		select {
		case runErr = <-done:
		case <-time.After(timeout):
			_ = cmd.Process.Kill()
			<-done
			logging.Info("guest ssh exec timed out", "endpoint", ep.Name, "user", user, "host", host, "timeout", timeout.String())
			return stdout.String(), fmt.Errorf("ssh %s@%s: command timed out after %s", user, host, timeout)
		}
	} else {
		runErr = <-done
	}

	exitCode := 0
	if runErr != nil {
		exitCode = -1
		if ee, ok := runErr.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
		}
	}
	logging.Info("guest ssh exec done", "endpoint", ep.Name, "user", user, "host", host, "exit_code", exitCode)
	logging.Debug("guest ssh exec output", "endpoint", ep.Name, "host", host, "stdout", stdout.String(), "stderr", stderr.String())

	if runErr != nil {
		combined := strings.TrimSpace(stdout.String() + "\n" + stderr.String())
		if looksLikeHostKeyRejection(combined) {
			return stdout.String(), fmt.Errorf("ssh %s@%s refused: the guest's host key is not trusted; "+
				"ssh-keyscan it into ~/.ssh/known_hosts or set trust_new_hosts on the endpoint", user, host)
		}
		return stdout.String(), fmt.Errorf("ssh %s@%s: %w: %s", user, host, runErr, combined)
	}
	return stdout.String(), nil
}

// --- kubeconfig merge (kubectl) ---------------------------------------------

// mergeKubeconfig merges a cluster's kubeconfig into the local kube config under
// the proxkey-<cluster> namespace, using kubectl so no YAML is parsed by hand
// and nothing outside the proxkey-<cluster> entries is touched.
//
// kubectl is required: it is the clean, version-stable way to embed certs and
// write the merge. Its absence is reported with the raw kubeconfig so the
// operator can finish by hand.
func mergeKubeconfig(cluster, kubeconfig string) error {
	if _, err := exec.LookPath("kubectl"); err != nil {
		return fmt.Errorf("kubectl not found in PATH; install it to merge the cluster into ~/.kube/config. The cluster's kubeconfig is:\n\n%s", kubeconfig)
	}
	ctx := K8sContextName(cluster)

	src, err := writeTemp("proxkey-kubeconfig-*.yaml", kubeconfig)
	if err != nil {
		return err
	}
	defer os.Remove(src)

	server := kubectlView(src, "{.clusters[0].cluster.server}")
	if server == "" {
		return fmt.Errorf("could not read a server URL from the cluster's kubeconfig")
	}
	caData := kubectlView(src, "{.clusters[0].cluster.certificate-authority-data}")

	// Cluster entry, with the CA embedded from a temp PEM file.
	clusterArgs := []string{"config", "set-cluster", ctx, "--server=" + server}
	if caData != "" {
		caPEM, err := base64.StdEncoding.DecodeString(caData)
		if err != nil {
			return fmt.Errorf("decode cluster CA: %w", err)
		}
		caFile, err := writeTemp("proxkey-ca-*.crt", string(caPEM))
		if err != nil {
			return err
		}
		defer os.Remove(caFile)
		clusterArgs = append(clusterArgs, "--certificate-authority="+caFile, "--embed-certs=true")
	}
	if _, err := runKubectl(clusterArgs...); err != nil {
		return err
	}

	// Credentials: microk8s emits a token in current releases and a client
	// cert/key in older ones; a very old release used basic auth. Handle all.
	if err := setKubeCredentials(ctx, src); err != nil {
		return err
	}

	// Context tying the two together.
	if _, err := runKubectl("config", "set-context", ctx, "--cluster="+ctx, "--user="+ctx); err != nil {
		return err
	}
	return nil
}

// setKubeCredentials writes the user entry for ctx from the source kubeconfig.
func setKubeCredentials(ctx, src string) error {
	token := kubectlView(src, "{.users[0].user.token}")
	if token != "" {
		_, err := runKubectl("config", "set-credentials", ctx, "--token="+token)
		return err
	}
	clientCert := kubectlView(src, "{.users[0].user.client-certificate-data}")
	clientKey := kubectlView(src, "{.users[0].user.client-key-data}")
	if clientCert != "" && clientKey != "" {
		certFile, err := writeTempB64("proxkey-client-*.crt", clientCert)
		if err != nil {
			return err
		}
		defer os.Remove(certFile)
		keyFile, err := writeTempB64("proxkey-client-*.key", clientKey)
		if err != nil {
			return err
		}
		defer os.Remove(keyFile)
		_, err = runKubectl("config", "set-credentials", ctx,
			"--client-certificate="+certFile, "--client-key="+keyFile, "--embed-certs=true")
		return err
	}
	username := kubectlView(src, "{.users[0].user.username}")
	password := kubectlView(src, "{.users[0].user.password}")
	if username != "" {
		_, err := runKubectl("config", "set-credentials", ctx, "--username="+username, "--password="+password)
		return err
	}
	return fmt.Errorf("could not find usable credentials (token, client cert, or basic auth) in the cluster's kubeconfig")
}

// removeKubeContext deletes the proxkey-<cluster> context, cluster, and user from
// the local kube config. Each removal is best-effort — an already-absent entry
// is not an error worth failing a destroy over — and collected into one message.
func removeKubeContext(cluster string) error {
	if _, err := exec.LookPath("kubectl"); err != nil {
		return nil // nothing was merged without kubectl; nothing to clean
	}
	ctx := K8sContextName(cluster)
	var problems []string
	if _, err := runKubectl("config", "delete-context", ctx); err != nil && !isMissingKubeEntry(err) {
		problems = append(problems, err.Error())
	}
	if _, err := runKubectl("config", "delete-cluster", ctx); err != nil && !isMissingKubeEntry(err) {
		problems = append(problems, err.Error())
	}
	// delete-user is newer than delete-cluster; unset is the portable removal.
	if _, err := runKubectl("config", "unset", "users."+ctx); err != nil {
		problems = append(problems, err.Error())
	}
	if len(problems) > 0 {
		return fmt.Errorf("kube context cleanup: %s", strings.Join(problems, "; "))
	}
	return nil
}

// isMissingKubeEntry reports whether a kubectl config error is just "no such
// entry", which is fine when removing.
func isMissingKubeEntry(err error) bool {
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "no context") || strings.Contains(s, "no cluster") ||
		strings.Contains(s, "cannot be found") || strings.Contains(s, "not found")
}

// kubeContexts returns the set of context names in the local kube config.
func kubeContexts() map[string]bool {
	set := map[string]bool{}
	if _, err := exec.LookPath("kubectl"); err != nil {
		return set
	}
	out, err := runKubectl("config", "get-contexts", "-o", "name")
	if err != nil {
		return set
	}
	for _, line := range strings.Split(out, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			set[line] = true
		}
	}
	return set
}

// kubectlView reads a jsonpath value from a specific kubeconfig file, returning
// "" on any error (the caller decides whether an empty value is fatal).
func kubectlView(kubeconfig, jsonpath string) string {
	out, err := runKubectl("--kubeconfig", kubeconfig, "config", "view", "--raw", "-o", "jsonpath="+jsonpath)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

// runKubectl runs kubectl and returns stdout, folding stderr into the error.
func runKubectl(args ...string) (string, error) {
	cmd := exec.Command("kubectl", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("kubectl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

// --- small helpers ----------------------------------------------------------

// writeTemp writes content to a new 0600 temp file and returns its path.
func writeTemp(pattern, content string) (string, error) {
	f, err := os.CreateTemp("", pattern)
	if err != nil {
		return "", err
	}
	if _, err := f.WriteString(content); err != nil {
		f.Close()
		os.Remove(f.Name())
		return "", err
	}
	if err := f.Close(); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// writeTempB64 decodes standard base64 and writes the bytes to a 0600 temp file.
func writeTempB64(pattern, b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return "", fmt.Errorf("decode %s: %w", pattern, err)
	}
	return writeTemp(pattern, string(raw))
}

// dedupeStrings returns xs with duplicates removed, preserving first-seen order.
func dedupeStrings(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		x = strings.TrimSpace(x)
		if x == "" || seen[x] {
			continue
		}
		seen[x] = true
		out = append(out, x)
	}
	return out
}
