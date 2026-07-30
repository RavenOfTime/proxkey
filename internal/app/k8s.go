package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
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

	// Net selects how nodes get an address that does not change: dhcp (the
	// default, unchanged behaviour), static, nebula or tailscale. See
	// netmode.go.
	Net NetMode

	// Concurrency is how many nodes are provisioned at once. Zero takes
	// DefaultProvisionConcurrency. See parallel.go.
	Concurrency int
}

// K8sNode describes one node of a created or listed cluster.
type K8sNode struct {
	VMID int    `json:"vmid"`
	Name string `json:"name"`
	Node string `json:"node"` // PVE node hosting the VM
	Host string `json:"host"` // guest IP (DHCP; how proxkey reaches it over ssh)
	Role string `json:"role"` // "control-plane" | "worker"

	// OverlayIP is the node's stable Nebula address, empty when --nebula was not
	// used. When set it — not Host — is what the cluster is built on.
	OverlayIP string `json:"overlay_ip,omitempty"`
}

// clusterAddr is the address the CLUSTER uses for this node: the overlay address
// when there is one, the DHCP lease otherwise. Every cluster-internal reference
// (joins, API server advertisement, node IPs) goes through here, so the choice
// is made in exactly one place.
func (n K8sNode) clusterAddr() string {
	if n.OverlayIP != "" {
		return n.OverlayIP
	}
	return n.Host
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

	// Net is the networking mode the cluster was built with, and Network is its
	// human-readable description. Both are empty for a plain DHCP cluster.
	Net     string `json:"net,omitempty"`
	Network string `json:"network,omitempty"`
}

// K8sCreate spawns an N-node microk8s cluster and merges its kubeconfig locally.
//
// progress (may be nil) receives human-readable milestones so a long-running
// create can narrate itself; messages from a per-node stage are prefixed with
// the node they belong to, because parallel stages interleave.
//
// What runs in parallel and what does not is the whole design of this function:
//
//	SERIAL   address allocation and certificate signing, because the allocator
//	         reads a directory of certificates and then writes to it — two
//	         concurrent passes would hand out the same address.
//	SERIAL   template preparation, the guest-agent snippet, and vmid reservation:
//	         once-per-batch decisions that would be wrong to repeat concurrently.
//	PARALLEL clone, boot, address discovery, host-key pinning, overlay enrolment.
//	         This is where the time goes, and no node's copy depends on another's.
//	SERIAL   the seed's microk8s install, so the cluster exists before anything
//	         tries to join it.
//	PARALLEL the followers' microk8s installs, which are independent single-node
//	         installs until the moment they join.
//	SERIAL   the joins. Each one is a raft membership change in dqlite, and raft
//	         admits one configuration change at a time.
func K8sCreate(cfg *config.Config, ep config.Endpoint, opts K8sCreateOptions, progress func(string)) (K8sCreateResult, error) {
	var warnings []string
	sink := newProgressSink(progress)
	log := func(s string) {
		logging.Info("k8s create milestone", "cluster", opts.Cluster, "milestone", s)
		sink.emit("", s)
	}
	// nodeLog attributes a message to one node, so interleaved parallel output
	// stays readable.
	nodeLog := func(name, s string) {
		logging.Info("k8s create milestone", "cluster", opts.Cluster, "node", name, "milestone", s)
		sink.emit(name, s)
	}
	// warnings is appended to from parallel workers.
	var warnMu sync.Mutex
	warn := func(format string, args ...any) {
		warnMu.Lock()
		defer warnMu.Unlock()
		warnings = append(warnings, fmt.Sprintf(format, args...))
	}
	// Route SSH agent-refusal retry nudges to this create's progress stream for
	// its whole duration. It goes through the same serialising sink as everything
	// else: a nudge is raised from whichever worker goroutine hit the refusal, so
	// handing the raw callback over would let it interleave mid-line with a
	// parallel stage's output. See agentretry.go.
	if progress != nil {
		defer setActiveProgress(func(s string) { sink.emit("", s) })()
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
	concurrency, err := NormalizeConcurrency(opts.Concurrency)
	if err != nil {
		return K8sCreateResult{}, err
	}
	// One context for the whole build: the first node to fail cancels the long
	// waits every other node is sitting in.
	ctx, cancelBuild := context.WithCancel(context.Background())
	defer cancelBuild()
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

	// 0. Work out the addressing before anything exists. Allocating addresses,
	//    signing certificates and reading an auth key are all local (or read-only
	//    API) work, so a missing CA, an exhausted range or a malformed section
	//    fails in the first second rather than twenty minutes in with three VMs
	//    already built.
	names := make([]string, 0, n)
	for i := 1; i <= n; i++ {
		names = append(names, K8sNodeName(opts.Cluster, i))
	}
	backend, err := newNetBackend(cfg, ep, opts.Net)
	if err != nil {
		return K8sCreateResult{}, err
	}
	var overlay *overlayTuning
	if backend != nil {
		log("preparing " + backend.Describe() + "...")
		if err := backend.Plan(names); err != nil {
			return K8sCreateResult{}, err
		}
		overlay = backend.Overlay()
	}

	// 0b. Prepare everything the whole batch shares, once. The template, the
	//     cloud-init snippet and the vmids are all once-per-batch decisions:
	//     N workers each "bootstrapping the missing template" would build N
	//     templates, and /cluster/nextid is a read rather than a reservation, so
	//     N concurrent callers would be handed the same id and collide.
	version, err := NormalizeUbuntuVersion(opts.OSVersion)
	if err != nil {
		return K8sCreateResult{}, err
	}
	log("preparing the shared template and reserving vmids...")
	prep, err := prepareSpawn(ep, opts.Node, version, opts.Storage, "", defaultCIUser, log)
	if err != nil {
		return K8sCreateResult{}, err
	}
	// One pool for the whole batch: ids are reserved in a single pass (concurrent
	// /cluster/nextid reads would all return the same number), and it can supply a
	// replacement when an id turns out to have been taken since.
	vmidPool, err := newVMIDPool(prep.client, n)
	if err != nil {
		return K8sCreateResult{}, err
	}

	// 1. Provision every node at once. This is where a cluster create spends its
	//    time — a disk clone, a cloud image's first boot, a DHCP lease — and none
	//    of it on node 2 depends on node 1.
	nodes := make([]K8sNode, n)
	users := make([]string, n)
	if n > 1 {
		log(fmt.Sprintf("provisioning %d nodes, up to %d at a time...", n, concurrency))
	}
	err = parallelStage(ctx, n, concurrency,
		func(i int) string { return "spawn " + names[i] },
		func(ctx context.Context, i int) error {
			name := names[i]
			nodeLog(name, "creating the VM...")
			spawnOpts := SpawnOptions{
				Name:      name,
				Node:      opts.Node,
				OSVersion: opts.OSVersion,
				Cores:     opts.Cores,
				MemoryMB:  memMB,
				DiskGB:    opts.DiskGB,
				Storage:   opts.Storage,
				CIUser:    defaultCIUser,
				Progress:  sink.nodeFn(name),
			}
			// A backend that sets the guest's own address (static) supplies its
			// cloud-init networking here, which also tells the spawn the address in
			// advance so it can skip discovery entirely.
			if backend != nil {
				if sn, ok := backend.SpawnNet(name); ok {
					spawnOpts.IPConfig = sn.IPConfig
					spawnOpts.Nameserver = sn.Nameserver
					spawnOpts.KnownIP = sn.KnownIP
				}
			}
			res, err := spawnFromPrep(ctx, ep, prep, spawnOpts, vmidPool)
			if err != nil {
				return err
			}
			if res.Warning != "" {
				warn("%s: %s", name, res.Warning)
			}
			if res.Host == "" {
				return fmt.Errorf("the VM is up but its IP could not be determined within the wait window, which a cluster join needs; " +
					"a slow first boot can install the guest agent after the wait — retry, or if it persists check DHCP on the node")
			}
			role := "control-plane"
			if i > 0 && opts.Worker {
				role = "worker"
			}
			nodes[i] = K8sNode{VMID: res.VMID, Name: name, Node: res.Node, Host: res.Host, Role: role}
			users[i] = res.User
			nodeLog(name, "ready at "+res.Host)
			return nil
		})
	if err != nil {
		return K8sCreateResult{}, err
	}

	// 1a. Authenticate to every new guest once, in node order, before any stage
	//     that needs them. Nothing above this point has ever spoken SSH to a guest:
	//     the key goes in through cloud-init and the host key comes out through the
	//     Proxmox API, so the first signature for each node would otherwise fall
	//     inside whichever parallel stage happens to be next.
	//
	//     Doing it here buys the operator two things the gate alone cannot. The
	//     prompts arrive at one predictable moment — after the VMs have addresses,
	//     before the long installs — rather than scattered across twenty minutes of
	//     build. And they arrive in node order, so "approve three prompts for
	//     lab-1, lab-2, lab-3" is a thing someone can sit and do.
	if err := warmNodeMasters(ctx, ep, prep.nodeIP, nodes, users, log, nodeLog); err != nil {
		return K8sCreateResult{}, err
	}

	// 1b. Enrol every node on the overlay, BEFORE microk8s exists. microk8s reads
	//     the machine's addresses when it first starts and bakes them into its
	//     certificates and its datastore, so the overlay address has to be present
	//     on the node before that happens — retrofitting it afterwards means
	//     rewriting state that is already replicated. Static and DHCP modes have
	//     nothing to enrol and fall straight through.
	//
	//     Enrolment is per-node and independent, so it fans out too. The addresses
	//     and certificates it installs were all decided serially in Plan, above.
	if backend != nil && overlay != nil {
		log(fmt.Sprintf("enrolling %d nodes in the %s overlay...", n, backend.Mode()))
		err = parallelStage(ctx, n, concurrency,
			func(i int) string { return "enrol " + names[i] + " in the " + string(backend.Mode()) + " overlay" },
			func(ctx context.Context, i int) error {
				nd := &nodes[i]
				nodeLog(nd.Name, "joining the overlay...")
				user, host := users[i], nd.Host
				run := func(script string, timeout time.Duration) (string, error) {
					if err := ctx.Err(); err != nil {
						return "", err
					}
					return guestRunTimeout(ep, user, host, script, timeout)
				}
				addr, err := backend.Enroll(run, nd.Name)
				if err != nil {
					return err
				}
				nd.OverlayIP = addr
				nodeLog(nd.Name, "on the overlay at "+addr)
				return nil
			})
		if err != nil {
			return K8sCreateResult{}, err
		}
	}

	// 2. Install microk8s. installNode is one node's full install: the launch
	//    configuration (which must land BEFORE the snap, since its install hook
	//    reads it before generating a certificate or rendering the CNI manifest —
	//    the only moment a node's identity can be set rather than corrected), the
	//    snap itself, and the readiness gate.
	installNode := func(ctx context.Context, i int) error {
		nd := &nodes[i]
		if overlay != nil {
			nodeLog(nd.Name, "binding microk8s to "+nd.OverlayIP+" before install...")
			if err := prepareMicrok8sForOverlay(ep, users[i], nd.Host, nd.OverlayIP, overlay.CNIMTU); err != nil {
				return fmt.Errorf("write the microk8s launch configuration: %w", err)
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		nodeLog(nd.Name, "installing microk8s (the snap takes a few minutes on first boot)...")
		if err := installMicrok8s(ep, users[i], nd.Host); err != nil {
			return fmt.Errorf("install microk8s: %w", err)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		nodeLog(nd.Name, "waiting for microk8s to be ready...")
		if err := waitMicrok8sReady(ep, users[i], nd.Host, k8sReadyTimeout); err != nil {
			return fmt.Errorf("microk8s did not become ready: %w", err)
		}
		nodeLog(nd.Name, "microk8s is ready")
		return nil
	}

	// The seed goes first, on its own. It is the cluster: nothing can join until
	// it exists, and a failure here should surface before N-1 other nodes have
	// spent minutes installing a snap they will never use.
	if err := installNode(ctx, 0); err != nil {
		return K8sCreateResult{}, fmt.Errorf("install microk8s on %s: %w", nodes[0].Name, err)
	}

	// The followers are independent single-node installs until the moment they
	// join, so they run together.
	if n > 1 {
		log(fmt.Sprintf("installing microk8s on the remaining %d nodes, up to %d at a time...", n-1, concurrency))
		err = parallelStage(ctx, n-1, concurrency,
			func(i int) string { return "install microk8s on " + names[i+1] },
			func(ctx context.Context, i int) error { return installNode(ctx, i+1) })
		if err != nil {
			return K8sCreateResult{}, err
		}
	}

	// 2b. Pin Calico's address autodetection to the overlay device on the seed,
	//     before any join. It is a DaemonSet-wide setting, so the seed's value is
	//     the cluster's; setting it first also stops microk8s substituting its own
	//     guess during the first join.
	if overlay != nil {
		log("pinning Calico address autodetection to the overlay...")
		if err := pinCalicoToOverlay(ep, users[0], nodes[0].Host, overlay.TunDev); err != nil {
			warn("could not pin Calico to %s (%v); pod networking may "+
				"follow the DHCP address and break when the lease changes", overlay.TunDev, err)
		}
	}

	// 3. Join nodes 2..N to node 1, ONE AT A TIME.
	//
	//    This is the one stage where staying serial costs real time, so it is worth
	//    saying exactly why, because the obvious reading of the upstream code says
	//    parallel joins would be safe:
	//
	//    They are, for data integrity. The cluster agent guards its token store and
	//    its dqlite rebind with mutexes (added specifically to support joining
	//    several nodes at once), the joining node adds ITSELF to raft as a spare,
	//    and raft rejects a concurrent configuration change with a retryable error
	//    that go-dqlite retries until it lands. Nothing corrupts.
	//
	//    What is not safe is believing the result. `microk8s join` waits a bounded
	//    time for the node to appear and then exits 0 REGARDLESS — so under
	//    contention it reports success for a membership that has not committed,
	//    and the next step builds on a cluster that is not yet the shape it claims.
	//    Canonical's own test suite joins strictly sequentially, and that is the
	//    only pattern upstream actually exercises.
	//
	//    Serialising also side-steps the one genuinely unguarded race up there:
	//    `add-node` appends to the token file from a separate process with no lock,
	//    while the agent rewrites that same file when it consumes a token. Minting
	//    each token immediately before its own join, with no join in flight, means
	//    the two never overlap.
	//
	//    A fresh add-node per join avoids any token-reuse ambiguity, and each
	//    join's connection string is rewritten to node 1's cluster address — the
	//    overlay address when there is one, so the join record every node keeps is
	//    the one that will not change.
	node1 := nodes[0]
	node1User := users[0]
	for i := 1; i < len(nodes); i++ {
		nd := nodes[i]
		// Prove the follower can reach the seed on the address it is about to be
		// told to join, before it is told to join it. A join to an unreachable
		// address hangs for minutes and then fails with nothing useful in it.
		if overlay != nil {
			if _, err := guestRunTimeout(ep, users[i], nd.Host, overlayPeerCheckScript(node1.OverlayIP), nebulaProbeTimeout); err != nil {
				return K8sCreateResult{}, fmt.Errorf("%s cannot reach %s at its overlay address %s, so it cannot join: %w",
					nd.Name, node1.Name, node1.OverlayIP, err)
			}
		}
		log(fmt.Sprintf("joining %s to %s at %s...", nd.Name, node1.Name, node1.clusterAddr()))
		join, err := mintJoinCommand(ep, node1User, node1.Host, node1.clusterAddr())
		if err != nil {
			return K8sCreateResult{}, fmt.Errorf("mint join token on %s: %w", node1.Name, err)
		}
		if err := joinMicrok8s(ep, users[i], nd.Host, join, nd.Role == "worker"); err != nil {
			return K8sCreateResult{}, fmt.Errorf("join %s: %w", nd.Name, err)
		}
	}

	// 3b. Assert the end-to-end outcome: every node's InternalIP is one of the
	//     overlay addresses proxkey assigned. Everything above is a means to this
	//     one fact, and a node that slipped back onto its DHCP lease is exactly
	//     the failure this feature exists to prevent — so it is checked rather
	//     than assumed. It is a warning, not an error: the cluster is up and
	//     usable, it just will not survive a lease change.
	if overlay != nil {
		log("verifying every node registered on its overlay address...")
		off, err := checkNodesOnOverlay(ep, node1User, node1.Host, nodes)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("could not verify the nodes' addresses (%v); "+
				"check with: kubectl --context %s get nodes -o wide", err, K8sContextName(opts.Cluster)))
		} else if len(off) > 0 {
			warnings = append(warnings, fmt.Sprintf("these nodes registered on a non-overlay address (%s), "+
				"so the cluster is NOT protected from a DHCP lease change; destroying and re-creating the cluster "+
				"is the reliable fix, because microk8s records a node's address permanently at join time",
				strings.Join(off, ", ")))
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
	if backend != nil {
		result.Net = string(backend.Mode())
		result.Network = backend.Describe()
	}

	// 5. Merge the kubeconfig locally so kubectl works immediately.
	//
	//    Which address the local kubeconfig points at is a different question from
	//    which address the cluster uses internally. The overlay address is the
	//    stable one, but it is only useful to a workstation that is itself on the
	//    overlay — so it is used when it can actually be reached from here, and
	//    the DHCP lease (with a warning saying so) when it cannot.
	kubeHost := node1.Host
	if overlay != nil {
		if reachableFromHere(node1.OverlayIP, k8sAPIPort) {
			kubeHost = node1.OverlayIP
		} else {
			warnings = append(warnings, fmt.Sprintf(
				"this workstation cannot reach %s:%s, so the kubeconfig points at the DHCP address %s, "+
					"which will stop working when the lease changes. The cluster itself is on the overlay and is unaffected. "+
					"Put this machine on the overlay and re-run 'proxkey k8s config --name %s' to switch it over",
				node1.OverlayIP, k8sAPIPort, node1.Host, opts.Cluster))
		}
	}
	log("merging kubeconfig into ~/.kube/config...")
	if err := mergeClusterConfigAt(ep, opts.Cluster, node1User, node1.Host, kubeHost); err != nil {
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
// connection string whose host is advertiseIP.
//
// sshHost is how proxkey reaches the seed (always the DHCP lease — proxkey's own
// workstation is not necessarily on the overlay); advertiseIP is the address the
// JOINING node will dial and remember, which is the overlay address whenever
// there is one. Keeping the two apart is the whole trick: provisioning uses the
// address that works today, the cluster records the address that works forever.
func mintJoinCommand(ep config.Endpoint, user, sshHost, advertiseIP string) (string, error) {
	out, err := guestRun(ep, user, sshHost, "sudo microk8s add-node --token-ttl 3600")
	if err != nil {
		return "", err
	}
	return parseJoinCommand(out, advertiseIP)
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
	return mergeClusterConfigAt(ep, cluster, user, node1IP, node1IP)
}

// mergeClusterConfigAt is mergeClusterConfig with the ssh address and the
// address written into the kubeconfig separated, so a cluster on an overlay can
// be reached over ssh at its DHCP lease while the kubeconfig records the stable
// overlay address.
func mergeClusterConfigAt(ep config.Endpoint, cluster, user, sshHost, serverHost string) error {
	raw, err := guestRun(ep, user, sshHost, "sudo microk8s config")
	if err != nil {
		return fmt.Errorf("fetch kubeconfig: %w", err)
	}
	if !strings.Contains(raw, "apiVersion") {
		return fmt.Errorf("microk8s config returned no kubeconfig:\n%s", strings.TrimSpace(raw))
	}
	kubeconfig := rewriteKubeconfigServer(raw, serverHost)
	return mergeKubeconfig(cluster, kubeconfig)
}

// reachableFromHere reports whether a TCP connection to host:port can be made
// from this machine within a short window. It answers one question only — "is
// this workstation on the overlay?" — and a negative is an ordinary outcome, not
// an error.
func reachableFromHere(host, port string) bool {
	if host == "" {
		return false
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), overlayReachTimeout)
	if err != nil {
		logging.Debug("overlay not reachable from this workstation", "host", host, "port", port, "err", err.Error())
		return false
	}
	_ = conn.Close()
	return true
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

// --- ssh master warm-up ------------------------------------------------------

// warmupProbe reports whether a guest is answering on ssh yet.
//
// Skipping a node that is not listening is worth the extra round trip: a master
// against a closed port fails with "Connection closed by <ip>", which the retry
// layer reads — correctly, in its usual context — as a login that ran out of
// grace, and the operator would get a burst of "approve the prompt" nudges for a
// prompt that was never raised.
//
// Indirected so the warm-up pass can be tested without a listening host.
var warmupProbe = func(host string) bool { return reachableFromHere(host, "22") }

// warmNodeMasters authenticates to the PVE node and to every guest once, one at a
// time, before the parallel stages that will use those connections.
//
// The gate in mux.go already guarantees that only one Secure Enclave prompt is
// ever in flight; this pass decides WHEN they happen and in WHAT ORDER, which is
// the difference between "approve three prompts now, for lab-1, lab-2, lab-3" and
// three unannounced prompts arriving during a snap install twelve minutes apart.
//
// Only an unapproved key stops the build. Anything else — a guest whose sshd is
// still coming up, a host key that could not be pinned, a node off the network —
// is left to the stage that actually needs the connection, which knows what it
// was doing and says so; a pre-flight step that failed a build for a reason the
// real stage would have handled would be worse than no pre-flight step at all.
func warmNodeMasters(ctx context.Context, ep config.Endpoint, nodeIP string, nodes []K8sNode, users []string,
	log func(string), nodeLog func(string, string)) error {
	if _, ok := controlPath(); !ok {
		// Multiplexing is off (PROXKEY_NO_MUX, or no usable socket path). There is no
		// master to warm and every command will authenticate on its own — still one
		// prompt at a time, because the gate wraps those attempts too.
		return nil
	}
	log("authenticating to each node in turn — approve the SSH key prompt if one appears...")

	// The PVE node first. It is normally already up from the shared preparation
	// above, in which case this costs nothing and prompts for nothing; it is worth
	// doing anyway because a k8s create whose template already existed may never
	// have touched the node.
	if nodeIP != "" {
		if err := warmOneMaster(ctx, ep, "root", nodeIP); err != nil {
			logging.Debug("pve node ssh master warm-up failed", "node_ip", nodeIP, "err", err.Error())
		}
	}

	for i := range nodes {
		if err := ctx.Err(); err != nil {
			return err
		}
		nd := nodes[i]
		if nd.Host == "" || users[i] == "" {
			continue
		}
		if !warmupProbe(nd.Host) {
			// sshd is not answering yet. Skip rather than spend an attempt and print a
			// failure: the stage that needs this node will establish its master then,
			// still one prompt at a time.
			nodeLog(nd.Name, "not answering on ssh yet; its key approval will come later")
			continue
		}
		nodeLog(nd.Name, "authenticating (approve the SSH key prompt if shown)...")
		if err := warmOneMaster(ctx, ep, users[i], nd.Host); err != nil {
			if errors.Is(err, errAgentApproval) {
				return fmt.Errorf("authenticate to %s at %s: %w", nd.Name, nd.Host, err)
			}
			logging.Info("ssh master warm-up failed", "node", nd.Name, "host", nd.Host, "err", err.Error())
			nodeLog(nd.Name, "could not open a shared ssh connection yet; continuing")
			continue
		}
		nodeLog(nd.Name, "authenticated")
	}
	return nil
}

// warmOneMaster establishes one host's master under the agent-refusal retry, so a
// prompt the operator misses at this point gets the same nudge, notification and
// second chance it would get anywhere else.
func warmOneMaster(ctx context.Context, ep config.Endpoint, user, host string) error {
	_, err := withAgentRetry(func() (string, error) {
		return "", establishMasterCtx(ctx, ep, user, host, false)
	})
	return err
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
