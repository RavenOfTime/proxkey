package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/RavenOfTime/proxkey/internal/app"
	"github.com/RavenOfTime/proxkey/internal/config"
)

const k8sUsage = `proxkey k8s - provision and manage microk8s clusters on Proxmox

Usage:
  proxkey k8s create --name N [flags]   Spawn an N-node microk8s cluster
  proxkey k8s config --name N [flags]   Merge a cluster's kubeconfig locally
  proxkey k8s destroy --name N [flags]  Delete a cluster's VMs and local entries
  proxkey k8s list [--endpoint X]       List proxkey-provisioned clusters

create flags:
  --name N       Cluster name (required); VMs are named <name>-1..N
  --nodes N      Number of nodes (default 3; 3+ gives an HA control plane)
  --node X       Target PVE node (prompts to choose when omitted)
  --os V         Ubuntu LTS: 22.04 | 24.04 | 26.04 (default 26.04)
  --cores N      vCPUs per node (default 2)
  --mem MB       Memory per node in MB (default 4096; refuses < 1024)
  --disk GB      Disk size per node in GB (default 10)
  --storage S    Image storage (default: an images-capable storage)
  --addons L     Comma-separated addons on top of dns,hostpath-storage
  --worker       Join nodes 2..N as workers instead of control-plane
  --net M        How nodes get an address that does not change:
                   dhcp       (default) take a lease and hope it stays
                   static     fixed LAN address set before the guest boots
                   nebula     a second address on your Nebula overlay
                   tailscale  a second address on your tailnet
                 Configure a mode once with 'proxkey net <mode> setup'.
  --nebula       Alias for --net nebula
  --concurrency N  Provision this many nodes at once (default 4, max 16).
                 1 restores the old fully-sequential build.
  --endpoint X   Endpoint name (optional when unambiguous)

config/destroy flags:
  --name N       Cluster name (required)
  --endpoint X   Endpoint name (optional when unambiguous)
  --yes          destroy: skip the confirmation prompt
`

func cmdK8s(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, k8sUsage)
		os.Exit(2)
	}
	switch args[0] {
	case "create":
		return cmdK8sCreate(args[1:])
	case "config":
		return cmdK8sConfig(args[1:])
	case "destroy":
		return cmdK8sDestroy(args[1:])
	case "list":
		return cmdK8sList(args[1:])
	case "help", "-h", "--help":
		fmt.Print(k8sUsage)
		return nil
	default:
		fmt.Fprintf(os.Stderr, "unknown k8s subcommand %q\n\n%s", args[0], k8sUsage)
		os.Exit(2)
		return nil
	}
}

func cmdK8sCreate(args []string) error {
	fs := flag.NewFlagSet("k8s create", flag.ExitOnError)
	name := fs.String("name", "", "cluster name (required)")
	nodes := fs.Int("nodes", app.DefaultK8sNodes, "number of nodes")
	node := fs.String("node", "", "target PVE node (prompts when omitted)")
	osVer := fs.String("os", app.DefaultUbuntuVersion, "Ubuntu LTS: 22.04 | 24.04 | 26.04")
	cores := fs.Int("cores", 2, "vCPUs per node")
	mem := fs.Int("mem", app.DefaultK8sMemMB, "memory per node in MB")
	disk := fs.Int("disk", 10, "disk size per node in GB")
	storage := fs.String("storage", "", "image storage (default: an images-capable storage)")
	addons := fs.String("addons", "", "comma-separated addons on top of dns,hostpath-storage")
	worker := fs.Bool("worker", false, "join nodes 2..N as workers instead of control-plane")
	netMode := fs.String("net", "", "how nodes get a stable address: dhcp | static | nebula | tailscale")
	nebula := fs.Bool("nebula", false, "alias for --net nebula")
	concurrency := fs.Int("concurrency", 0, "provision this many nodes at once (default 4, max 16; 1 = sequential)")
	endpoint := fs.String("endpoint", "", "endpoint name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*name) == "" {
		return fmt.Errorf("usage: proxkey k8s create --name <name> [--nodes N] [--node X] [--os V] [--cores N] [--mem MB] [--disk GB] [--storage S] [--addons L] [--worker] [--net M] [--endpoint X]")
	}
	// --nebula predates --net and stays as an alias. Setting both to different
	// values is a contradiction worth refusing rather than silently resolving.
	if *nebula {
		if m := strings.TrimSpace(*netMode); m != "" && m != string(app.NetNebula) {
			return fmt.Errorf("--nebula and --net %s contradict each other; pass only --net", m)
		}
		*netMode = string(app.NetNebula)
	}
	mode, err := app.ParseNetMode(*netMode)
	if err != nil {
		return err
	}
	// Validate before anything is created, so a typo does not surface after the
	// first VM exists.
	if _, err := app.NormalizeConcurrency(*concurrency); err != nil {
		return err
	}
	if err := app.ValidateClusterName(*name); err != nil {
		return err
	}
	if *nodes < 1 {
		return fmt.Errorf("--nodes must be at least 1")
	}
	if w, err := app.ValidateK8sMem(*mem); err != nil {
		return err
	} else if w != "" {
		fmt.Fprintf(os.Stderr, "warning: %s\n", w)
	}

	cfg, err := config.Load()
	if err != nil {
		return err
	}
	// Fail on a missing section before a single VM is created, and offer to fill
	// it in when there is somebody at the keyboard to answer.
	if cfg, err = ensureNetConfigured(cfg, mode); err != nil {
		return err
	}
	ep, err := resolveSpawnEndpoint(cfg, *endpoint)
	if err != nil {
		return err
	}
	chosenNode := *node
	if chosenNode == "" {
		chosenNode, err = promptNode(ep)
		if err != nil {
			return err
		}
	}

	fmt.Printf("Creating %d-node cluster %q on node %s (Ubuntu %s, %d cores, %d MB, %d GB per node)...\n",
		*nodes, *name, chosenNode, *osVer, *cores, *mem, *disk)
	if mode != app.NetDHCP {
		fmt.Printf("Addressing: --net %s — the cluster will be built on addresses that do not change.\n", mode)
	}
	if lanes, _ := app.NormalizeConcurrency(*concurrency); lanes > 1 && *nodes > 1 {
		fmt.Printf("Provisioning up to %d nodes at a time; per-node output is prefixed with the node name.\n", lanes)
	}

	res, err := app.K8sCreate(cfg, ep, app.K8sCreateOptions{
		Cluster:     *name,
		Nodes:       *nodes,
		Node:        chosenNode,
		OSVersion:   *osVer,
		Cores:       *cores,
		MemoryMB:    *mem,
		DiskGB:      *disk,
		Storage:     *storage,
		Addons:      splitAddons(*addons),
		Worker:      *worker,
		Net:         mode,
		Concurrency: *concurrency,
	}, func(msg string) { fmt.Printf("  %s\n", msg) })
	if err != nil {
		return err
	}
	if res.Warning != "" {
		fmt.Fprintf(os.Stderr, "warning: %s\n", res.Warning)
	}

	fmt.Printf("\ncluster %q ready (%d nodes, context %s)\n", res.Cluster, len(res.Nodes), res.Context)
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	if hasOverlayIPs(res.Nodes) {
		fmt.Fprintln(w, "  NODE\tVMID\tPVE-NODE\tIP (DHCP)\tOVERLAY\tROLE")
		for _, n := range res.Nodes {
			fmt.Fprintf(w, "  %s\t%d\t%s\t%s\t%s\t%s\n", n.Name, n.VMID, n.Node, n.Host, n.OverlayIP, n.Role)
		}
	} else {
		fmt.Fprintln(w, "  NODE\tVMID\tPVE-NODE\tIP\tROLE")
		for _, n := range res.Nodes {
			fmt.Fprintf(w, "  %s\t%d\t%s\t%s\t%s\n", n.Name, n.VMID, n.Node, n.Host, n.Role)
		}
	}
	w.Flush()
	if res.Network != "" {
		fmt.Printf("\n  Addressing: %s\n", res.Network)
		if hasOverlayIPs(res.Nodes) {
			fmt.Printf("  The cluster is bound to its overlay addresses, so DHCP leases may change\n" +
				"  underneath it without breaking membership or certificates.\n")
		} else {
			fmt.Printf("  The nodes' addresses were assigned at creation and will not change.\n")
		}
	}
	fmt.Printf("\n  kubectl --context %s get nodes\n", res.Context)
	return nil
}

func cmdK8sConfig(args []string) error {
	fs := flag.NewFlagSet("k8s config", flag.ExitOnError)
	name := fs.String("name", "", "cluster name (required)")
	endpoint := fs.String("endpoint", "", "endpoint name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*name) == "" {
		return fmt.Errorf("usage: proxkey k8s config --name <name> [--endpoint X]")
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ep, err := resolveSpawnEndpoint(cfg, *endpoint)
	if err != nil {
		return err
	}
	ctx, err := app.K8sConfig(cfg, ep, *name)
	if err != nil {
		return err
	}
	fmt.Printf("merged kubeconfig for %q into ~/.kube/config (context %s)\n", *name, ctx)
	fmt.Printf("  kubectl --context %s get nodes\n", ctx)
	return nil
}

func cmdK8sDestroy(args []string) error {
	fs := flag.NewFlagSet("k8s destroy", flag.ExitOnError)
	name := fs.String("name", "", "cluster name (required)")
	endpoint := fs.String("endpoint", "", "endpoint name")
	yes := fs.Bool("yes", false, "skip the confirmation prompt")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*name) == "" {
		return fmt.Errorf("usage: proxkey k8s destroy --name <name> [--endpoint X] [--yes]")
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ep, err := resolveSpawnEndpoint(cfg, *endpoint)
	if err != nil {
		return err
	}

	in := bufio.NewReader(os.Stdin)
	confirm := func(vms []app.K8sNode) (bool, error) {
		fmt.Printf("This will PERMANENTLY delete %d VM(s) for cluster %q:\n", len(vms), *name)
		for _, v := range vms {
			fmt.Printf("  - %s (vmid %d) on %s\n", v.Name, v.VMID, v.Node)
		}
		if *yes {
			return true, nil
		}
		return promptYesNo(in, "Proceed?", false), nil
	}

	res, err := app.K8sDestroy(cfg, ep, *name, confirm, func(msg string) { fmt.Printf("  %s\n", msg) })
	if err != nil {
		return err
	}
	if res.Cancelled {
		fmt.Println("cancelled; nothing was deleted")
		return nil
	}
	fmt.Printf("destroyed cluster %q (%d VM(s) removed)\n", res.Cluster, len(res.Deleted))
	if res.Warning != "" {
		fmt.Fprintf(os.Stderr, "warning: %s\n", res.Warning)
	}
	return nil
}

func cmdK8sList(args []string) error {
	fs := flag.NewFlagSet("k8s list", flag.ExitOnError)
	endpoint := fs.String("endpoint", "", "endpoint name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	clusters, err := app.K8sList(cfg, *endpoint)
	if err != nil {
		return err
	}
	if len(clusters) == 0 {
		fmt.Println("No clusters found.")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "CLUSTER\tNODES\tCONTEXT\tNODE\tVMID\tPVE-NODE\tIP\tSTATUS")
	for _, c := range clusters {
		ctxMark := ""
		if c.HasContext {
			ctxMark = c.Context
		}
		for i, n := range c.Nodes {
			cluster, count, ctx := "", "", ""
			if i == 0 {
				cluster = c.Name
				count = fmt.Sprintf("%d", len(c.Nodes))
				ctx = ctxMark
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\n",
				cluster, count, ctx, n.Name, n.VMID, n.Node, n.Host, n.Role)
		}
	}
	return w.Flush()
}

// splitAddons parses a comma-separated addon list into a trimmed, non-empty
// slice.
func splitAddons(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// hasOverlayIPs reports whether any node carries an overlay address, which is
// what decides whether the summary table needs a column for it.
func hasOverlayIPs(nodes []app.K8sNode) bool {
	for _, n := range nodes {
		if n.OverlayIP != "" {
			return true
		}
	}
	return false
}

// ensureNetConfigured checks that the chosen mode has a configuration section,
// offering to create one when there is a terminal to answer the prompt. It
// returns the (possibly reloaded) config.
func ensureNetConfigured(cfg *config.Config, mode app.NetMode) (*config.Config, error) {
	var (
		missing bool
		absent  error
		setup   func([]string, *bufio.Reader) error
		intro   string
	)
	switch mode {
	case app.NetStatic:
		missing, absent, setup = cfg.StaticIPs == nil, app.StaticIPsNotConfiguredError(), runStaticSetup
		intro = "--net static needs a LAN address block to assign from, and none is configured yet."
	case app.NetNebula:
		missing, absent, setup = cfg.Nebula == nil, app.NebulaNotConfiguredError(), runNebulaSetup
		intro = "--net nebula needs to know where your overlay is, and it is not configured yet.\n" +
			"proxkey joins an overlay you already run; it will not create one."
	case app.NetTailscale:
		missing, absent, setup = cfg.Tailscale == nil, app.TailscaleNotConfiguredError(), runTailscaleSetup
		intro = "--net tailscale needs a tailnet auth key, and none is configured yet."
	default:
		return cfg, nil
	}
	if !missing {
		return cfg, nil
	}
	if !isTerminal() {
		return nil, absent
	}
	fmt.Println(intro)
	// One reader for both prompts: a second bufio.Reader on stdin can swallow
	// input the first buffered ahead.
	in := bufio.NewReader(os.Stdin)
	if !promptYesNo(in, "Configure it now?", true) {
		return nil, absent
	}
	if err := setup(nil, in); err != nil {
		return nil, err
	}
	reloaded, err := config.Load()
	if err != nil {
		return nil, err
	}
	fmt.Println()
	return reloaded, nil
}
