// Command proxkey pushes a Secretive (Secure Enclave) SSH public key onto
// Proxmox VMs and containers, and writes matching ~/.ssh/config.d entries.
//
// It runs either as a CLI or, with --native-host, as a Chrome native-messaging
// host.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/RavenOfTime/proxkey/internal/app"
	"github.com/RavenOfTime/proxkey/internal/config"
	"github.com/RavenOfTime/proxkey/internal/keychain"
	"github.com/RavenOfTime/proxkey/internal/logging"
	"github.com/RavenOfTime/proxkey/internal/native"
	"github.com/RavenOfTime/proxkey/internal/secretive"
	"github.com/RavenOfTime/proxkey/internal/sshcfg"
)

const version = "1.0.0"

const usage = `proxkey - push your Secretive Secure Enclave SSH key to Proxmox guests

Usage:
  proxkey setup                        Interactive configuration
  proxkey token [flags]                Print a least-privilege API token recipe
  proxkey doctor                       Check endpoints, TLS, and token privileges
  proxkey trust <endpoint>             Pin (or re-pin) an endpoint's TLS certificate
  proxkey list [--endpoint X]          List VMs/containers
  proxkey spawn --name N [flags]       Create a cloud-init Ubuntu VM, key it
  proxkey k8s <subcommand> [flags]     Provision/manage microk8s clusters
  proxkey net <subcommand>             Stable addressing: static/nebula/tailscale
  proxkey keyify <name|vmid> [flags]   Authorize your key on a guest
  proxkey watch [flags]                Auto-keyify newly created guests
  proxkey revoke <name|vmid> [flags]   Remove key + ssh config block
  proxkey rekey-all                    Re-push current key to every managed host
  proxkey logs [--tail N]              Show the diagnostic log path or last N lines
  proxkey --native-host                Chrome native-messaging mode
  proxkey version                      Print version

Global flags:
  --verbose      Raise the file log to Debug (or set PROXKEY_DEBUG=1)

spawn flags:
  --name N       VM name (required)
  --node X       Target node (prompts to choose when omitted)
  --os V         Ubuntu LTS: 22.04 | 24.04 | 26.04 (default 26.04)
  --cores N      vCPUs (default 2)
  --mem MB       Memory in MB (default 2048)
  --disk GB      Disk size in GB (default 10)
  --storage S    Image storage (default: an images-capable storage)
  --template T   Template vmid, or "auto" to find/bootstrap (default auto)
  --user U       cloud-init user for the Host block (default ubuntu)
  --net M        Stable addressing: dhcp (default) | static | nebula | tailscale
                 ('proxkey net <mode> setup' configures a mode)
  --ip A/P       With --net static: use this address instead of allocating one
  --endpoint X   Endpoint name (optional when unambiguous)

keyify flags:
  --endpoint X   Endpoint name (optional when unambiguous)
  --user U       SSH user for the Host block (default: endpoint's ssh_user)
  --host IP      Override IP discovery

watch flags:
  --endpoint X   Endpoint name
  --vmid N       Only keyify this vmid (default: the next guest created)
  --limit N      Stop after keyifying N guests (default 1)
  --ttl D        Stop watching after this long (default 15m)
  --once         Poll once and exit

token flags:
  --user U       Proxmox user to own the token (default proxkey@pve)
  --token T      Token name (default provision)
  --scope P      ACL path for guest privileges (default /vms)
  --unrestricted Include VM.GuestAgent.Unrestricted (arbitrary commands in guests)
  --explain      Print only the privilege table
`

func main() {
	log.SetFlags(0)
	log.SetPrefix("proxkey: ")
	log.SetOutput(os.Stderr) // never stdout: it carries native-messaging frames

	args := os.Args[1:]

	// --verbose (or PROXKEY_DEBUG=1) raises the file log to Debug. The flag is
	// stripped from args here so per-command flag.FlagSet parsing is unchanged.
	debug := os.Getenv("PROXKEY_DEBUG") == "1"
	args, verbose := stripVerbose(args)
	debug = debug || verbose

	// Bring up file logging as early as possible. It is fail-open: a failure to
	// open the log leaves proxkey fully functional with logging disabled, and it
	// only ever writes to the file, never stdout/stderr.
	logging.Init(debug)
	defer logging.Close()

	if isNativeMode(args) {
		if err := runNativeHost(); err != nil {
			logging.Error("native host exited with error", "err", err.Error())
			log.Printf("native host: %v", err)
			os.Exit(1)
		}
		return
	}

	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}

	logging.Info("command", "cmd", args[0], "args", logging.Redact(strings.Join(args[1:], " ")))

	var err error
	switch args[0] {
	case "setup":
		err = cmdSetup(args[1:])
	case "token":
		err = cmdToken(args[1:])
	case "doctor":
		err = cmdDoctor(args[1:])
	case "trust":
		err = cmdTrust(args[1:])
	case "list":
		err = cmdList(args[1:])
	case "spawn":
		err = cmdSpawn(args[1:])
	case "k8s":
		err = cmdK8s(args[1:])
	case "net":
		err = cmdNet(args[1:])
	case "keyify":
		err = cmdKeyify(args[1:])
	case "watch":
		err = cmdWatch(args[1:])
	case "revoke":
		err = cmdRevoke(args[1:])
	case "rekey-all":
		err = cmdRekeyAll(args[1:])
	case "logs":
		err = cmdLogs(args[1:])
	case "version", "--version", "-v":
		fmt.Println("proxkey " + version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", args[0], usage)
		os.Exit(2)
	}
	if err != nil {
		logging.Error("command failed", "cmd", args[0], "err", err.Error())
		log.Printf("%v", err)
		os.Exit(1)
	}
	logging.Info("command ok", "cmd", args[0])
}

// stripVerbose removes a --verbose/-verbose flag from anywhere in args and
// reports whether it was present. It is pulled out before per-command flag
// parsing so the global switch works regardless of where the user put it.
func stripVerbose(args []string) ([]string, bool) {
	found := false
	out := args[:0:0]
	for _, a := range args {
		if a == "--verbose" || a == "-verbose" {
			found = true
			continue
		}
		out = append(out, a)
	}
	return out, found
}

// isNativeMode detects native-messaging invocation. Chrome launches the host
// with the manifest path and the calling extension origin as arguments, so we
// accept an explicit flag or any chrome-extension:// origin.
func isNativeMode(args []string) bool {
	for _, a := range args {
		if a == "--native-host" || strings.HasPrefix(a, "chrome-extension://") {
			return true
		}
	}
	return false
}

func runNativeHost() error {
	host := native.NewHost(os.Stdin, os.Stdout)
	return host.Run()
}

// --- setup ------------------------------------------------------------------

func cmdSetup(args []string) error {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}

	if !secretive.SocketExists() {
		return fmt.Errorf("%s", secretive.InstallHint)
	}
	sock, _ := secretive.SocketPath()
	fmt.Printf("Found Secretive agent socket: %s\n", sock)

	if key, err := secretive.PublicKey(); err == nil {
		fmt.Printf("Using public key: %s\n\n", abbreviate(key))
	} else {
		fmt.Printf("Warning: %v\n\n", err)
	}

	cfg, err := config.Load()
	if err != nil {
		return err
	}

	in := bufio.NewReader(os.Stdin)
	for {
		fmt.Println("Add a Proxmox endpoint:")
		name := prompt(in, "  Name (e.g. home)", "")
		if name == "" {
			return fmt.Errorf("endpoint name is required")
		}
		apiURL := prompt(in, "  API URL (e.g. https://pve1.local:8006)", "")
		if apiURL == "" {
			return fmt.Errorf("API URL is required")
		}
		apiURL = strings.TrimRight(apiURL, "/")

		// Establish how we will authenticate the server *before* asking for the
		// token, because the token is what an unauthenticated connection leaks.
		pin, insecure, err := negotiateTLS(in, apiURL)
		if err != nil {
			return err
		}

		fmt.Printf("\n  Need an API token? Run 'proxkey token' for a least-privilege recipe.\n")
		tokenID := prompt(in, "  Token ID (user@realm!tokenname)", "")
		if tokenID == "" {
			return fmt.Errorf("token ID is required")
		}
		secret, err := promptSecret(in, "  Token secret (hidden)")
		if err != nil {
			return err
		}
		if secret == "" {
			return fmt.Errorf("token secret is required")
		}
		sshUser := prompt(in, "  SSH user", "root")

		ep := config.Endpoint{
			Name:        name,
			APIURL:      apiURL,
			TokenID:     tokenID,
			SSHUser:     sshUser,
			CertSHA256:  pin,
			InsecureTLS: insecure,
		}

		if err := keychain.Set(name, secret); err != nil {
			return err
		}
		cfg.AddOrUpdate(ep)

		// Verify the credentials now, while the operator is still here to fix
		// them, and tell them exactly which privilege is missing if any are.
		verifyEndpoint(ep, secret)
		if err := config.Save(cfg); err != nil {
			return err
		}
		fmt.Printf("  Saved endpoint %q (secret stored in Keychain, TLS: %s).\n\n", name, ep.TLSMode())

		if !promptYesNo(in, "Add another endpoint?", false) {
			break
		}
	}

	if err := sshcfg.EnsureInclude(); err != nil {
		return err
	}
	confPath, _ := sshcfg.ConfPath()
	fmt.Printf("\nssh config ready:\n  ~/.ssh/config includes config.d/proxkey.conf\n  managed blocks: %s\n", confPath)
	fmt.Println("\nNext: proxkey list")
	return nil
}

func abbreviate(key string) string {
	fields := strings.Fields(key)
	if len(fields) < 2 {
		return key
	}
	b := fields[1]
	if len(b) > 24 {
		b = b[:12] + "..." + b[len(b)-8:]
	}
	return fields[0] + " " + b
}

func prompt(in *bufio.Reader, label, def string) string {
	if def != "" {
		fmt.Printf("%s [%s]: ", label, def)
	} else {
		fmt.Printf("%s: ", label)
	}
	line, _ := in.ReadString('\n')
	line = strings.TrimSpace(line)
	if line == "" {
		return def
	}
	return line
}

func promptYesNo(in *bufio.Reader, label string, def bool) bool {
	d := "y/N"
	if def {
		d = "Y/n"
	}
	fmt.Printf("%s [%s]: ", label, d)
	line, _ := in.ReadString('\n')
	line = strings.ToLower(strings.TrimSpace(line))
	switch line {
	case "":
		return def
	case "y", "yes":
		return true
	default:
		return false
	}
}

// promptSecret reads a line with terminal echo disabled via stty, falling back
// to a visible read when that is not possible.
func promptSecret(in *bufio.Reader, label string) (string, error) {
	fmt.Printf("%s: ", label)
	restore, hidden := disableEcho()
	line, err := in.ReadString('\n')
	if hidden {
		restore()
		fmt.Println()
	}
	if err != nil && strings.TrimSpace(line) == "" {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// disableEcho turns off terminal echo, returning a restore func.
func disableEcho() (func(), bool) {
	if !isTerminal() {
		return func() {}, false
	}
	saved, err := sttyOutput("-g")
	if err != nil {
		return func() {}, false
	}
	if err := sttyRun("-echo"); err != nil {
		return func() {}, false
	}
	return func() { _ = sttyRun(saved) }, true
}

func isTerminal() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func sttyRun(args ...string) error {
	cmd := exec.Command("stty", args...)
	cmd.Stdin = os.Stdin
	return cmd.Run()
}

func sttyOutput(args ...string) (string, error) {
	cmd := exec.Command("stty", args...)
	cmd.Stdin = os.Stdin
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}

// --- list -------------------------------------------------------------------

func cmdList(args []string) error {
	fs := flag.NewFlagSet("list", flag.ExitOnError)
	endpoint := fs.String("endpoint", "", "endpoint name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	boxes, err := app.ListBoxes(cfg, *endpoint)
	if err != nil {
		return err
	}
	if len(boxes) == 0 {
		fmt.Println("No VMs or containers found.")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ENDPOINT\tVMID\tNAME\tNODE\tTYPE\tSTATUS\tKEYIFIED")
	for _, b := range boxes {
		mark := ""
		if b.Keyified {
			mark = "yes"
		}
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\t%s\t%s\n",
			b.Endpoint, b.VMID, b.Name, b.Node, b.Type, b.Status, mark)
	}
	return w.Flush()
}

// --- spawn ------------------------------------------------------------------

func cmdSpawn(args []string) error {
	fs := flag.NewFlagSet("spawn", flag.ExitOnError)
	name := fs.String("name", "", "VM name (required)")
	node := fs.String("node", "", "target node (prompts when omitted)")
	osVer := fs.String("os", app.DefaultUbuntuVersion, "Ubuntu LTS: 22.04 | 24.04 | 26.04")
	cores := fs.Int("cores", 2, "vCPUs")
	mem := fs.Int("mem", 2048, "memory in MB")
	disk := fs.Int("disk", 10, "disk size in GB")
	storage := fs.String("storage", "", "image storage (default: an images-capable storage)")
	template := fs.String("template", "auto", "template vmid, or \"auto\" to find/bootstrap")
	user := fs.String("user", "ubuntu", "cloud-init user for the Host block")
	netMode := fs.String("net", "", "stable addressing: dhcp | static | nebula | tailscale")
	ipOverride := fs.String("ip", "", "with --net static: use this address (e.g. 10.0.0.60/24)")
	endpoint := fs.String("endpoint", "", "endpoint name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*name) == "" {
		return fmt.Errorf("usage: proxkey spawn --name <name> [--node X] [--os V] [--cores N] [--mem MB] [--disk GB] [--storage S] [--template T] [--user U] [--net M] [--ip A/P] [--endpoint X]")
	}
	// --ip implies static addressing: it is meaningless without the section that
	// says which LAN and gateway the address belongs to.
	if strings.TrimSpace(*ipOverride) != "" && strings.TrimSpace(*netMode) == "" {
		*netMode = string(app.NetStatic)
	}
	mode, err := app.ParseNetMode(*netMode)
	if err != nil {
		return err
	}

	cfg, err := config.Load()
	if err != nil {
		return err
	}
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

	fmt.Printf("Creating %s on node %s (Ubuntu %s, %d cores, %d MB, %d GB)...\n",
		*name, chosenNode, *osVer, *cores, *mem, *disk)

	res, err := app.SpawnWithNet(cfg, ep, app.SpawnOptions{
		Name:      *name,
		Node:      chosenNode,
		OSVersion: *osVer,
		Cores:     *cores,
		MemoryMB:  *mem,
		DiskGB:    *disk,
		Storage:   *storage,
		Template:  *template,
		CIUser:    *user,
	}, mode, *ipOverride)
	if err != nil {
		return err
	}
	if res.Warning != "" {
		fmt.Fprintf(os.Stderr, "warning: %s\n", res.Warning)
	}
	if res.Host != "" {
		fmt.Printf("spawned %s (vmid %d) on %s\n", res.Name, res.VMID, res.Node)
		fmt.Printf("  ssh %s   # or: ssh %s@%s\n", res.Alias, res.User, res.Host)
		if res.OverlayIP != "" {
			fmt.Printf("  overlay address: %s (stable; the DHCP lease above may change)\n", res.OverlayIP)
		} else if mode == app.NetStatic {
			fmt.Printf("  address %s was assigned at creation and will not change\n", res.Host)
		}
		fmt.Printf("  (the guest agent finishes installing about a minute after first boot)\n")
	} else {
		fmt.Printf("spawned %s (vmid %d) on %s; IP not yet known\n", res.Name, res.VMID, res.Node)
		fmt.Printf("  once it is up: proxkey keyify %d --host <ip>\n", res.VMID)
	}
	return nil
}

// resolveSpawnEndpoint picks the endpoint to spawn on. spawn has no guest name
// to disambiguate by, so it uses --endpoint, the sole configured endpoint, or
// asks the operator to name one.
func resolveSpawnEndpoint(cfg *config.Config, name string) (config.Endpoint, error) {
	if name != "" {
		ep, ok := cfg.Find(name)
		if !ok {
			return config.Endpoint{}, fmt.Errorf("unknown endpoint %q", name)
		}
		return ep, nil
	}
	switch len(cfg.Endpoints) {
	case 0:
		return config.Endpoint{}, fmt.Errorf("no endpoints configured; run 'proxkey setup'")
	case 1:
		return cfg.Endpoints[0], nil
	default:
		return config.Endpoint{}, fmt.Errorf("multiple endpoints configured; pass --endpoint")
	}
}

// promptNode lists an endpoint's nodes and reads a choice from stdin.
func promptNode(ep config.Endpoint) (string, error) {
	names, err := app.NodeNames(ep)
	if err != nil {
		return "", fmt.Errorf("list nodes: %w", err)
	}
	switch len(names) {
	case 0:
		return "", fmt.Errorf("endpoint %q reported no nodes", ep.Name)
	case 1:
		return names[0], nil
	}
	fmt.Println("Select a node:")
	for i, n := range names {
		fmt.Printf("  %d) %s\n", i+1, n)
	}
	in := bufio.NewReader(os.Stdin)
	for {
		choice := prompt(in, "  Node number", "1")
		n, err := strconv.Atoi(strings.TrimSpace(choice))
		if err == nil && n >= 1 && n <= len(names) {
			return names[n-1], nil
		}
		fmt.Printf("  enter a number between 1 and %d\n", len(names))
	}
}

// --- keyify -----------------------------------------------------------------

// parseOperands parses a flag set that may have flags on either side of its
// positional arguments, and returns those positional arguments.
//
// flag.Parse stops dead at the first non-flag argument, so `keyify 122 --host X`
// leaves --host unparsed and its value silently at the default — and that is the
// documented usage, guest name first. Re-parsing what follows each operand keeps
// the natural order working. The flag package still consumes each flag's own
// value, so an operand is never confused with one.
func parseOperands(fs *flag.FlagSet, args []string) ([]string, error) {
	var operands []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return operands, nil
		}
		operands = append(operands, rest[0])
		args = rest[1:]
	}
}

func cmdKeyify(args []string) error {
	fs := flag.NewFlagSet("keyify", flag.ExitOnError)
	endpoint := fs.String("endpoint", "", "endpoint name")
	user := fs.String("user", "", "ssh user for the Host block")
	host := fs.String("host", "", "override IP discovery")
	operands, err := parseOperands(fs, args)
	if err != nil {
		return err
	}
	if len(operands) < 1 {
		return fmt.Errorf("usage: proxkey keyify <name|vmid> [--endpoint X] [--user U] [--host IP]")
	}
	identifier := operands[0]

	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ep, err := app.ResolveEndpointFor(cfg, *endpoint, identifier)
	if err != nil {
		return err
	}
	res, err := app.Keyify(cfg, ep, identifier, *user, *host)
	if err != nil {
		return err
	}
	if res.Warning != "" {
		fmt.Fprintf(os.Stderr, "warning: %s\n", res.Warning)
	}
	fmt.Printf("keyified %s (%s) -> ssh %s\n", res.Name, res.Host, res.Alias)
	return nil
}

// --- watch ------------------------------------------------------------------

func cmdWatch(args []string) error {
	fs := flag.NewFlagSet("watch", flag.ExitOnError)
	endpoint := fs.String("endpoint", "", "endpoint name")
	once := fs.Bool("once", false, "poll once and exit")
	vmid := fs.Int("vmid", 0, "only keyify this vmid (default: any newly created guest)")
	limit := fs.Int("limit", app.DefaultWatchLimit, "stop after keyifying this many guests")
	ttl := fs.Duration("ttl", app.DefaultWatchTTL, "stop watching after this long")
	if err := fs.Parse(args); err != nil {
		return err
	}
	scope := app.WatchScope{VMID: *vmid, Limit: *limit, TTL: *ttl}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	var eps []config.Endpoint
	if *endpoint != "" {
		ep, ok := cfg.Find(*endpoint)
		if !ok {
			return fmt.Errorf("unknown endpoint %q", *endpoint)
		}
		eps = []config.Endpoint{ep}
	} else {
		if len(cfg.Endpoints) == 0 {
			return fmt.Errorf("no endpoints configured; run 'proxkey setup'")
		}
		eps = cfg.Endpoints
	}

	emit := func(ev app.WatchEvent) {
		switch ev.Kind {
		case "created":
			fmt.Printf("[%s] created %s vmid %d\n", ev.Endpoint, ev.Type, ev.VMID)
		case "keyified":
			fmt.Printf("[%s] keyified %s (%s) -> ssh %s\n", ev.Endpoint, ev.Name, ev.Host, ev.Alias)
			if ev.Message != "" {
				fmt.Fprintf(os.Stderr, "  warning: %s\n", ev.Message)
			}
		case "skipped":
			fmt.Printf("[%s] skipped %s vmid %d: %s\n", ev.Endpoint, ev.Type, ev.VMID, ev.Message)
		case "expired":
			fmt.Fprintf(os.Stderr, "[%s] %s\n", ev.Endpoint, ev.Message)
		default:
			fmt.Fprintf(os.Stderr, "[%s] error: %s\n", ev.Endpoint, ev.Message)
		}
	}

	if *once {
		for _, ep := range eps {
			w, err := app.NewWatcher(cfg, ep, scope)
			if err != nil {
				return err
			}
			w.Lookback = app.OnceLookback
			if err := w.Poll(emit); err != nil {
				return err
			}
		}
		return nil
	}

	stop := make(chan struct{})
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		close(stop)
	}()

	done := make(chan struct{})
	for _, ep := range eps {
		w, err := app.NewWatcher(cfg, ep, scope)
		if err != nil {
			return err
		}
		if err := w.Prime(); err != nil {
			return err
		}
		fmt.Printf("watching %s [%s]; Ctrl-C to stop\n", ep.Name, scope.Describe())
		go func() {
			w.Run(stop, app.PollInterval, emit)
			done <- struct{}{}
		}()
	}
	for range eps {
		<-done
	}
	return nil
}

// --- revoke -----------------------------------------------------------------

func cmdRevoke(args []string) error {
	fs := flag.NewFlagSet("revoke", flag.ExitOnError)
	endpoint := fs.String("endpoint", "", "endpoint name")
	operands, err := parseOperands(fs, args)
	if err != nil {
		return err
	}
	if len(operands) < 1 {
		return fmt.Errorf("usage: proxkey revoke <name|vmid> [--endpoint X]")
	}
	identifier := operands[0]

	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ep, err := app.ResolveEndpointFor(cfg, *endpoint, identifier)
	if err != nil {
		return err
	}
	res, err := app.Revoke(cfg, ep, identifier)
	if err != nil {
		return err
	}
	if res.RemovedBlock {
		fmt.Printf("removed ssh config block for %s\n", identifier)
	} else {
		fmt.Printf("no ssh config block found for %s\n", identifier)
	}
	if res.KeyRemoved {
		fmt.Println("removed key from guest authorized_keys")
	}
	if res.Warning != "" {
		fmt.Fprintf(os.Stderr, "warning: %s\n", res.Warning)
	}
	return nil
}

// --- rekey-all --------------------------------------------------------------

func cmdRekeyAll(args []string) error {
	fs := flag.NewFlagSet("rekey-all", flag.ExitOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	outcomes, err := app.RekeyAll(cfg)
	if err != nil {
		return err
	}
	failures := 0
	for _, o := range outcomes {
		if o.Err != nil {
			failures++
			fmt.Fprintf(os.Stderr, "FAIL %s/%d (%s): %v\n", o.Block.Endpoint, o.Block.VMID, o.Block.Name, o.Err)
			continue
		}
		fmt.Printf("OK   %s/%d %s (%s)\n", o.Block.Endpoint, o.Block.VMID, o.Result.Name, o.Result.Host)
		if o.Result.Warning != "" {
			fmt.Fprintf(os.Stderr, "     warning: %s\n", o.Result.Warning)
		}
	}
	if failures > 0 {
		return fmt.Errorf("%d of %d hosts failed to rekey", failures, len(outcomes))
	}
	return nil
}
