package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/RavenOfTime/proxkey/internal/app"
	"github.com/RavenOfTime/proxkey/internal/config"
)

const netUsage = `proxkey net - give spawned guests an address that does not change

A guest that takes a DHCP lease can have its address moved out from under it,
which breaks a microk8s cluster permanently. There are three answers, and this
is where you configure them:

  static     A fixed LAN address, set through cloud-init before the guest boots.
             Simplest and fastest — nothing is installed on the guest and the
             address is known in advance, so spawns skip the discovery wait.
             Everything must be on one LAN.
  nebula     A second address on a Nebula overlay you already run. Works
             anywhere; you keep the lighthouse and the CA.
  tailscale  A second address on a tailnet. Works anywhere, no certificates to
             manage; needs an auth key, and a control plane you do not host
             (unless you run Headscale).

Usage:
  proxkey net show                    Show what is configured
  proxkey net static setup [flags]    Record a static LAN address block
  proxkey net nebula setup [flags]    Record an existing Nebula overlay
  proxkey net tailscale setup [flags] Record a tailnet and store its auth key

Then use it:
  proxkey k8s create --name lab --net static
  proxkey spawn --name web --net static [--ip 10.0.0.60/24]

static setup flags (any omitted flag is prompted for):
  --cidr C          Your LAN, e.g. 10.0.0.0/24
  --gateway IP      Default route, e.g. 10.0.0.1
  --range A-B       Addresses proxkey may assign, e.g. 10.0.0.50-10.0.0.99
  --nameservers L   Comma-separated resolvers (optional)

nebula setup flags:
  --lighthouse-host H:P   Lighthouse UNDERLAY address, e.g. 203.0.113.9:4242
  --lighthouse-ip IP      Lighthouse OVERLAY address, e.g. 10.42.0.1
  --overlay-cidr C        The whole overlay, e.g. 10.42.0.0/24
  --ca-dir D              Directory holding ca.crt and ca.key
  --range A-B             Overlay IPs proxkey may allocate
  --nebula-version V      Nebula release installed on nodes (default ` + app.DefaultNebulaVersion + `)

tailscale setup flags:
  --tags L          Comma-separated tags, e.g. tag:k8s
  --login-server U  Control server URL (Headscale or other self-hosted)
  --accept-routes   Accept subnet routes advertised on the tailnet
  --auth-key K      Auth key (prompted for without echo when omitted; stored in
                    the macOS Keychain, never in config.json)

Common:
  --non-interactive Fail rather than prompt for a missing value
  --endpoint X      Endpoint name (net show, to count free static addresses)
`

func cmdNet(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, netUsage)
		os.Exit(2)
	}
	switch args[0] {
	case "show":
		return cmdNetShow(args[1:])
	case "static":
		return cmdNetSub(args[1:], "static", cmdNetStaticSetup)
	case "nebula":
		return cmdNetSub(args[1:], "nebula", cmdNetNebulaSetup)
	case "tailscale":
		return cmdNetSub(args[1:], "tailscale", cmdNetTailscaleSetup)
	case "help", "-h", "--help":
		fmt.Print(netUsage)
		return nil
	default:
		fmt.Fprintf(os.Stderr, "unknown net subcommand %q\n\n%s", args[0], netUsage)
		os.Exit(2)
		return nil
	}
}

// cmdNetSub dispatches `proxkey net <mode> setup`, so the three backends share
// one shape and one error message.
func cmdNetSub(args []string, mode string, setup func([]string) error) error {
	if len(args) == 0 || args[0] != "setup" {
		fmt.Fprintf(os.Stderr, "usage: proxkey net %s setup [flags]\n\n%s", mode, netUsage)
		os.Exit(2)
	}
	return setup(args[1:])
}

// --- static ------------------------------------------------------------------

func cmdNetStaticSetup(args []string) error {
	return runStaticSetup(args, bufio.NewReader(os.Stdin))
}

func runStaticSetup(args []string, in *bufio.Reader) error {
	fs := flag.NewFlagSet("net static setup", flag.ExitOnError)
	cidr := fs.String("cidr", "", "your LAN, e.g. 10.0.0.0/24")
	gateway := fs.String("gateway", "", "default route, e.g. 10.0.0.1")
	ipRange := fs.String("range", "", "addresses proxkey may assign, first-last")
	nameservers := fs.String("nameservers", "", "comma-separated resolvers")
	nonInteractive := fs.Bool("non-interactive", false, "fail instead of prompting")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	cur := config.StaticIPs{}
	if cfg.StaticIPs != nil {
		cur = *cfg.StaticIPs
	}
	ask := asker(in, *nonInteractive)

	if !*nonInteractive && isTerminal() {
		fmt.Println("Static LAN addresses for guests proxkey creates.")
		fmt.Println()
		fmt.Println("IMPORTANT: the range you give must sit OUTSIDE your DHCP pool.")
		fmt.Println("proxkey finds addresses already in use by reading guests' cloud-init")
		fmt.Println("configuration, which cannot show it a DHCP lease — so an overlapping")
		fmt.Println("range is a collision it has no way to detect.")
		fmt.Println()
	}

	if cur.CIDR, err = ask(*cidr, "cidr (your LAN, e.g. 10.0.0.0/24)", cur.CIDR); err != nil {
		return err
	}
	if cur.Gateway, err = ask(*gateway, "gateway", cur.Gateway); err != nil {
		return err
	}
	defRange := ""
	if cur.RangeStart != "" && cur.RangeEnd != "" {
		defRange = cur.RangeStart + "-" + cur.RangeEnd
	}
	rng, err := ask(*ipRange, "range (first-last, outside the DHCP pool)", defRange)
	if err != nil {
		return err
	}
	start, end, err := splitIPRange(rng)
	if err != nil {
		return err
	}
	cur.RangeStart, cur.RangeEnd = start, end

	nsDefault := strings.Join(cur.Nameservers, ",")
	ns, err := ask(*nameservers, "nameservers (comma-separated, blank to leave the image's own)", nsDefault)
	if err != nil {
		return err
	}
	cur.Nameservers = splitCommas(ns)

	if err := cur.Validate(); err != nil {
		return err
	}
	cfg.StaticIPs = &cur
	if err := config.Save(cfg); err != nil {
		return err
	}
	path, _ := config.Path()
	fmt.Printf("Recorded the static address block in %s\n\n", path)
	printStaticSettings(cur)
	return nil
}

// --- nebula ------------------------------------------------------------------

func cmdNetNebulaSetup(args []string) error {
	return runNebulaSetup(args, bufio.NewReader(os.Stdin))
}

func runNebulaSetup(args []string, in *bufio.Reader) error {
	fs := flag.NewFlagSet("net nebula setup", flag.ExitOnError)
	lhHost := fs.String("lighthouse-host", "", "lighthouse underlay address host:port")
	lhIP := fs.String("lighthouse-ip", "", "lighthouse overlay IP")
	cidr := fs.String("overlay-cidr", "", "overlay network CIDR")
	caDir := fs.String("ca-dir", "", "directory holding ca.crt and ca.key")
	ipRange := fs.String("range", "", "allocation range first-last")
	version := fs.String("nebula-version", "", "nebula release to install on nodes")
	nonInteractive := fs.Bool("non-interactive", false, "fail instead of prompting")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	// Start from what is already configured so a setup re-run can change one
	// value without the operator retyping the other five.
	cur := config.Nebula{}
	if cfg.Nebula != nil {
		cur = *cfg.Nebula
	}
	ask := asker(in, *nonInteractive)

	if !*nonInteractive && isTerminal() {
		fmt.Println("Recording an EXISTING Nebula overlay (proxkey will not create one):")
	}
	if cur.LighthouseHost, err = ask(*lhHost, "lighthouse-host (underlay host:port)", cur.LighthouseHost); err != nil {
		return err
	}
	if cur.LighthouseIP, err = ask(*lhIP, "lighthouse-ip (overlay IP)", cur.LighthouseIP); err != nil {
		return err
	}
	if cur.OverlayCIDR, err = ask(*cidr, "overlay-cidr", cur.OverlayCIDR); err != nil {
		return err
	}
	if cur.CADir, err = ask(*caDir, "ca-dir", cur.CADir); err != nil {
		return err
	}
	defRange := ""
	if cur.RangeStart != "" && cur.RangeEnd != "" {
		defRange = cur.RangeStart + "-" + cur.RangeEnd
	}
	rng, err := ask(*ipRange, "range (first-last proxkey may allocate)", defRange)
	if err != nil {
		return err
	}
	start, end, err := splitIPRange(rng)
	if err != nil {
		return err
	}
	cur.RangeStart, cur.RangeEnd = start, end

	if v := strings.TrimSpace(*version); v != "" {
		cur.Version = v
	}
	if err := cur.Validate(); err != nil {
		return err
	}
	cfg.Nebula = &cur
	if err := config.Save(cfg); err != nil {
		return err
	}
	path, _ := config.Path()
	fmt.Printf("Recorded the nebula overlay in %s\n\n", path)
	return printNebulaSettings(cur)
}

// --- tailscale ---------------------------------------------------------------

func cmdNetTailscaleSetup(args []string) error {
	return runTailscaleSetup(args, bufio.NewReader(os.Stdin))
}

func runTailscaleSetup(args []string, in *bufio.Reader) error {
	fs := flag.NewFlagSet("net tailscale setup", flag.ExitOnError)
	tags := fs.String("tags", "", "comma-separated tags, e.g. tag:k8s")
	loginServer := fs.String("login-server", "", "control server URL (Headscale or other)")
	acceptRoutes := fs.Bool("accept-routes", false, "accept subnet routes advertised on the tailnet")
	authKey := fs.String("auth-key", "", "tailnet auth key (prompted without echo when omitted)")
	nonInteractive := fs.Bool("non-interactive", false, "fail instead of prompting")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	cur := config.Tailscale{}
	if cfg.Tailscale != nil {
		cur = *cfg.Tailscale
	}
	ask := asker(in, *nonInteractive)

	if !*nonInteractive && isTerminal() {
		fmt.Println("Recording a tailnet for proxkey to join guests to.")
		fmt.Println()
		fmt.Println("Generate a REUSABLE, pre-authorized, tagged auth key in the admin console.")
		fmt.Println("Do NOT use an ephemeral key: it removes a node from the tailnet shortly")
		fmt.Println("after it goes offline, which is exactly what a rebooting cluster node does.")
		fmt.Println()
	}

	tagStr, err := ask(*tags, "tags (comma-separated, e.g. tag:k8s; blank for none)", strings.Join(cur.Tags, ","))
	if err != nil {
		return err
	}
	cur.Tags = splitCommas(tagStr)

	if cur.LoginServer, err = ask(*loginServer, "login-server (blank for Tailscale's own)", cur.LoginServer); err != nil {
		return err
	}
	if *acceptRoutes {
		cur.AcceptRoutes = true
	}

	if err := cur.Validate(); err != nil {
		return err
	}

	// The key is handled apart from everything above: it is read without echo and
	// goes to the Keychain, never to config.json.
	key := strings.TrimSpace(*authKey)
	if key == "" {
		if _, err := app.TailscaleAuthKey(); err == nil {
			// One is already stored; offer to keep it rather than force a retype.
			if *nonInteractive || !isTerminal() || !promptYesNo(in, "An auth key is already stored. Replace it?", false) {
				key = ""
				goto save
			}
		}
		if *nonInteractive || !isTerminal() {
			return fmt.Errorf("--auth-key is required with --non-interactive")
		}
		k, err := promptSecret(in, "  auth key (not echoed)")
		if err != nil {
			return err
		}
		key = strings.TrimSpace(k)
		if key == "" {
			return fmt.Errorf("the auth key is required")
		}
	}
	if err := app.SetTailscaleAuthKey(key); err != nil {
		return err
	}

save:
	cfg.Tailscale = &cur
	if err := config.Save(cfg); err != nil {
		return err
	}
	path, _ := config.Path()
	fmt.Printf("Recorded the tailnet in %s (the auth key is in the Keychain, not this file)\n\n", path)
	printTailscaleSettings(cur)
	return nil
}

// --- show --------------------------------------------------------------------

func cmdNetShow(args []string) error {
	fs := flag.NewFlagSet("net show", flag.ExitOnError)
	endpoint := fs.String("endpoint", "", "endpoint name (to count free static addresses)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if cfg.StaticIPs == nil && cfg.Nebula == nil && cfg.Tailscale == nil {
		fmt.Println("No networking mode is configured; spawns and clusters use DHCP.")
		fmt.Println()
		fmt.Println("Configure one with 'proxkey net static setup', 'proxkey net nebula setup',")
		fmt.Println("or 'proxkey net tailscale setup'. See 'proxkey net help'.")
		return nil
	}
	if cfg.StaticIPs != nil {
		printStaticSettings(*cfg.StaticIPs)
		// Counting free addresses needs an API call, so it is best-effort and only
		// attempted when an endpoint resolves.
		if ep, err := resolveSpawnEndpoint(cfg, *endpoint); err == nil {
			if free, total, err := app.StaticIPUsage(cfg, ep); err == nil {
				fmt.Printf("  free addresses         %d of %d (on %s)\n", free, total, ep.Name)
			}
		}
		fmt.Println()
	}
	if cfg.Nebula != nil {
		if err := printNebulaSettings(*cfg.Nebula); err != nil {
			return err
		}
		fmt.Println()
	}
	if cfg.Tailscale != nil {
		printTailscaleSettings(*cfg.Tailscale)
	}
	return nil
}

func printStaticSettings(s config.StaticIPs) {
	fmt.Println("Static LAN addresses (--net static):")
	fmt.Printf("  LAN                    %s\n", s.CIDR)
	fmt.Printf("  gateway                %s\n", s.Gateway)
	fmt.Printf("  proxkey may assign     %s - %s\n", s.RangeStart, s.RangeEnd)
	if len(s.Nameservers) > 0 {
		fmt.Printf("  nameservers            %s\n", strings.Join(s.Nameservers, " "))
	} else {
		fmt.Printf("  nameservers            (the image's own)\n")
	}
}

func printNebulaSettings(n config.Nebula) error {
	version := n.Version
	if version == "" {
		version = app.DefaultNebulaVersion + " (default)"
	}
	fmt.Println("Nebula overlay (--net nebula):")
	fmt.Printf("  lighthouse (underlay)  %s\n", n.LighthouseHost)
	fmt.Printf("  lighthouse (overlay)   %s\n", n.LighthouseIP)
	fmt.Printf("  overlay network        %s\n", n.OverlayCIDR)
	fmt.Printf("  CA directory           %s\n", n.CADir)
	fmt.Printf("  proxkey may allocate   %s - %s\n", n.RangeStart, n.RangeEnd)
	fmt.Printf("  nebula version         %s\n", version)
	// Only when pinned. Zero is both the default and the right answer, so saying
	// so every time is noise — but a pin is a footgun on a multi-node build and
	// has to be visible to whoever is wondering why their handshakes fail.
	if n.ListenPort != 0 {
		fmt.Printf("  node listen port       %d (pinned — nodes normally take an ephemeral port; "+
			"a shared fixed port breaks multi-node builds behind one NAT)\n", n.ListenPort)
	}

	free, total, err := app.NebulaRangeUsage(n)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  (could not read the certificate inventory: %v)\n", err)
		return nil
	}
	fmt.Printf("  free addresses         %d of %d\n", free, total)
	return nil
}

func printTailscaleSettings(t config.Tailscale) {
	server := "Tailscale's own coordination server"
	if s := strings.TrimSpace(t.LoginServer); s != "" {
		server = s
	}
	fmt.Println("Tailnet (--net tailscale):")
	fmt.Printf("  control server         %s\n", server)
	if len(t.Tags) > 0 {
		fmt.Printf("  tags                   %s\n", strings.Join(t.Tags, ","))
	} else {
		fmt.Printf("  tags                   (none)\n")
	}
	fmt.Printf("  accept routes          %t\n", t.AcceptRoutes)
	// Report only whether a key exists. Its value is never printed.
	if _, err := app.TailscaleAuthKey(); err == nil {
		fmt.Printf("  auth key               stored in the Keychain\n")
	} else {
		fmt.Printf("  auth key               NOT SET — run 'proxkey net tailscale setup'\n")
	}
}

// --- helpers -----------------------------------------------------------------

// asker builds the prompt-or-flag helper the three setups share: an explicit
// flag wins, then the existing value, then a prompt — and with no terminal (or
// --non-interactive) a missing value is an error rather than a hang.
func asker(in *bufio.Reader, nonInteractive bool) func(flagVal, label, def string) (string, error) {
	return func(flagVal, label, def string) (string, error) {
		if v := strings.TrimSpace(flagVal); v != "" {
			return v, nil
		}
		if nonInteractive || !isTerminal() {
			return def, nil
		}
		return strings.TrimSpace(prompt(in, "  "+label, def)), nil
	}
}

// splitIPRange parses "A-B" into its two addresses.
func splitIPRange(s string) (start, end string, err error) {
	parts := strings.SplitN(strings.TrimSpace(s), "-", 2)
	if len(parts) != 2 {
		return "", "", fmt.Errorf("--range must be first-last, e.g. 10.0.0.50-10.0.0.99, got %q", s)
	}
	start = strings.TrimSpace(parts[0])
	end = strings.TrimSpace(parts[1])
	if start == "" || end == "" {
		return "", "", fmt.Errorf("--range must be first-last, e.g. 10.0.0.50-10.0.0.99, got %q", s)
	}
	return start, end, nil
}

// splitCommas parses a comma-separated list into a trimmed, non-empty slice.
func splitCommas(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}
