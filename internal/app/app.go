// Package app holds the shared business logic behind both the CLI commands and
// the Chrome native-messaging handlers: resolving endpoints, listing boxes, and
// pushing the Secretive public key onto Proxmox guests (keyify/revoke).
package app

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"strings"

	"github.com/RavenOfTime/proxkey/internal/config"
	"github.com/RavenOfTime/proxkey/internal/keychain"
	"github.com/RavenOfTime/proxkey/internal/logging"
	"github.com/RavenOfTime/proxkey/internal/proxmox"
	"github.com/RavenOfTime/proxkey/internal/secretive"
	"github.com/RavenOfTime/proxkey/internal/sshcfg"
)

// ClientFor builds a proxmox.Client for an endpoint, loading its secret from the
// Keychain.
func ClientFor(ep config.Endpoint) (*proxmox.Client, error) {
	secret, err := keychain.Get(ep.Name)
	if err != nil {
		if err == keychain.ErrNotFound {
			return nil, fmt.Errorf("no API token secret in Keychain for endpoint %q; run 'proxkey setup'", ep.Name)
		}
		return nil, err
	}
	return proxmox.New(ep.APIURL, ep.TokenID, secret, proxmox.Options{
		CertSHA256: ep.CertSHA256,
		Insecure:   ep.InsecureTLS,
	}), nil
}

// Box is a guest as presented to users / the extension.
type Box struct {
	Endpoint string `json:"endpoint"`
	VMID     int    `json:"vmid"`
	Name     string `json:"name"`
	Node     string `json:"node"`
	Type     string `json:"type"` // qemu | lxc
	Status   string `json:"status"`
	Keyified bool   `json:"keyified"`
}

// endpointsToUse filters cfg.Endpoints by an optional name (empty = all).
func endpointsToUse(cfg *config.Config, name string) ([]config.Endpoint, error) {
	if name == "" {
		if len(cfg.Endpoints) == 0 {
			return nil, fmt.Errorf("no endpoints configured; run 'proxkey setup'")
		}
		return cfg.Endpoints, nil
	}
	ep, ok := cfg.Find(name)
	if !ok {
		return nil, fmt.Errorf("unknown endpoint %q", name)
	}
	return []config.Endpoint{ep}, nil
}

// ListBoxes returns all guests across the selected endpoints, annotated with
// whether a proxkey ssh config block already exists.
func ListBoxes(cfg *config.Config, endpointName string) ([]Box, error) {
	eps, err := endpointsToUse(cfg, endpointName)
	if err != nil {
		return nil, err
	}
	var boxes []Box
	for _, ep := range eps {
		client, err := ClientFor(ep)
		if err != nil {
			return nil, err
		}
		resources, err := client.ClusterResources()
		if err != nil {
			return nil, fmt.Errorf("endpoint %s: %w", ep.Name, err)
		}
		for _, r := range resources {
			if r.Type != "qemu" && r.Type != "lxc" {
				continue
			}
			keyified, _ := sshcfg.HasBlock(ep.Name, r.VMID)
			boxes = append(boxes, Box{
				Endpoint: ep.Name,
				VMID:     r.VMID,
				Name:     r.Name,
				Node:     r.Node,
				Type:     r.Type,
				Status:   r.Status,
				Keyified: keyified,
			})
		}
	}
	return boxes, nil
}

// resolveResource finds a guest by numeric vmid or by name within an endpoint.
func resolveResource(client *proxmox.Client, identifier string) (proxmox.Resource, error) {
	resources, err := client.ClusterResources()
	if err != nil {
		return proxmox.Resource{}, err
	}
	if vmid, ok := proxmox.ParseVMID(identifier); ok {
		for _, r := range resources {
			if (r.Type == "qemu" || r.Type == "lxc") && r.VMID == vmid {
				return r, nil
			}
		}
		return proxmox.Resource{}, fmt.Errorf("no VM/CT with vmid %d", vmid)
	}
	var matches []proxmox.Resource
	for _, r := range resources {
		if (r.Type == "qemu" || r.Type == "lxc") && r.Name == identifier {
			matches = append(matches, r)
		}
	}
	switch len(matches) {
	case 0:
		return proxmox.Resource{}, fmt.Errorf("no VM/CT named %q", identifier)
	case 1:
		return matches[0], nil
	default:
		return proxmox.Resource{}, fmt.Errorf("name %q is ambiguous; specify the vmid instead", identifier)
	}
}

// KeyifyResult is the outcome of a keyify operation.
type KeyifyResult struct {
	Name    string `json:"name"`
	Host    string `json:"host"`
	Alias   string `json:"alias"`
	Warning string `json:"warning,omitempty"`
}

// Keyify pushes the Secretive public key onto the identified guest and writes
// an ssh config Host block. hostOverride/userOverride are optional.
func Keyify(cfg *config.Config, ep config.Endpoint, identifier, userOverride, hostOverride string) (KeyifyResult, error) {
	logging.Info("keyify start", "endpoint", ep.Name, "identifier", identifier)
	pubkey, err := secretive.PublicKey()
	if err != nil {
		return KeyifyResult{}, err
	}
	client, err := ClientFor(ep)
	if err != nil {
		return KeyifyResult{}, err
	}
	res, err := resolveResource(client, identifier)
	if err != nil {
		return KeyifyResult{}, err
	}

	user := userOverride
	if user == "" {
		user = ep.User()
	}

	// The direct-ssh install path needs the address before the key goes in, and
	// the config block needs it after, so both share one resolver.
	hosts := &hostResolver{client: client, ep: ep, res: res, override: hostOverride}

	var warning string
	switch res.Type {
	case "qemu":
		warning, err = keyifyQemu(client, ep, res, pubkey, user, hosts)
	case "lxc":
		err = keyifyLXC(client, ep, res, pubkey)
	default:
		err = fmt.Errorf("unsupported guest type %q", res.Type)
	}
	if err != nil {
		return KeyifyResult{}, err
	}

	host, err := hosts.get()
	if err != nil {
		return KeyifyResult{}, fmt.Errorf("could not determine IP for %s (vmid %d): %w; pass --host <ip>", res.Name, res.VMID, err)
	}

	block := sshcfg.Block{
		Endpoint: ep.Name,
		VMID:     res.VMID,
		Name:     res.Name,
		HostName: host,
		User:     user,
	}
	if err := sshcfg.WriteBlock(block); err != nil {
		return KeyifyResult{}, err
	}

	logging.Info("keyify done", "endpoint", ep.Name, "vmid", res.VMID, "name", res.Name, "host", host, "type", res.Type, "warning", warning)
	return KeyifyResult{Name: res.Name, Host: host, Alias: res.Name, Warning: warning}, nil
}

// hostResolver resolves a guest's address at most once, caching the failure as
// well as the answer. Discovery can cost an API round trip plus an ssh to the
// PVE node, and both the direct-ssh install path and the ssh config block want
// the same answer.
type hostResolver struct {
	client   *proxmox.Client
	ep       config.Endpoint
	res      proxmox.Resource
	override string

	done bool
	host string
	err  error
}

func (h *hostResolver) get() (string, error) {
	if h.override != "" {
		return h.override, nil
	}
	if !h.done {
		h.host, h.err = discoverIP(h.client, h.ep, h.res)
		h.done = true
	}
	return h.host, h.err
}

// keyifyQemu handles the QEMU cases. It returns a warning string (may be empty).
func keyifyQemu(client *proxmox.Client, ep config.Endpoint, res proxmox.Resource, pubkey, user string, hosts *hostResolver) (string, error) {
	if res.Status != "running" || res.IsTemplate() {
		// Stopped or template: set cloud-init sshkeys directly. A stopped guest
		// cannot be reached over ssh, so there is no fallback here.
		if err := setCloudInitKeys(client, res, pubkey); err != nil {
			return "", err
		}
		return "", nil
	}

	// Running: try the guest-agent path.
	const authFile = "/root/.ssh/authorized_keys"
	existing, readErr := client.AgentFileRead(res.Node, res.VMID, authFile)
	if readErr != nil {
		if isAgentUnavailable(readErr) {
			return agentFallback(client, ep, res, pubkey, user, hosts)
		}
		// Non-agent error usually means the file is absent; treat as empty.
		existing = ""
	}
	present, restricted := keyStatus(existing, pubkey)
	if present && !restricted {
		return "", nil // already authorized without restrictions
	}
	var warning string
	if restricted {
		// The key is listed, but every entry carries options (a forced command,
		// from=, no-pty). That is not the unrestricted access keyify promises,
		// so add a clean entry and say why the file now has two.
		warning = "an existing authorized_keys entry for this key is restricted by options " +
			"(e.g. command=/from=); added an unrestricted entry alongside it"
	}
	// Best-effort ensure the .ssh directory exists.
	//
	// agent/exec is the one call here that demands VM.GuestAgent.Unrestricted,
	// which is effectively root inside the guest. Tokens issued from the
	// least-privilege role in docs/token.md deliberately lack it, so a 403 is an
	// expected outcome rather than a failure: the directory almost always
	// already exists, and the file-write below is what actually matters.
	if err := client.AgentExec(res.Node, res.VMID, "sh", "-c", "mkdir -p /root/.ssh && chmod 700 /root/.ssh"); err != nil {
		if isAgentUnavailable(err) {
			return agentFallback(client, ep, res, pubkey, user, hosts)
		}
		// Non-fatal: the directory may already exist, or the token may not carry
		// VM.GuestAgent.Unrestricted.
	}
	newContent := appendKey(existing, pubkey)
	if err := client.AgentFileWrite(res.Node, res.VMID, authFile, newContent); err != nil {
		if isAgentUnavailable(err) {
			return agentFallback(client, ep, res, pubkey, user, hosts)
		}
		return "", fmt.Errorf("write authorized_keys via guest agent: %w", err)
	}
	return warning, nil
}

// agentFallback keys a running VM whose guest agent is unavailable.
//
// Two channels remain and they are not interchangeable. Cloud-init only works if
// the VM has a drive to read the key from, and only at the next boot. Direct ssh
// works immediately but needs credentials that already grant access. So the VM's
// config decides: with a cloud-init drive, use it; without one, ssh is the only
// thing left to try.
func agentFallback(client *proxmox.Client, ep config.Endpoint, res proxmox.Resource, pubkey, user string, hosts *hostResolver) (string, error) {
	cfg, cfgErr := client.QemuConfig(res.Node, res.VMID)
	if cfgErr == nil && !proxmox.HasCloudInitDrive(cfg) {
		return sshFallback(ep, res, pubkey, user, hosts)
	}
	// Either the VM has a cloud-init drive, or the config could not be read and
	// we cannot prove the write is pointless.
	if err := client.SetQemuSSHKeys(res.Node, res.VMID, pubkey); err != nil {
		return "", fmt.Errorf("guest agent unavailable and cloud-init fallback failed: %w", err)
	}
	return "guest agent unavailable; set cloud-init sshkeys instead (applies next boot)", nil
}

// sshFallback installs the key by connecting to the guest directly.
//
// This is the last resort for a running VM with neither a guest agent nor a
// cloud-init drive: Proxmox offers no channel into such a guest at all. It is a
// bootstrap, not a general mechanism — ssh must authenticate with something that
// already works (an existing key in the agent, or a password typed at the
// terminal), so a failure here is reported next to the two configuration changes
// that remove the need for it.
func sshFallback(ep config.Endpoint, res proxmox.Resource, pubkey, user string, hosts *hostResolver) (string, error) {
	host, err := hosts.get()
	if err != nil {
		return "", fmt.Errorf("%w\n\nDirect ssh to the guest was the remaining option, but its address "+
			"could not be determined (%v).\nRetry with --host <ip> to use it.", noCloudInitError(res, pubkey), err)
	}
	if err := sshAppendKey(ep, user, host, pubkey); err != nil {
		return "", fmt.Errorf("%w\n\nDirect ssh to %s@%s was tried instead and failed:\n%v",
			noCloudInitError(res, pubkey), user, host, err)
	}
	return fmt.Sprintf("no guest agent or cloud-init drive; installed the key over direct ssh to %s@%s "+
		"(install qemu-guest-agent in the guest to key it through Proxmox instead)", user, host), nil
}

// noCloudInitError explains that a VM cannot consume the cloud-init sshkeys
// option, and what to change so that it can.
//
// It names the key itself because a Secure Enclave key has no .pub file to point
// at — the only copy outside the enclave is the one the agent hands out.
func noCloudInitError(res proxmox.Resource, pubkey string) error {
	return fmt.Errorf("VM %s (vmid %d) has no guest agent and no cloud-init drive, so Proxmox "+
		"offers no way to install the key.\n"+
		"Give proxkey a way in, then retry:\n"+
		"  - install qemu-guest-agent inside the guest, set the VM's \"QEMU Guest Agent\" "+
		"option, and reboot it (preferred: works on a running VM), or\n"+
		"  - add a CloudInit drive under Hardware > Add and reboot the VM (key applies at boot), or\n"+
		"  - append this line to ~/.ssh/authorized_keys in the guest by hand:\n"+
		"      %s\n"+
		"    then run: proxkey keyify %d --host <ip>",
		res.Name, res.VMID, strings.TrimSpace(pubkey), res.VMID)
}

// setCloudInitKeys writes the cloud-init sshkeys option, but refuses when the VM
// has no cloud-init drive to read it from.
//
// The API happily accepts sshkeys on any VM, so without this check keyify stores
// a key nothing will ever consume and reports success. The config lookup is
// best-effort: if it fails we still attempt the write rather than block on a
// diagnostic.
func setCloudInitKeys(client *proxmox.Client, res proxmox.Resource, pubkey string) error {
	if cfg, err := client.QemuConfig(res.Node, res.VMID); err == nil && !proxmox.HasCloudInitDrive(cfg) {
		return noCloudInitError(res, pubkey)
	}
	if err := client.SetQemuSSHKeys(res.Node, res.VMID, pubkey); err != nil {
		return fmt.Errorf("set cloud-init sshkeys: %w", err)
	}
	return nil
}

// keyifyLXC handles LXC containers.
func keyifyLXC(client *proxmox.Client, ep config.Endpoint, res proxmox.Resource, pubkey string) error {
	if res.Status != "running" {
		if err := client.SetLXCSSHKeys(res.Node, res.VMID, pubkey); err != nil {
			return fmt.Errorf("set ssh-public-keys on stopped container: %w (start the container and retry, or use a running container)", err)
		}
		return nil
	}
	// Running LXC: no exec API. SSH to the PVE node and run pct exec.
	nodeIP, err := resolveNodeIP(client, ep, res.Node)
	if err != nil {
		return err
	}
	return pctExecAppendKey(ep, nodeIP, res.VMID, pubkey)
}

// nodeSSHCommand builds the ssh invocation used to reach a PVE node.
//
// The host key policy is deliberately fail-closed. nodeIP usually comes from the
// cluster API, so an attacker who can already influence that response could
// otherwise point us at a machine of their choosing and have us connect without
// complaint. StrictHostKeyChecking=yes with BatchMode=yes turns an unknown host
// into an error instead of a silent trust-on-first-use, and the caller turns
// that error into instructions. Operators who want the old behaviour set
// trust_new_hosts on the endpoint.
func nodeSSHCommand(ep config.Endpoint, nodeIP string, remote ...string) (*exec.Cmd, error) {
	return sshCommand(ep, "root", nodeIP, false, remote...)
}

// sshCommand builds an ssh invocation. See sshSecurityOpts for how bootstrap
// selects the agent/BatchMode policy, and mux.go for the ControlMaster options
// that let repeat connections to a host reuse one authenticated session.
func sshCommand(ep config.Endpoint, user, host string, bootstrap bool, remote ...string) (*exec.Cmd, error) {
	opts, env, err := sshSecurityOpts(ep, bootstrap)
	if err != nil {
		return nil, err
	}
	// Attach to a shared master if one is (or will be) up for this host, so this
	// connection reuses its authentication instead of triggering a new Secretive
	// signature. muxClientOpts is empty when multiplexing is unavailable, leaving
	// the invocation identical to the pre-multiplexing behaviour.
	args := append(opts, muxClientOpts()...)
	args = append(args, user+"@"+host)
	cmd := exec.Command("ssh", append(args, remote...)...)
	cmd.Env = env
	return cmd, nil
}

// sshSecurityOpts returns the host-key/BatchMode options and the environment a
// proxkey ssh connection uses, shared by the command builder and the master
// builder so the two never drift.
//
// The host key policy is deliberately fail-closed (see nodeSSHCommand). bootstrap
// selects the two very different reasons proxkey runs ssh: automation reaching a
// node with the already-authorized Secretive key (pinned SSH_AUTH_SOCK,
// BatchMode) versus a bootstrap connection authenticating as the operator would
// by hand (their own agent, ~/.ssh/config, or password), where pinning Secretive
// would hide the very credentials that still work.
func sshSecurityOpts(ep config.Endpoint, bootstrap bool) (opts []string, env []string, err error) {
	strict := "yes"
	if ep.TrustNewHosts {
		strict = "accept-new"
	}
	env = os.Environ()
	batch := "yes"
	if bootstrap {
		if stdinIsTerminal() {
			batch = "no"
		}
	} else {
		if env, err = secretive.Env(); err != nil {
			return nil, nil, err
		}
	}
	return []string{
		"-o", "StrictHostKeyChecking=" + strict,
		"-o", "BatchMode=" + batch,
	}, env, nil
}

// stdinIsTerminal reports whether proxkey has a terminal behind it.
//
// The Chrome native host runs on pipes, where an ssh password prompt would hang
// the extension forever waiting for input nobody can give, so BatchMode stays on
// there regardless of what the caller asks for.
func stdinIsTerminal() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// appendKeyScript is the remote shell script that authorizes the key for the
// login user. grep -qxF makes it idempotent, so a repeated keyify adds nothing.
func appendKeyScript(pubkey string) string {
	q := shellSingleQuote(strings.TrimSpace(pubkey))
	return fmt.Sprintf(
		"mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && "+
			"{ grep -qxF %s ~/.ssh/authorized_keys || printf '%%s\\n' %s >> ~/.ssh/authorized_keys; }", q, q)
}

// removeKeyScript is the remote shell script that de-authorizes the key. It
// succeeds when the file or the entry is already absent.
func removeKeyScript(pubkey string) string {
	q := shellSingleQuote(strings.TrimSpace(pubkey))
	return fmt.Sprintf(
		"test -f ~/.ssh/authorized_keys && grep -vxF %s ~/.ssh/authorized_keys > ~/.ssh/authorized_keys.pk.tmp "+
			"&& mv ~/.ssh/authorized_keys.pk.tmp ~/.ssh/authorized_keys || true", q)
}

// sshAppendKey appends the key to the guest's own authorized_keys, idempotently.
func sshAppendKey(ep config.Endpoint, user, host, pubkey string) error {
	return runGuestSSH(ep, user, host, appendKeyScript(pubkey))
}

// sshRemoveKey drops the key from the guest's authorized_keys, if present.
func sshRemoveKey(ep config.Endpoint, user, host, pubkey string) error {
	return runGuestSSH(ep, user, host, removeKeyScript(pubkey))
}

// runGuestSSH runs a bootstrap script on a guest over ssh, retrying on an SSH
// agent (Secretive) refusal so a missed approval prompt does not fail keyify
// outright; see agentretry.go.
func runGuestSSH(ep config.Endpoint, user, host, script string) error {
	_, err := withAgentRetry(func() (string, error) {
		return runGuestSSHOnce(ep, user, host, script)
	})
	return err
}

// runGuestSSHOnce performs a single bootstrap ssh attempt, returning the ssh
// output (so the retry layer can spot an agent refusal even when the formatted
// error below hides it behind a "Permission denied" message) alongside the
// error.
func runGuestSSHOnce(ep config.Endpoint, user, host, script string) (string, error) {
	establishMaster(ep, user, host, true)
	cmd, err := sshCommand(ep, user, host, true, script)
	if err != nil {
		return "", err
	}
	logging.Debug("guest ssh bootstrap exec", "endpoint", ep.Name, "user", user, "host", host, "script", script)

	// Hand ssh the real terminal so it can ask for a password, while still
	// keeping a copy of what it said: capturing both streams instead would leave
	// the operator staring at a silent hang with the prompt trapped in a buffer.
	var buf bytes.Buffer
	if stdinIsTerminal() {
		cmd.Stdin = os.Stdin
		cmd.Stderr = io.MultiWriter(os.Stderr, &buf)
		cmd.Stdout = io.MultiWriter(os.Stdout, &buf)
		err = cmd.Run()
	} else {
		var out []byte
		out, err = cmd.CombinedOutput()
		buf.Write(out)
	}
	if err == nil {
		return buf.String(), nil
	}
	trimmed := strings.TrimSpace(buf.String())
	if looksLikeHostKeyRejection(trimmed) {
		return trimmed, fmt.Errorf("ssh %s@%s refused: the guest's host key is not in ~/.ssh/known_hosts.\n"+
			"Record it after verifying it, or set \"trust_new_hosts\": true on this endpoint:\n"+
			"    ssh-keyscan -t ed25519 %s >> ~/.ssh/known_hosts", user, host, host)
	}
	// An agent refusal also ends in "Permission denied (publickey)", so check it
	// before the plain-denial branch below and surface the refusal verbatim; the
	// retry layer keys off it, and it must not be mistaken for an unauthorized key.
	if looksLikeAgentRefusal(trimmed) {
		return trimmed, fmt.Errorf("ssh %s@%s: %w: %s", user, host, err, trimmed)
	}
	if strings.Contains(trimmed, "Permission denied") {
		return trimmed, fmt.Errorf("ssh %s@%s: %w\n"+
			"This path bootstraps a guest that has no other way in, so it needs credentials that "+
			"already work as %s:\n"+
			"  - an ssh key your agent holds, or one in ~/.ssh/config for this host, or\n"+
			"  - that account's password (run proxkey from a terminal, not the extension), and\n"+
			"  - pass --user <name> if %s is not the login account on this guest.",
			user, host, err, user, user)
	}
	return trimmed, fmt.Errorf("ssh %s@%s: %w: %s", user, host, err, trimmed)
}

// looksLikeHostKeyRejection reports whether ssh failed because it did not
// recognise (or did not like) the node's host key.
func looksLikeHostKeyRejection(output string) bool {
	o := strings.ToLower(output)
	for _, n := range []string{
		"host key verification failed",
		"no matching host key",
		"remote host identification has changed",
	} {
		if strings.Contains(o, n) {
			return true
		}
	}
	return false
}

// nodeSSHError turns an ssh failure into a message that says what to do next.
func nodeSSHError(nodeIP string, vmid int, err error, output string) error {
	if looksLikeHostKeyRejection(output) {
		return fmt.Errorf(
			"ssh to PVE node %s was refused because its host key is not trusted: %w\n%s\n\n"+
				"Verify the node's fingerprint on its console:\n"+
				"    ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub\n"+
				"then record it locally after confirming the two match:\n"+
				"    ssh-keyscan -t ed25519 %s >> ~/.ssh/known_hosts\n\n"+
				"To accept unknown host keys automatically instead, set \"trust_new_hosts\": true\n"+
				"on this endpoint in ~/.config/proxkey/config.json (weaker: trust on first use).",
			nodeIP, err, strings.TrimSpace(output), nodeIP)
	}
	return fmt.Errorf("ssh root@%s pct exec %d failed: %w: %s\n"+
		"Ensure your Secretive public key is in /root/.ssh/authorized_keys on the PVE node (bootstrap requirement).",
		nodeIP, vmid, err, strings.TrimSpace(output))
}

// pctExecAppendKey SSHes to the PVE node (using the Secretive agent) and appends
// the key inside the container idempotently via pct exec.
func pctExecAppendKey(ep config.Endpoint, nodeIP string, vmid int, pubkey string) error {
	key := strings.TrimSpace(pubkey)
	// Build an inner shell script for pct exec. Single-quote the key for the
	// container shell, escaping any embedded single quotes.
	q := shellSingleQuote(key)
	inner := fmt.Sprintf(
		"mkdir -p /root/.ssh && chmod 700 /root/.ssh && touch /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys && grep -qxF %s /root/.ssh/authorized_keys || echo %s >> /root/.ssh/authorized_keys",
		q, q,
	)
	// Retries on an SSH agent (Secretive) refusal so a missed approval prompt
	// does not fail the container key push; see agentretry.go.
	_, err := withAgentRetry(func() (string, error) {
		establishMaster(ep, "root", nodeIP, false)
		cmd, err := nodeSSHCommand(ep, nodeIP,
			"pct", "exec", fmt.Sprintf("%d", vmid), "--", "sh", "-c", shellSingleQuote(inner))
		if err != nil {
			return "", err
		}
		logging.Debug("pct exec append key", "endpoint", ep.Name, "node_ip", nodeIP, "vmid", vmid)
		out, err := cmd.CombinedOutput()
		if err != nil {
			logging.Info("pct exec append key failed", "endpoint", ep.Name, "vmid", vmid, "err", err.Error())
			return string(out), nodeSSHError(nodeIP, vmid, err, string(out))
		}
		return string(out), nil
	})
	return err
}

// resolveNodeIP resolves a PVE node name to an address reachable over SSH.
//
// Order matters. The cluster's own corosync link address is authoritative and is
// tried first: in a multi-node cluster, node names are usually not resolvable
// from a workstation, and falling back to the endpoint host would silently SSH
// to the WRONG node and key the wrong container. DNS is only a second choice,
// and the endpoint host is used only when the endpoint is not clustered.
func resolveNodeIP(client *proxmox.Client, ep config.Endpoint, node string) (string, error) {
	clusterNodes, _ := client.ClusterConfigNodes()
	for _, cn := range clusterNodes {
		if !strings.EqualFold(cn.Node, node) && !strings.EqualFold(cn.Name, node) {
			continue
		}
		if cn.Ring0Addr != "" {
			return cn.Ring0Addr, nil
		}
	}

	if addrs, err := net.LookupHost(node); err == nil && len(addrs) > 0 {
		return addrs[0], nil
	}

	// Only safe when this endpoint is a single host: in a cluster the endpoint
	// host is a specific node and may not be the one we want.
	if len(clusterNodes) > 1 {
		return "", fmt.Errorf("cannot resolve node %q: it is not in the cluster config and DNS lookup failed; pass --host", node)
	}
	u, err := url.Parse(ep.APIURL)
	if err != nil {
		return "", fmt.Errorf("cannot resolve node %q and endpoint URL is invalid: %w", node, err)
	}
	host := u.Hostname()
	if host == "" {
		return "", fmt.Errorf("cannot resolve node %q to an IP; pass --host or ensure DNS works", node)
	}
	return host, nil
}

// discoverIP finds a guest IP for the ssh Host block.
func discoverIP(client *proxmox.Client, ep config.Endpoint, res proxmox.Resource) (string, error) {
	switch res.Type {
	case "qemu":
		return discoverQemuIP(client, ep, res)
	case "lxc":
		return client.LXCIPv4(res.Node, res.VMID)
	}
	return "", fmt.Errorf("unsupported type %q", res.Type)
}

// discoverQemuIP tries every source of a VM address, most authoritative first.
//
// A container exposes its addresses through /lxc/{vmid}/interfaces, but a VM has
// no equivalent: without a guest agent Proxmox genuinely does not know what
// address the guest gave itself. So we fall back to what the host side does
// know — the static address in the cloud-init config, and failing that the PVE
// node's own neighbour table, which is the only place a DHCP lease shows up.
func discoverQemuIP(client *proxmox.Client, ep config.Endpoint, res proxmox.Resource) (string, error) {
	ip, agentErr := client.AgentIPv4(res.Node, res.VMID)
	if agentErr == nil {
		return ip, nil
	}

	cfg, cfgErr := client.QemuConfig(res.Node, res.VMID)
	if cfgErr != nil {
		return "", fmt.Errorf("guest agent: %v; and reading the VM config failed: %v", agentErr, cfgErr)
	}
	if ip := proxmox.StaticIPv4(cfg); ip != "" {
		return ip, nil
	}

	macs := proxmox.QemuMACs(cfg)
	if res.Status != "running" {
		return "", fmt.Errorf("guest agent: %v; and the VM config has no static cloud-init address "+
			"(a stopped VM holds no DHCP lease to look up)", agentErr)
	}
	ip, neighErr := nodeNeighborIP(client, ep, res, macs)
	if neighErr == nil {
		return ip, nil
	}
	return "", fmt.Errorf("guest agent: %v; the VM config has no static cloud-init address; "+
		"and the PVE node's neighbour table has no lease for it: %v", agentErr, neighErr)
}

// nodeNeighborIP asks the PVE node which address its ARP table associates with
// one of the VM's MAC addresses.
//
// This only sees the guest if the node shares a broadcast domain with it and has
// talked to it recently, so a miss is common and never fatal on its own — it is
// the last guess before telling the operator to pass --host.
func nodeNeighborIP(client *proxmox.Client, ep config.Endpoint, res proxmox.Resource, macs []string) (string, error) {
	if len(macs) == 0 {
		return "", fmt.Errorf("no MAC address in the VM config")
	}
	nodeIP, err := resolveNodeIP(client, ep, res.Node)
	if err != nil {
		return "", err
	}
	// Retries on an SSH agent (Secretive) refusal; see agentretry.go.
	table, err := withAgentRetry(func() (string, error) {
		establishMaster(ep, "root", nodeIP, false)
		cmd, err := nodeSSHCommand(ep, nodeIP, "ip", "-4", "neigh", "show")
		if err != nil {
			return "", err
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			if looksLikeHostKeyRejection(string(out)) {
				return string(out), fmt.Errorf("ssh to PVE node %s refused: untrusted host key", nodeIP)
			}
			return string(out), fmt.Errorf("ssh root@%s ip neigh: %w: %s", nodeIP, err, strings.TrimSpace(string(out)))
		}
		return string(out), nil
	})
	if err != nil {
		return "", err
	}
	return matchNeighbor(table, macs)
}

// matchNeighbor picks an address out of `ip -4 neigh show` output for the first
// MAC that appears in it, preferring earlier MACs (net0 before net1).
//
// Lines look like "10.0.0.5 dev vmbr0 lladdr bc:24:11:00:00:01 REACHABLE".
// FAILED and INCOMPLETE entries record an address that did not answer, so they
// are worse than no answer; a REACHABLE entry beats a STALE one for the same MAC.
func matchNeighbor(table string, macs []string) (string, error) {
	type hit struct {
		ip        string
		reachable bool
	}
	found := map[string]hit{}
	for _, line := range strings.Split(table, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		ip := net.ParseIP(fields[0])
		if ip == nil || ip.To4() == nil {
			continue
		}
		var mac, state string
		for i := 1; i < len(fields); i++ {
			if fields[i] == "lladdr" && i+1 < len(fields) {
				mac = strings.ToLower(fields[i+1])
			}
		}
		state = fields[len(fields)-1]
		if mac == "" || state == "FAILED" || state == "INCOMPLETE" {
			continue
		}
		cur, seen := found[mac]
		if seen && (cur.reachable || state != "REACHABLE") {
			continue
		}
		found[mac] = hit{ip: fields[0], reachable: state == "REACHABLE"}
	}
	for _, m := range macs {
		if h, ok := found[strings.ToLower(m)]; ok {
			return h.ip, nil
		}
	}
	return "", fmt.Errorf("no entry for %s", strings.Join(macs, ", "))
}

// RevokeResult is the outcome of a revoke.
type RevokeResult struct {
	RemovedBlock bool
	KeyRemoved   bool
	Warning      string
}

// Revoke removes the ssh Host block and best-effort removes the pubkey line from
// the guest's authorized_keys.
func Revoke(cfg *config.Config, ep config.Endpoint, identifier string) (RevokeResult, error) {
	client, err := ClientFor(ep)
	if err != nil {
		return RevokeResult{}, err
	}
	res, err := resolveResource(client, identifier)
	if err != nil {
		return RevokeResult{}, err
	}
	// Read the block before deleting it: its HostName is the only record of how
	// to reach a VM that was keyed over direct ssh, and without it such a key
	// could be installed but never removed.
	prior, hadPrior := priorBlock(ep.Name, res.VMID)

	removed, err := sshcfg.RemoveBlock(ep.Name, res.VMID)
	if err != nil {
		return RevokeResult{}, err
	}
	result := RevokeResult{RemovedBlock: removed}

	pubkey, keyErr := secretive.PublicKey()
	if keyErr != nil {
		result.Warning = "could not read Secretive key to remove it from the guest: " + keyErr.Error()
		return result, nil
	}

	switch res.Type {
	case "qemu":
		if res.Status == "running" {
			err := revokeQemuKey(client, res, pubkey)
			// A VM with no agent was keyed over direct ssh (or by hand), so
			// remove it the same way rather than leaving it authorized.
			if err != nil && isAgentUnavailable(err) && hadPrior && prior.HostName != "" {
				user := prior.User
				if user == "" {
					user = ep.User()
				}
				err = sshRemoveKey(ep, user, prior.HostName, pubkey)
			}
			if err != nil {
				result.Warning = "guest key removal (best-effort) failed: " + err.Error()
			} else {
				result.KeyRemoved = true
			}
		} else {
			result.Warning = "guest is not running; removed ssh config block only"
		}
	case "lxc":
		if res.Status == "running" {
			if nodeIP, err := resolveNodeIP(client, ep, res.Node); err == nil {
				if err := pctRemoveKey(ep, nodeIP, res.VMID, pubkey); err != nil {
					result.Warning = "container key removal (best-effort) failed: " + err.Error()
				} else {
					result.KeyRemoved = true
				}
			} else {
				result.Warning = err.Error()
			}
		} else {
			result.Warning = "container is not running; removed ssh config block only"
		}
	}
	return result, nil
}

// priorBlock returns the ssh config block currently recorded for a guest.
func priorBlock(endpoint string, vmid int) (sshcfg.Block, bool) {
	blocks, err := sshcfg.AllBlocks()
	if err != nil {
		return sshcfg.Block{}, false
	}
	for _, b := range blocks {
		if b.Endpoint == endpoint && b.VMID == vmid {
			return b, true
		}
	}
	return sshcfg.Block{}, false
}

func revokeQemuKey(client *proxmox.Client, res proxmox.Resource, pubkey string) error {
	const authFile = "/root/.ssh/authorized_keys"
	existing, err := client.AgentFileRead(res.Node, res.VMID, authFile)
	if err != nil {
		if isAgentUnavailable(err) {
			return err
		}
		return nil // file absent, nothing to remove
	}
	filtered := removeKey(existing, pubkey)
	if filtered == existing {
		return nil
	}
	return client.AgentFileWrite(res.Node, res.VMID, authFile, filtered)
}

func pctRemoveKey(ep config.Endpoint, nodeIP string, vmid int, pubkey string) error {
	key := strings.TrimSpace(pubkey)
	q := shellSingleQuote(key)
	inner := fmt.Sprintf(
		"test -f /root/.ssh/authorized_keys && grep -vxF %s /root/.ssh/authorized_keys > /root/.ssh/authorized_keys.pk.tmp && mv /root/.ssh/authorized_keys.pk.tmp /root/.ssh/authorized_keys || true",
		q,
	)
	// Retries on an SSH agent (Secretive) refusal; see agentretry.go.
	_, err := withAgentRetry(func() (string, error) {
		establishMaster(ep, "root", nodeIP, false)
		cmd, err := nodeSSHCommand(ep, nodeIP,
			"pct", "exec", fmt.Sprintf("%d", vmid), "--", "sh", "-c", shellSingleQuote(inner))
		if err != nil {
			return "", err
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			return string(out), nodeSSHError(nodeIP, vmid, err, string(out))
		}
		return string(out), nil
	})
	return err
}

// Status reports whether a guest is keyified.
func Status(cfg *config.Config, ep config.Endpoint, vmid int) (bool, string) {
	alias, ok, _ := sshcfg.FindBlockAlias(ep.Name, vmid)
	return ok, alias
}

// RekeyAll re-runs keyify for every managed block using the current Secretive
// key (disaster recovery after a Mac swap). It returns per-block results.
type RekeyOutcome struct {
	Block  sshcfg.Block
	Result KeyifyResult
	Err    error
}

func RekeyAll(cfg *config.Config) ([]RekeyOutcome, error) {
	blocks, err := sshcfg.AllBlocks()
	if err != nil {
		return nil, err
	}
	if len(blocks) == 0 {
		return nil, fmt.Errorf("no managed ssh config blocks found; nothing to rekey")
	}
	var outcomes []RekeyOutcome
	for _, b := range blocks {
		ep, ok := cfg.Find(b.Endpoint)
		if !ok {
			outcomes = append(outcomes, RekeyOutcome{Block: b, Err: fmt.Errorf("endpoint %q no longer configured", b.Endpoint)})
			continue
		}
		// Reuse the existing HostName so we don't depend on live IP discovery.
		res, err := Keyify(cfg, ep, fmt.Sprintf("%d", b.VMID), b.User, b.HostName)
		outcomes = append(outcomes, RekeyOutcome{Block: b, Result: res, Err: err})
	}
	return outcomes, nil
}

// --- helpers ----------------------------------------------------------------

// matchKeyLine reports whether one authorized_keys line authorizes pubkey, and
// whether that authorization carries option restrictions.
//
// A line is "[options] keytype base64 [comment]". Matching on a substring would
// be wrong in a way that matters: a line such as
//
//	command="/usr/bin/backup",no-pty ssh-ed25519 AAAA... me@host
//
// contains the key but only grants a single forced command. Treating that as
// "already authorized" would make keyify silently do nothing while the operator
// believes they have an interactive root shell. So we match the type and body as
// adjacent whitespace-separated fields, and report the restriction separately.
func matchKeyLine(line, keyType, keyB64 string) (matches, restricted bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return false, false
	}
	fields := strings.Fields(trimmed)
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == keyType && fields[i+1] == keyB64 {
			// Anything before the key type is an options list.
			return true, i > 0
		}
	}
	return false, false
}

// keyPresent reports whether content already authorizes pubkey.
func keyPresent(content, pubkey string) bool {
	present, _ := keyStatus(content, pubkey)
	return present
}

// keyStatus reports whether content authorizes pubkey and whether every
// matching entry is restricted by options (a forced command, no-pty, from=...).
func keyStatus(content, pubkey string) (present, allRestricted bool) {
	keyType, keyB64, ok := splitKey(pubkey)
	if !ok {
		return false, false
	}
	unrestrictedSeen := false
	for _, line := range strings.Split(content, "\n") {
		m, restricted := matchKeyLine(line, keyType, keyB64)
		if !m {
			continue
		}
		present = true
		if !restricted {
			unrestrictedSeen = true
		}
	}
	return present, present && !unrestrictedSeen
}

// appendKey returns content with the key appended (idempotently). An entry that
// exists only in restricted form does not count as present, so a clean entry is
// still added alongside it.
func appendKey(content, pubkey string) string {
	key := strings.TrimSpace(pubkey)
	if present, restricted := keyStatus(content, pubkey); present && !restricted {
		return content
	}
	trimmed := strings.TrimRight(content, "\n")
	if trimmed == "" {
		return key + "\n"
	}
	return trimmed + "\n" + key + "\n"
}

// removeKey returns content with every line authorizing pubkey removed,
// including restricted (option-carrying) entries.
func removeKey(content, pubkey string) string {
	keyType, keyB64, ok := splitKey(pubkey)
	if !ok {
		return content
	}
	var out []string
	for _, line := range strings.Split(content, "\n") {
		if m, _ := matchKeyLine(line, keyType, keyB64); m {
			continue
		}
		out = append(out, line)
	}
	result := strings.Join(out, "\n")
	// Preserve trailing newline semantics of a normal authorized_keys file.
	if strings.TrimSpace(result) == "" {
		return ""
	}
	if !strings.HasSuffix(result, "\n") {
		result += "\n"
	}
	return result
}

// keyBody returns the "type base64" portion of an ssh public key (dropping the
// trailing comment), which is the stable part for matching.
func keyBody(pubkey string) string {
	fields := strings.Fields(strings.TrimSpace(pubkey))
	if len(fields) >= 2 {
		return fields[0] + " " + fields[1]
	}
	return strings.TrimSpace(pubkey)
}

// splitKey separates a public key into its algorithm and base64 body. It
// reports false for anything that is not a well-formed key, so callers never
// match on a degenerate empty value.
func splitKey(pubkey string) (keyType, keyB64 string, ok bool) {
	fields := strings.Fields(strings.TrimSpace(pubkey))
	if len(fields) < 2 || fields[0] == "" || fields[1] == "" {
		return "", "", false
	}
	return fields[0], fields[1], true
}

// shellSingleQuote wraps s in single quotes, safely escaping embedded quotes.
func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// isAgentUnavailable reports whether err indicates the QEMU guest agent is not
// running / not configured (as opposed to a missing file).
func isAgentUnavailable(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	needles := []string{
		"guest agent is not running",
		"guest agent not running",
		"no qemu guest agent",
		"guest agent is not enabled",
		"not configured",
		"agent is disabled",
		"qga",
	}
	for _, n := range needles {
		if strings.Contains(msg, n) {
			return true
		}
	}
	return false
}
