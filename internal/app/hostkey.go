package app

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/RavenOfTime/proxkey/internal/config"
	"github.com/RavenOfTime/proxkey/internal/logging"
	"github.com/RavenOfTime/proxkey/internal/proxmox"
)

// Out-of-band host-key pinning for guests proxkey itself just created.
//
// The failure this removes: proxkey spawns a VM, discovers its IP, then its own
// fail-closed ssh policy (StrictHostKeyChecking=yes) refuses the first
// connection because the guest's host key is unknown. Enabling trust_new_hosts
// would fix it by weakening every connection to trust-on-first-use; instead we
// learn the key over a channel we already trust and pin it before that first
// ssh runs.
//
// Two trusted channels, strongest first:
//
//  1. The QEMU guest agent. AgentFileRead pulls /etc/ssh/ssh_host_*_key.pub
//     straight out of the guest through the authenticated Proxmox API — there is
//     no network trust-on-first-use to attack at all. Guests spawn creates carry
//     the agent (via the vendor snippet), so this is the usual path.
//  2. ssh-keyscan run ON the PVE node. The node's own host key is already
//     trusted and its connection is multiplexed/authenticated, and the node
//     shares the guest's LAN, so a keyscan it performs is protected by the node
//     connection's integrity rather than by workstation-side TOFU. This covers
//     the best-effort case where the agent is not up yet.
//
// Pinning is scoped to guests proxkey created in this run (the spawn flow, which
// k8s create builds on): arbitrary keyify targets keep the existing
// fail-closed / trust_new_hosts behaviour. If pinning fails entirely the later
// ssh still fails closed with the standard message — nothing is weakened.

const (
	// hostKeyPinTimeout bounds how long pinning retries while the guest's sshd
	// comes up (cloud-init may still be running when we first look). It aligns
	// with the spawn IP-wait style: a few short polls, then give up gracefully.
	hostKeyPinTimeout = 45 * time.Second

	// hostKeyPinPoll is the gap between pinning attempts.
	hostKeyPinPoll = 5 * time.Second
)

// guestHostKeyFiles are the guest SSH host public keys we try to read via the
// agent, best modern algorithm first. A guest need not have all three (a cloud
// image usually ships only ed25519 and rsa), so a missing one is skipped.
var guestHostKeyFiles = []string{
	"/etc/ssh/ssh_host_ed25519_key.pub",
	"/etc/ssh/ssh_host_ecdsa_key.pub",
	"/etc/ssh/ssh_host_rsa_key.pub",
}

// hostKeyEntry is one host public key: its algorithm and base64 body, i.e. the
// two fields that follow the host in a known_hosts line.
type hostKeyEntry struct {
	keyType string // e.g. ssh-ed25519
	keyB64  string
}

// pinGuestHostKeys learns host's SSH host keys over a trusted channel and pins
// them into the user's ~/.ssh/known_hosts, retrying briefly while the guest's
// sshd finishes coming up. It is best-effort at obtaining the keys, but a real
// host-key conflict (an existing, differing key for the same host) is returned
// immediately without retry and without overwriting.
func pinGuestHostKeys(client *proxmox.Client, ep config.Endpoint, res proxmox.Resource, host string) error {
	deadline := time.Now().Add(hostKeyPinTimeout)
	var lastErr error
	for {
		entries, err := collectGuestHostKeys(client, ep, res, host)
		if err == nil && len(entries) > 0 {
			// A conflict from here is deliberate and must not be retried away.
			return pinHostKeysToFile(host, entries)
		}
		if err != nil {
			lastErr = err
		}
		if time.Now().After(deadline) {
			if lastErr != nil {
				return lastErr
			}
			return fmt.Errorf("could not obtain any ssh host key for %s", host)
		}
		time.Sleep(hostKeyPinPoll)
	}
}

// collectGuestHostKeys returns host's SSH host keys, preferring the agent path
// (no network TOFU) and falling back to a keyscan run on the PVE node.
func collectGuestHostKeys(client *proxmox.Client, ep config.Endpoint, res proxmox.Resource, host string) ([]hostKeyEntry, error) {
	if entries, err := guestHostKeysViaAgent(client, res); err == nil && len(entries) > 0 {
		logging.Debug("guest host keys read via agent", "vmid", res.VMID, "host", host, "count", len(entries))
		return entries, nil
	} else if err != nil {
		logging.Debug("guest host keys via agent unavailable, trying keyscan", "vmid", res.VMID, "err", err.Error())
	}
	return guestHostKeysViaKeyscan(client, ep, res, host)
}

// guestHostKeysViaAgent reads the guest's host public keys straight out of the
// guest filesystem through the Proxmox guest agent. An unavailable agent is
// reported so the caller can fall back to keyscan; a merely-missing key file
// (e.g. no ecdsa key) is skipped.
func guestHostKeysViaAgent(client *proxmox.Client, res proxmox.Resource) ([]hostKeyEntry, error) {
	var entries []hostKeyEntry
	var firstErr error
	for _, f := range guestHostKeyFiles {
		content, err := client.AgentFileRead(res.Node, res.VMID, f)
		if err != nil {
			if isAgentUnavailable(err) {
				// The agent itself is down: the whole path is unusable, so signal
				// the caller to fall back rather than try the remaining files.
				return nil, err
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if e, ok := parseHostPubkey(content); ok {
			entries = append(entries, e)
		}
	}
	if len(entries) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return entries, nil
}

// guestHostKeysViaKeyscan runs ssh-keyscan on the PVE node (whose host key is
// trusted and whose connection is authenticated) against the guest's LAN
// address, and parses the result.
func guestHostKeysViaKeyscan(client *proxmox.Client, ep config.Endpoint, res proxmox.Resource, host string) ([]hostKeyEntry, error) {
	nodeIP, err := resolveNodeIP(client, ep, res.Node)
	if err != nil {
		return nil, err
	}
	establishMaster(ep, "root", nodeIP, false)
	cmd, err := nodeSSHCommand(ep, nodeIP, "ssh-keyscan", "-T", "5", host)
	if err != nil {
		return nil, err
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		if looksLikeHostKeyRejection(string(out)) {
			return nil, fmt.Errorf("ssh to PVE node %s refused: its host key is not trusted", nodeIP)
		}
		return nil, fmt.Errorf("ssh-keyscan on node %s: %w: %s", nodeIP, err, strings.TrimSpace(string(out)))
	}
	entries := parseKeyscanOutput(string(out))
	if len(entries) == 0 {
		return nil, fmt.Errorf("ssh-keyscan on node %s returned no host keys for %s (the guest's sshd may not be up yet)", nodeIP, host)
	}
	return entries, nil
}

// parseHostPubkey parses the contents of an ssh_host_*_key.pub file
// ("type base64 [comment]") into an entry. It reports false for anything that
// is not a well-formed "type base64" pair.
func parseHostPubkey(content string) (hostKeyEntry, bool) {
	fields := strings.Fields(strings.TrimSpace(content))
	if len(fields) < 2 || fields[0] == "" || fields[1] == "" {
		return hostKeyEntry{}, false
	}
	return hostKeyEntry{keyType: fields[0], keyB64: fields[1]}, true
}

// parseKeyscanOutput extracts host keys from ssh-keyscan output. Each key line
// is "<host> <type> <base64>"; ssh-keyscan also emits "# ..." comment lines
// (server banners, errors) which are ignored. Duplicate type+key pairs are
// collapsed.
func parseKeyscanOutput(out string) []hostKeyEntry {
	var entries []hostKeyEntry
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 3 || fields[1] == "" || fields[2] == "" {
			continue
		}
		e := hostKeyEntry{keyType: fields[1], keyB64: fields[2]}
		k := e.keyType + " " + e.keyB64
		if seen[k] {
			continue
		}
		seen[k] = true
		entries = append(entries, e)
	}
	return entries
}

// knownHostsPath returns ~/.ssh/known_hosts.
func knownHostsPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".ssh", "known_hosts"), nil
}

// pinHostKeysToFile appends entries for host to ~/.ssh/known_hosts, skipping any
// already present and refusing (loudly, without overwriting) when an entry for
// the same host and key type exists but differs.
//
// The whole cycle is under knownHostsMu: it reads known_hosts, merges, and
// writes it back, which two nodes pinning at the same time during a parallel
// create would otherwise interleave into a lost update — losing one guest's host
// key and making its first ssh fail closed.
func pinHostKeysToFile(host string, entries []hostKeyEntry) error {
	knownHostsMu.Lock()
	defer knownHostsMu.Unlock()
	path, err := knownHostsPath()
	if err != nil {
		return err
	}
	existing := ""
	if data, err := os.ReadFile(path); err == nil {
		existing = string(data)
	} else if !os.IsNotExist(err) {
		return err
	}
	merged, changed, err := mergeKnownHosts(existing, host, entries)
	if err != nil {
		return err
	}
	if !changed {
		logging.Debug("guest host keys already pinned", "host", host)
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(merged), 0o600); err != nil {
		return err
	}
	logging.Info("guest host keys pinned to known_hosts", "host", host, "count", len(entries))
	return nil
}

// knownHostsMu serializes read-modify-write of ~/.ssh/known_hosts.
var knownHostsMu sync.Mutex

// hostKeyState is the relationship between a wanted entry and known_hosts.
type hostKeyState int

const (
	hostKeyAbsent hostKeyState = iota
	hostKeyPresent
	hostKeyConflict
)

// mergeKnownHosts returns the known_hosts content with entries for host added.
// It appends only entries not already present, in "<host> <type> <base64>"
// form. If an existing plain (non-hashed) line records the same host and key
// type with a different key, it returns an error and leaves the file untouched:
// that is a genuine host-key conflict (most often a stale entry from a prior VM
// at the same DHCP address), and silently overwriting it would defeat the check
// that protects against a swapped host.
func mergeKnownHosts(existing, host string, entries []hostKeyEntry) (result string, changed bool, err error) {
	lines := strings.Split(existing, "\n")
	var toAppend []hostKeyEntry
	for _, e := range entries {
		switch knownHostStatus(lines, host, e) {
		case hostKeyPresent:
			// already pinned, nothing to do
		case hostKeyConflict:
			return "", false, fmt.Errorf("~/.ssh/known_hosts already has a different %s host key for %s; "+
				"refusing to overwrite it. This is a real conflict — verify the guest is who you expect, then remove "+
				"the stale line by hand (ssh-keygen -R %s) and retry", e.keyType, host, host)
		case hostKeyAbsent:
			toAppend = append(toAppend, e)
		}
	}
	if len(toAppend) == 0 {
		return existing, false, nil
	}
	result = existing
	if result != "" && !strings.HasSuffix(result, "\n") {
		result += "\n"
	}
	for _, e := range toAppend {
		result += fmt.Sprintf("%s %s %s\n", host, e.keyType, e.keyB64)
	}
	return result, true, nil
}

// knownHostStatus reports whether lines already authorize e for host: present
// (same key), conflict (same host+type, different key), or absent. Hashed
// entries (|1|...) and lines for other hosts are ignored — plain-append is what
// ssh-keyscan users do, and a hashed line cannot be compared without the salt.
func knownHostStatus(lines []string, host string, e hostKeyEntry) hostKeyState {
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 3 {
			continue
		}
		if !knownHostsFieldMatches(fields[0], host) || fields[1] != e.keyType {
			continue
		}
		if fields[2] == e.keyB64 {
			return hostKeyPresent
		}
		return hostKeyConflict
	}
	return hostKeyAbsent
}

// knownHostsFieldMatches reports whether a known_hosts host field (which may be
// a comma-separated list) names host. A hashed field ("|1|...") never matches.
func knownHostsFieldMatches(field, host string) bool {
	if strings.HasPrefix(field, "|") {
		return false
	}
	for _, h := range strings.Split(field, ",") {
		if h == host {
			return true
		}
	}
	return false
}
