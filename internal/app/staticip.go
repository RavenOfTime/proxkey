package app

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/RavenOfTime/proxkey/internal/config"
	"github.com/RavenOfTime/proxkey/internal/logging"
	"github.com/RavenOfTime/proxkey/internal/proxmox"
)

// Fixed LAN addresses, assigned through cloud-init before the guest boots.
//
// This is the cheapest of the three answers to "the address keeps moving": no
// software on the guest, no overlay, no certificates. It is also the only one
// that makes a spawn measurably FASTER, because the address is decided before
// the VM is created and there is therefore nothing to discover — the multi-
// minute wait for a DHCP lease and a guest agent simply does not happen.
//
// What it cannot do is see a DHCP lease. proxkey learns which addresses are
// taken by reading every guest's cloud-init configuration through the Proxmox
// API, which is authoritative for statically-configured guests and blind to
// dynamically-assigned ones. The allocation range must therefore sit outside the
// DHCP pool. That is stated in the setup prompt, in the docs, and once more in
// the error when the range fills up, because it is the one way to get this
// wrong.

// staticBackend assigns fixed LAN addresses out of a configured block.
type staticBackend struct {
	cfg config.StaticIPs

	// client and endpoint are how the taken-address scan reads guest configs.
	client *proxmox.Client
	ep     config.Endpoint

	prefix     netip.Prefix
	start, end netip.Addr

	// assigned maps node name to its allocated address, filled by Plan.
	assigned map[string]netip.Addr

	// explicit is an operator-supplied address that bypasses allocation
	// entirely (spawn --ip). When set, Plan validates it rather than allocating.
	explicit netip.Prefix
	hasExpl  bool
}

// newStaticBackend validates the configuration and prepares the allocator.
func newStaticBackend(sc config.StaticIPs, cfg *config.Config, ep config.Endpoint) (*staticBackend, error) {
	if err := sc.Validate(); err != nil {
		return nil, err
	}
	prefix, err := sc.Prefix()
	if err != nil {
		return nil, err
	}
	start, end, err := sc.Range()
	if err != nil {
		return nil, err
	}
	client, err := ClientFor(ep)
	if err != nil {
		return nil, err
	}
	return &staticBackend{
		cfg: sc, client: client, ep: ep,
		prefix: prefix, start: start, end: end,
		assigned: map[string]netip.Addr{},
	}, nil
}

// withExplicitIP pins a single guest to an operator-supplied address instead of
// allocating one. The address may carry a prefix length; without one the LAN's
// is used.
func (b *staticBackend) withExplicitIP(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	var p netip.Prefix
	if strings.Contains(s, "/") {
		parsed, err := netip.ParsePrefix(s)
		if err != nil {
			return fmt.Errorf("--ip %q is not an address with a prefix length like 10.0.0.50/24: %w", s, err)
		}
		p = parsed
	} else {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return fmt.Errorf("--ip %q is not an IP address: %w", s, err)
		}
		p = netip.PrefixFrom(addr, b.prefix.Bits())
	}
	if !b.prefix.Contains(p.Addr()) {
		return fmt.Errorf("--ip %s is outside the configured LAN %s", p.Addr(), b.prefix)
	}
	gw, err := netip.ParseAddr(strings.TrimSpace(b.cfg.Gateway))
	if err == nil && p.Addr() == gw {
		return fmt.Errorf("--ip %s is the gateway address; pick another", p.Addr())
	}
	// Deliberately NOT required to be inside the allocation range: an explicit
	// address is the operator overriding proxkey's bookkeeping, and refusing an
	// address they know is free would make the override useless.
	b.explicit, b.hasExpl = p, true
	return nil
}

func (b *staticBackend) Mode() NetMode { return NetStatic }

func (b *staticBackend) Describe() string {
	if b.hasExpl {
		return fmt.Sprintf("static LAN address %s", b.explicit)
	}
	return fmt.Sprintf("static LAN addresses from %s-%s on %s", b.start, b.end, b.prefix)
}

func (b *staticBackend) Overlay() *overlayTuning { return nil }

// Enroll is a no-op: a static address is the guest's own primary address, set
// before it booted, so there is nothing to install and nothing to return.
func (b *staticBackend) Enroll(guestScriptRunner, string) (string, error) { return "", nil }

// Plan allocates one address per node, lowest free first, from the addresses
// not already claimed by a guest's cloud-init configuration.
func (b *staticBackend) Plan(names []string) error {
	if b.hasExpl {
		if len(names) != 1 {
			return fmt.Errorf("an explicit --ip can only be used for a single guest, not %d", len(names))
		}
		b.assigned[names[0]] = b.explicit.Addr()
		return nil
	}
	taken, err := b.scanTakenIPs()
	if err != nil {
		return err
	}
	for _, name := range sortedNames(names) {
		addr, ok := allocateStaticIP(taken, b.start, b.end)
		if !ok {
			return fmt.Errorf("the static address range %s-%s has no free address left for %q "+
				"(%d of its addresses are already assigned to guests on this cluster). "+
				"Widen static_ips.range_start/range_end, or free some addresses. "+
				"Remember proxkey cannot see DHCP leases: if the range overlaps your DHCP pool, "+
				"addresses can be in use without appearing here",
				b.start, b.end, name, countTakenInRange(taken, b.start, b.end))
		}
		taken[addr] = "(this run) " + name
		b.assigned[name] = addr
	}
	return nil
}

// SpawnNet returns the cloud-init networking for a node.
func (b *staticBackend) SpawnNet(name string) (spawnNet, bool) {
	addr, ok := b.assigned[name]
	if !ok {
		return spawnNet{}, false
	}
	bits := b.prefix.Bits()
	if b.hasExpl {
		bits = b.explicit.Bits()
	}
	return spawnNet{
		IPConfig:   ipConfigValue(addr, bits, b.cfg.Gateway),
		Nameserver: strings.Join(trimAll(b.cfg.Nameservers), " "),
		KnownIP:    addr.String(),
	}, true
}

// ipConfigValue builds the Proxmox cloud-init ipconfig0 value. Proxmox expects
// "ip=<addr>/<bits>,gw=<gateway>"; a missing gateway is legal (an isolated
// segment) and is simply omitted rather than emitted empty, which the API
// rejects.
func ipConfigValue(addr netip.Addr, bits int, gateway string) string {
	v := fmt.Sprintf("ip=%s/%d", addr, bits)
	if gw := strings.TrimSpace(gateway); gw != "" {
		v += ",gw=" + gw
	}
	return v
}

// trimAll trims and drops empties.
func trimAll(xs []string) []string {
	var out []string
	for _, x := range xs {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// scanTakenIPs reads every QEMU guest's cloud-init configuration on the endpoint
// and returns the static addresses already claimed, mapped to the guest holding
// each one (so the "range is full" message can be specific).
//
// Guests whose configuration cannot be read are skipped with a log line rather
// than failing the scan: one unreadable guest must not stop a cluster build, and
// the range is expected to be reserved from DHCP anyway.
func (b *staticBackend) scanTakenIPs() (map[netip.Addr]string, error) {
	resources, err := b.client.ClusterResources()
	if err != nil {
		return nil, fmt.Errorf("list guests to find addresses already in use: %w", err)
	}
	taken := map[netip.Addr]string{}
	for _, r := range resources {
		if r.Type != "qemu" {
			continue
		}
		cfg, err := b.client.QemuConfig(r.Node, r.VMID)
		if err != nil {
			logging.Info("static ip scan: skipping unreadable guest config",
				"vmid", r.VMID, "name", r.Name, "err", err.Error())
			continue
		}
		ip := proxmox.StaticIPv4(cfg)
		if ip == "" {
			continue // DHCP, or no cloud-init networking at all
		}
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			continue
		}
		name := r.Name
		if name == "" {
			name = fmt.Sprintf("vmid %d", r.VMID)
		}
		taken[addr] = name
	}
	return taken, nil
}

// allocateStaticIP returns the lowest address in [start, end] not already taken.
func allocateStaticIP(taken map[netip.Addr]string, start, end netip.Addr) (netip.Addr, bool) {
	for a := start; a.IsValid() && a.Compare(end) <= 0; a = a.Next() {
		if _, held := taken[a]; !held {
			return a, true
		}
	}
	return netip.Addr{}, false
}

// countTakenInRange counts claimed addresses inside [start, end].
func countTakenInRange(taken map[netip.Addr]string, start, end netip.Addr) int {
	n := 0
	for a := range taken {
		if a.Compare(start) >= 0 && a.Compare(end) <= 0 {
			n++
		}
	}
	return n
}

// StaticIPUsage reports how many addresses in the configured range are free.
func StaticIPUsage(cfg *config.Config, ep config.Endpoint) (free, total int, err error) {
	if cfg == nil || cfg.StaticIPs == nil {
		return 0, 0, StaticIPsNotConfiguredError()
	}
	b, err := newStaticBackend(*cfg.StaticIPs, cfg, ep)
	if err != nil {
		return 0, 0, err
	}
	taken, err := b.scanTakenIPs()
	if err != nil {
		return 0, 0, err
	}
	for a := b.start; a.IsValid() && a.Compare(b.end) <= 0; a = a.Next() {
		total++
		if _, held := taken[a]; !held {
			free++
		}
	}
	return free, total, nil
}

// waitForGuestBoot blocks until the guest answers on SSH at a KNOWN address.
//
// This is what replaces IP discovery in static mode. There is no address to find
// out, so the only question left is whether the machine has finished booting —
// and a TCP connection to its SSH port is the honest answer to that, needing
// neither the guest agent nor a lease to appear.
func waitForGuestBoot(ctx context.Context, host string, timeout time.Duration, progress func(string)) error {
	start := time.Now()
	deadline := start.Add(timeout)
	nextProgress := start.Add(spawnIPProgressInterval)
	for {
		if reachableFromHere(host, "22") {
			return nil
		}
		now := time.Now()
		if now.After(deadline) {
			return fmt.Errorf("the VM did not answer on ssh at %s within %s; it has the address proxkey assigned, "+
				"so this is a boot or connectivity problem rather than a missing lease", host, timeout)
		}
		if progress != nil && now.After(nextProgress) {
			progress(fmt.Sprintf("still waiting for %s to finish booting (%s elapsed, up to %s more)",
				host, now.Sub(start).Round(time.Second), deadline.Sub(now).Round(time.Second)))
			nextProgress = now.Add(spawnIPProgressInterval)
		}
		// Stop waiting on a VM nobody needs any more: in a parallel create another
		// node may already have failed the build.
		if !sleepCtx(ctx, 5*time.Second) {
			return fmt.Errorf("cancelled while waiting for %s to boot", host)
		}
	}
}

// StaticIPsNotConfiguredError is what --net static fails with when the section
// is absent. Like the overlay equivalents it names every value needed and the
// command that sets them, and it leads with the one thing that must be
// understood before choosing a range.
func StaticIPsNotConfiguredError() error {
	return fmt.Errorf(`--net static needs a static_ips section in the proxkey config, and there is none.

Configure it with:

  proxkey net static setup \
      --cidr        <your LAN, e.g. 10.0.0.0/24> \
      --gateway     <e.g. 10.0.0.1> \
      --range       <first>-<last>   (addresses proxkey may assign) \
      --nameservers <comma-separated, optional>

Run it with no flags to be prompted for each value.

IMPORTANT: the range must sit OUTSIDE your DHCP pool. proxkey finds addresses
already in use by reading guests' cloud-init configuration, which cannot show it
a DHCP lease — so an overlapping range is a collision it has no way to detect`)
}
