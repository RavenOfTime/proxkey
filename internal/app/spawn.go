package app

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/RavenOfTime/proxkey/internal/config"
	"github.com/RavenOfTime/proxkey/internal/logging"
	"github.com/RavenOfTime/proxkey/internal/proxmox"
	"github.com/RavenOfTime/proxkey/internal/secretive"
	"github.com/RavenOfTime/proxkey/internal/sshcfg"
)

// SupportedUbuntuVersions are the Ubuntu Server LTS releases spawn can create,
// newest first. cloud-images.ubuntu.com publishes a cloud image per release
// under the same naming scheme, so adding a release here is enough.
var SupportedUbuntuVersions = []string{"26.04", "24.04", "22.04"}

// DefaultUbuntuVersion is the release used when --os is omitted (latest LTS).
const DefaultUbuntuVersion = "26.04"

// Spawn defaults. These match the flag defaults in cmd/proxkey and are the
// values Spawn falls back to when a field is left zero.
const (
	defaultSpawnCores  = 2
	defaultSpawnMemMB  = 2048
	defaultSpawnDiskGB = 10
	defaultCIUser      = "ubuntu"
)

// agentSnippetName is the cloud-init vendor snippet that installs and enables
// qemu-guest-agent on first boot. It lives on the node's local storage under
// snippets/ and is shared by every guest spawn writes.
const agentSnippetName = "proxkey-agent.yaml"

// IP-discovery timing. A freshly cloned cloud image does not answer on the
// guest agent until cloud-init has run far enough to install and start
// qemu-guest-agent, and a DHCP lease has to appear before any address exists at
// all. On Ubuntu 26.04 the first boot is slow: cloud-init is seeded from a snap,
// package_update + installing qemu-guest-agent runs after network-up, and the
// agent has answered as late as ~4 minutes in on this cluster. A 3-minute window
// therefore times out on legitimately-healthy VMs, so the wait runs for
// spawnIPWaitTimeout and reports progress every spawnIPProgressInterval so a
// long wait does not look hung.
const (
	spawnIPWaitTimeout      = 6 * time.Minute
	spawnIPProgressInterval = 30 * time.Second
)

// Clone lock handling. Proxmox locks the source template while a clone runs, so
// concurrent clones from one template queue rather than overlap; these bound how
// long a worker waits for its turn.
// spareVMIDs are reserved beyond the guests actually wanted.
//
// /cluster/nextid is a read, not a reservation, and Proxmox offers no way to
// reserve one — so an id chosen here can still be taken by somebody else's
// concurrent create between the choice and the clone. Proxmox's own advice is to
// treat that as "pick another id and try again", which needs spare ids to pick
// from.
const spareVMIDs = 4

const cloneLockTimeout = 15 * time.Minute

// cloneLockPoll is how often a blocked clone retries. A variable so tests can
// drive the retry loop without real time passing.
var cloneLockPoll = 5 * time.Second

// agentSnippetRef is the cicustom vendor reference to agentSnippetName.
const agentSnippetRef = "local:snippets/" + agentSnippetName

// SpawnOptions configures a spawn. Zero-valued numeric fields take the package
// defaults; an empty Node must be resolved by the caller before calling Spawn.
type SpawnOptions struct {
	Name      string
	Node      string
	OSVersion string // "22.04" | "24.04" | "26.04"
	Cores     int
	MemoryMB  int
	DiskGB    int
	Storage   string // image storage; "" = auto-select an images-capable one
	Template  string // "" or "auto" = find/bootstrap; a vmid = use that template
	CIUser    string // cloud-init default user; "" = "ubuntu"

	// IPConfig is the cloud-init ipconfig0 value, e.g.
	// "ip=10.0.0.50/24,gw=10.0.0.1". Empty means DHCP, which is the default and
	// what every spawn did before static addressing existed.
	IPConfig string

	// Nameserver is the cloud-init nameserver value (space-separated). Empty
	// leaves the image's own resolver configuration alone.
	Nameserver string

	// KnownIP is the address the guest will have on boot, known in advance
	// because IPConfig assigned it. Its presence is what lets the spawn skip
	// address discovery entirely: there is nothing to find out, only a boot to
	// wait for.
	KnownIP string

	// Progress, when non-nil, receives human-readable milestone messages as the
	// spawn proceeds (template prep, clone, config, start, IP wait). It exists so
	// a long-running caller can stream status somewhere: the native host wires it
	// to spawn-progress events for the extension. The CLI leaves it nil — its
	// output is fixed and must not change — so a nil Progress emits nothing.
	Progress func(string)
}

// progress reports a milestone if a Progress hook is set. It is a no-op when the
// caller (e.g. the CLI) left Progress nil, so instrumenting Spawn never alters
// output for callers that do not opt in.
func (o SpawnOptions) progress(msg string) {
	// Every spawn milestone is logged at Info regardless of whether a caller
	// wired up a Progress hook, so a spawn is reconstructable from the log file
	// alone (the CLI leaves Progress nil).
	logging.Info("spawn milestone", "name", o.Name, "node", o.Node, "milestone", msg)
	if o.Progress != nil {
		o.Progress(msg)
	}
}

// SpawnResult reports what Spawn created.
type SpawnResult struct {
	VMID    int    `json:"vmid"`
	Name    string `json:"name"`
	Node    string `json:"node"`
	Host    string `json:"host"`
	Alias   string `json:"alias"`
	User    string `json:"user"`
	Warning string `json:"warning,omitempty"`

	// OverlayIP is the guest's stable overlay address when it was spawned with
	// --net nebula or --net tailscale, empty otherwise.
	OverlayIP string `json:"overlay_ip,omitempty"`
}

// guestNamePattern is the charset a VM name must match. Proxmox names a QEMU
// guest after a DNS label, so this is the RFC-1123 label rule: ASCII letters,
// digits and internal hyphens, 1–63 chars, no leading/trailing hyphen. The CLI
// already funnels operator input through a shell and a person; the extension
// takes a name straight from an untrusted-width popup field, so ValidGuestName
// gives the native host one place to reject anything that is not a plain label
// before it reaches the Proxmox API.
var guestNamePattern = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

// ValidGuestName reports whether name is a safe Proxmox guest name (an RFC-1123
// DNS label). It is used by callers that accept a name from an untrusted UI.
func ValidGuestName(name string) bool {
	return guestNamePattern.MatchString(name)
}

// NormalizeUbuntuVersion validates and returns a supported version string,
// defaulting an empty value to the latest LTS.
func NormalizeUbuntuVersion(v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return DefaultUbuntuVersion, nil
	}
	for _, s := range SupportedUbuntuVersions {
		if v == s {
			return v, nil
		}
	}
	return "", fmt.Errorf("unsupported Ubuntu version %q; supported: %s", v, strings.Join(SupportedUbuntuVersions, ", "))
}

// UbuntuImageURL is the cloud image download URL for a release. The filename
// scheme (ubuntu-<ver>-server-cloudimg-amd64.img) is stable across LTS releases
// on cloud-images.ubuntu.com.
func UbuntuImageURL(version string) string {
	return fmt.Sprintf("https://cloud-images.ubuntu.com/releases/%s/release/ubuntu-%s-server-cloudimg-amd64.img", version, version)
}

// TemplateName is the per-version template name spawn looks for and bootstraps.
func TemplateName(version string) string {
	return "ubuntu-" + version + "-cloud"
}

// spawnConfigForm builds the cloud-init config applied to a freshly cloned VM.
// The sshkeys value is double-encoded (EncodeSSHKeys) because Proxmox decodes
// the form body once before storing it. cicustom is optional; when set it points
// at the vendor snippet that installs qemu-guest-agent.
//
// ipconfig defaults to DHCP. A static value ("ip=10.0.0.50/24,gw=10.0.0.1") is
// the same Proxmox field, which is why nothing else about the spawn changes: the
// guest simply comes up on an address proxkey already knows. nameserver is only
// emitted when set — an empty value is rejected by the API, and leaving the key
// out keeps the image's own resolver configuration.
func spawnConfigForm(name string, cores, memMB int, ciuser, pubkey, cicustom, ipconfig, nameserver string) url.Values {
	if strings.TrimSpace(ipconfig) == "" {
		ipconfig = "ip=dhcp"
	}
	form := url.Values{
		"name":      {name},
		"cores":     {strconv.Itoa(cores)},
		"memory":    {strconv.Itoa(memMB)},
		"ciuser":    {ciuser},
		"sshkeys":   {proxmox.EncodeSSHKeys(pubkey)},
		"ipconfig0": {ipconfig},
		"agent":     {"1"},
	}
	if cicustom != "" {
		form.Set("cicustom", "vendor="+cicustom)
	}
	if ns := strings.TrimSpace(nameserver); ns != "" {
		form.Set("nameserver", ns)
	}
	return form
}

// NodeNames returns the node names of an endpoint's cluster, for interactive
// selection.
func NodeNames(ep config.Endpoint) ([]string, error) {
	client, err := ClientFor(ep)
	if err != nil {
		return nil, err
	}
	nodes, err := client.Nodes()
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(nodes))
	for _, n := range nodes {
		names = append(names, n.Node)
	}
	return names, nil
}

// pickImageStorage returns a storage on the node that can hold VM disks,
// preferring the conventional local-lvm / local-zfs names.
func pickImageStorage(client *proxmox.Client, node string) (string, error) {
	storages, err := client.NodeStorages(node)
	if err != nil {
		return "", err
	}
	var candidates []string
	for _, s := range storages {
		if s.Enabled == 0 || s.Active == 0 || !s.Supports("images") {
			continue
		}
		if s.Storage == "local-lvm" || s.Storage == "local-zfs" {
			return s.Storage, nil
		}
		candidates = append(candidates, s.Storage)
	}
	if len(candidates) > 0 {
		return candidates[0], nil
	}
	return "", fmt.Errorf("node %s has no active storage that accepts VM disks (content=images); pass --storage", node)
}

// spawnPrep is the work that is shared by every guest in one batch: the key to
// inject, the API client, the storage and node address, the template to clone,
// and the cloud-init snippet.
//
// It is separated from the per-guest work for one reason: a cluster create runs
// N guests at once, and every item here is a once-per-batch decision that would
// be wrong to repeat concurrently. Two workers bootstrapping "the template that
// is missing" would build two templates; two workers writing the guest-agent
// snippet would race on the same file on the node. Doing this once, up front,
// removes the whole class of problem instead of locking around it.
type spawnPrep struct {
	client   *proxmox.Client
	node     string
	storage  string
	nodeIP   string
	tplID    int
	cicustom string
	pubkey   string
	ciuser   string
	warnings []string
}

// prepareSpawn performs the shared preparation for one or more guests on a node.
func prepareSpawn(ep config.Endpoint, node, version, storage, templateOpt, ciuser string, progress func(string)) (spawnPrep, error) {
	prep := spawnPrep{node: node, ciuser: ciuser}

	pubkey, err := secretive.PublicKey()
	if err != nil {
		return prep, err
	}
	prep.pubkey = pubkey

	client, err := ClientFor(ep)
	if err != nil {
		return prep, err
	}
	prep.client = client

	prep.storage = storage
	if prep.storage == "" {
		if prep.storage, err = pickImageStorage(client, node); err != nil {
			return prep, err
		}
	}

	// The node address is needed for template bootstrap, the guest-agent snippet,
	// and neighbour-table IP discovery, so resolve it once.
	nodeIP, nodeIPErr := resolveNodeIP(client, ep, node)
	prep.nodeIP = nodeIP

	if progress != nil {
		progress(fmt.Sprintf("preparing the Ubuntu %s template on %s (the first spawn downloads the cloud image on the node, which can take a few minutes)", version, node))
	}
	prep.tplID, err = ensureTemplate(client, ep, node, version, prep.storage, templateOpt, nodeIP, nodeIPErr)
	if err != nil {
		return prep, err
	}

	// Ensure the qemu-guest-agent vendor snippet exists on the node. This is
	// best-effort: without it the VM still boots SSH-ready via the injected key,
	// it just will not auto-install the agent, so a failure becomes a warning
	// rather than aborting a VM that is otherwise fine.
	prep.cicustom = agentSnippetRef
	if nodeIPErr != nil {
		prep.cicustom = ""
		prep.warnings = append(prep.warnings, fmt.Sprintf("could not reach node %s to install the guest-agent snippet (%v); "+
			"the VM will boot without qemu-guest-agent", node, nodeIPErr))
	} else if err := ensureAgentSnippet(ep, nodeIP); err != nil {
		prep.cicustom = ""
		prep.warnings = append(prep.warnings, fmt.Sprintf("could not write the guest-agent cloud-init snippet on %s (%v); "+
			"the VM will boot without qemu-guest-agent (install it by hand, or fix snippets storage and re-spawn)", node, err))
	}
	return prep, nil
}

// reserveVMIDs returns n distinct, currently-free vmids, plus spares.
//
// /cluster/nextid is a READ of the lowest free id, not a reservation: asking for
// it N times concurrently returns the same number N times, and the clones would
// collide. Proxmox has no reservation API at all — its own guidance is to pick an
// id, try, and pick another if the create is rejected. So the ids are chosen here
// in one pass — start at nextid and walk upward past anything the cluster already
// uses — and handed to the workers through a pool that can supply a replacement
// when one turns out to be taken after all.
func reserveVMIDs(client *proxmox.Client, n int) ([]int, error) {
	if n <= 0 {
		return nil, nil
	}
	next, err := client.ClusterNextID()
	if err != nil {
		return nil, fmt.Errorf("allocate vmid: %w", err)
	}
	resources, err := client.ClusterResources()
	if err != nil {
		return nil, fmt.Errorf("list guests to allocate vmids: %w", err)
	}
	used := make(map[int]bool, len(resources))
	for _, r := range resources {
		used[r.VMID] = true
	}
	ids := make([]int, 0, n)
	for id := next; len(ids) < n; id++ {
		if id > 999999999 {
			return nil, fmt.Errorf("ran out of vmids looking for %d free ids from %d", n, next)
		}
		if !used[id] {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// vmidPool hands out reserved vmids, and a replacement when one is refused.
type vmidPool struct {
	mu  sync.Mutex
	ids []int
}

// newVMIDPool reserves ids for n guests plus a few spares.
func newVMIDPool(client *proxmox.Client, n int) (*vmidPool, error) {
	ids, err := reserveVMIDs(client, n+spareVMIDs)
	if err != nil {
		return nil, err
	}
	return &vmidPool{ids: ids}, nil
}

// next takes the lowest unused reserved id.
func (p *vmidPool) next() (int, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.ids) == 0 {
		return 0, false
	}
	id := p.ids[0]
	p.ids = p.ids[1:]
	return id, true
}

// Spawn creates a new Ubuntu Server VM on the endpoint's node from a cloud image
// template, injecting the Secretive public key at creation, and returns once the
// VM is started and (best effort) its IP is known.
func Spawn(cfg *config.Config, ep config.Endpoint, opts SpawnOptions) (SpawnResult, error) {
	if strings.TrimSpace(opts.Name) == "" {
		return SpawnResult{}, fmt.Errorf("a --name is required")
	}
	if strings.TrimSpace(opts.Node) == "" {
		return SpawnResult{}, fmt.Errorf("a node is required (pass --node or pick one when prompted)")
	}
	// Route SSH agent-refusal retry nudges to this spawn's progress stream for its
	// duration. Only when the caller wired a Progress hook (the extension's
	// spawn-progress events): a bare CLI spawn leaves it nil so nudges fall back to
	// stderr, and a spawn driven by k8s create leaves the k8s sink in place so its
	// nudges reach the cluster progress stream. See agentretry.go.
	if opts.Progress != nil {
		defer setActiveProgress(opts.Progress)()
	}
	version, err := NormalizeUbuntuVersion(opts.OSVersion)
	if err != nil {
		return SpawnResult{}, err
	}
	ciuser := opts.CIUser
	if ciuser == "" {
		ciuser = defaultCIUser
	}
	prep, err := prepareSpawn(ep, opts.Node, version, opts.Storage, opts.Template, ciuser, opts.progress)
	if err != nil {
		return SpawnResult{}, err
	}
	pool, err := newVMIDPool(prep.client, 1)
	if err != nil {
		return SpawnResult{}, err
	}
	return spawnFromPrep(context.Background(), ep, prep, opts, pool)
}

// spawnFromPrep creates one guest from shared preparation. It is the per-node
// half of a spawn, and the unit a parallel cluster create runs N of at once.
//
// ctx cuts the long waits short: when one node fails a cluster build, the others
// stop waiting on boots and leases that no longer matter.
func spawnFromPrep(ctx context.Context, ep config.Endpoint, prep spawnPrep, opts SpawnOptions, pool *vmidPool) (SpawnResult, error) {
	cores := opts.Cores
	if cores <= 0 {
		cores = defaultSpawnCores
	}
	memMB := opts.MemoryMB
	if memMB <= 0 {
		memMB = defaultSpawnMemMB
	}
	diskGB := opts.DiskGB
	if diskGB <= 0 {
		diskGB = defaultSpawnDiskGB
	}
	ciuser := opts.CIUser
	if ciuser == "" {
		ciuser = prep.ciuser
	}
	if ciuser == "" {
		ciuser = defaultCIUser
	}
	node, client := prep.node, prep.client

	// Shared-preparation warnings belong to every guest built from it.
	warnings := append([]string{}, prep.warnings...)

	// Clone the template. The id is settled inside, because an id can be taken
	// between reserving it and using it.
	vmid, upid, err := cloneWithRetry(ctx, client, node, prep.tplID, opts.Name, prep.storage, pool, opts.progress)
	if err != nil {
		return SpawnResult{}, err
	}
	if err := client.WaitTask(node, upid, 10*time.Minute); err != nil {
		return SpawnResult{}, fmt.Errorf("clone: %w", err)
	}

	// Apply cloud-init config: identity, sizing, key, networking, agent, and the
	// guest-agent snippet.
	opts.progress("applying cloud-init configuration")
	form := spawnConfigForm(opts.Name, cores, memMB, ciuser, prep.pubkey, prep.cicustom, opts.IPConfig, opts.Nameserver)
	if err := client.SetQemuConfig(node, vmid, form); err != nil {
		return SpawnResult{}, fmt.Errorf("configure vmid %d: %w", vmid, err)
	}

	// Grow the disk. A cloud image ships a small root disk, so this is normally a
	// pure grow; if the requested size is not larger than the image, Proxmox
	// refuses and we keep the image's size rather than fail the whole spawn.
	if err := client.ResizeQemuDisk(node, vmid, "scsi0", fmt.Sprintf("%dG", diskGB)); err != nil {
		warnings = append(warnings, fmt.Sprintf("could not resize disk to %dG (%v); the VM keeps the cloud image's default size", diskGB, err))
	}

	// Start it.
	opts.progress(fmt.Sprintf("starting vmid %d", vmid))
	upid, err = client.StartQemu(node, vmid)
	if err != nil {
		return SpawnResult{}, fmt.Errorf("start vmid %d: %w", vmid, err)
	}
	if err := client.WaitTask(node, upid, 5*time.Minute); err != nil {
		return SpawnResult{}, fmt.Errorf("start: %w", err)
	}

	res := proxmox.Resource{Type: "qemu", VMID: vmid, Name: opts.Name, Node: node, Status: "running"}
	result := SpawnResult{VMID: vmid, Name: opts.Name, Node: node, Alias: opts.Name, User: ciuser}

	// Finding the guest's address is the slowest part of a spawn — unless it was
	// never in question. With a static address cloud-init was told what to use, so
	// there is nothing to discover and the only thing left to wait for is the boot
	// itself, which is watched directly on the SSH port. That removes the entire
	// guest-agent/DHCP-lease dependency and the minutes that go with it.
	var host string
	if opts.KnownIP != "" {
		opts.progress(fmt.Sprintf("waiting for %s to finish booting (its address %s was assigned at creation, so there is nothing to discover)", opts.Name, opts.KnownIP))
		if err := waitForGuestBoot(ctx, opts.KnownIP, spawnIPWaitTimeout, opts.progress); err != nil {
			warnings = append(warnings, fmt.Sprintf("VM is up with the static address %s but did not answer on ssh yet (%v); "+
				"once it finishes booting, run: proxkey keyify %d --host %s", opts.KnownIP, err, vmid, opts.KnownIP))
			result.Host = opts.KnownIP
			result.Warning = strings.Join(warnings, "; ")
			return result, nil
		}
		host = opts.KnownIP
	} else {
		// Discovery leans on the guest agent, which only answers once cloud-init has
		// installed it (minutes on a 26.04 first boot), so poll before falling back to
		// the ARP path. The wait returns the instant the agent (or ARP) yields an
		// address, so a fast VM is not held back by the long ceiling.
		opts.progress("waiting for the VM to obtain an IP address (first boot installs the guest agent, which can take several minutes)")
		var ipErr error
		host, ipErr = waitForQemuIP(ctx, client, ep, res, spawnIPWaitTimeout, opts.progress)
		if ipErr != nil {
			warnings = append(warnings, fmt.Sprintf("VM is up but its IP could not be determined yet (%v); "+
				"once it finishes booting, run: proxkey keyify %d --host <ip>", ipErr, vmid))
			result.Warning = strings.Join(warnings, "; ")
			return result, nil
		}
	}
	result.Host = host

	// Pin the guest's ssh host key now, over a trusted channel (the guest agent,
	// or an ssh-keyscan run on the PVE node), so the first ssh into a VM proxkey
	// just created is not rejected for an unknown host key — the failure that
	// otherwise breaks every spawn and k8s create. Best-effort: on failure the
	// later ssh still fails closed with the standard message rather than trusting
	// an unverified key, and a real host-key conflict is surfaced verbatim.
	opts.progress("pinning the VM's ssh host key")
	if err := pinGuestHostKeys(client, ep, res, host); err != nil {
		warnings = append(warnings, fmt.Sprintf("could not pin the VM's ssh host key (%v); the first ssh may report "+
			"an untrusted host key until you run: ssh-keyscan %s >> ~/.ssh/known_hosts", err, host))
		logging.Info("guest host-key pin failed", "vmid", vmid, "host", host, "err", err.Error())
	}

	block := sshcfg.Block{
		Endpoint: ep.Name,
		VMID:     vmid,
		Name:     opts.Name,
		HostName: host,
		User:     ciuser,
	}
	if err := sshcfg.WriteBlock(block); err != nil {
		return result, fmt.Errorf("VM created and reachable at %s but writing the ssh config block failed: %w", host, err)
	}
	result.Warning = strings.Join(warnings, "; ")
	return result, nil
}

// cloneWithRetry submits a clone, taking an id from the pool and retrying on the
// two transient conditions a parallel build actually hits.
//
// Contrary to the common folklore, full clones from a STOPPED template do run in
// parallel: Proxmox takes only a SHARED lock on the source when it is not
// running, and the storage lock covers image allocation rather than the long
// copy. What does bite is:
//
//   - storage lock contention. The allocation lock has a ~10s timeout, and enough
//     simultaneous clones against one storage will exhaust it
//     ("got lock request timeout"). Retrying is the right answer, and capping
//     concurrency (see parallel.go) is what stops it happening.
//   - an id that was free when it was reserved and is not any more. Proxmox has
//     no reservation API, so this is unavoidable rather than a bug; the fix is to
//     take another id, which is what the spare ids exist for.
//
// Note also that a clone's HTTP 200 means "the task started", not "the clone
// worked" — the caller must poll the task, which WaitTask does.
func cloneWithRetry(ctx context.Context, client *proxmox.Client, node string, tplID int, name, storage string, pool *vmidPool, progress func(string)) (int, string, error) {
	vmid, ok := pool.next()
	if !ok {
		return 0, "", fmt.Errorf("ran out of reserved vmids while creating %s", name)
	}
	deadline := time.Now().Add(cloneLockTimeout)
	announced := false
	for attempt := 1; ; attempt++ {
		if progress != nil {
			progress(fmt.Sprintf("cloning the template to vmid %d", vmid))
		}
		upid, err := client.CloneQemu(node, tplID, vmid, name, storage)
		if err == nil {
			return vmid, upid, nil
		}
		msg := err.Error()

		// The id was taken between reserving it and using it. Take another rather
		// than failing a build over a race Proxmox gives no way to avoid.
		if looksLikeVMIDTaken(msg) {
			nextID, ok := pool.next()
			if !ok {
				return 0, "", fmt.Errorf("clone template %d -> %d: %w (and no spare vmids are left to retry with)", tplID, vmid, err)
			}
			logging.Info("vmid was taken between reservation and clone, using a spare",
				"name", name, "taken", vmid, "retry_with", nextID)
			vmid = nextID
			continue
		}

		if !looksLikeGuestLocked(msg) || time.Now().After(deadline) {
			return 0, "", fmt.Errorf("clone template %d -> %d: %w", tplID, vmid, err)
		}
		if !announced && progress != nil {
			progress("waiting for the storage lock (several clones are allocating at once)")
			announced = true
		}
		logging.Debug("clone blocked by a lock, retrying",
			"template", tplID, "vmid", vmid, "attempt", attempt, "err", msg)
		if !sleepCtx(ctx, cloneLockPoll) {
			return 0, "", fmt.Errorf("clone template %d -> %d: cancelled while waiting for the lock", tplID, vmid)
		}
	}
}

// looksLikeVMIDTaken reports whether a clone was refused because the target id is
// no longer free. Proxmox rejects it either at submit ("config file already
// exists") or, when another create holds the new id's lock, as a lock timeout on
// that id.
func looksLikeVMIDTaken(msg string) bool {
	m := strings.ToLower(msg)
	return strings.Contains(m, "config file already exists") ||
		strings.Contains(m, "already exists")
}

// looksLikeGuestLocked reports whether a Proxmox error is the transient "someone
// else is using this guest" condition, as opposed to a real failure.
func looksLikeGuestLocked(msg string) bool {
	m := strings.ToLower(msg)
	for _, marker := range []string{
		"is locked",         // "VM is locked (clone)"
		"got timeout",       // "can't lock file '...' - got timeout"
		"unable to acquire", // lock acquisition failures
		"lock_file_full",    // internal lock helper name seen in some releases
	} {
		if strings.Contains(m, marker) {
			return true
		}
	}
	return false
}

// ensureTemplate resolves the template to clone. An explicit --template vmid is
// verified to be a template on the node. Otherwise the per-version template is
// searched for by name, and bootstrapped over node SSH when absent.
func ensureTemplate(client *proxmox.Client, ep config.Endpoint, node, version, storage, templateOpt, nodeIP string, nodeIPErr error) (int, error) {
	resources, err := client.ClusterResources()
	if err != nil {
		return 0, err
	}

	if templateOpt != "" && templateOpt != "auto" {
		vmid, ok := proxmox.ParseVMID(templateOpt)
		if !ok {
			return 0, fmt.Errorf("--template must be a vmid or \"auto\", got %q", templateOpt)
		}
		for _, r := range resources {
			if r.Type == "qemu" && r.VMID == vmid {
				if !r.IsTemplate() {
					return 0, fmt.Errorf("vmid %d is not a template", vmid)
				}
				return vmid, nil
			}
		}
		return 0, fmt.Errorf("no template with vmid %d found", vmid)
	}

	name := TemplateName(version)
	for _, r := range resources {
		if r.Type == "qemu" && r.IsTemplate() && r.Name == name && r.Node == node {
			return r.VMID, nil
		}
	}

	// Bootstrap it. This runs qm on the node, so it needs node SSH.
	if nodeIPErr != nil {
		return 0, fmt.Errorf("template %q not found on node %s and it cannot be bootstrapped: %w", name, node, nodeIPErr)
	}
	return bootstrapTemplate(client, ep, node, version, storage, name, nodeIP)
}

// bootstrapTemplate downloads the Ubuntu cloud image on the node and builds a
// cloud-init template from it via qm, then returns the new template's vmid.
//
// download-url cannot fetch a disk image, so the image is pulled with wget on
// the node and imported with `qm set ... import-from`. All of this runs in one
// SSH session as root, reusing the node bootstrap machinery keyify already
// relies on.
func bootstrapTemplate(client *proxmox.Client, ep config.Endpoint, node, version, storage, name, nodeIP string) (int, error) {
	tplID, err := client.ClusterNextID()
	if err != nil {
		return 0, fmt.Errorf("allocate template vmid: %w", err)
	}
	script := templateBootstrapScript(tplID, name, storage, UbuntuImageURL(version), version)
	if out, err := nodeRun(ep, nodeIP, script); err != nil {
		return 0, fmt.Errorf("bootstrap template %q on node %s failed: %w\n%s", name, node, err, strings.TrimSpace(out))
	}
	return tplID, nil
}

// templateBootstrapScript is the shell script run on the node to build a
// cloud-init template. It is idempotent on the download (a cached image is
// reused) but expects the target vmid to be free, which ClusterNextID ensures.
func templateBootstrapScript(tplID int, name, storage, imageURL, version string) string {
	return fmt.Sprintf(`set -e
DIR=/var/lib/vz/proxkey-images
IMG="$DIR/ubuntu-%[5]s-cloudimg-amd64.img"
mkdir -p "$DIR"
if [ ! -s "$IMG" ]; then
  wget -q -O "$IMG.part" %[4]s
  mv "$IMG.part" "$IMG"
fi
qm create %[1]d --name %[2]s --memory 2048 --cores 2 --cpu host \
  --net0 virtio,bridge=vmbr0 --scsihw virtio-scsi-pci \
  --serial0 socket --vga serial0 --ostype l26 --agent enabled=1
qm set %[1]d --scsi0 %[3]s:0,import-from="$IMG"
qm set %[1]d --ide2 %[3]s:cloudinit
qm set %[1]d --boot order=scsi0
qm template %[1]d
`, tplID, name, storage, imageURL, version)
}

// ensureAgentSnippet writes the qemu-guest-agent cloud-init vendor snippet to
// the node's local storage and makes sure that storage advertises snippets
// content so cicustom can reference it.
func ensureAgentSnippet(ep config.Endpoint, nodeIP string) error {
	if out, err := nodeRun(ep, nodeIP, agentSnippetScript()); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(out))
	}
	return nil
}

// agentSnippetScript writes the vendor snippet and enables snippets content on
// the local storage without clobbering the content types already configured.
func agentSnippetScript() string {
	return fmt.Sprintf(`set -e
mkdir -p /var/lib/vz/snippets
cat > /var/lib/vz/snippets/%s <<'YAML'
#cloud-config
package_update: true
packages:
  - qemu-guest-agent
runcmd:
  - [ systemctl, enable, --now, qemu-guest-agent ]
YAML
if ! pvesh get /storage/local --output-format=json 2>/dev/null | grep -q snippets; then
  content=$(pvesh get /storage/local --output-format=json 2>/dev/null | sed -n 's/.*"content":"\([^"]*\)".*/\1/p')
  if [ -n "$content" ]; then
    pvesm set local --content "$content,snippets"
  else
    pvesm set local --content snippets
  fi
fi
`, agentSnippetName)
}

// nodeRun executes a shell script on a PVE node over SSH (as root, using the
// Secretive agent and BatchMode) and returns its combined output. It retries on
// an SSH agent (Secretive) refusal so a missed approval prompt does not abort a
// template bootstrap or snippet write; see agentretry.go.
func nodeRun(ep config.Endpoint, nodeIP, script string) (string, error) {
	return withAgentRetry(func() (string, error) {
		return nodeRunOnce(ep, nodeIP, script)
	})
}

// nodeRunOnce performs a single node exec attempt.
func nodeRunOnce(ep config.Endpoint, nodeIP, script string) (string, error) {
	establishMaster(ep, "root", nodeIP, false)
	cmd, err := nodeSSHCommand(ep, nodeIP, "sh", "-c", script)
	if err != nil {
		return "", err
	}
	logging.Debug("node ssh exec", "endpoint", ep.Name, "node_ip", nodeIP, "script", script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		logging.Info("node ssh exec failed", "endpoint", ep.Name, "node_ip", nodeIP, "err", err.Error())
		logging.Debug("node ssh exec output", "endpoint", ep.Name, "node_ip", nodeIP, "output", string(out))
		if looksLikeHostKeyRejection(string(out)) {
			return string(out), fmt.Errorf("ssh to PVE node %s refused: its host key is not trusted "+
				"(verify it, then ssh-keyscan it into ~/.ssh/known_hosts, or set trust_new_hosts on the endpoint)", nodeIP)
		}
		return string(out), fmt.Errorf("ssh root@%s: %w", nodeIP, err)
	}
	return string(out), nil
}

// waitForQemuIP polls the standard QEMU IP-discovery chain until it yields an
// address or the timeout elapses. A freshly booted cloud image needs a moment
// for cloud-init to install the guest agent and for a DHCP lease to appear, so
// the first several attempts are expected to fail.
//
// It returns the instant discovery succeeds — the agent is tried first on every
// poll, so a VM whose agent comes up mid-wait is picked up immediately rather
// than at the next progress tick. progress, if non-nil, is called about every
// spawnIPProgressInterval with the elapsed time so a multi-minute wait reads as
// in-progress instead of hung.
func waitForQemuIP(ctx context.Context, client *proxmox.Client, ep config.Endpoint, res proxmox.Resource, timeout time.Duration, progress func(string)) (string, error) {
	start := time.Now()
	deadline := start.Add(timeout)
	nextProgress := start.Add(spawnIPProgressInterval)
	var lastErr error
	for {
		ip, err := discoverQemuIP(client, ep, res)
		if err == nil {
			return ip, nil
		}
		lastErr = err
		now := time.Now()
		if now.After(deadline) {
			return "", lastErr
		}
		if progress != nil && now.After(nextProgress) {
			elapsed := now.Sub(start).Round(time.Second)
			remaining := deadline.Sub(now).Round(time.Second)
			progress(fmt.Sprintf("still waiting for the VM's IP (%s elapsed, up to %s more; the guest agent answers once cloud-init installs it)", elapsed, remaining))
			nextProgress = now.Add(spawnIPProgressInterval)
		}
		// Stop waiting on a VM nobody needs any more: in a parallel create another
		// node may already have failed the build.
		if !sleepCtx(ctx, 5*time.Second) {
			return "", fmt.Errorf("cancelled while waiting for the VM's IP: %w", lastErr)
		}
	}
}
