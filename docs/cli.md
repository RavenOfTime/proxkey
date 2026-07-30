# CLI reference

```
proxkey setup                          Interactive configuration
proxkey token [flags]                  Print a least-privilege API token recipe
proxkey doctor                         Check endpoints, TLS, and token privileges
proxkey trust <endpoint>               Pin (or re-pin) an endpoint's TLS certificate
proxkey list [--endpoint X]            List VMs/containers
proxkey spawn --name N [flags]         Create a cloud-init Ubuntu VM, key it
proxkey k8s <subcommand> [flags]       Provision/manage microk8s clusters
proxkey net <subcommand>               Stable addressing: static/nebula/tailscale
proxkey keyify <name|vmid> [flags]     Authorize your key on a guest
proxkey watch [flags]                  Auto-keyify newly created guests
proxkey revoke <name|vmid> [flags]     Remove key + ssh config block
proxkey rekey-all                      Re-push current key to every managed host
proxkey logs [--tail N]                Show the diagnostic log path or last N lines
proxkey --native-host                  Chrome native-messaging mode
proxkey version                        Print version
```

Guests can be named or numbered everywhere. Names must be unique — an ambiguous
name is rejected rather than guessed at, so use the vmid in that case.

`--endpoint` is optional whenever the choice is unambiguous.

**Global flags.** `--verbose` (or the environment variable `PROXKEY_DEBUG=1`)
raises the on-disk diagnostic log from `Info` to `Debug`. It changes only what is
written to the log file — terminal output is unaffected. See [logs](#logs).

---

## setup

Interactive. Adds endpoints, verifies and pins the TLS certificate, stores
secrets in the Keychain, prepares `~/.ssh/config`, then checks the token's
privileges. Re-runnable — use it to rotate a token secret.
See [setup.md](setup.md#3-install-and-configure-proxkey).

## token

```bash
proxkey token                          # full recipe for proxkey@pve!provision
proxkey token --explain                # just the privilege table
proxkey token --scope /pool/lab        # restrict to one pool
proxkey token --user svc@pve --token laptop
proxkey token --unrestricted           # include VM.GuestAgent.Unrestricted
```

Prints copy-pasteable `pveum` commands creating a least-privilege API token,
along with the API call that justifies each privilege. Reads nothing and changes
nothing — it is a generator, and you run the output on the Proxmox node yourself.

| Flag | Meaning |
|---|---|
| `--user U` | Proxmox user to own the token (default `proxkey@pve`) |
| `--token T` | Token name, the part after `!` (default `provision`) |
| `--scope P` | ACL path for guest privileges (default `/vms`) |
| `--role R` | Prefix for the generated role names (default `Proxkey`) |
| `--privsep` | Create with privilege separation (default true) |
| `--unrestricted` | Include `VM.GuestAgent.Unrestricted` — allows arbitrary commands in guests |
| `--explain` | Print only the privilege table |

Background and rationale: [token.md](token.md).

## doctor

```bash
proxkey doctor
```

For every configured endpoint, reports the TLS mode and then exercises the
cluster-level API calls proxkey depends on, naming the missing privilege when one
fails. It also flags the two configurations most likely to bite you:

- an endpoint running with certificate verification disabled
- a token that authenticates but returns an empty guest list, which is the
  privilege-separation trap described in [token.md](token.md#privilege-separation-the-silent-failure)

Finishes by confirming the Secretive key is reachable. Run it first whenever
something is not working.

## trust

```bash
proxkey trust home
```

Fetches the endpoint's current certificate, shows its fingerprint and the
`openssl` command that prints the same value on the server, and pins it after you
confirm. Use it when:

- a pinned certificate was legitimately renewed, and requests now fail with a
  pin mismatch
- you want to move an endpoint off `insecure_tls` onto a proper pin
- you configured `config.json` by hand

If the presented certificate differs from the pinned one, `trust` says so
prominently before asking. A mismatch you did not expect is a reason to stop, not
to confirm.

## list

```bash
proxkey list
proxkey list --endpoint home
```

Every guest across every configured endpoint:

```
ENDPOINT  VMID  NAME   NODE  TYPE  STATUS   KEYIFIED
home      100   web    pve1  lxc   running  yes
home      101   db     pve1  qemu  stopped
home      108   app    pve2  lxc   running
```

`KEYIFIED` reflects the presence of a block in `~/.ssh/config.d/proxkey.conf` —
it is a local record, not a probe of the guest.

An empty list on a populated cluster almost always means the API token has no
permissions. See [troubleshooting.md](troubleshooting.md#proxkey-list-shows-nothing).

## spawn

```bash
proxkey spawn --name web                       # Ubuntu 26.04, 2 cores, 2G RAM, 10G disk
proxkey spawn --name db --os 24.04 --cores 4 --mem 4096 --disk 40
proxkey spawn --name web --node pve2 --storage local-zfs
proxkey spawn --name web --template 9001       # clone a specific template vmid
```

Creates a new Ubuntu Server VM from an official cloud image, injects your
Secretive Secure Enclave key at creation, enables `qemu-guest-agent`, and starts
it — so the VM is SSH-ready on first boot and behaves exactly like a keyified
guest. On success it writes the same `~/.ssh/config.d/proxkey.conf` block keyify
would, so `ssh <name>` works once the guest finishes booting.

| Flag | Default | Meaning |
|---|---|---|
| `--name N` | (required) | VM name and ssh Host alias |
| `--node X` | prompt | Target node; with several nodes and no flag you are shown a numbered list to pick from |
| `--os V` | `26.04` | Ubuntu LTS: `22.04`, `24.04`, or `26.04` |
| `--cores N` | 2 | vCPUs |
| `--mem MB` | 2048 | Memory in MB |
| `--disk GB` | 10 | Disk size in GB (grown from the cloud image's small root) |
| `--storage S` | auto | Image storage; auto-selects an `images`-capable storage (prefers `local-lvm`/`local-zfs`) |
| `--template T` | `auto` | A template vmid to clone, or `auto` to find/bootstrap `ubuntu-<ver>-cloud` |
| `--user U` | `ubuntu` | cloud-init user (cloud images default to `ubuntu`) |
| `--net M` | `dhcp` | Stable addressing: `dhcp`, `static`, `nebula`, `tailscale`. See [net](#net) |
| `--ip A/P` | (auto) | With `--net static`: use this address instead of allocating one. Implies `--net static`. May sit outside the configured range (it is an explicit override), but must be on the LAN and must not be the gateway |
| `--endpoint X` | (auto) | Endpoint name; required only when several are configured |

**Node selection.** When `--node` is omitted, spawn fetches `GET /nodes` and, if
the cluster has more than one node, prompts you to choose. API calls and the
node SSH used for template bootstrap route to the node you pick, resolved through
the same corosync-link machinery keyify uses (see `resolveNodeIP`), so a
multi-node cluster targets the right host rather than whichever node the endpoint
URL happens to point at.

**Templates.** Spawn clones a per-version template named `ubuntu-<ver>-cloud`
(e.g. `ubuntu-26.04-cloud`) on the chosen node. If it does not exist and
`--template auto` (the default) is in effect, spawn bootstraps it: it SSHes to
the node as root (the same [node bootstrap](setup.md#4-bootstrap-the-proxmox-nodes)
keyify uses for containers), downloads the cloud image with `wget`, imports it
with `qm ... import-from`, attaches a cloud-init drive, and marks it a template.
The Proxmox `download-url` API only accepts `iso`/`vztmpl` content, not disk
images, so the disk is fetched on the node instead.

**Guest agent.** Cloud images do not ship `qemu-guest-agent`. Spawn writes a
cloud-init *vendor* snippet (`local:snippets/proxkey-agent.yaml`) on the node
that installs and enables it on first boot, and points the VM at it via
`cicustom=vendor=...`. If the node SSH or snippets storage is unavailable, spawn
still creates a working, key-injected VM but skips the agent and warns — the VM
is reachable over ssh either way; IP discovery just falls back to the ARP path
until the agent is installed. The agent takes about a minute after first boot to
respond.

**IP discovery.** After start, spawn waits (up to ~3 minutes) for the guest's
address using the same chain as keyify — guest agent first, then the node's ARP
table matched on the VM's MAC. If it cannot find one in time it prints a
`proxkey keyify <vmid> --host <ip>` line to run once the guest is up.

## k8s

Provisions and manages [microk8s](https://microk8s.io) clusters built entirely
out of spawned VMs. `k8s create` spawns N nodes, installs microk8s on each,
forms the cluster, enables addons, and merges the kubeconfig locally so `kubectl`
works immediately.

```bash
proxkey k8s create --name lab                         # 3-node HA cluster
proxkey k8s create --name lab --nodes 5 --mem 8192     # bigger nodes
proxkey k8s create --name edge --nodes 3 --worker      # node 1 control-plane, 2-3 workers
proxkey k8s create --name lab --addons ingress,metrics-server
proxkey k8s config  --name lab                         # re-merge kubeconfig locally
proxkey k8s list                                       # show proxkey clusters
proxkey k8s destroy --name lab                         # delete VMs + local entries
```

### create

| Flag | Default | Meaning |
|---|---|---|
| `--name N` | (required) | Cluster name; VMs are named `<name>-1..N` and the kube context is `proxkey-<name>` |
| `--nodes N` | 3 | Number of nodes. Three or more control-plane nodes gives microk8s HA |
| `--node X` | prompt | Target PVE node (same selection as `spawn`) |
| `--os V` | `26.04` | Ubuntu LTS for every node |
| `--cores N` | 2 | vCPUs per node |
| `--mem MB` | 4096 | Memory per node. Warns below 2048, **refuses below 1024** |
| `--disk GB` | 10 | Disk per node |
| `--storage S` | auto | Image storage (as `spawn`) |
| `--addons L` | `dns,hostpath-storage` | Comma-separated addons, enabled *in addition* to the two defaults |
| `--worker` | off | Join nodes 2..N as workers (control plane only on node 1) rather than control-plane |
| `--net M` | `dhcp` | How nodes get an address that does not change: `dhcp`, `static`, `nebula`, `tailscale`. See [net](#net) and [k8s create with a stable address](#k8s-create-with-a-stable-address). `--nebula` is an alias for `--net nebula` |
| `--concurrency N` | 4 | Provision this many nodes at once (max 16). `1` restores a fully sequential build. See [parallel provisioning](#parallel-provisioning) |
| `--endpoint X` | (auto) | Endpoint name; required only when several are configured |

Each node is created through the same [`spawn`](#spawn) flow (cloud-image
template, Secretive key injected at creation, `qemu-guest-agent`, DHCP), then
`snap install microk8s --classic` runs over SSH and `microk8s status
--wait-ready` gates readiness (the snap takes 2-3 minutes on first boot). For
each follower node, `microk8s add-node --token-ttl 3600` is run on node 1 and
the printed join connection string — rewritten to node 1's reachable IP — is
executed on the follower. Addons are enabled on node 1 once the cluster is
whole, and finally the kubeconfig is merged (the same work as `k8s config`).

### IP strategy: DHCP, treated as stable

Nodes use **DHCP** (the spawn default), and proxkey treats each discovered lease
as the node's stable address: it is what goes into the microk8s join, the
kubeconfig server URL, and the ssh config block. This is deliberate — it reuses
the spawn path unchanged and needs no gateway/subnet flags — but it carries one
tradeoff you must plan for:

- **microk8s bakes each node's IP into its API-server certificate SANs at
  install time.** If a node's DHCP lease later changes, the kubeconfig points at
  the old IP and TLS breaks. Give the cluster VMs **DHCP reservations** (static
  leases) on your router/DHCP server so their addresses never move. Static
  cloud-init IPs (`ipconfig0=ip=...`) are a possible future `--ip-base` flag but
  are not implemented today.
- If an IP does change, see
  [troubleshooting: cluster IP changed](troubleshooting.md#kubectl-fails-after-a-cluster-node-ip-changed).

**`--net` removes this tradeoff entirely.** `--net static` gives each node a
fixed LAN address before it boots; `--net nebula` and `--net tailscale` give each
node a second, permanent overlay address and build the cluster on that. See
[net](#net).

### Parallel provisioning

A cluster create spends almost all its wall-clock time doing the same slow,
independent thing N times: cloning a disk image, waiting out a cloud image's
first boot, waiting for a DHCP lease, installing a snap. Those stages run
**concurrently**, four nodes at a time by default (`--concurrency`, max 16).

Per-node progress is prefixed with the node it belongs to, because parallel
stages interleave:

```
  [lab-2] cloning the template to vmid 104
  [lab-1] waiting for the VM to obtain an IP address ...
  [lab-3] cloning the template to vmid 105
```

**What runs in parallel, and what deliberately does not:**

| Stage | Mode | Why |
|---|---|---|
| Address allocation, certificate signing | **serial**, before any VM exists | The allocator reads a directory of certificates and then writes to it. Two concurrent passes would hand out the same address. |
| Template preparation, cloud-init snippet, vmid reservation | **serial**, once per batch | N workers each "bootstrapping the missing template" would build N templates. `/cluster/nextid` is a *read*, not a reservation — N concurrent callers get the same id. |
| Clone, boot, address discovery, host-key pinning, overlay enrolment | **parallel** | This is where the time goes, and no node's copy depends on another's. |
| SSH key approvals | **serial**, one prompt at a time | macOS shows one biometric prompt at a time. Requests raised together queue up unseen and time out while you answer the first. |
| Seed node's microk8s install | **serial**, first | It *is* the cluster; nothing can join until it exists, and a failure here should surface before N-1 other nodes have installed a snap they will never use. |
| Follower microk8s installs | **parallel** | Independent single-node installs until the moment they join. |
| **Joins** | **serial**, one at a time | Each join is a raft membership change in the cluster's dqlite datastore, and raft admits one configuration change at a time. |

**One node failing fails the whole create**, and cancels the others rather than
leaving them waiting out a six-minute IP wait for a build that is already dead.
The error names the node: `spawn lab-2: clone: ...`.

**Clones really do run in parallel.** Contrary to a widely-repeated claim,
Proxmox takes only a *shared* lock on a stopped template, and the storage lock
covers image allocation rather than the long copy — so full clones from one
template overlap. What does bite is **storage lock contention**: the allocation
lock has a ~10 second timeout, and enough simultaneous clones against one storage
will exhaust it (`got lock request timeout`). That is why the default is 4 and the
cap is 16; reports of failures start around 20-30. proxkey retries such a clone
(reporting *"waiting for the storage lock"*) rather than failing the build.

**vmid collisions are handled.** Proxmox has no way to *reserve* a vmid —
`/cluster/nextid` is a read, and asking for it N times concurrently returns the
same number N times. proxkey therefore chooses all the ids in one pass up front,
plus four spares, and if an id turns out to have been taken since (by another
operator, or another tool), the clone is retried at a spare rather than failing
the build.

**A clone's HTTP 200 means "the task started", not "it worked."** proxkey polls
the task and checks its exit status, which is the only honest test.

**`--concurrency` bounds provisioning, not key approvals.** It is a limit on how
many nodes are being built at once — clones, boots, snap installs. It has no
effect on how many Secure Enclave approvals you are asked for, or when: those are
serialised independently, so raising it does not multiply the prompts and
lowering it does not reduce them. Once the VMs have addresses, `k8s create`
authenticates to each node in turn, one prompt at a time, before the long stages
begin. See
[when does `k8s create` ask for key approvals?](troubleshooting.md#when-does-k8s-create-ask-for-key-approvals)

**Falling back.** `--concurrency 1` gives exactly the old sequential behaviour.
Reach for it if you suspect parallelism is involved in a failure, or if your
Proxmox node's storage is slow enough that simultaneous clones hurt more than
they help.

**Why joins stay serial.** Parallel joins are safe for *data integrity* — the
microk8s cluster agent guards its token store and its dqlite rebind with mutexes
added specifically to support joining several nodes at once, and a joining node
adds itself to raft with automatic retry. The problem is that `microk8s join`
waits a bounded time for membership to appear and then **exits 0 regardless**, so
under contention it reports success for a membership that has not committed.
Canonical's own test suite joins strictly sequentially, and that is the only
pattern upstream exercises. Serialising also avoids the one genuinely unguarded
race: `add-node` appends to the token file from a separate process with no lock,
while the agent rewrites that file when consuming a token.

### config

```bash
proxkey k8s config --name lab
```

Idempotent. SSHes to node 1 (`<name>-1`, located from its managed ssh config
block), runs `sudo microk8s config`, rewrites the `server:` URL to node 1's
reachable IP, and merges the result into `~/.kube/config` under the
`proxkey-<name>` cluster/user/context — **without touching any other entry**.

The merge shells out to `kubectl config set-cluster/set-credentials/set-context`
(with `--embed-certs`), so no YAML is parsed by hand and pre-existing contexts
are preserved. **`kubectl` must be on your `PATH`**; if it is absent, the command
prints the raw kubeconfig so you can merge it yourself.

### destroy

```bash
proxkey k8s destroy --name lab          # lists the VMs, asks to confirm
proxkey k8s destroy --name lab --yes    # skip the prompt (scripts)
```

Finds every `<name>-N` VM, **lists them and requires an interactive `yes`**
(unless `--yes`), then stops and deletes each (`purge=1`), removes the ssh config
blocks proxkey wrote, and deletes the `proxkey-<name>` kube context, cluster, and
user. All cleanup is best-effort and collected into a single warning line.

### list

```bash
proxkey k8s list
```

Derives clusters from the `<name>-N` VM naming convention, cross-references local
kube contexts (the `CONTEXT` column is populated only when `proxkey-<name>`
exists), and best-effort discovers each node's IP and status.

## net

Gives spawned guests an address **that does not change**. A guest on a DHCP lease
can have its address moved out from under it, and a microk8s cluster records its
members' addresses permanently — so a lease change breaks a cluster that worked
yesterday. There are three answers.

```bash
proxkey net show                     # what is configured
proxkey net static setup             # a fixed LAN address block
proxkey net nebula setup             # an existing Nebula overlay
proxkey net tailscale setup          # a tailnet
```

Then use one:

```bash
proxkey k8s create --name lab --net static
proxkey spawn --name web --net static --ip 10.0.0.60/24
```

### Choosing a mode

| Mode | What it does | Choose it when | Cost |
|---|---|---|---|
| `dhcp` *(default)* | Nothing. Takes a lease and treats it as stable. | Your DHCP server has reservations for these VMs. | A lease change breaks the cluster permanently. |
| `static` | Fixed LAN address set through cloud-init **before the guest boots**. | Everything is on one LAN and you can reserve a block outside the DHCP pool. | Same-LAN only. proxkey cannot see DHCP leases, so the range must be reserved by you. |
| `nebula` | A **second** address on a [Nebula](https://github.com/slackhq/nebula) overlay you already run. | You already run a lighthouse and a CA. | You keep the lighthouse and the CA. Pod MTU drops to 1250. |
| `tailscale` | A **second** address on a tailnet. | You want an overlay with no certificate management. | Needs an auth key and a control plane you do not host (unless you run Headscale). Pod MTU drops to 1230. |

**`static` is also the fastest.** Because the address is decided before the VM is
created, there is nothing to discover — the multi-minute wait for a DHCP lease
and the guest agent disappears, and the spawn waits only for the machine to
finish booting.

The two overlay modes leave DHCP in place for the underlay and **add** an
address; static **replaces** the guest's address.

---

### net static setup

| Flag | Example | Meaning |
|---|---|---|
| `--cidr C` | `10.0.0.0/24` | Your LAN. Its prefix length is what every guest's address carries |
| `--gateway IP` | `10.0.0.1` | The LAN's default route |
| `--range A-B` | `10.0.0.50-10.0.0.99` | Addresses proxkey may assign |
| `--nameservers L` | `10.0.0.1,1.1.1.1` | Resolvers written into cloud-init (optional; blank keeps the image's own) |

> **The range must sit OUTSIDE your DHCP pool.**
> proxkey learns which addresses are taken by reading every QEMU guest's
> cloud-init configuration through the Proxmox API. That is authoritative for
> statically-addressed guests and **completely blind to DHCP leases**. An
> overlapping range is a collision proxkey has no way to detect.

Validation refuses a range that contains the gateway or starts at the network
address, because those are mistakes with consequences rather than preferences.

**Allocation**: lowest free address in the range, scanning upward, skipping every
address already in a guest's `ipconfigN`. `proxkey net show` prints how many are
left.

**On the guest**: proxkey sets Proxmox's `ipconfig0` to
`ip=<addr>/<bits>,gw=<gateway>` — the same field DHCP mode sets to `ip=dhcp` —
plus `nameserver` when configured. Nothing is installed.

### net nebula setup

proxkey is a *client* of your overlay. It never creates a network, runs a
lighthouse, or makes a CA.

| Flag | Example | Meaning |
|---|---|---|
| `--lighthouse-host H:P` | `203.0.113.9:4242` | The lighthouse's **underlay** (real internet) address |
| `--lighthouse-ip IP` | `10.42.0.1` | The lighthouse's **overlay** address |
| `--overlay-cidr C` | `10.42.0.0/24` | The whole overlay; its prefix length goes into every certificate |
| `--ca-dir D` | `~/nebula/ca` | Directory holding `ca.crt` and `ca.key` (`~` is expanded) |
| `--range A-B` | `10.42.0.50-10.42.0.99` | Overlay addresses proxkey may allocate |
| `--nebula-version V` | `1.10.3` | Nebula release installed on nodes |

**No key material is stored.** `ca_dir` is a path, and `ca.key` is only ever
handed to `nebula-cert` as a filename.

**The CA directory is the allocation ledger.** proxkey runs
`nebula-cert print -json` over every `*.crt` in it (skipping `ca.crt`), collects
the addresses those certificates carry, and hands each node the lowest free
address in your range. There is no separate state file to drift out of sync: the
certificates *are* the record of what has been handed out, so a host you signed
by hand last year is visible to the allocator for free.

- **Duplicates are handled** — an address on two certificates is treated as taken.
- **Rebuilds keep their addresses** — an address whose only holder is the node
  being allocated for is that node's own previous certificate.
- **Re-creating re-signs** `<node>.crt` / `<node>.key`. Intended: the VM behind
  the old certificate is gone and its private key went with it.
- Node certificates carry the group `k8s`, and `nebula-cert` is found on `PATH`
  or in the CA directory.

**Nodes bind an ephemeral UDP port** (`listen.port: 0` in the generated
`/etc/nebula/config.yml`), and this is not incidental. Every node proxkey builds
shares a LAN and therefore a NAT. If they all bound the same fixed port they
would share a single translation mapping at the gateway and evict one another's:
the lighthouse answers a handshake to a mapping that now belongs to a different
node, so no node ever receives its reply. The overlay comes up with addresses
that cannot carry a packet. A fixed port is correct for a *lighthouse* and wrong
for everything else.

Set `nebula.listen_port` in `config.json` only if you have deliberately
port-forwarded a node from the internet. It applies to **every** node in the
cluster, so it is only sensible on a single-node build.

**On the guest**:

```
/usr/local/bin/nebula                 pinned release, root:root 0755
/etc/nebula/                          root:root 0700
/etc/nebula/ca.crt                    0644
/etc/nebula/host.crt                  0644
/etc/nebula/host.key                  0600
/etc/nebula/config.yml                0640
/etc/systemd/system/nebula.service    0644, enabled + started
```

The generated `config.yml` sets `am_lighthouse: false` (these nodes are clients
of your overlay, never lighthouses for it), `punchy` punch+respond, and
`preferred_ranges` containing the node's own LAN, discovered from its default
route. That last one matters: without it two nodes on the same bridge would be
treated as remote and their traffic would take the punched path, when nearly all
of a Kubernetes cluster's traffic is node-to-node. The firewall is open in both
directions — overlay membership *is* the access control here, and a cluster talks
to itself on too many ports to enumerate.

### net tailscale setup

| Flag | Example | Meaning |
|---|---|---|
| `--tags L` | `tag:k8s` | Tags applied to every enrolled node |
| `--login-server U` | `https://headscale.example.com` | Control server, for Headscale or another self-hosted control plane |
| `--accept-routes` | | Accept subnet routes advertised on the tailnet (**off by default** — see below) |
| `--auth-key K` | | Prompted for without echo when omitted |

> **Make a REUSABLE, pre-authorized, TAGGED auth key. Not an ephemeral one.**
> An ephemeral key removes a node from the tailnet 30–60 minutes after it goes
> offline — which is exactly what a rebooting cluster node does, and it would
> take the node's address with it. A tagged node also has **key expiry disabled
> by default**, so it will not silently drop off the tailnet months later.

**The auth key is never written to `config.json`.** It is a live credential that
can add machines to your tailnet, so it goes in the macOS Keychain under the
account `overlay:tailscale:auth_key`, exactly like a Proxmox API token. Set
`PROXKEY_TAILSCALE_AUTHKEY` to override the lookup (CI, or your own secret
store).

**The key never reaches the node's process list.** It is staged in a
root-owned `0600` file on tmpfs (`/run/proxkey-tailscale.key`) and passed as
`--auth-key=file:<path>`, which is the only form that keeps it out of `ps`. The
file is removed however the script exits. The key is also redacted from the
diagnostic log by shape (`tskey-…`) *and* by flag name (`--auth-key=…`,
`TS_AUTHKEY=…`), the latter covering a self-hosted control server's opaque keys.

**On the guest**, proxkey adds Tailscale's apt repository (it does not pipe a
remote script into a shell), installs `tailscale`, enables `tailscaled`, and runs:

```
tailscale up --reset --timeout=90s --accept-dns=false              --hostname=<vm-name> [--advertise-tags=...] [--login-server=...] [--accept-routes]
             --auth-key=file:/run/proxkey-tailscale.key
```

Deliberate choices:

- **`--accept-dns=false`** — the default is `true` and would have Tailscale
  rewrite the node's `resolv.conf` for MagicDNS. On a Kubernetes node the
  resolver is the cluster's business.
- **`--ssh` is never passed** — it makes `tailscaled` intercept port 22 for
  tailnet traffic and gate it on ACL grants, which would silently break
  proxkey's own access to a node it just built.
- **`--reset`** makes a re-run idempotent; `tailscale up` otherwise refuses to
  change settings unless every non-default flag is restated.
- **`--timeout`** — without it `tailscale up` blocks forever waiting to reach
  Running, hanging the SSH session instead of failing the step.
- A node already reporting `BackendState: Running` is skipped entirely.
- When the guest's release codename has no Tailscale repository yet, the script
  falls back to the most recent LTS rather than failing the way Tailscale's own
  installer does.

**`--accept-routes` is off by default and should usually stay off.** Tailscale's
own `100.64.0.0/10` is routed regardless; the flag only controls whether the node
installs *subnet routes advertised by other nodes*. If any node on your tailnet
advertises something covering the pod CIDR (`10.1.0.0/16`) or service CIDR
(`10.152.183.0/24`) — a home subnet router advertising `10.0.0.0/8`, say — that
route is installed and in-cluster traffic is diverted into the tunnel, breaking
CoreDNS and pod-to-pod networking.

---

## k8s create with a stable address

```bash
proxkey k8s create --name lab --net static
proxkey k8s create --name lab --net nebula      # --nebula is an alias
proxkey k8s create --name lab --net tailscale
```

If the chosen mode has no configuration yet, an interactive run offers to
configure it there and then; a non-interactive one fails with the exact command
to run.

### What happens, in order

1. **Plan first, before any VM exists.** Allocating addresses, signing
   certificates and reading the auth key are all local (or read-only API) work,
   so an exhausted range, a missing CA or a missing key fails in the first second
   rather than twenty minutes in with three VMs already built.
2. **Spawn the nodes.** In `static` mode the address goes into cloud-init here,
   and IP discovery is skipped entirely.
3. **Enrol on the overlay** (nebula/tailscale only), *before* microk8s exists,
   then **prove the overlay carries traffic** — pinging the lighthouse for
   nebula, reading the assigned address for tailscale. Building a cluster on an
   address nothing can reach is worse than failing, so this gate is not optional.
4. **Write `/etc/microk8s.yaml` before installing the snap** (overlay modes only).
5. Install microk8s and wait for readiness.
6. **Pin Calico's address autodetection** to the overlay device on the seed,
   before any join.
7. **Join each node over the seed's stable address**, after first checking the
   follower can reach it.
8. **Verify every node registered on the expected address** and warn if any did
   not.

In `static` mode steps 3, 4, 6 and 8 do not apply: there is no overlay, no MTU
change and no certificate work — the nodes simply never change address.

### How IP churn is survived (overlay modes)

A DHCP lease change breaks a normal microk8s cluster because microk8s records
addresses in four places, all of which proxkey redirects:

| What | Where it comes from | How proxkey pins it |
|---|---|---|
| API server certificate SANs | rendered from the host's addresses at install | `extraSANs` in the launch config |
| API server advertised address (the `kubernetes` Endpoints) | the default-route interface unless told otherwise | `--advertise-address` via `extraKubeAPIServerArgs` |
| Node `InternalIP` | kubelet's default | `--node-ip` via `extraKubeletArgs` |
| dqlite peer addresses (`cluster.yaml`) | the joining node's **source address** as seen by the seed | joining over the seed's overlay address |

The launch configuration is written to `/etc/microk8s.yaml` **before**
`snap install`, because the snap's install hook reads it *before* it generates
any certificate or renders the CNI manifest. That is the only moment a node's
identity can be set rather than corrected, and proxkey's script refuses to run at
all if microk8s is already installed rather than writing a file nothing will read.

The dqlite step is the one with no second chance: the cluster agent takes the
joining node's source address as that node's permanent identity, and rebinds the
seed's own dqlite address to the address the joiner dialled — **but only on the
first join of a fresh cluster.** A cluster that forms over DHCP addresses records
them permanently and must be destroyed to fix, which is why proxkey verifies the
result at the end and says so plainly if it is wrong.

### MTU (overlay modes)

A pod packet is encapsulated by the CNI and then again by the overlay. microk8s
ships Calico in **VXLAN** mode, which adds **50 bytes**:

| Overlay | Tunnel MTU | Pod MTU (`CALICO_VETH_MTU`) |
|---|---|---|
| Nebula | 1300 | **1250** |
| Tailscale | 1280 | **1230** |

This cannot be left to Calico's auto-detection. Calico measures interfaces
matching `FELIX_MTUIFACEPATTERN`, whose default pattern matches neither
`nebula1` nor `tailscale0`, so it measures the 1500-byte DHCP NIC and settles on
1450 — far too large for the tunnel the traffic actually crosses. The symptom is
the worst kind: TCP handshakes succeed and bulk transfers hang.

proxkey sets it via `extraCNIEnv` **before the CNI manifest is generated**, which
is the only moment it can be set rather than patched. If you change the tunnel
MTU, recompute: `veth_mtu = tunnel MTU − 50`.

### kubectl access (overlay modes)

The cluster is internally on the overlay, but your workstation may not be. After
the build proxkey tries to reach the seed's overlay address on port 16443:

- **reachable** → the kubeconfig points at the **overlay** address, which never
  changes;
- **not reachable** → the kubeconfig points at the DHCP address and a warning
  says so. The cluster itself is unaffected. Put your workstation on the overlay
  and run `proxkey k8s config --name <name>` to switch it over.

In `static` mode this question does not arise: the node's only address is one
your workstation is already on.

## keyify

```bash
proxkey keyify app
proxkey keyify 108 --endpoint home
proxkey keyify 108 --user admin --host 10.0.0.90
```

| Flag | Meaning |
|---|---|
| `--endpoint X` | Endpoint name (optional when unambiguous) |
| `--user U` | SSH user for the Host block (default: the endpoint's `ssh_user`) |
| `--host IP` | Skip IP discovery and use this address |

The mechanism is chosen from the guest's type and state:

| Guest | Method | Notes |
|---|---|---|
| QEMU, stopped or template | cloud-init `sshkeys` | Applies at next boot; refused if the VM has no cloud-init drive |
| QEMU, running | Guest agent writes `authorized_keys` | Needs `qemu-guest-agent` in the guest |
| QEMU, running, no agent, cloud-init drive | Falls back to cloud-init + warns | Applies at next boot |
| QEMU, running, no agent, no cloud-init | Direct ssh to the guest + warns | Bootstrap: needs credentials that already work |
| LXC, running | SSH to the node, `pct exec` | Requires [node bootstrap](setup.md#4-bootstrap-the-proxmox-nodes) |
| LXC, stopped | `ssh-public-keys` on the config endpoint | May be rejected; start it and retry |

All paths are idempotent — keyifying twice does not duplicate the key.

Setting cloud-init `sshkeys` on a VM with no cloud-init drive is accepted by the
API and then ignored by the guest, so proxkey checks for the drive and reports
the problem instead of a success that never happened. See
[direct-ssh bootstrap](troubleshooting.md#direct-ssh-bootstrap-for-agentless-vms)
for what the last row needs.

A container's IP comes from its interfaces endpoint. A VM's is tried in three
ways — guest agent, static cloud-init `ipconfigN`, then the PVE node's ARP table
matched on the VM's MAC. A stopped guest holds no lease, so `--host` is required
there.

On success a block is written:

```
# proxkey:begin home/108
Host app
  HostName 10.0.0.90
  User root
  IdentityAgent "~/Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh"
# proxkey:end home/108
```

Then `ssh app` works.

## watch

```bash
proxkey watch                          # next guest created, 15 minute limit
proxkey watch --vmid 108               # only vmid 108
proxkey watch --limit 5 --ttl 1h       # a provisioning session
proxkey watch --once                   # single poll, then exit
proxkey watch --endpoint home
```

Polls the cluster task log every 3s for finished `qmcreate` / `vzcreate` tasks
and keyifies new guests automatically. This is what backs the Chrome extension's
"Keyify after create" toggle, and it works standalone.

| Flag | Default | Meaning |
|---|---|---|
| `--vmid N` | any | Only keyify this vmid; anything else is reported and skipped |
| `--limit N` | 1 | Retire after keyifying this many guests |
| `--ttl D` | 15m | Retire after this long regardless |
| `--once` | | Poll once and exit |
| `--endpoint X` | all | Restrict to one endpoint |

**Watch is bounded on purpose.** It installs your SSH key into `root` on guests
it did not create, identified only by "appeared while I was watching". An
unbounded watcher would therefore key a VM a colleague creates, or one a backup
restore produces, if it lands in the same window. The defaults mean a bare
`proxkey watch` keys exactly one guest and then stops. Widen them deliberately:

```bash
proxkey watch --limit 20 --ttl 2h   # building out a lab; know what you are asking for
```

Guests outside the scope are logged as `skipped` and left untouched — that line
is your evidence proxkey did not touch something it should not have.

A guest that finishes creating but has not booted yet may have no IP; QEMU
guests are handled by the cloud-init path, but a container may need a manual
`proxkey keyify <name>` once it is up.

## revoke

```bash
proxkey revoke app
```

Removes the ssh config block, and makes a best-effort attempt to strip the key
from the guest's `authorized_keys` via the same guest-agent / `pct exec` paths.
A VM with no guest agent is reached over direct ssh at the address recorded in
the block, so a key installed that way can also be removed that way. The local
block is always removed even if the guest is unreachable.

## rekey-all

```bash
proxkey rekey-all
```

Re-pushes the *current* Secretive public key to every guest recorded in
`proxkey.conf`. Run it after replacing your Mac or rotating the Enclave key.

## logs

```bash
proxkey logs                 # print the log file path
proxkey logs --tail          # last 50 lines
proxkey logs --tail 200      # last 200 lines
```

Every command and every native-host session writes structured diagnostics to
`~/Library/Logs/proxkey/proxkey.log` (macOS convention; directory `0700`, file
`0600`). This exists so a failure — especially a long `spawn`/`k8s create` run or
an operation driven from the Chrome extension — can be debugged after the fact.

- **Levels.** `Info` by default; `--verbose` or `PROXKEY_DEBUG=1` adds `Debug`,
  which includes per-request HTTP lines (method, path, status, duration) and the
  commands run over SSH.
- **Redaction.** Values are scrubbed before they hit disk: Proxmox API token
  secrets, SSH public keys (abbreviated to their algorithm plus the first 16
  characters of the body), cloud-init `sshkeys=` / LXC `ssh-public-keys=` config
  values, microk8s join tokens and fingerprints, and kubeconfig material (certs,
  client keys, tokens). IPs and hostnames are kept — they are your own infra and
  are what makes the log useful. See
  [troubleshooting.md](troubleshooting.md#attaching-logs-to-a-bug-report).
- **Rotation.** At ~5 MB the log rotates to `proxkey.log.1` (two generations
  kept). Standard-library only, no background writer.
- **Fail-open.** If the log file cannot be opened, proxkey runs normally with
  logging disabled. Nothing is ever written to stdout/stderr by the logger, so
  the native-messaging protocol is never at risk.

## --native-host

Not for humans. Chrome invokes the binary this way; the mode is also
auto-detected from a `chrome-extension://` argument, so the native-messaging
manifest can point straight at the binary. See
[architecture.md](architecture.md#native-messaging-protocol).

## Files

| Path | Contents |
|---|---|
| `~/.config/proxkey/config.json` | Endpoints and pinned fingerprints (no secrets), mode 0600 |
| `~/.ssh/config.d/proxkey.conf` | Generated Host blocks |
| `~/.ssh/config` | Gains one `Include` line |
| `~/Library/Logs/proxkey/proxkey.log` | Redacted diagnostic log (dir 0700, file 0600), rotated at ~5 MB |
| Login Keychain, service `proxkey` | API token secrets, one per endpoint |

### config.json fields

```json
{
  "endpoints": [
    {
      "name": "home",
      "api_url": "https://pve1.local:8006",
      "token_id": "proxkey@pve!provision",
      "ssh_user": "root",
      "cert_sha256": "a41f9c228e...07b3",
      "trust_new_hosts": false
    }
  ],
  "static_ips": {
    "cidr": "10.0.0.0/24",
    "gateway": "10.0.0.1",
    "nameservers": ["10.0.0.1"],
    "range_start": "10.0.0.50",
    "range_end": "10.0.0.99"
  },
  "tailscale": {
    "login_server": "https://headscale.example.com",
    "tags": ["tag:k8s"],
    "accept_routes": false
  },
  "nebula": {
    "lighthouse_host": "203.0.113.9:4242",
    "lighthouse_ip": "10.42.0.1",
    "overlay_cidr": "10.42.0.0/24",
    "ca_dir": "~/nebula/ca",
    "range_start": "10.42.0.50",
    "range_end": "10.42.0.99",
    "version": "1.10.3"
  }
}
```

| Field | Meaning |
|---|---|
| `cert_sha256` | Pinned leaf certificate fingerprint. Set by `setup` / `trust`. |
| `insecure_tls` | Disables certificate verification. Omitted unless you opted in; a pin overrides it. |
| `trust_new_hosts` | Accept unknown SSH host keys for the PVE node (trust on first use). Default false. |
| `nebula` | Optional; written by [`proxkey net nebula setup`](#net-nebula-setup). Omitted entirely when unconfigured. |
| `nebula.lighthouse_host` | Lighthouse **underlay** address, `host:port`. |
| `nebula.lighthouse_ip` | Lighthouse **overlay** address. Must be inside `overlay_cidr` and outside the allocation range. |
| `nebula.overlay_cidr` | The overlay network. Must be a network address; its prefix length goes into every signed certificate. |
| `nebula.ca_dir` | Directory holding `ca.crt` / `ca.key`, and the allocation ledger. A leading `~` is expanded. |
| `nebula.range_start` / `range_end` | Inclusive block of overlay addresses proxkey may allocate. |
| `nebula.version` | Nebula release installed on nodes. Omit for the built-in pin. |
| `nebula.listen_port` | UDP port each node binds. Omit (0) so every node gets its own — a shared fixed port makes nodes behind one NAT evict each other's mappings and no handshake completes. Set only for a deliberately port-forwarded single-node build. |
| `static_ips` | Optional; written by [`proxkey net static setup`](#net-static-setup). |
| `static_ips.cidr` | The LAN. Must be a network address; its prefix length is what every guest's address carries. |
| `static_ips.gateway` | Default route. Must be inside `cidr` and outside the allocation range. |
| `static_ips.nameservers` | Resolvers written into cloud-init. Omit to keep the image's own. |
| `static_ips.range_start` / `range_end` | Inclusive block proxkey may assign. **Must sit outside your DHCP pool.** |
| `tailscale` | Optional; written by [`proxkey net tailscale setup`](#net-tailscale-setup). |
| `tailscale.login_server` | Control server URL, for Headscale or another self-hosted control plane. Omit for Tailscale's own. |
| `tailscale.tags` | Tags applied to enrolled nodes, each of the form `tag:name`. |
| `tailscale.accept_routes` | Accept subnet routes advertised on the tailnet. Default false, and usually should stay that way. |

Every section is omitted entirely when unconfigured.

**No secret is ever in this file.** Proxmox token secrets and the tailnet auth
key are in the Keychain (the latter under the account
`overlay:tailscale:auth_key`, overridable with `PROXKEY_TAILSCALE_AUTHKEY`).
Nebula key material is not stored at all — `ca_dir` is a path, and `ca.key` is
only ever passed to `nebula-cert` as a filename.
