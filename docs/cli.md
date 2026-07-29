# CLI reference

```
proxkey setup                          Interactive configuration
proxkey token [flags]                  Print a least-privilege API token recipe
proxkey doctor                         Check endpoints, TLS, and token privileges
proxkey trust <endpoint>               Pin (or re-pin) an endpoint's TLS certificate
proxkey list [--endpoint X]            List VMs/containers
proxkey spawn --name N [flags]         Create a cloud-init Ubuntu VM, key it
proxkey k8s <subcommand> [flags]       Provision/manage microk8s clusters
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
  ]
}
```

| Field | Meaning |
|---|---|
| `cert_sha256` | Pinned leaf certificate fingerprint. Set by `setup` / `trust`. |
| `insecure_tls` | Disables certificate verification. Omitted unless you opted in; a pin overrides it. |
| `trust_new_hosts` | Accept unknown SSH host keys for the PVE node (trust on first use). Default false. |

Token secrets are never in this file. They are in the Keychain.
