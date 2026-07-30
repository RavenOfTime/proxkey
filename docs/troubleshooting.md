# Troubleshooting

**Start here:**

```bash
proxkey doctor
```

It reports each endpoint's TLS mode, exercises every API call proxkey depends on,
names the missing privilege when one fails, and checks the Secretive key. Most of
the sections below are things `doctor` will simply tell you.

When `doctor` is not enough, the **diagnostic log** captures what actually
happened — see [reading the log](#reading-the-diagnostic-log) below.

## Reading the diagnostic log

Every command and every native-host (Chrome extension) session appends to:

```
~/Library/Logs/proxkey/proxkey.log
```

```bash
proxkey logs                 # print the path
proxkey logs --tail          # last 50 lines
proxkey logs --tail 200      # last 200 lines
```

By default it records command invocations, keyify/spawn/k8s milestones, SSH
commands run (not their output), API errors, and native-host requests. Add
detail with `--verbose` or `PROXKEY_DEBUG=1`, which also logs each HTTP request
(method, path, status, duration) and captures command output:

```bash
proxkey --verbose spawn --name web
PROXKEY_DEBUG=1 proxkey k8s create --name lab
```

The Chrome extension runs proxkey as a native host on pipes where it cannot
print to a terminal; the log is often the only place a failed extension-driven
`spawn` or `keyify` leaves a trace. The directory is `0700` and the file `0600`,
matching the config and Keychain permission discipline. The log rotates to
`proxkey.log.1` at about 5 MB (two generations kept).

If the log file cannot be opened (permissions, full disk), proxkey still works —
logging is fail-open and simply disabled. The logger never writes to stdout or
stderr, so it cannot corrupt the native-messaging protocol.

## Attaching logs to a bug report

The log is **redacted as it is written**, so it is safe to attach without
post-processing. Scrubbed before anything reaches disk:

- Proxmox API **token secrets** (the part after `PVEAPIToken=user@realm!token=`),
  and any bare UUID of the same shape.
- **SSH public keys** — reduced to their algorithm plus the first 16 characters
  of the key body (e.g. `ssh-ed25519 AAAAC3NzaC1lZDI1…`).
- cloud-init **`sshkeys=`** and LXC **`ssh-public-keys=`** config values.
- **microk8s join** tokens and fingerprints (the reachable `host:25000` is kept).
- **kubeconfig** material: PEM blocks, `certificate-authority-data`,
  `client-certificate-data`, `client-key-data`, and bearer `token:` values.
- **Tailscale auth keys** — both by shape (`tskey-auth-…`) and by flag name
  (`--auth-key=…`, `--authkey …`, `TS_AUTHKEY=…`), the latter covering a
  self-hosted control server's opaque keys, which have no recognisable shape.
  The key is also never put on a command line on the node, so it does not reach
  `ps` there either.

IP addresses and hostnames are **kept** — they are your own infrastructure and
are what makes the log useful. If you are still cautious, skim the tail before
sending:

```bash
proxkey logs --tail 200 > /tmp/proxkey-log.txt
```

## `proxkey list` shows nothing

```
No VMs or containers found.
```

On a cluster with running guests, this is almost always an **API token with no
permissions**. Proxmox returns an empty result set instead of a permission
error, so nothing looks broken.

`proxkey doctor` detects this case and says so. To confirm by hand:

```bash
TOKID='<user@realm!tokenname>'
SEC=$(security find-generic-password -s proxkey -a <endpoint-name> -w)
curl -sk -H "Authorization: PVEAPIToken=$TOKID=$SEC" \
  https://<host>:8006/api2/json/access/permissions
```

> That puts the token secret in a shell variable, where it lands in your shell
> history and is visible to `ps`. Prefix the commands with a space if your shell
> is configured with `HIST_IGNORE_SPACE`, and run `unset SEC` afterwards. The
> `-k` flag also disables certificate checking — it is acceptable for this
> one-off diagnostic, and is exactly what proxkey itself refuses to do.

`{"data":{}}` means the token grants nothing. A useful contrast: an unfiltered
`/cluster/resources` will still list nodes, because node visibility does not
require VM privileges — so partial results are not proof the token is fine.

The cause is nearly always privilege separation: the ACL was granted to the user
but not the token, or vice versa. Both need it. Run `proxkey token` for the
complete recipe, or read
[token.md](token.md#privilege-separation-the-silent-failure).

## `TLS certificate ... does not match the pinned fingerprint`

```
TLS certificate for pve1.local:8006 does not match the pinned fingerprint
  expected: A4:1F:9C:...
  received: 3B:82:D1:...
```

proxkey pinned one certificate and the server presented a different one. There
are exactly two explanations, and they need opposite responses.

**Benign:** the certificate was renewed or regenerated — you replaced it with one
from a real CA, reinstalled the node, or ran `pvecm updatecerts`. Verify the new
fingerprint on the node itself:

```bash
openssl x509 -noout -sha256 -fingerprint -in /etc/pve/local/pve-ssl.pem
```

If it matches what proxkey received, re-pin:

```bash
proxkey trust <endpoint>
```

**Not benign:** the fingerprint on the node does *not* match what proxkey
received. Something is intercepting the connection. Do not re-pin. Your API token
may already be compromised — rotate it (`pveum user token remove` then add) from
a trusted network.

## `ssh to PVE node ... host key is not trusted`

proxkey will not accept an unknown SSH host key on its own, because the node
address came from the API and a bad response could redirect the connection.

Verify the fingerprint on the node's console:

```bash
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

Then record it, having confirmed the two match:

```bash
ssh-keyscan -t ed25519 <node-ip> >> ~/.ssh/known_hosts
```

Or connect once interactively (`ssh root@<node-ip>`) and accept the prompt.

To opt into trust-on-first-use for an endpoint, set `"trust_new_hosts": true` on
it in `~/.config/proxkey/config.json`.

## `403` on `agent/exec`, but keying still worked

Expected with the least-privilege token. `agent/exec` requires
`VM.GuestAgent.Unrestricted`, which the recommended role omits because it permits
arbitrary command execution inside guests. proxkey only uses it to create
`/root/.ssh` when missing; the failure is ignored and the key is written anyway.

If you provision guests without `/root/.ssh`, generate the token with
`proxkey token --unrestricted`.

## `403` on all `agent/*` calls (Proxmox 7.x)

The `VM.GuestAgent.*` privileges were introduced in Proxmox VE 8.0. On 7.x the
guest-agent endpoints are restricted to `root@pam` and cannot be delegated.
Either use a `root@pam` token, or restrict proxkey to stopped guests, which are
keyed through the cloud-init and container config paths instead. See
[token.md](token.md#a-note-on-vmguestagent).

## macOS keeps prompting for Keychain access

Expected after rebuilding proxkey. The Keychain item's access control list names
the binary, and rebuilding changes its code identity, so macOS treats it as a
different program and asks again. Click "Always Allow" once per build.

This is the point of storing the secret through the Security framework rather
than via `/usr/bin/security`: the item is bound to proxkey, not to a general
purpose tool any program can invoke.

## Secretive prompts for approval many times during one command

Your SSH key lives in Secretive's Secure Enclave, and Secretive can be set to
approve **every** signature. Each ssh connection proxkey makes needs a signature,
and a single operation makes several: a `spawn` touches a node for the template
bootstrap, again for the guest-agent snippet, repeatedly while polling the ARP
table for the new VM's IP, then the guest itself — 5-8 signatures. A `k8s create`
with three nodes is far worse (installs, readiness waits, and joins, per node).

proxkey reduces this to **about one prompt per host per run** by multiplexing SSH
connections. Before running commands against a host it opens one background
master connection (OpenSSH `ControlMaster`); that connection authenticates once —
the single prompt — and every later command to the same host reuses it as a
client with no new signature. So a spawn prompts roughly once for the PVE node
and once for the VM, and a three-node k8s create prompts about once per node.

The master lingers for **10 minutes** after its last use (`ControlPersist`), then
tears itself down. Because the socket lives in `~/.ssh/proxkey-*`, a second
proxkey command within that window reuses the still-open master and prompts
**zero** times. If a master is reaped while its node sits idle — a follower waits
out the seed's microk8s install, say — proxkey notices and re-opens it rather
than quietly falling back to an unmultiplexed connection per command.

**One prompt at a time.** Those master connections are the only place proxkey
authenticates, and it admits exactly one of them at a time across the whole
process. That matters on a parallel build: four nodes contacted at once would
otherwise raise four Secure Enclave requests together, and macOS shows one
biometric prompt at a time, so the other three would queue up unseen and time out
while you answered the first. Nothing else is serialised — the clones, boots and
installs still run four-wide.

To turn multiplexing off — for example to watch a single connection in isolation
while debugging — set `PROXKEY_NO_MUX=1`. proxkey then makes a fresh direct
connection for every command, exactly as it did before, and Secretive prompts for
each one (still one at a time).

If you would rather not be prompted at all, that is a **Secretive** setting, not a
proxkey one. Open Secretive and edit the key, then either:

- **lengthen how long an approval is remembered** — Secretive can keep an approval
  valid for a set period, so one Touch ID at the start of a build covers every
  host in it. This is the setting most people want: the check still happens, just
  once per session rather than once per host; or
- **turn off "require authentication before use"** entirely, which removes the
  prompt for good.

Both trade a per-use security check for convenience; it is your call, and it is
independent of the multiplexing above.

## A long run died with `agent refused operation` / `signing failed`

A long `spawn` or `k8s create` runs for many minutes and SSHes to each new host
at unpredictable moments (template bootstrap, per-node microk8s install, join,
kubeconfig fetch). Each **new** host triggers one Secretive approval prompt (see
the section above on multiplexing). If you miss that prompt, let it time out, or
deny it by reflex, ssh fails with:

```
sign_and_send_pubkey: signing failed for ECDSA ... from agent: agent refused operation
... Permission denied (publickey).
```

You may instead see the *server* give up first, which looks like this and means
the same thing — sshd stops waiting after 120 seconds (`LoginGraceTime`) if the
approval has not landed:

```
Connection closed by 10.0.0.86 port 22
```

proxkey treats both as **transient** rather than fatal. When it detects one it:

- narrates a retry to the run's progress stream (CLI output and the extension's
  progress events): *"SSH key approval was declined or timed out — approve the
  Secretive prompt (check the menu bar); retrying in 10s (attempt N/3)"*;
- fires a macOS **notification** ("proxkey needs SSH key approval") so you notice
  even if the window is not in focus;
- waits ~10 seconds and retries, **up to 3 attempts total**.

Approve the Secretive prompt (its icon is in the menu bar) within that window and
the run continues where it left off — the retry re-opens the shared master, so
every later command on the run reuses it with no further prompts. After three
refusals proxkey gives up with a message explaining the approval flow.

This only applies to an **agent refusal** or a login that ran out of grace. A
genuine `Permission denied (publickey)` with no such marker — the key is simply
not authorized on that host — is **not** retried and fails immediately, as before.

To avoid the prompt (and these retries) entirely, disable per-use authentication
for the key in Secretive, as described in the previous section.

## `The agent has no identities.`

Secretive has no key. Open Secretive and create one. Note the message goes to
stdout with a non-zero exit, so it can surface oddly in scripts.

## Keying a running container fails with `Permission denied (publickey,password)`

Your key is not on the Proxmox node. Running LXC containers are keyed via
`pct exec` over SSH to the hosting node, so the node must trust you first.

```bash
export SSH_AUTH_SOCK=~/Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh
ssh-copy-id -o PubkeyAuthentication=no root@<node-ip>
```

Do this for **every node in the cluster**, not just the one in your endpoint
URL. A container on an unbootstrapped node fails while its neighbours succeed —
which reads like a per-container problem and is not.

## `cannot resolve node "X" ... pass --host`

proxkey found no address for that node: it is absent from `/cluster/config/nodes`
and DNS does not resolve the name.

This error is deliberate. Guessing here would mean SSHing to a different node
and running `pct exec <vmid>` against whatever guest happens to hold that ID
there. Pass `--host <node-ip>`, or fix the cluster config.

## `invalid format - invalid urlencoded string`

The cloud-init `sshkeys` field was sent with `+` for spaces. proxkey encodes
`%20` per RFC 3986 specifically to avoid this — if you see it, the value did not
go through `EncodeSSHKeys`. See
[architecture.md](architecture.md#cloud-init-sshkeys-is-double-encoded).

## Keying a stopped container is rejected

`ssh-public-keys` is documented as an LXC *create* parameter and is not
guaranteed to be settable on an existing container's config. Start the container
and keyify it — the `pct exec` path is reliable.

## Guest agent unavailable

```
guest agent unavailable; set cloud-init sshkeys instead (applies next boot)
```

Not an error. The VM has no `qemu-guest-agent`, so proxkey wrote the cloud-init
field instead. The key lands on next boot. Install `qemu-guest-agent` in the
guest (and enable the agent in the VM's Options) for immediate keying.

## `no guest agent and no cloud-init drive`

```
VM <name> (vmid N) has no guest agent and no cloud-init drive, so Proxmox
offers no way to install the key.
```

Proxmox has two channels into a VM and this one has neither. The API does accept
the `sshkeys` option on any VM, but without a cloud-init drive there is no ISO
for the guest to read it from, so the write would be a silent no-op — proxkey
refuses rather than report a success that never happened.

Containers are unaffected: LXC keying goes through `pct exec` on the node, which
needs neither mechanism. That is why `keyify` works for CTs and stops here.

Before giving up, keyify tries **direct ssh to the guest** (see below). This
message means that was tried and did not get in, or that the VM's address could
not be determined — the rest of the error says which.

Permanent fixes, either of which removes the need for the ssh bootstrap:

- Install `qemu-guest-agent` in the guest, tick **Options > QEMU Guest Agent**,
  and reboot the VM. This is the only option that keys a *running* VM, and it
  also restores IP discovery.
- Add **Hardware > Add > CloudInit Drive** and reboot. The key applies at boot.

Or append the key by hand once: the error prints the exact line to add to
`~/.ssh/authorized_keys` in the guest. The Secure Enclave key never touches
disk, so there is no `.pub` file to copy. Then run
`proxkey keyify <vmid> --host <ip>` to write the ssh config block.

## Direct-ssh bootstrap for agentless VMs

When a running VM has no guest agent and no cloud-init drive, keyify connects to
the guest over ssh and appends the key itself. It is a bootstrap, not a general
mechanism — ssh must authenticate with something that *already* works:

- a key held by **your own** ssh agent. Unlike every other ssh proxkey runs, this
  connection does not pin `SSH_AUTH_SOCK` to Secretive: the Secretive key is the
  one being installed, so it cannot be the one that gets you in. Your
  `~/.ssh/config` applies as usual.
- a password, which requires running `proxkey` from a terminal. The Chrome
  extension runs the native host on pipes, where a prompt would hang forever, so
  it stays in `BatchMode` and reports `Permission denied` instead.
- the right account: pass `--user <name>` when the guest's login is not `root`
  (or the endpoint's `ssh_user`).

The guest's host key is checked fail-closed, exactly like the PVE node path. An
unknown host is an error, not a trust-on-first-use; the message gives the
`ssh-keyscan` line, or set `"trust_new_hosts": true` on the endpoint. (This is
for keyifying a guest **you** already run; a guest proxkey *spawned* itself has
its host key pinned automatically — see the next section.)

The append is idempotent (`grep -qxF`), so re-running keyify never duplicates the
entry. `proxkey revoke` removes such a key the same way, using the address
recorded in the ssh config block.

## `the guest's host key is not trusted` right after a spawn or `k8s create`

You should no longer see this for a VM proxkey created itself. When `spawn` (and
therefore `k8s create`, which builds on it) finishes booting a VM and discovers
its IP, it **pins the guest's ssh host key** into `~/.ssh/known_hosts` before any
ssh into the guest runs, so the first connection is trusted rather than rejected.

The key is learned over a channel that is already trusted, never by
trust-on-first-use from your workstation:

- **Preferred — the guest agent.** proxkey reads `/etc/ssh/ssh_host_*_key.pub`
  straight out of the guest through the authenticated Proxmox API. There is no
  network to intercept at all. Spawned VMs carry the agent (via the vendor
  snippet), so this is the usual path.
- **Fallback — `ssh-keyscan` on the PVE node.** If the agent is not up yet,
  proxkey runs `ssh-keyscan` *on the node*, whose own host key you already trust
  and which shares the guest's LAN. The node connection's integrity protects the
  result.

Pinning retries briefly while the guest's `sshd` comes up (cloud-init may still
be running). Only guests proxkey created in the run are pinned — keyifying an
existing guest keeps the fail-closed / `trust_new_hosts` behaviour above.

**If pinning fails entirely** (agent down *and* the node unreachable), nothing is
weakened: the later ssh still fails closed with the standard message, and the
spawn warning tells you the `ssh-keyscan` line to run by hand.

**On a host-key conflict** — `~/.ssh/known_hosts` already has a *different* key
for that address (usually a stale entry from a previous VM that held the same
DHCP lease) — proxkey refuses to overwrite it and reports the conflict. Verify
the guest is what you expect, then clear the stale line and retry:

```bash
ssh-keygen -R <ip>
```

## `could not determine IP` on keyify

A container's address comes from `/lxc/{vmid}/interfaces`. A VM has no
equivalent, so proxkey tries three sources in order:

1. the guest agent (`network-get-interfaces`),
2. a static cloud-init address in the VM config (`ipconfigN`),
3. the PVE node's own ARP table, matched against the VM's `netN` MAC.

The last one only sees the guest when the node shares a broadcast domain with
it — a VM on a tagged VLAN the node is not on will not appear. When all three
miss, the error names what each one reported. Pass `--host <ip>` to skip
discovery; stopped VMs always need it, since they hold no DHCP lease.

## `spawn` template bootstrap fails

```
bootstrap template "ubuntu-26.04-cloud" on node pve2 failed: ...
```

When the per-version template does not exist, spawn builds it by SSHing to the
node as root and running `wget` + `qm`. The failure text includes the node's own
output. Common causes:

- **Node SSH is not bootstrapped.** The node must trust your Secretive key, the
  same requirement as keying a running container — see
  [Permission denied](#keying-a-running-container-fails-with-permission-denied-publickeypassword)
  above and run `ssh-copy-id` to the node.
- **No internet on the node.** The cloud image is downloaded *on the node* from
  `cloud-images.ubuntu.com`; a node behind a proxy or without egress cannot fetch
  it. Pre-seed the template by hand, then pass `--template <vmid>`.
- **The image storage rejects `import-from`.** Pass a different `--storage` that
  accepts VM disks (`content` includes `images`), or pre-create the template and
  clone it with `--template`.

You can always build the template once yourself and skip bootstrap entirely with
`proxkey spawn --template <vmid>`.

## `spawn` says the `download-url` API cannot fetch a disk image

This is expected and handled. Proxmox's `POST .../storage/{storage}/download-url`
only accepts `iso` and `vztmpl` content — it will not download a qcow2/img as a
VM disk. Spawn therefore pulls the cloud image on the node with `wget` and imports
it with `qm ... import-from`, which is why template bootstrap needs node SSH
rather than working purely over the HTTP API.

## Spawned VM has no `qemu-guest-agent` yet / IP not found immediately

Cloud images do not ship the agent. Spawn installs it through a cloud-init vendor
snippet that runs on **first boot**: cloud-init runs `package_update` and installs
`qemu-guest-agent`, then starts the service. On Ubuntu **26.04** this is slow —
cloud-init is seeded from a snap and the whole sequence runs after network-up, so
the agent has been observed answering as late as **~4 minutes** into the first
boot (measured on a slow first-boot spawn). Until it answers:

- `qm agent` calls (and proxkey's agent-based IP discovery) return "guest agent
  is not running" — this is normal for the first several minutes, **not** a
  failure.
- Spawn also tries the node's ARP table, but that only sees the guest if the node
  has exchanged traffic with it recently; a freshly booted VM the node has not
  talked to often has **no** ARP entry yet, so the agent is usually the path that
  actually resolves the address.

Because of this, spawn waits **up to 6 minutes** for the address and prints a
progress line roughly every 30 seconds while it waits (`still waiting for the
VM's IP …`). It returns the instant the agent answers, so a fast VM is not held
back by the ceiling. **A wait of 3-5 minutes on a first 26.04 boot is normal — do
not treat the progress messages as a hang.** If the full window elapses, it
prints `proxkey keyify <vmid> --host <ip>` to run once the guest is up.

> If you saw `the VM is up but its IP could not be determined` from an older
> build with a 3-minute window, that was this exact race: the VM was healthy and
> did get a DHCP lease, the agent just finished installing after the window
> closed. Retrying, or the current 6-minute window, resolves it — no need to
> destroy and recreate.

If the agent never comes up, spawn warned at creation that it could not write the
snippet (node SSH or snippets storage unavailable). The VM is still key-injected
and reachable over ssh; install the agent by hand:

```bash
ssh ubuntu@<ip> sudo apt-get install -y qemu-guest-agent
```

Spawn enables `snippets` content on the node's `local` storage so `cicustom` can
reference the vendor file. If your `local` storage is unusual, ensure it (or
another storage) advertises `snippets` content, or accept the ARP-based discovery
and manual agent install above.

## `k8s create` is slow / a node is stuck installing

`snap install microk8s --classic` pulls a large snap and initializes the control
plane; **2-3 minutes per node on first boot is normal**, and proxkey polls
`microk8s status --wait-ready` (up to 6 minutes per node) before moving on. A
node that never becomes ready is almost always memory: microk8s is unhappy below
2 GB and unstable near the 1 GB floor. Recreate with `--mem 4096` or more.

To watch it directly while create runs:

```bash
ssh <cluster>-1 sudo microk8s status
ssh <cluster>-1 sudo snap changes           # snap install progress
journalctl -u snap.microk8s.daemon-kubelite -n50   # on the node
```

## When does `k8s create` ask for key approvals?

Once per host, at one predictable moment, one at a time.

After the VMs are created and have addresses — and before the long overlay
enrolment and microk8s installs — `k8s create` authenticates to each node in
turn, announcing it:

```
  authenticating to each node in turn — approve the SSH key prompt if one appears...
  [lab-1] authenticating (approve the SSH key prompt if shown)...
  [lab-1] authenticated
  [lab-2] authenticating (approve the SSH key prompt if shown)...
```

So a three-node create asks for approximately four approvals (the PVE node plus
one per guest), back to back, at a point in the build where you are expecting
them. Every later command on the run reuses those connections and prompts for
nothing.

Two things make this reliable, and both are worth knowing about when something
looks wrong:

- **Only one approval is ever outstanding.** proxkey holds a process-wide gate
  around the authenticating connection, so however many nodes are building in
  parallel, exactly one Secure Enclave request is in flight. macOS only shows one
  biometric prompt at a time, and requests behind it used to age out unanswered.
- **A refused or missed approval is retried, not fatal.** See
  [the agent-refusal section](#a-long-run-died-with-agent-refused-operation--signing-failed).

A node that has not finished booting when the warm-up reaches it is skipped
(`[lab-3] not answering on ssh yet; its key approval will come later`) and asks
for its approval when the stage that needs it gets there — still one at a time.

`--concurrency` bounds how many nodes are **provisioned** at once; it has no
effect on how many approvals you are asked for or when. To stop being asked at
all, lengthen Secretive's approval-persistence window or disable per-use
authentication for the key — see
[the multiplexing section](#secretive-prompts-for-approval-many-times-during-one-command).

## A node sits at "waiting for the storage lock"

Expected under load, and not a fault. Full clones from a stopped template *do*
overlap — Proxmox takes only a shared lock on the source. What serialises is the
**storage allocation lock**, which has a ~10 second timeout; enough simultaneous
clones against one storage exhaust it and Proxmox returns
`got lock request timeout`. proxkey retries (up to 15 minutes) rather than
failing the build.

If this message dominates a build, your storage is the bottleneck:
`--concurrency 2` may well finish sooner than `--concurrency 4`. Failures start
being reported around 20-30 simultaneous clones, which is why proxkey caps at 16.

## `config file already exists` / a vmid was taken

Handled automatically. Proxmox has no way to reserve a vmid — `/cluster/nextid`
is a read, not a reservation — so an id that was free when proxkey chose it can
be taken by another operator or another tool before the clone runs. proxkey
reserves four spare ids per build and retries at a spare.

If you see this as a *failure*, the spares ran out, which means something else is
creating guests rapidly against the same cluster. Retry when it settles.

## `k8s create` failed and named one node

```
spawn lab-2: clone: ...
```

The first node to fail cancels the others, so the remaining nodes stop waiting on
boots and leases for a build that is already dead. That is why you may see fewer
messages from the other nodes than you expect — they were cancelled, not stuck.

The VMs that were already created are **left in place** for inspection. Remove
them before retrying, since create refuses to build over an existing cluster of
the same name:

```bash
proxkey k8s destroy --name lab --yes
```

## `k8s create` join fails

A follower node runs `microk8s join <node1-ip>:25000/<token>/<fingerprint>`.
Common causes:

- **Node 1 not fully ready** when the token was minted — the join port (25000)
  or API (16443) was not up yet. Re-run `proxkey k8s destroy --name <c>` and
  `create` again; proxkey waits for readiness, but a very slow node can still
  race.
- **DHCP handed node 1 an address the follower cannot reach.** proxkey rewrites
  the join string to the IP it discovered for node 1; confirm the nodes share a
  subnet and can ping each other.
- **Version skew** between nodes — all nodes install the same snap channel, so
  this only happens if a template was pre-seeded with a different microk8s. Use a
  clean Ubuntu template.

## `kubectl` fails after a cluster node IP changed

microk8s bakes each node's IP into the API-server certificate's SANs **at install
time**. proxkey uses DHCP and treats the first lease as stable, so if a node's
DHCP lease later changes, the merged kubeconfig points at the old IP and TLS
verification fails (`x509: certificate is valid for <old-ip>, not <new-ip>`).

Prevent it by giving the cluster VMs **DHCP reservations** so their addresses
never move — or build the cluster with [`--net`](#stable-addressing---net), which
sidesteps the problem entirely by binding the cluster to addresses that do not
change.

If an IP already changed, refresh the certificate SANs on the affected node, then
re-merge locally:

```bash
# On the node, add the new IP to the CSR template and regenerate certs:
sudo sed -i '/#MOREIPS/a IP.100 = <new-ip>' \
  /var/snap/microk8s/current/certs/csr.conf.template
sudo microk8s refresh-certs --cert server.crt      # (or: /var/snap/.../certs)
# Then locally:
proxkey k8s config --name <cluster>
```

`csr.conf.template` carries a `#MOREIPS` marker microk8s expands into extra
`IP.N`/`DNS.N` SAN lines; add one per address the node should answer on and
regenerate. See the microk8s
[certificate docs](https://microk8s.io/docs/command-reference) for the exact
`refresh-certs` invocation on your release.

## Stable addressing (`--net`)

See [cli: net](cli.md#net) for what each mode does and how to choose. The
failures below are the ones worth naming.

### `--net static`: the range filled up

Every address in the block is assigned to a guest proxkey can see. Check with:

```bash
proxkey net show
```

Then widen the range (`proxkey net static setup --range A-B`) or destroy guests
you no longer need.

**If the range looks empty but addresses collide anyway**, the range overlaps
your DHCP pool. proxkey finds addresses in use by reading guests' cloud-init
configuration and **cannot see a DHCP lease**. Move the range outside the pool.

### `--net static`: the VM never answers on ssh

In static mode there is no address to discover, so this is a boot or
connectivity problem rather than a missing lease. The usual causes are a wrong
`--gateway`, a wrong `--cidr` prefix length, or an address that is already in use
by something proxkey could not see (see above). Open the VM's console in the
Proxmox UI and check `ip -4 addr` and `ip route`.

### `--net tailscale`: `no tailnet auth key is stored`

The key lives in the macOS Keychain, not `config.json`. Store it with
`proxkey net tailscale setup`, or set `PROXKEY_TAILSCALE_AUTHKEY`.

### `--net tailscale`: nodes disappear from the tailnet after a reboot

You used an **ephemeral** auth key. Ephemeral nodes are removed 30–60 minutes
after they go offline, which is exactly what a rebooting cluster node does — and
the node loses its address, which the cluster has recorded permanently. Make a
**reusable, pre-authorized, tagged** key instead and rebuild the cluster.

### `--net tailscale`: enrolment fails on a brand-new Ubuntu release

Tailscale publishes one apt repository per release codename. proxkey checks
whether the guest's codename has one and falls back to the most recent LTS if
not, so this should be rare — but if the fallback also fails, install Tailscale
in the template by hand.

### `--net tailscale`: cluster DNS or pod-to-pod networking broke

Check whether `accept_routes` is on and some node on your tailnet advertises a
subnet covering the pod CIDR (`10.1.0.0/16`) or service CIDR
(`10.152.183.0/24`):

```bash
tailscale status --json | jq '.Peer[] | select(.PrimaryRoutes) | {name:.HostName, routes:.PrimaryRoutes}'
```

Turn `accept_routes` off unless you specifically need it.

### Nebula-specific failures

#### `--net nebula needs a nebula section ... and there is none`

proxkey joins an overlay you already run; it will not create one. Run
`proxkey net nebula setup` (it prompts for each value) or pass the flags directly.
An interactive `k8s create --net nebula` offers to do this for you.

#### `nebula-cert was not found in PATH or in <ca dir>`

proxkey reads the certificate inventory and signs node certificates by shelling
out to `nebula-cert`. Install it from the
[Nebula releases](https://github.com/slackhq/nebula/releases), or drop the binary
in the CA directory.

#### `the overlay allocation range ... has no free address left`

Every address in your configured block is held by a certificate in the CA
directory. Check with:

```bash
proxkey net show             # prints free / total for the range
```

Then either widen the range (`proxkey net nebula setup --range A-B`) or delete
`<name>.crt` / `<name>.key` pairs for hosts you have retired. **The CA directory
is the allocation ledger** — a certificate you leave behind keeps its address
reserved forever, which is usually what you want and occasionally not.

#### `... came up on the overlay at X but could not reach the lighthouse at Y`

The node installed and started Nebula but no traffic crossed the tunnel. proxkey
fails here deliberately rather than building a cluster on an unreachable address.
On the node:

```bash
sudo systemctl status nebula
sudo journalctl -u nebula -n 50
ip -4 addr show nebula1
```

proxkey prints all three of those for you when the probe gives up, so start by
reading the failure itself rather than logging in.

**Read the log before anything else — it separates the two causes.** An address
that never appeared on `nebula1` means Nebula did not start. An address that
appeared but cannot reach the lighthouse means the *handshake* never completed,
and that looks like this:

```
Handshake message sent  handshake="map[stage:1 ...]"  vpnAddrs="[10.42.0.50]"
Handshake message sent  handshake="map[stage:1 ...]"  vpnAddrs="[10.42.0.50]"   ← repeating
Tunnel status  tunnelCheck="map[method:active state:dead]"
```

Stage 1 repeating every second with no stage 2, ending in `state:dead`, means the
lighthouse's replies are not getting back. Usual causes, in order:

1. **Two or more nodes bound the same UDP port behind one NAT.** They share a
   single translation mapping at the gateway and evict each other, so each node's
   reply is delivered to a sibling. On the lighthouse this shows as handshakes
   from one public IP with a churn of source ports, and *no* tunnel ever going
   live. proxkey builds nodes with `listen.port: 0` precisely to avoid this — if
   `/etc/nebula/config.yml` on the nodes shows a shared fixed port, either
   `nebula.listen_port` is pinned in `config.json` (unset it; see
   [net nebula setup](cli.md#net-nebula-setup)) or the nodes predate this default
   and should be re-created. A single host on a fixed port works fine, which is
   why this only ever appears on multi-node builds.
2. **The node cannot reach the lighthouse's underlay address** (`lighthouse_host`)
   on UDP — check egress filtering. If so the lighthouse log shows nothing at all
   from that node.
3. **The lighthouse's own firewall does not admit the `k8s` group** proxkey
   stamps into node certificates. Its `firewall.inbound` needs a rule matching
   that group (or `host: any`).

#### `<node> cannot reach <seed> at its overlay address`

Both nodes are on the overlay but cannot talk to each other. Nebula has to
hole-punch (or find them on the same LAN) before node-to-node traffic flows.
Check that both nodes reached the lighthouse — it is what introduces peers to one
another — and that UDP is not blocked between them. Nodes bind ephemeral ports,
so filter on the lighthouse's port (`lighthouse_host`) for egress, not on a fixed
node port.

### `these nodes registered on a non-overlay address`

The cluster is up but one or more nodes recorded a DHCP address, so it is **not**
protected from a lease change. Confirm with:

```bash
kubectl --context proxkey-<name> get nodes -o wide
```

**Destroy and re-create the cluster.** This is not laziness: microk8s records a
node's address at join time in dqlite's peer list, and the rebind that would fix
it only ever happens on the *first* join of a fresh cluster. Patching it
afterwards means hand-editing a replicated datastore.

The usual cause is a node that was not on the overlay when it joined. Check the
create output for an enrolment warning.

### Pods can connect but large transfers hang

An MTU mismatch. Pod packets must fit inside the overlay after Calico's VXLAN
header: Nebula 1300 − 50 = **1250**; Tailscale 1280 − 50 = **1230**. Check it:

```bash
kubectl --context proxkey-<name> -n kube-system get configmap calico-config \
  -o jsonpath='{.data.veth_mtu}'      # expect 1250 (nebula) or 1230 (tailscale)
```

If it reads `0`, Calico is auto-detecting — and it will get this wrong, because
its default interface pattern matches neither a `nebula1` nor a `tailscale0` tun, so it measures the
1500-byte DHCP NIC. Fix it:

```bash
kubectl --context proxkey-<name> -n kube-system patch configmap/calico-config \
  --type merge -p '{"data":{"veth_mtu":"1250"}}'
kubectl --context proxkey-<name> -n kube-system rollout restart daemonset calico-node
```

The new MTU applies to **new** workloads only — restart your pods.

### kubectl works but points at a DHCP address

Expected when this workstation is not itself on the overlay: proxkey checks
whether it can reach the seed's overlay address on 16443 and falls back with a
warning. Put this machine on the overlay, then:

```bash
proxkey k8s config --name <cluster>
```

## `k8s config` says kubectl not found

The kubeconfig merge shells out to `kubectl config` so it never hand-parses YAML
and never clobbers unrelated contexts. Install `kubectl` and put it on your
`PATH`, then re-run `proxkey k8s config --name <cluster>`. Without kubectl the
command prints the raw kubeconfig; you can merge it yourself with
`KUBECONFIG=~/.kube/config:/path/to/that kubectl config view --flatten`.

## `ssh <name>` prompts for a password

Check the block exists and points where you expect:

```bash
grep -A5 "proxkey:begin" ~/.ssh/config.d/proxkey.conf
```

Then confirm `~/.ssh/config` actually includes it:

```bash
head -5 ~/.ssh/config     # expect: Include config.d/proxkey.conf
```

The `Include` must appear **before** any `Host *` block that sets conflicting
options — ssh takes the first value it sees for each keyword. `proxkey setup`
places it at the top for this reason.

Then verify the agent:

```bash
ssh -v <name> 2>&1 | grep -i "identity agent\|offering"
```

## Extension errors that are not proxkey

The Proxmox page console aggregates errors from every installed extension.
Minified frames (`background.js:1:49254`), `FrameDoesNotExistError`, and
`DelayedMessageSender` come from other extensions — commonly password managers
failing to inject into Proxmox's iframes. proxkey's files are unminified.

Use `chrome://extensions` → proxkey card → **service worker** for its real logs.

## Wizard toggle does not appear

In order of likelihood:

1. The tab was not reloaded after granting site permission.
2. The site was never granted — open the popup and use **Enable on this site**.
3. A non-English Proxmox locale; see
   [extension.md](extension.md#known-limitations).

## Popup cannot reach the native host

The manifest is missing or names the wrong extension ID.

```bash
cat ~/Library/Application\ Support/Google/Chrome/NativeMessagingHosts/com.raven.proxkey.json
```

`allowed_origins` must contain the current extension ID, and `path` must be an
absolute path to an executable binary. Rerun `./scripts/install.sh <EXTENSION_ID>`
and reload the extension.

## Starting over

```bash
rm ~/.config/proxkey/config.json
rm ~/.ssh/config.d/proxkey.conf
security delete-generic-password -s proxkey -a <endpoint-name>
proxkey setup
```

Remove the `Include config.d/proxkey.conf` line from `~/.ssh/config` by hand if
you want a full teardown.
