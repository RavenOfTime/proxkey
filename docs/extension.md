# Chrome extension

A front-end over the `proxkey` binary. Two surfaces: a popup that lists, keys and
creates guests, and a toggle injected into the Proxmox create wizard that keys a
box the moment it finishes building.

Install the CLI first — the extension is useless without it.

## Install

1. `chrome://extensions` → enable **Developer mode** → **Load unpacked** →
   select the `extension/` directory.
2. Copy the 32-character extension ID from the card.
3. Register the native host with that ID:

   ```bash
   ./scripts/install.sh <EXTENSION_ID>
   ```

   This writes `com.raven.proxkey.json` into Chrome's `NativeMessagingHosts`
   directory with the extension allow-listed. It is re-runnable — rerun it if
   the ID changes.
4. Click **↻** on the extension card.

Open the popup. If the endpoint dropdown fills in, the handshake works.

## Using the popup

Pick an endpoint, and you get every guest with its type, status, and whether it
already has an ssh config block. Each row ends in a **⋮** button that expands an
inline action panel below it — one action column, so the table never clips no
matter how long a guest name is. The panel holds **Keyify** (which provisions the
key and shows the `ssh <alias>` command; it becomes **Re-key** once a key is
installed) and **Revoke** (which undoes it), plus the lifecycle quick-actions
below.

Keying takes 10–60s. The button shows a spinner throughout — this is normal, not
a hang.

## Guest lifecycle quick-actions

The **⋮** panel also carries power and teardown actions for both VMs (qemu) and
containers (lxc). They are offered only when they make sense for the row's
current status:

- **Start** — shown only when the guest is stopped.
- **Restart** — a guest-OS reboot (`reboot`); shown only when the guest is
  running.
- **Shutdown** — a graceful shutdown (`shutdown`, asks the guest OS to halt, not
  a hard power-off); shown only when the guest is running.
- **Delete** — destroys the guest. Always shown, and set apart in red.

Start, restart, and shutdown run in place: the button spins, and when the
underlying Proxmox task finishes the guest list refreshes so the status dot
reflects the new state. Only one row's panel is open at a time.

### Delete is a two-step, typed confirmation

Delete is irreversible, so it is gated the same way a cluster destroy is. Clicking
**Delete** swaps the panel for a warning and a text box; the **Delete** button
stays disabled until you type the guest's exact name. On confirm the extension
stops the guest if it is running, destroys it and its disks (a purge, so no
orphaned volumes are left behind), and removes the guest's proxkey ssh config
block. The native host enforces the same gate independently — it refuses any
delete whose confirmation does not echo the guest's real name, and it refuses a
delete outright while a VM spawn or cluster create/destroy is still running — so a
stray or replayed request cannot delete a guest.

## Creating a VM

The **＋** button in the header opens a **Create VM** form. Pick a node (the
dropdown is filled live from the endpoint's cluster), give the VM a name, and
optionally adjust the Ubuntu release (26.04 / 24.04 / 22.04, default 26.04) and
the cores / memory / disk. **Create VM** builds a cloud-init Ubuntu Server VM the
same way `proxkey spawn` does — including injecting your Secretive key at
creation, so the box is SSH-ready on first boot with **no separate keyify step.**

The name must be a DNS label (letters, digits and internal hyphens, 1–63 chars);
the field turns red and the host rejects anything else.

While it builds, the panel shows live progress (preparing the template, cloning,
configuring, starting, waiting for an IP). When it finishes you get the VM ID,
its IP, and a click-to-copy `ssh` line; a Chrome notification carries the same
information whether or not the popup is still open.

### It takes a while — and that is handled

A spawn runs for **minutes**, well past the timeout of a normal request. The
**first** spawn of a given Ubuntu release is the slowest: the node downloads the
cloud image and builds a reusable template before the VM is cloned. Later spawns
of the same release skip straight to the clone.

Because of that duration the create flow does **not** block on a single
request/response. The popup sends one `spawn` command; the native host
acknowledges immediately and then streams `spawn-progress`, and finally
`spawn-done` or `spawn-error`, as **unsolicited event frames** — the exact
mechanism the armed-watch feature already uses. The background service worker
persists the in-flight state in `chrome.storage.session` and keeps the native
port open for the duration (as it does for an armed watch), so:

- **You can close the popup.** The build keeps running host-side. Reopen it and
  the progress (or the finished result) is still there.
- On completion you get a Chrome notification regardless of whether the popup is
  open.

**Limitation.** If Chrome force-terminates the service worker mid-spawn (rare —
the open native port normally prevents it), the running build still completes on
the node and writes its ssh-config block, but the popup can no longer receive the
final event, so it may keep showing "Creating VM…". The VM itself is fine; refresh
the box list to see it, or use `proxkey keyify <vmid>` if the IP was not captured.

## Creating a Kubernetes cluster

The **☸** button in the header opens a **Create Kubernetes cluster** panel. It
builds a microk8s cluster the same way `proxkey k8s create` does: it spawns *N*
Ubuntu VMs named `<name>-1..N`, installs microk8s on each, joins nodes 2..N to
node 1, enables the addons, and merges the cluster's kubeconfig into your local
`~/.kube/config` under a `proxkey-<name>` context.

Pick a node, give the cluster a name, and adjust the node count (default 3, which
gives an HA control plane), Ubuntu release, and the per-node cores / memory /
disk (memory defaults to 4096 MB — microk8s wants headroom). The **Addons** field
defaults to `dns,hostpath-storage`; whatever you type is layered on top of the
built-in defaults.

The **cluster name** is stricter than a VM name — lowercase letters, digits and
hyphens, starting with a letter or digit — because it becomes a VM-name prefix, an
ssh alias, and a kube context name. The field turns red and the host rejects
anything else.

### It is a long run — and it is handled the same way as a spawn

A three-node create takes roughly **8–10 minutes**: three spawns, a snap install
and readiness wait per node, the joins, the addons, and the kubeconfig merge. Like
Create VM, the flow does **not** block on a single request. The popup sends one
`k8sCreate` command; the host acknowledges immediately and then streams
per-node, per-stage milestones as `k8s-progress` events (which VM, and whether it
is spawning, installing, or joining), finishing with `k8s-done` or `k8s-error`.
The background service worker persists the in-flight state in
`chrome.storage.session` and pins the native port open for the duration, so **you
can close the popup and reopen it** and still see live progress, and you get a
Chrome notification on completion whether or not it is open.

Only **one** long-running operation runs at a time. A VM spawn and a cluster
create/destroy share a single slot host-side (two template bootstraps racing on
the same node is asking for trouble), so starting one while another is in flight
is rejected with a clear message rather than started.

### The kubeconfig merge needs kubectl on the host's PATH

The merge shells out to **`kubectl`**, and it must be on the **`PATH` of the
`proxkey` host binary's process** — which is the environment Chrome launches the
native host in, not your interactive shell. If `kubectl` is missing there, the
**cluster still comes up**; only the local merge is skipped. The success view
shows that case distinctly — the cluster is usable, and it gives you the exact
repair command to run in a terminal once `kubectl` is reachable:

```bash
proxkey k8s config --name <cluster>
```

On a clean success the view lists each node's name, IP, and role, plus a
click-to-copy `kubectl --context proxkey-<name> get nodes` line.

### Clusters list and destroy

Below the form is a **Clusters** list — every proxkey-provisioned cluster the
endpoint can see (derived from the `<name>-N` naming convention), with its node
count and whether a local kube context exists. Each has a **Destroy** button.

Destroy is irreversible, so it is gated twice: the row expands to a confirmation
that requires you to **type the exact cluster name** before the button enables,
and the host independently refuses a destroy whose request does not echo that
name. A confirmed destroy stops and deletes every `<name>-N` VM, removes the ssh
config blocks, and deletes the local kube context — streaming progress and firing
a notification exactly like a create.

## Addressing (`--net` in the popup)

Both create forms carry an **Addressing** selector, which is the popup's
equivalent of the CLI's [`--net`](cli.md#net) flag:

| Option | What it does |
|---|---|
| **DHCP lease (default)** | Unchanged behaviour: take a lease and treat it as stable. |
| **Static LAN address** | A fixed LAN address assigned through cloud-init before the guest boots. Also skips the IP-discovery wait entirely. |
| **Nebula overlay address** | A second, permanent address on your Nebula overlay. |
| **Tailnet address** | A second, permanent address on your tailnet. |

A mode with no configuration is **still listed, but disabled**, with a note
naming the exact command to run:

> Not configured — run `proxkey net nebula setup`

That is deliberate. Configuring a mode is an interactive flow (it prompts for a
lighthouse address, a CA directory, an auth key that must not be echoed), and
there is nobody on the other end of a native-messaging pipe to answer a prompt —
so the extension never attempts setup. It tells you what to run, once, in a
terminal; after that the mode is available in the popup forever.

The host enforces this independently of the popup. A request naming a mode it
does not know is rejected against a fixed allowlist, and a request naming a mode
with no configuration is rejected with that same actionable message — the popup's
disabled option is a convenience, not the security boundary.

**No `--ip` override in the popup.** Static mode auto-allocates only. The CLI has
`proxkey spawn --ip <addr>` for the case where you must pin a specific address;
the form stays simple.

### Where addresses are shown

- **Guest actions panel** — a guest whose name matches a certificate in your
  Nebula CA directory gets an `overlay 10.42.0.x` badge. This is read from
  the CA directory, not from the guest, so it costs nothing and works even when
  the guest is off.
- **Cluster result** — each node line shows `<overlay> (overlay) · <lease>`. Both
  are true and they mean different things: the lease is how proxkey reaches the
  guest today, the overlay address is what the cluster is built on and will not
  change.
- **VM result** — the spawn summary appends `overlay <addr>` when one was
  assigned.

Tailnet addresses are **not** shown in the guest list: unlike Nebula there is no
local ledger to read, and learning one would mean contacting the guest. The
address is reported in the create result, where it is already known.

### Per-node progress during a cluster build

Nodes are provisioned in parallel, so progress arrives interleaved and prefixed
by the host (`[lab-2] installing microk8s…`). The popup parses that prefix and
keeps **one line per node**, sorted by name, under the build-wide headline:

```
Creating cluster…
provisioning 3 nodes, up to 4 at a time...
  lab-1   waiting for the VM to obtain an IP address …
  lab-2   cloning the template to vmid 105
  lab-3   on the overlay at 10.42.0.52
```

Without this the single status line would flicker between nodes and show only
whichever message arrived last. The block is cleared when the run finishes, so a
result or an error is never shown under stale chatter.

## Wizard integration

Injects a **⚡ Keyify after create** checkbox into the Proxmox create wizard.
Tick it, click Finish, and the new guest is keyed automatically, with a Chrome
notification carrying the `ssh` command.

Enabling it on a site:

1. Open your Proxmox UI.
2. Open the proxkey popup — it offers **Enable on this site**.
3. Accept Chrome's permission prompt.
4. **Reload the Proxmox tab.** Content scripts only apply to page loads that
   happen after registration, so the toggle will not appear until you do.

Behind the scenes this arms `watch` on the matching endpoint, so the mechanism
is the cluster task log rather than scraping the form for what you typed.

### What the armed watch will and will not touch

The content script reads one field from the wizard — the **VM ID** — and passes
it to the native host, which then keys *only* that guest. Anything else created
while the watch is armed is reported as skipped and left alone.

If the VM ID cannot be read (an unusual Proxmox theme, a locale change), the
watch falls back to "the next guest created here", still bounded to **one** guest
and **15 minutes**. That fallback is the reason for the bound: without it, a VM
created by a colleague in the same window would get your key.

You will get a Chrome notification either way — on success with the `ssh`
command, or when the watch expires without finding its target.

### Trust boundary

The content script runs inside the Proxmox web UI, which the extension does not
control, so the background service worker treats it as untrusted: it accepts
exactly one message type from a content script (`wizard-armed`) and rejects
everything else, including all native-host commands. The endpoint is derived from
the tab's own origin, never from the message.

## Manual test checklist (addressing)

There is no JavaScript test harness in this repo, so the popup side is verified
by hand. The host side is covered by Go tests
(`internal/native/host_test.go`, `internal/app/netmode_test.go`).

1. **No modes configured.** Open both create forms. The selector lists all four
   options; `static`, `nebula` and `tailscale` are disabled and each shows its
   `proxkey net <mode> setup` hint when selected. Only DHCP submits.
2. **One mode configured.** Run `proxkey net static setup`, reopen the popup
   (netInfo is cached per popup session), and confirm `static` is now selectable
   with a descriptive hint instead of the setup command.
3. **Selection persists.** Pick a mode, switch panels (VM ↔ cluster), come back;
   the selection survives a repaint and falls back to DHCP if the mode became
   unavailable.
4. **Submission carries it.** With the service worker console open, submit a
   create and confirm the outgoing frame includes `"net": "<mode>"`, and the
   acknowledgement echoes it.
5. **Host rejects a bad value.** In the service worker console:
   `chrome.runtime.sendMessage({type:'rpc', cmd:'spawn', params:{endpoint:'…', name:'x', node:'…', net:'wireguard'}})`
   must come back with an error naming the valid modes.
6. **Overlay badge.** With a Nebula CA directory holding a certificate whose name
   matches a guest, expand that guest's row and confirm the `overlay <addr>`
   badge. A guest with no matching certificate shows no badge.
7. **Per-node progress.** During a cluster create, confirm one line per node that
   updates in place, and that the block disappears when the run ends.

## Known limitations

**Wizard strings are English-only.** Detection keys off window titles
`Create: Virtual Machine` / `Create: CT` and the button label `Finish`. A
different Proxmox locale silently hides the toggle. Both constants sit at the
top of `content.js` if you need to change them.

**HTTPS only.** Site permissions are `https://*/*`, so a plain-HTTP Proxmox
cannot be granted. Proxmox defaults to HTTPS on 8006, so this rarely matters.

That broad pattern is a ceiling, not a grant. Permission is requested for one
specific origin at a time from a click in the popup, and the service worker
refuses to register the content script on any origin that is not already an
endpoint in your `config.json`. Proxmox lives on arbitrary private hostnames,
which is why the manifest cannot enumerate them in advance.

**Endpoints must be configured first.** Arming a Proxmox UI the CLI does not
know about does nothing — there is no endpoint to map the tab to. Run
`proxkey setup` for that cluster first.

**Aliases appear after keying.** The box list carries a keyified flag but not
the alias, so the `ssh <alias>` hint shows only for boxes keyed in the current
popup session.

## Debugging

The Proxmox page console shows errors from **every** installed extension, which
makes it a poor place to diagnose this one. Minified stack frames like
`background.js:1:49254` are not proxkey — its files are unminified.

For proxkey's own logs: `chrome://extensions` → the proxkey card → click
**service worker**. That opens DevTools scoped to this extension alone.

If the popup reports it cannot reach the native host, the manifest is missing or
has the wrong extension ID — rerun `./scripts/install.sh <EXTENSION_ID>` and
reload the extension.

## Service worker behaviour

MV3 service workers sleep. An open native-messaging port keeps the worker alive,
which also keeps the `proxkey` process resident, so the port is released ~10s
after the last request when nothing is being watched. Watch state lives in
`chrome.storage.session` and is re-established with backoff when the worker
wakes. This is why the binary starts and exits repeatedly during normal use —
expected, not a crash loop.
