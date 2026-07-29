# The Proxmox API token

proxkey talks to Proxmox with an API token. This document explains what that
token is, what proxkey needs it to be able to do, why each privilege is on the
list, and how to create one that can do nothing else.

If you want the commands and not the reasoning, run:

```bash
proxkey token
```

That prints the same recipe described here, filled in with your chosen user and
token names. `proxkey token --explain` prints just the privilege table.

## What an API token actually is

A Proxmox API token is a credential attached to a user, of the form:

```
user@realm!tokenname
```

The full credential is that ID plus a secret UUID, sent on every request as a
header:

```
Authorization: PVEAPIToken=user@realm!tokenname=<secret>
```

Three properties make tokens the right choice over a password:

- **They are independently revocable.** Removing a token does not disturb the
  user or any other token. If a laptop is lost, you revoke one credential.
- **They can be weaker than their owner.** With privilege separation on, a token
  gets its own ACL and its effective rights are the *intersection* of its own and
  the user's. A token owned by an administrator can still be read-only.
- **They never expire into a password reset.** They can carry an explicit expiry
  and simply stop working.

The secret is displayed exactly once, at creation. Proxmox stores only a hash.
If you lose it, you delete the token and make another.

### Where the secret ends up

proxkey stores it in the macOS login Keychain — service `proxkey`, account =
your endpoint name — via the Security framework. It is never written to
`config.json`, never passed as a command-line argument, and never logged. See
[SECURITY.md](../SECURITY.md) for what that does and does not protect.

## Privilege separation: the silent failure

When you create a token, Proxmox offers a **Privilege Separation** checkbox
(`--privsep 1`, the default). It is worth understanding before you tick past it.

With privilege separation **on**, the token begins with *no permissions at all*,
no matter what its owning user can do. Its effective permissions are:

```
effective = permissions(user) ∩ permissions(token)
```

Both sides must grant a privilege for the token to have it. Granting only the
user, or only the token, yields nothing.

This fails in the most confusing way available: Proxmox does not return a
permission error for list endpoints. It returns an **empty list**. So a token
missing its ACL produces:

```console
$ proxkey list
No VMs or containers found
```

…on a cluster full of running guests, with no error anywhere. If you see that,
this is almost certainly why. `proxkey doctor` calls it out explicitly.

With privilege separation **off** (`--privsep 0`), the token simply inherits the
user's permissions. Simpler, and acceptable if the user itself is tightly scoped
— but then the user's ACL is the only thing bounding the token.

## What proxkey needs, and why

Every privilege below maps to a specific API call proxkey makes. Nothing here is
speculative or "probably needed"; each line was taken from the permission
declarations in the Proxmox source.

| Privilege | Path | API call | Why |
|---|---|---|---|
| `Sys.Audit` | `/` | `GET /cluster/tasks` | Spot newly created guests, for the create-wizard auto-keyify |
| `Sys.Audit` | `/` | `GET /cluster/config/nodes` | Find which node a container is on, and its address |
| `VM.Audit` | `/vms` | `GET /cluster/resources`<br>`GET /nodes/{n}/lxc/{id}/interfaces` | List guests; read a container's IP |
| `VM.Config.Cloudinit` | `/vms` | `PUT /nodes/{n}/qemu/{id}/config` | Set the cloud-init `sshkeys` field on stopped VMs and templates |
| `VM.Config.Options` | `/vms` | `PUT /nodes/{n}/lxc/{id}/config` | Set `ssh-public-keys` on stopped containers |
| `VM.GuestAgent.Audit` | `/vms` | `GET .../agent/network-get-interfaces` | Discover a running VM's IP address |
| `VM.GuestAgent.FileRead` | `/vms` | `GET .../agent/file-read` | Read `authorized_keys` so re-running is idempotent |
| `VM.GuestAgent.FileWrite` | `/vms` | `POST .../agent/file-write` | Append your key to a running VM's `authorized_keys` |

### Deliberately excluded: `VM.GuestAgent.Unrestricted`

`agent/exec` is the only guest-agent endpoint with no narrower privilege — it
requires `VM.GuestAgent.Unrestricted`, which permits running **arbitrary
commands inside any guest**. That is root in the guest, in practice.

proxkey uses it for exactly one thing: `mkdir -p /root/.ssh` on guests where that
directory does not exist. If the token lacks the privilege, that call returns 403,
proxkey ignores it, and the key is still written as long as `/root/.ssh` is
already there — which it is on essentially every distribution image.

Leaving it out is the recommended default. Add it with `proxkey token
--unrestricted` if you routinely provision guests with no `/root/.ssh`.

### A note on `VM.GuestAgent.*`

These privileges arrived in **Proxmox VE 8.0**. On 7.x, the guest-agent
endpoints required `root@pam`, and there is no way to grant a non-root token
access to them. On 7.x you therefore have two options: use a `root@pam` token
(and accept that it can do anything), or restrict proxkey to stopped VMs and
containers, which use the cloud-init and config paths instead.

### What is *not* on the list

Worth noting for reassurance:

- No `VM.Allocate` — proxkey cannot create or destroy guests.
- No `VM.PowerMgmt` — it cannot start, stop, or reboot anything.
- No `VM.Config.Disk`, `VM.Config.Network`, `VM.Snapshot` — it cannot touch
  storage, networking, or snapshots.
- No `Sys.Modify`, `Datastore.*`, `Permissions.Modify` — it cannot alter the
  cluster, storage, or anyone's access.

A stolen proxkey token lets an attacker enumerate your guests and write SSH keys
into them. That is serious — it is not, however, cluster-wide control.

## Creating the token

Run these on any Proxmox node, as root. `proxkey token` prints this with your own
names substituted.

```bash
# 1. Two roles: cluster-wide read, and guest provisioning.
pveum role add ProxkeyClusterRead --privs "Sys.Audit"
pveum role add ProxkeyProvision --privs "VM.Audit,VM.Config.Cloudinit,VM.Config.Options,VM.GuestAgent.Audit,VM.GuestAgent.FileRead,VM.GuestAgent.FileWrite"

# 2. A dedicated user with no password, so it cannot log in to the web UI.
pveum user add proxkey@pve --comment "proxkey SSH key provisioning"

# 3. Grant the user the roles.
pveum acl modify /    --users 'proxkey@pve' --roles ProxkeyClusterRead
pveum acl modify /vms --users 'proxkey@pve' --roles ProxkeyProvision

# 4. Create the token. The secret is printed once — copy it now.
pveum user token add proxkey@pve provision --privsep 1

# 5. Grant the TOKEN the same roles. Skipping this is the empty-list failure.
pveum acl modify /    --tokens 'proxkey@pve!provision' --roles ProxkeyClusterRead
pveum acl modify /vms --tokens 'proxkey@pve!provision' --roles ProxkeyProvision
```

Then on your Mac:

```bash
proxkey setup     # paste proxkey@pve!provision and the secret
proxkey doctor    # verifies each privilege actually works
```

`proxkey doctor` exercises the three cluster-level calls and tells you which
privilege is missing if any fail — including the empty-list case.

## Scoping it down further

`/vms` covers every guest on the cluster. To restrict proxkey to a subset, put
those guests in a pool and grant the provisioning role there instead:

```bash
pveum pool add lab
# add guests to the pool in the UI, or:
pveum pool modify lab --vms 101,102,103

pveum acl modify /pool/lab --users  'proxkey@pve'           --roles ProxkeyProvision
pveum acl modify /pool/lab --tokens 'proxkey@pve!provision' --roles ProxkeyProvision
```

Then remove the broad grant:

```bash
pveum acl delete /vms --tokens 'proxkey@pve!provision' --roles ProxkeyProvision
pveum acl delete /vms --users  'proxkey@pve'           --roles ProxkeyProvision
```

`proxkey token --scope /pool/lab` generates this form directly.

Proxmox has no privilege meaning "read the task log for one pool", so `Sys.Audit`
on `/` stays cluster-wide. It is read-only: it exposes the task log and the
cluster member list, nothing more.

## Expiry, rotation, revocation

Set an expiry at creation — the value is a Unix timestamp:

```bash
pveum user token add proxkey@pve provision --privsep 1 --expire $(date -d '+90 days' +%s)
```

Rotate:

```bash
pveum user token remove proxkey@pve provision
pveum user token add    proxkey@pve provision --privsep 1
pveum acl modify /    --tokens 'proxkey@pve!provision' --roles ProxkeyClusterRead
pveum acl modify /vms --tokens 'proxkey@pve!provision' --roles ProxkeyProvision
proxkey setup   # re-enter the new secret
```

Revoke:

```bash
pveum user token remove proxkey@pve provision
```

> Revoking the token stops proxkey from provisioning anything further. It does
> **not** remove keys already installed in guests. Run `proxkey revoke <name|vmid>`
> for each guest first, or `proxkey rekey-all` to see what is currently managed.

## Auditing what the token has

List a token's ACLs:

```bash
pveum acl list | grep provision
```

Inspect the roles themselves:

```bash
pveum role list
```

Token use appears in the Proxmox task log and in `/var/log/pveproxy/access.log`
on each node, attributed to the token ID — so `proxkey@pve!provision` is
distinguishable from a human logging in.

## Related

- [setup.md](setup.md) — full first-time install
- [troubleshooting.md](troubleshooting.md#proxkey-list-shows-nothing) — the empty-list symptom
- [../SECURITY.md](../SECURITY.md) — threat model and hardening checklist
