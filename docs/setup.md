# Setup

Five steps. Steps 4 and 5 are optional depending on what you need.

## 1. Secretive

```bash
brew install --cask secretive
```

Open Secretive and **create a key**. Secure Enclave keys are ECDSA P-256 — that
is expected, not a downgrade. Give it a recognisable name (`Proxmox` works).

Decide the authentication policy per key. Requiring Touch ID on every use is the
point of the exercise; a short unlock window is a reasonable compromise if you
open dozens of sessions an hour.

Verify the agent can see it:

```bash
SSH_AUTH_SOCK=~/Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh \
  ssh-add -L
```

One key line means you are ready. `The agent has no identities.` means the key
was not created.

## 2. Create a Proxmox API token

Get the exact commands, scoped to only what proxkey uses:

```bash
proxkey token
```

Run what it prints on any Proxmox node, as root. It creates a dedicated
passwordless user, two narrow roles, and a token — and it grants the ACL to
**both the user and the token**, which is the step everyone misses.

> **The silent failure.** With privilege separation on (the default), a token's
> effective rights are the intersection of its own ACL and its user's. Grant only
> one side and the token authenticates fine but sees nothing — and Proxmox
> reports this as an *empty list*, not a permission error. `proxkey list` then
> prints "No VMs or containers found" on a cluster full of guests. See
> [troubleshooting.md](troubleshooting.md#proxkey-list-shows-nothing).

For the full explanation of every privilege, why it is needed, how to scope the
token to a single pool, and how to rotate or revoke it, read
**[token.md](token.md)**.

Copy the token secret now — Proxmox shows it exactly once.

> Avoid a `root@pam` token. It can delete every VM in the cluster; proxkey needs
> nothing close to that. The one exception is Proxmox VE 7.x, where the
> guest-agent endpoints are root-only — see [token.md](token.md#a-note-on-vmguestagent).

## 3. Install and configure proxkey

```bash
./scripts/install.sh
proxkey setup
```

Building requires the Xcode command line tools (`xcode-select --install`),
because the Keychain integration calls Security.framework directly rather than
shelling out to `/usr/bin/security`.

`setup` asks for an endpoint name and API URL, then checks the server's TLS
certificate before asking for anything secret.

### Trusting the certificate

A default Proxmox install presents a self-signed certificate, which no system
trust store accepts. Rather than disabling verification, `setup` shows you the
certificate and offers to pin it:

```
  ! The system trust store does not accept this certificate:
      x509: certificate signed by unknown authority
    It is self-signed, which is what a default Proxmox install ships.

    Subject:  CN=pve1.local
    Issuer:   CN=Proxmox Virtual Environment
    Valid:    2026-03-14 to 2027-03-14
    SHA-256:  A4:1F:9C:22:8E:...:07:B3

    Verify this matches the server before pinning. On the Proxmox node:
        openssl x509 -noout -sha256 -fingerprint -in /etc/pve/local/pve-ssl.pem

  Pin this certificate? [Y/n]:
```

**Actually run that `openssl` command and compare the fingerprints.** That
comparison is the entire security value of pinning — it is what proves you are
talking to your server and not to something in between. Afterwards, any
certificate that does not match is refused.

This matters because the API token is sent in a plain `Authorization` header on
every request. An unverified connection hands that token to anyone on the
network path.

If your Proxmox has a certificate from a real CA (Let's Encrypt, an internal PKI),
`setup` detects it and no pin is needed.

Answering "no" to pinning offers to disable verification instead. That is an
escape hatch, not a recommendation — `proxkey doctor` will keep warning about it.
To pin later, or after a certificate renewal:

```bash
proxkey trust <endpoint>
```

### What setup writes

- `~/.config/proxkey/config.json` (mode 0600) — everything except the secret,
  including the pinned certificate fingerprint
- The token secret into the login Keychain, service `proxkey`, account = endpoint
  name. macOS may prompt to allow access; that prompt is the Keychain ACL doing
  its job, and it recurs after a rebuild because the binary's identity changed.
- `Include config.d/proxkey.conf` at the top of `~/.ssh/config`
- `~/.ssh/config.d/` (mode 0700)

Confirm it works:

```bash
proxkey doctor   # TLS mode + per-privilege check for every endpoint
proxkey list
```

## 4. Bootstrap the Proxmox nodes

**Required only for keying running LXC containers.** Proxmox has no
container-exec API, so proxkey SSHes to the *hosting node* and runs `pct exec`.
That means your key must already be on each node.

Do it for every node in the cluster — proxkey keys a container by talking to the
node that container is actually on, so a missing key on one node breaks exactly
the containers living there.

```bash
export SSH_AUTH_SOCK=~/Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh
for ip in <node1-ip> <node2-ip> <node3-ip>; do
  ssh-copy-id -o PubkeyAuthentication=no root@$ip
done
```

### Host keys

proxkey will not connect to a node whose host key it does not recognise. Node
addresses come from the Proxmox API, so silently accepting a new host key would
let a bad API response redirect the connection somewhere unexpected.

`ssh-copy-id` above prompts you to accept each host key, which records it in
`~/.ssh/known_hosts` and is enough. To verify a fingerprint deliberately, print
it on the node's console:

```bash
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

and compare before accepting. If you would rather accept unknown host keys
automatically, set it per endpoint in `~/.config/proxkey/config.json`:

```json
{ "name": "home", "trust_new_hosts": true }
```

That restores trust-on-first-use, which is weaker but sometimes the pragmatic
choice on a network you control.

Find the node addresses under **Datacenter → Cluster**, or:

```bash
pvecm status
```

Verify each one:

```bash
ssh root@<node-ip> hostname
```

Skip this step entirely if you only work with QEMU VMs.

## 5. Chrome extension

Optional. See [extension.md](extension.md).

## Disaster recovery

Secure Enclave keys cannot be exported or backed up. When you replace the Mac,
create a new key in Secretive and run:

```bash
proxkey rekey-all
```

That re-pushes the current public key to every guest with a block in
`~/.ssh/config.d/proxkey.conf`. Nodes bootstrapped in step 4 need
`ssh-copy-id` again, since the old key is what authorised you to them.
