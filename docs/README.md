# proxkey documentation

Push your Secretive (Secure Enclave) SSH key onto Proxmox guests and get a
working `ssh <name>` alias, from the terminal or from the Proxmox web UI.

## Start here

| Document | Read it when |
|---|---|
| [setup.md](setup.md) | First install — Secretive, API token, TLS pinning, node bootstrap |
| [token.md](token.md) | Creating a least-privilege Proxmox API token, and why each privilege |
| [cli.md](cli.md) | Day-to-day command reference |
| [extension.md](extension.md) | Installing and using the Chrome extension |
| [architecture.md](architecture.md) | How the pieces fit; native-messaging protocol |
| [troubleshooting.md](troubleshooting.md) | Something is wrong |
| [../SECURITY.md](../SECURITY.md) | Threat model, hardening checklist, reporting a vulnerability |

## The one-paragraph version

Your SSH private key lives in your Mac's Secure Enclave, managed by
[Secretive](https://github.com/maxgoedjen/secretive). It is not a file and
cannot be copied off the machine — every use requires your presence. `proxkey`
takes the *public* half and installs it on Proxmox VMs and containers, using
whichever mechanism that guest supports (cloud-init, the QEMU guest agent, or
`pct exec` over SSH to the hosting node). It then writes an `ssh` config block
so the box is reachable by name. The Chrome extension is a thin front-end over
the same binary, so a box created in the Proxmox UI can be keyed with one click.

## Prerequisites

- macOS (Keychain and Secure Enclave are load-bearing)
- [Secretive](https://github.com/maxgoedjen/secretive) with at least one key
- Go 1.24+ and the Xcode command line tools (`xcode-select --install`) to build —
  the Keychain integration uses cgo
- Proxmox VE 8.0+ for keying **running** VMs (the `VM.GuestAgent.*` privileges
  arrived in 8.0; see [token.md](token.md#a-note-on-vmguestagent))
- Root SSH access to the Proxmox nodes themselves (only required for keying
  **running LXC containers** — see [setup.md](setup.md#4-bootstrap-the-proxmox-nodes))

## Security notes

- The private key never exists outside the Secure Enclave. There is no file to
  steal and no passphrase to leak.
- **There is no backup.** A lost or wiped Mac means a new key. That is a
  deliberate trade, and `proxkey rekey-all` exists to make recovery cheap.
- Proxmox API token secrets are stored in the login Keychain via the Security
  framework, never in `config.json` and never in a command line.
- The API connection is authenticated by certificate pinning, established during
  `proxkey setup` after you verify the fingerprint against the server.
- Use a scoped token, not `root@pam`. `proxkey token` generates one.

Full threat model, including what proxkey explicitly does *not* protect against:
[SECURITY.md](../SECURITY.md).
