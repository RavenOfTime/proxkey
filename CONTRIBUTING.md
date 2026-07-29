# Contributing to proxkey

## Building

proxkey is macOS-only and requires cgo, because the Keychain integration calls
Security.framework directly rather than shelling out to `/usr/bin/security`.

```sh
xcode-select --install     # if you do not already have the command line tools
go build ./cmd/proxkey
go test ./...
```

`go test -short ./...` skips the one test that touches the real login Keychain.

Other platforms: the tree compiles (`GOOS=linux go build ./...`) via stubs in
`internal/keychain/keychain_other.go`, so editor tooling and `go vet` work for
contributors on Linux. It will not run there.

## Layout

```
cmd/proxkey/        CLI entry point, setup/trust/token/doctor commands
internal/app/       shared business logic behind the CLI and the native host
internal/proxmox/   Proxmox API client and TLS pinning (standard library only)
internal/keychain/  macOS Keychain via Security.framework (cgo)
internal/secretive/ Secretive / Secure Enclave agent integration
internal/sshcfg/    marker-delimited ~/.ssh/config.d block management
internal/native/    Chrome native-messaging protocol and request dispatch
extension/          MV3 Chrome extension (no build step, load unpacked)
```

## House rules

**No third-party Go dependencies.** The standard library plus two system
frameworks is the entire dependency set, and that is a feature for a tool holding
a cluster credential. A pull request adding a module needs a strong argument.

**Comments explain why, not what.** The tree is full of load-bearing quirks — the
Proxmox `sshkeys` double-encoding, the MV3 service-worker port lifecycle, node
address resolution order. Where something looks odd, there should be a comment
saying what breaks if you "fix" it.

**Security-relevant changes state their reasoning.** If a change touches TLS
verification, host key policy, Keychain access, watcher scope, or the extension's
message handling, say in the PR what the change does to the threat model in
[SECURITY.md](SECURITY.md).

## Testing

Run `go test ./...` before opening a pull request. Tests use `httptest` for the
Proxmox API and temporary `HOME` directories for filesystem work; none of them
require a live cluster.

Behaviour worth a test: anything involving encoding on the wire, idempotency, or
a security boundary. The existing tests for `EncodeSSHKeys`, authorized_keys
matching, TLS pin verification, and watcher scoping are the pattern to follow.

## Changes to the extension

There is no build step. Reload it at `chrome://extensions` and check both the
service worker console and the page console — they are separate, and errors from
other installed extensions frequently appear in the page console and get blamed
on this one.
