# Architecture

## Shape

```
Chrome extension (popup + Proxmox UI content script)
   │  chrome.runtime.connectNative
   ▼
proxkey  (one Go binary: CLI and native host)
   ├─ secretive  ssh-add -L against the Secretive agent socket
   ├─ keychain   /usr/bin/security — API token secrets
   ├─ proxmox    HTTPS API client
   └─ sshcfg     ~/.ssh/config.d/proxkey.conf
```

The extension never talks to Proxmox directly. Every call is proxied through the
native host, which sidesteps CORS entirely and means self-signed Proxmox
certificates are a Go TLS setting rather than a browser trust problem.

## Packages

| Package | Responsibility |
|---|---|
| `cmd/proxkey` | Argument parsing, CLI/native dispatch |
| `internal/app` | Shared logic behind both front-ends: list, keyify, revoke, watch |
| `internal/config` | `config.json` load/save |
| `internal/keychain` | macOS Keychain via Security.framework (cgo) |
| `internal/secretive` | Agent socket detection, public key retrieval |
| `internal/proxmox` | API client, typed endpoints, TLS certificate pinning |
| `internal/sshcfg` | Marker-delimited ssh config blocks |
| `internal/native` | Length-prefixed framing, command dispatch, event push |

`internal/app` exists so neither front-end has to import the other. The CLI and
the extension execute the same code paths.

No third-party dependencies: the Go standard library plus two macOS system
frameworks. cgo is required only by `internal/keychain`.

## Design decisions worth knowing

### The API connection is pinned, not skipped

Proxmox ships a self-signed certificate. The conventional workaround —
`InsecureSkipVerify` — is unacceptable here specifically because the API token
travels in a plain `Authorization` header on every request, so an unauthenticated
connection hands a cluster credential to anyone on the path.

Instead, `setup` fetches the certificate, displays its SHA-256 fingerprint next to
the `openssl` command that prints the same value on the server, and records it in
`config.json` once the operator confirms. `tlsConfigFor` then sets
`InsecureSkipVerify` *together with* a `VerifyPeerCertificate` callback: the chain
check is replaced, not removed. A self-signed certificate has no chain worth
verifying and no CA to verify it against, but it does have a stable identity.

Precedence is strict and tested: a pin wins over `insecure_tls`, so an old config
file with `insecure_tls: true` cannot silently defeat a later pin.

### Keychain access goes through the framework, not the CLI

`internal/keychain` calls `SecItemAdd` / `SecItemCopyMatching` rather than running
`security add-generic-password -w <secret>`. Two reasons:

1. A secret in `argv` is readable by any process running as the same user.
2. An item created by `/usr/bin/security` lists *that binary* in its access
   control list. After one "Always Allow", any program can read the token by
   invoking the same tool. An item created by proxkey names proxkey.

The cost is a cgo dependency and a re-prompt after each rebuild, since a rebuilt
binary has a different code identity. That prompt is the ACL working.

### SSH to nodes fails closed

Node addresses come from the cluster API (below), so `StrictHostKeyChecking` is
`yes`, not `accept-new`: an unknown host key is an error with instructions rather
than a silent trust-on-first-use. `trust_new_hosts` restores the old behaviour
per endpoint for operators who want it.

### The watcher is bounded

`app.WatchScope` caps an armed watcher by VM ID where known, and always by count
(default 1) and time (default 15 minutes). Auto-keyify identifies its target as
"a guest that appeared while I was watching", which without bounds also matches
guests created by a colleague or by automation. Out-of-scope guests emit a
`skipped` event and are left untouched.

### Node addresses come from the cluster, not DNS

Keying a running LXC means SSHing to the node hosting it. Resolution order is
deliberate:

1. `ring0_addr` from `/cluster/config/nodes` — the cluster's own corosync link
   address, authoritative
2. DNS lookup of the node name
3. The endpoint's own host, **only** when the endpoint is not clustered

Step 3 must never apply in a cluster. Node names are typically unresolvable from
a workstation, and falling back to the endpoint host would silently SSH to the
wrong node and run `pct exec <vmid>` there — keying an unrelated container, or
failing in a way that looks like a bug in the guest. In a cluster, an
unresolvable node is a hard error asking for `--host`.

### cloud-init `sshkeys` is double-encoded

Proxmox stores this field URL-encoded. Because the value also travels inside an
`x-www-form-urlencoded` body, it is decoded once in transit, so the value handed
to the form layer must already be encoded.

Go's `url.QueryEscape` is not sufficient on its own: it emits `+` for spaces,
which Proxmox rejects with `invalid format - invalid urlencoded string`. The
field requires RFC 3986 `%20`. `EncodeSSHKeys` escapes and then rewrites `+` to
`%20`, which is safe because a literal `+` in base64 key material has already
become `%2B`. This is the same trap PHP users hit as `urlencode` vs
`rawurlencode`.

### Blocks are marker-delimited

`proxkey.conf` is generated, but hand edits between markers survive rewrites
poorly — treat the file as owned by proxkey. Blocks are upserted and removed by
`# proxkey:begin <endpoint>/<vmid>` … `# proxkey:end` markers, keyed on endpoint
and vmid rather than name, so renaming a guest does not orphan its block.

### Native mode is auto-detected

Chrome invokes the manifest's `path` with the calling origin as an argument and
never passes custom flags. Rather than requiring a wrapper script, the binary
treats any `chrome-extension://` argument as native mode, so the manifest points
straight at the binary.

## Native messaging protocol

Host name `com.raven.proxkey`. Frames are a 4-byte little-endian length prefix
followed by UTF-8 JSON, in both directions. Diagnostics go to stderr only —
anything written to stdout that is not a frame corrupts the stream.

Request:

```json
{"id": 1, "cmd": "list", "endpoint": "home"}
```

Response:

```json
{"id": 1, "ok": true, "data": {"boxes": []}}
{"id": 1, "ok": false, "error": "unknown endpoint \"x\""}
```

| Command | Params | `data` |
|---|---|---|
| `endpoints` | — | `{endpoints: [{name, api_url}]}` |
| `list` | `endpoint` | `{boxes: [{vmid, name, node, type, status, keyified}]}` |
| `keyify` | `endpoint, vmid, user?, host?` | `{name, host, alias}` |
| `revoke` | `endpoint, vmid` | `{}` |
| `status` | `endpoint, vmid` | `{keyified, alias?}` |
| `watch-start` | `endpoint, vmid?` | `{scope}` |
| `watch-stop` | `endpoint` | `{}` |

`watch-start` takes an optional `vmid`, read by the content script out of the
create wizard. When present the watcher touches only that guest; when absent it
falls back to the next single guest created, still bounded by the default TTL.
The returned `scope` string describes the bounds actually applied.

While watching, the host also pushes unsolicited frames. These carry **no `id`**,
which is how the extension distinguishes them from responses:

```json
{"event": "created",  "endpoint": "...", "vmid": 121, "type": "lxc"}
{"event": "keyified", "endpoint": "...", "vmid": 121, "name": "...", "alias": "...", "host": "...", "warning": ""}
{"event": "skipped",  "endpoint": "...", "vmid": 122, "type": "qemu", "message": "not the guest this watch is scoped to (vmid 121)"}
{"event": "expired",  "endpoint": "...", "message": "watch on ... expired after 15m0s ..."}
{"event": "error",    "message": "..."}
```

`skipped` and `expired` both terminate the extension's armed state: the first
records that another guest was deliberately not keyified, the second that the
watcher retired without finding its target.

### Extension trust boundaries

The background service worker treats messages by origin, not by content:

- Anything whose `sender.id` is not this extension is rejected outright.
- Messages with a `sender.tab` come from a content script running in a page, and
  are limited to `wizard-armed`. Native-host RPC and origin registration are
  popup-only.
- `wizard-armed` derives its endpoint from the sender's own URL, never from the
  message body.
- `register-origin` refuses any match pattern that is not an endpoint present in
  the operator's own configuration, which bounds the broad
  `optional_host_permissions` declared in the manifest.

`keyify` can take 10–60s — IP discovery and guest-agent round trips are not
fast. Clients must not time out below 90s.

### Testing the host by hand

```bash
python3 - <<'EOF'
import struct, subprocess, json
p = subprocess.Popen(['proxkey', 'chrome-extension://aaaa/'],
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE)
msg = json.dumps({"id": 1, "cmd": "endpoints"}).encode()
p.stdin.write(struct.pack('<I', len(msg)) + msg); p.stdin.flush()
n = struct.unpack('<I', p.stdout.read(4))[0]
print(p.stdout.read(n).decode())
EOF
```

## Development

```bash
go build ./...
go vet ./...
go test ./...
gofmt -l .
node --check extension/background.js   # and content.js, popup.js
```

Tests cover the `sshkeys` encoding, ssh config block idempotency, native framing
round-trips, and config load/save. The Proxmox client is tested against
`httptest` — no live cluster is required or contacted.
