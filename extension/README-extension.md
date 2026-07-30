# proxkey — Chrome extension

One-click SSH-key provisioning for Proxmox boxes. The extension is a thin UI
shell: **all** Proxmox API work happens in the Go native messaging host
(`com.raven.proxkey`), so the browser never talks to Proxmox directly and you
never fight CORS or self-signed certificates.

No build step. Plain files, loaded unpacked.

---

## 1. Load unpacked

1. Open `chrome://extensions`.
2. Toggle **Developer mode** on (top right).
3. Click **Load unpacked** and select this `extension/` directory.
4. The **proxkey** card appears.

If you change any file, hit the ↻ reload button on the proxkey card. Changes to
`content.js` also need a reload of the Proxmox tab.

## 2. Grab the extension ID

The ID is on the proxkey card in `chrome://extensions` — a 32-character
lowercase string like `abcdefghijklmnopabcdefghijklmnop`. Copy it.

> The ID of an unpacked extension is derived from its directory path, so it stays
> stable as long as you don't move the folder.

## 3. Register the native host

The native messaging host manifest must whitelist your extension ID, otherwise
Chrome refuses the connection. From the repo root:

```sh
./scripts/install.sh <YOUR_EXTENSION_ID>
```

This installs the `com.raven.proxkey` host manifest into Chrome's
NativeMessagingHosts directory with
`"allowed_origins": ["chrome-extension://<YOUR_EXTENSION_ID>/"]`.

After installing, reload the extension (↻ on the card) so the service worker
restarts and reconnects.

**Verifying it worked:** open the popup. If the endpoint dropdown fills in, the
host is talking. If you see a red banner mentioning the native host, the
manifest isn't installed, the ID doesn't match, or the binary isn't executable.
Click **service worker** on the extension card to open its devtools console for
the underlying error.

## 4. Grant site permission (wizard integration)

The extension ships with **no** host permissions. It requests them per-site, at
runtime, only when you ask.

1. Open your Proxmox web UI (typically `https://your-box:8006`).
2. Click the proxkey toolbar icon.
3. A banner appears: *"This looks like a Proxmox UI. Enable the ⚡ Keyify after
   create wizard toggle here?"* — click **Enable on this site**.
4. Chrome shows its permission prompt. Accept it.
5. **Reload the Proxmox tab.** Dynamically registered content scripts only apply
   to page loads that happen after registration.

The banner shows when the current tab is a known endpoint origin *or* is on port
8006, and the content script isn't registered there yet. Registration persists
across browser restarts (`persistAcrossSessions: true`), so this is a one-time
step per Proxmox host.

## 5. Wizard flow walkthrough

1. In the Proxmox UI, click **Create VM** or **Create CT**.
2. The ExtJS wizard opens. In its footer toolbar, next to Back/Next/Finish,
   proxkey injects a **⚡ Keyify after create** checkbox.
3. Tick it, fill in the wizard as normal, and click **Finish**.
4. The content script tells the background worker, which sends `watch-start` to
   the native host for the endpoint matching that tab's origin.
5. The host watches for the new VMID, waits for it to boot, discovers its IP and
   installs your key. This can take 10-60 seconds.
6. When it lands you get a Chrome notification: **"proxkey: box keyified"** with
   the `ssh <alias>` line to use. The background then sends `watch-stop`.

If keyify fails, you get an error notification instead.

## 6. Popup usage

- **Endpoint dropdown** — populated from the host's `endpoints` command. Your
  last selection is remembered.
- **↻** — re-fetches endpoints from the host and re-lists boxes.
- **Box table** — name, VMID, VM/CT badge, status dot (green running, grey
  stopped, amber other), and 🔑 when a key is installed.
- **Keyify** — provisions your key. The button shows a spinner; this can take up
  to a minute. On success the row shows `ssh <alias>`; click it to copy.
- **Revoke** — appears on keyified rows; removes the key.
- **Error banner** — surfaces any `{"ok": false, "error": ...}` from the host,
  plus install guidance when the host can't be reached.

---

## Architecture notes

**Single native port.** Only the background service worker calls
`chrome.runtime.connectNative`. The popup proxies every command through it via
`chrome.runtime.sendMessage({type: 'rpc', cmd, params})`. This keeps exactly one
host process per browser and one place that owns reconnect logic.

**Request multiplexing.** Each request gets an incrementing `id`; a promise map
resolves the matching response frame. Frames arriving with an `event` field and
no `id` are treated as unsolicited watch events and fanned out separately.

**Service worker lifetime.** Per the
[SW lifecycle docs](https://developer.chrome.com/docs/extensions/develop/concepts/service-workers/lifecycle),
an open `connectNative` port keeps the service worker alive (Chrome 105+), but
if the host process dies the port closes and the worker can be torn down. So
armed-wizard state lives in `chrome.storage.session` (`armed: {endpoint: count}`)
and is re-established on wake, with exponential backoff reconnect (500 ms → 30 s
ceiling).

**Request timeout** is 90 s, comfortably above the documented 10-60 s keyify
window.

**Content script registration** uses `chrome.scripting.registerContentScripts`,
which [persists across sessions by default](https://developer.chrome.com/docs/extensions/reference/api/scripting).
The worker checks `getRegisteredContentScripts()` before registering to avoid
duplicate-ID errors after a restart.

**Permission flow** follows the documented pattern: `optional_host_permissions:
["https://*/*"]` in the manifest, `chrome.permissions.request()` from a popup
click handler (a user gesture is required, so there are no `await`s before that
call), then `registerContentScripts` once granted.

---

## Known limitations

- **Wizard selectors are heuristic.** The content script matches ExtJS windows by
  visible title text (`Create: Virtual Machine`, `Create: CT`) and the button
  labelled `Finish`. It deliberately does not read form internals. A Proxmox UI
  in a **non-English locale**, or a future release that renames those strings,
  will silently stop showing the toggle. Fix = update `TITLE_PREFIXES` and the
  `'Finish'` literal in `content.js`.
- The injected checkbox lives inside an ExtJS box-layout toolbar. ExtJS owns that
  layout, so on some themes/widths the toggle may sit slightly off. It is
  re-injected automatically whenever ExtJS rebuilds the footer.
- **HTTPS only.** `optional_host_permissions` is `https://*/*`, so a Proxmox UI
  served over plain HTTP cannot be granted. Proxmox defaults to HTTPS on 8006, so
  this is normally fine.
- **Wizard arming needs a known endpoint.** The background maps the tab's origin
  to an endpoint by comparing against the `api_url`s from the host. If you enable
  the integration on a port-8006 site the host doesn't know about, `wizard-armed`
  has no endpoint to watch and is dropped.
- Arming is **one-shot per Finish click**: the first `keyified` event for that
  endpoint fires the notification and stops the watch.
- The box list reports `keyified` as a boolean only; the `ssh <alias>` line
  appears after a keyify you performed in this popup session. (Per-row aliases
  would need an N-call `status` fan-out.)
- Icons are generated placeholders (`node scripts/make-icons.js`), not final art.

## Addressing (network modes)

Both create forms carry an **Addressing** selector (DHCP / static / Nebula /
Tailscale), mirroring the CLI's `--net` flag. Modes with no configuration are
listed but disabled, with the `proxkey net <mode> setup` command to run — the
extension never attempts interactive setup, because there is nobody on the other
end of a native-messaging pipe to answer a prompt.

The host validates the mode against a fixed allowlist and re-checks that its
configuration exists, so the disabled option is a convenience rather than the
boundary.

See [docs/extension.md](../docs/extension.md#addressing---net-in-the-popup) for
the full behaviour and the manual test checklist.
